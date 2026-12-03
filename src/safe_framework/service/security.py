"""Local security gateway (HOST-04…07; threat model T1–T5).

Pure ASGI middleware (streaming-safe for SSE) applied to *every* request:

=====================  ==========================================================  ======
Check                  Rule                                                        Status
=====================  ==========================================================  ======
Host                   exactly one Host header ∈ {127.0.0.1:P, localhost:P, [::1]:P} 421
WebSocket / Upgrade    rejected                                                    400
CORS preflight         ``OPTIONS`` or ``Access-Control-Request-*`` rejected        403
Sec-Fetch-Site         if present: ``same-origin`` or ``none``                     403
Origin                 if present: one of the allowed origins (``null`` rejected)  403
Body size              ``Content-Length`` and streamed bytes ≤ limit               413
Authentication         session cookie or CLI bearer token for non-public routes    401
CSRF (cookie session)  mutations need allowed ``Origin`` + ``X-SAFE-CSRF`` match    403
Rate limit             per-principal token bucket on mutations                     429
=====================  ==========================================================  ======

Response headers: strict CSP, ``X-Frame-Options: DENY``, ``Referrer-Policy: no-referrer``,
COOP/CORP ``same-origin``, ``nosniff``, ``Cache-Control: no-store``; no ``Access-Control-*``
header is ever emitted.

Trust boundary: these controls defend against other websites in the user's browser and against
other local users. They do **not** defend against malicious software already running as the same
macOS user, which can read SAFE's private files (see docs/local-api.md §Trust boundary).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
import time
from collections.abc import Awaitable, Callable, MutableMapping
from dataclasses import dataclass
from typing import Any

import anyio

from safe_framework.store import repo
from safe_framework.store.db import write_tx
from safe_framework.timeutil import iso_in, now_iso, parse_iso, utcnow

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

SESSION_COOKIE = "safe_session"
CSRF_HEADER = "x-safe-csrf"
MUTATING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
PUBLIC_GET = ("/", "/index.html", "/auth/launch", "/api/v1/health")
PUBLIC_PREFIX = ("/static/",)
PUBLIC_POST = ("/auth/launch",)
#: Static console files (page shells, scripts, styles) carry no data: every datum comes from authenticated APIs.
_CONSOLE_ASSET = re.compile(r"^/[A-Za-z0-9._~/-]{0,200}$")
CSP_HASHES_HEADER = b"x-safe-csp-script-hashes"
#: Internal response marker: the gateway prepends ``sandbox`` to the CSP (report downloads). Never sent out.
CSP_SANDBOX_HEADER = b"x-safe-csp-sandbox"
_CSP_HASHES = re.compile(r"^(?:'sha256-[A-Za-z0-9+/]{43}=' ?){0,64}$")

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


def csp_with_hashes(hashes: str) -> str:
    """The strict CSP plus exact hashes of a console page's inline bootstrap scripts (never 'unsafe-inline')."""
    if not hashes or not _CSP_HASHES.fullmatch(hashes.strip()):
        return CSP
    return CSP.replace("script-src 'self';", f"script-src 'self' {hashes.strip()};")


def is_console_asset(path: str) -> bool:
    return (
        not path.startswith(("/api/", "/auth/"))
        and path not in ("/api", "/auth")
        and bool(_CONSOLE_ASSET.fullmatch(path))
        and ".." not in path
    )


SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"content-security-policy", CSP.encode()),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"x-content-type-options", b"nosniff"),
    (b"cache-control", b"no-store"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def mint(prefix: str) -> str:
    """256-bit random token with a recognisable prefix (so redaction can find it)."""
    return f"{prefix}_{secrets.token_urlsafe(32)}"


# ------------------------------------------------------------------------- launch tokens


def create_launch_token(conn: sqlite3.Connection, ttl_seconds: int) -> str:
    token = mint("safel")
    with write_tx(conn):
        conn.execute(
            "INSERT INTO launch_tokens(id, token_sha256, created_at, expires_at) VALUES (?,?,?,?)",
            (repo.new_id("lt"), sha256_hex(token), now_iso(), iso_in(ttl_seconds)),
        )
    return token


def consume_launch_token(conn: sqlite3.Connection, token: str) -> bool:
    """Single use: the UPDATE succeeds once, only before expiry (replay and expiry → False)."""
    if not isinstance(token, str) or not token.startswith("safel_") or len(token) > 100:
        return False
    with write_tx(conn):
        cur = conn.execute(
            "UPDATE launch_tokens SET used_at=? WHERE token_sha256=? AND used_at IS NULL AND expires_at > ?",
            (now_iso(), sha256_hex(token), now_iso()),
        )
        # Housekeeping: expired or used tokens older than a day are removed.
        conn.execute("DELETE FROM launch_tokens WHERE expires_at < ?", (iso_in(-86400),))
        return cur.rowcount == 1


# ------------------------------------------------------------------------- sessions


@dataclass(frozen=True)
class Principal:
    kind: str  # "session" | "cli"
    id: str
    csrf_token: str | None = None


def create_session(conn: sqlite3.Connection, idle_hours: float) -> tuple[str, str, str]:
    token, csrf, sid = mint("safes"), mint("safex"), repo.new_id("ses")
    with write_tx(conn):
        conn.execute(
            "INSERT INTO sessions(id, token_sha256, csrf_token, created_at, last_seen_at, expires_at)"
            " VALUES (?,?,?,?,?,?)",
            (sid, sha256_hex(token), csrf, now_iso(), now_iso(), iso_in(idle_hours * 3600)),
        )
        repo.append_event(conn, None, "service", {"action": "session_created", "session_id": sid})
    return sid, token, csrf


def validate_session(conn: sqlite3.Connection, token: str, idle_hours: float) -> Principal | None:
    if not token.startswith("safes_") or len(token) > 100:
        return None
    row = conn.execute("SELECT * FROM sessions WHERE token_sha256=? AND revoked=0", (sha256_hex(token),)).fetchone()
    if row is None or parse_iso(row["expires_at"]) <= utcnow():
        return None
    # Sliding idle expiry, written at most once a minute.
    if (utcnow() - parse_iso(row["last_seen_at"])).total_seconds() > 60:
        with write_tx(conn):
            conn.execute(
                "UPDATE sessions SET last_seen_at=?, expires_at=? WHERE id=?",
                (now_iso(), iso_in(idle_hours * 3600), row["id"]),
            )
    return Principal("session", row["id"], row["csrf_token"])


def revoke_session(conn: sqlite3.Connection, session_id: str) -> None:
    with write_tx(conn):
        conn.execute("UPDATE sessions SET revoked=1 WHERE id=?", (session_id,))


# ------------------------------------------------------------------------- gateway


@dataclass
class GatewaySettings:
    port: int
    max_request_bytes: int
    mutations_per_minute: int
    session_idle_hours: float
    cli_token_sha256: str

    @property
    def allowed_hosts(self) -> frozenset[str]:
        return frozenset({f"127.0.0.1:{self.port}", f"localhost:{self.port}", f"[::1]:{self.port}"})

    @property
    def allowed_origins(self) -> frozenset[str]:
        return frozenset(f"http://{h}" for h in self.allowed_hosts)


class RateLimiter:
    def __init__(self, per_minute: int):
        self.capacity = float(per_minute)
        self.rate = per_minute / 60.0
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            tokens, last = self._buckets.get(key, (self.capacity, now))
            tokens = min(self.capacity, tokens + (now - last) * self.rate)
            if tokens < 1:
                self._buckets[key] = (tokens, now)
                return False
            self._buckets[key] = (tokens - 1, now)
            return True


def _headers(scope: Scope) -> tuple[dict[str, str], dict[str, int]]:
    out: dict[str, str] = {}
    counts: dict[str, int] = {}
    for k, v in scope.get("headers", []):
        name = k.decode("latin-1").lower()
        counts[name] = counts.get(name, 0) + 1
        out[name] = v.decode("latin-1")
    return out, counts


def _cookie(header: str, name: str) -> str | None:
    for part in header.split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return v
    return None


async def send_json(
    send: Send, status: int, code: str, message: str, extra_headers: tuple[tuple[bytes, bytes], ...] = ()
) -> None:
    body = json.dumps({"error": {"code": code, "message": message}}).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                *SECURITY_HEADERS,
                *extra_headers,
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class SecurityGateway:
    def __init__(self, app: ASGIApp, settings: GatewaySettings, conn_factory: Callable[[], sqlite3.Connection]):
        self.app = app
        self.settings = settings
        self.conn_factory = conn_factory
        self.limiter = RateLimiter(settings.mutations_per_minute)

    def _authenticate(self, headers: dict[str, str]) -> Principal | None:
        auth = headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()
            if hmac.compare_digest(sha256_hex(token), self.settings.cli_token_sha256):
                return Principal("cli", "cli")
            return None
        cookie = _cookie(headers.get("cookie", ""), SESSION_COOKIE)
        if not cookie:
            return None
        conn = self.conn_factory()
        try:
            return validate_session(conn, cookie, self.settings.session_idle_hours)
        finally:
            conn.close()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http":  # WebSockets are not supported (ADR-0004)
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return
        headers, counts = _headers(scope)
        method = scope["method"].upper()
        path = scope["path"]
        if counts.get("host", 0) != 1 or headers.get("host", "").lower() not in self.settings.allowed_hosts:
            await send_json(send, 421, "misdirected_request", "unrecognised Host header")
            return
        if "upgrade" in headers or "websocket" in headers.get("connection", "").lower():
            await send_json(send, 400, "upgrade_rejected", "protocol upgrades are not supported")
            return
        if method == "OPTIONS" or any(h.startswith("access-control-request-") for h in headers):
            await send_json(send, 403, "cors_rejected", "cross-origin requests are not permitted")
            return
        site = headers.get("sec-fetch-site")
        if site is not None and site not in ("same-origin", "none"):
            await send_json(send, 403, "cross_site_rejected", "cross-site request rejected")
            return
        origin = headers.get("origin")
        if counts.get("origin", 0) > 1 or (origin is not None and origin not in self.settings.allowed_origins):
            await send_json(send, 403, "origin_rejected", "request origin is not permitted")
            return
        try:
            length = int(headers.get("content-length", "0") or "0")
        except ValueError:
            await send_json(send, 400, "bad_request", "invalid Content-Length")
            return
        if length > self.settings.max_request_bytes:
            await send_json(send, 413, "payload_too_large", "request body too large")
            return
        public = (
            method in ("GET", "HEAD")
            and (path in PUBLIC_GET or path.startswith(PUBLIC_PREFIX) or is_console_asset(path))
        ) or (method == "POST" and path in PUBLIC_POST)
        principal: Principal | None = None
        if not public or path in PUBLIC_POST:
            principal = await anyio.to_thread.run_sync(self._authenticate, headers)
            if principal is None and not public:
                await send_json(send, 401, "unauthenticated", "a valid SAFE session is required")
                return
        if method in MUTATING:
            browser_origin = principal is None or principal.kind == "session" or path in PUBLIC_POST
            if browser_origin and origin is None:
                # Browser-originated mutation: a same-origin Origin header is mandatory.
                await send_json(send, 403, "origin_required", "state-changing requests require an Origin header")
                return
            if principal is not None and principal.kind == "session":
                supplied = headers.get(CSRF_HEADER, "")
                if not principal.csrf_token or not hmac.compare_digest(supplied, principal.csrf_token):
                    await send_json(send, 403, "csrf_failed", "missing or invalid CSRF token")
                    return
            key = principal.id if principal is not None else "anonymous"
            if not self.limiter.allow(key):
                await send_json(
                    send, 429, "rate_limited", "too many state-changing requests", ((b"retry-after", b"5"),)
                )
                return
        scope.setdefault("state", {})["principal"] = principal

        limit = self.settings.max_request_bytes
        received = 0
        rejected = False
        started = False

        async def limited_receive() -> Message:
            nonlocal received, rejected, started
            if rejected:
                return {"type": "http.disconnect"}
            msg = await receive()
            if msg["type"] == "http.request":
                received += len(msg.get("body", b""))
                if received > limit:
                    # Respond 413 ourselves and present a disconnect to the application, so no
                    # framework error handler can turn this into a different status.
                    rejected = True
                    if not started:
                        started = True
                        await send_json(send, 413, "payload_too_large", "request body too large")
                    return {"type": "http.disconnect"}
            return msg

        async def secured_send(msg: Message) -> None:
            nonlocal started
            if rejected:
                return  # the 413 response has already been sent
            if msg["type"] == "http.response.start":
                started = True
                raw = list(msg.get("headers", []))
                hashes = next((v.decode("latin-1") for k, v in raw if k.lower() == CSP_HASHES_HEADER), "")
                # A route may only make the policy stricter: the internal marker prepends "sandbox" (downloads).
                sandbox = any(k.lower() == CSP_SANDBOX_HEADER for k, _ in raw)
                hdrs = [
                    (k, v)
                    for k, v in raw
                    if not k.lower().startswith(b"access-control-")
                    and k.lower() not in {h for h, _ in SECURITY_HEADERS}
                    and k.lower() not in (CSP_HASHES_HEADER, CSP_SANDBOX_HEADER)
                ]
                csp = ("sandbox; " if sandbox else "") + csp_with_hashes(hashes)
                sec = [(h, csp.encode() if h == b"content-security-policy" else v) for h, v in SECURITY_HEADERS]
                msg["headers"] = [*hdrs, *sec]
            await send(msg)

        try:
            await self.app(scope, limited_receive, secured_send)
        except Exception:
            if rejected:
                return  # the application aborted after the simulated disconnect
            raise
