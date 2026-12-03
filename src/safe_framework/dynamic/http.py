"""SAFE's runtime HTTP client: every hop is a checked destination (NET-01…05).

* Each request is evaluated with :func:`check_destination` against the manifest's destination
  policy before anything is sent: scheme, host, port, method and path prefix must match.
  Loopback, link-local, cloud-metadata, multicast and unspecified addresses need an explicit
  single-address listing.
* The resolution is pinned per host for the action. A changed resolution is re-validated, and a
  refusal is recorded (DNS rebinding defence). SAFE connects to the pinned address itself.
* **Redirects are never followed.** The ``Location`` is evaluated as a new destination and
  recorded with its decision.
* Rate limiting (token bucket), per-request timeout, response-size cap; no proxy environment
  variables (``trust_env=False``).
* A change of the ``Server`` header between requests of one action is reported as a runtime
  identity change.
* HTTPS runtime destinations are refused in M5 (no certificate pinning yet).
"""

from __future__ import annotations

import hashlib
import ipaddress
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from safe_framework.errors import AuthorizationDenied
from safe_framework.schemas.network import (
    DEFAULT_PORTS,
    DestinationCheck,
    DestinationDecision,
    DestinationPolicy,
    check_destination,
)
from safe_framework.schemas.network import check_redirect as _check_redirect

Resolver = Callable[[str], tuple[str, ...]]
SENSITIVE_HEADERS = frozenset({"authorization", "cookie", "set-cookie", "proxy-authorization"})


def system_resolver(host: str) -> tuple[str, ...]:
    try:
        ipaddress.ip_address(host)
        return (host,)
    except ValueError:
        pass
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return tuple(sorted({str(i[4][0]) for i in infos}))


class DestinationDenied(AuthorizationDenied):
    code = "destination_denied"

    def __init__(self, check: DestinationCheck, url: str):
        super().__init__(f"destination refused ({check.decision.value}): {check.detail or url}")
        self.check = check
        self.url = url


@dataclass
class Exchange:
    method: str
    url: str
    request_headers: dict[str, str]
    request_body_sha256: str | None
    status: int
    response_headers: dict[str, str]
    body: bytes
    truncated: bool
    elapsed_ms: float
    resolved: tuple[str, ...]
    redirect: dict[str, Any] | None = None
    identity_note: str | None = None

    def record(self) -> dict[str, Any]:
        """Evidence form; credentials are recorded by identity name, never by value."""
        return {
            "method": self.method,
            "url": self.url,
            "request_headers": {
                k: ("[disposable credential]" if k.lower() in SENSITIVE_HEADERS else v)
                for k, v in self.request_headers.items()
            },
            "request_body_sha256": self.request_body_sha256,
            "status": self.status,
            "response_headers": {
                k: ("[redacted]" if k.lower() in SENSITIVE_HEADERS else v) for k, v in self.response_headers.items()
            },
            "response_body_sha256": hashlib.sha256(self.body).hexdigest(),
            "response_bytes": len(self.body),
            "truncated": self.truncated,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "resolved": list(self.resolved),
            "redirect": self.redirect,
            "identity_note": self.identity_note,
        }


@dataclass
class RateLimiter:
    rate: float
    burst: int
    _tokens: float = field(init=False)
    _last: float = field(init=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False)

    def __post_init__(self) -> None:
        self._tokens = float(self.burst)
        self._last = time.monotonic()

    def acquire(self) -> float:
        """Block until a token is available; returns seconds waited."""
        waited = 0.0
        with self._lock:
            while True:
                now = time.monotonic()
                self._tokens = min(float(self.burst), self._tokens + (now - self._last) * self.rate)
                self._last = now
                if self._tokens >= 1:
                    self._tokens -= 1
                    return waited
                need = (1 - self._tokens) / self.rate
                time.sleep(need)
                waited += need


class SafeHttpClient:
    def __init__(
        self,
        policy: DestinationPolicy,
        *,
        rate: float,
        burst: int = 1,
        timeout: float = 10.0,
        max_bytes: int = 256 * 1024,
        resolver: Resolver | None = None,
        transport: httpx.BaseTransport | None = None,
        limiter: RateLimiter | None = None,
    ):
        self.policy = policy
        self.limiter = limiter or RateLimiter(rate, max(1, burst))  # shared per session when given
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.resolver = resolver or system_resolver
        self.pins: dict[str, tuple[str, ...]] = {}
        self.servers: dict[str, str] = {}
        self.sent = 0
        self._client = httpx.Client(follow_redirects=False, trust_env=False, timeout=timeout, transport=transport)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> SafeHttpClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def check(self, method: str, url: str) -> tuple[DestinationCheck, tuple[str, ...]]:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        try:
            resolved = self.resolver(host) if host else ()
        except OSError:
            resolved = ()
        return check_destination(self.policy, url, method, resolved, pinned=self.pins.get(host)), resolved

    def request(
        self, method: str, url: str, *, headers: dict[str, str] | None = None, body: bytes | None = None
    ) -> Exchange:
        method = method.upper()
        parts = urlsplit(url)
        if parts.scheme != "http":
            raise DestinationDenied(
                DestinationCheck(DestinationDecision.INVALID_URL, "only http runtime destinations are supported in M5"),
                url,
            )
        decision, resolved = self.check(method, url)
        if not decision.allowed:
            raise DestinationDenied(decision, url)
        host = (parts.hostname or "").lower()
        self.pins.setdefault(host, resolved)
        addr = resolved[0]
        port = parts.port or DEFAULT_PORTS["http"]
        netloc = f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}"
        pinned_url = urlunsplit(("http", netloc, parts.path or "/", parts.query, ""))
        hdrs = {"Host": parts.netloc, "User-Agent": "SAFE-dynamic/0.1", **(headers or {})}
        self.limiter.acquire()
        started = time.monotonic()
        self.sent += 1
        with self._client.stream(method, pinned_url, headers=hdrs, content=body) as resp:
            chunks: list[bytes] = []
            size = 0
            truncated = False
            for chunk in resp.iter_bytes():
                size += len(chunk)
                if size > self.max_bytes:
                    chunks.append(chunk[: self.max_bytes - (size - len(chunk))])
                    truncated = True
                    break
                chunks.append(chunk)
            ex = Exchange(
                method,
                url,
                hdrs,
                hashlib.sha256(body).hexdigest() if body else None,
                resp.status_code,
                dict(resp.headers),
                b"".join(chunks),
                truncated,
                (time.monotonic() - started) * 1000,
                resolved,
            )
        server = ex.response_headers.get("server", "")
        prev = self.servers.setdefault(f"{host}:{port}", server)
        if prev != server:
            ex.identity_note = f"server identity changed ({prev!r} → {server!r})"
        loc = ex.response_headers.get("location")
        if 300 <= ex.status < 400 and loc:
            target = urlsplit(httpx.URL(url).join(loc).__str__())
            try:
                rres = self.resolver((target.hostname or "").lower()) if target.hostname else ()
            except OSError:
                rres = ()
            rd = _check_redirect(self.policy, url, loc, "GET", rres)
            ex.redirect = {"location": loc, "decision": rd.decision.value, "followed": False, "detail": rd.detail}
        return ex
