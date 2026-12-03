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
* **HTTPS (M6)** needs an explicit :class:`TlsTrust` for that origin: SAFE trusts only the CA given
  there (never the system store, never "verification off"), checks the server name over SNI, and
  pins the leaf certificate's SHA-256 for the environment. A different leaf raises
  :class:`CertificateChanged` and stops the action. HTTPS without a trust configuration is refused.
* **Routes**: a logical origin (``https://app.replica.test:8443``) may be routed to a loopback
  relay (:mod:`safe_framework.runtime.relay`). The destination check still runs against the logical
  URL; only the socket goes to the relay, which forwards to one fixed internal destination.
"""

from __future__ import annotations

import hashlib
import ipaddress
import socket
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from safe_framework.errors import AuthorizationDenied, IntegrityViolation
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


class CertificateChanged(IntegrityViolation):
    code = "certificate_changed"


@dataclass(frozen=True)
class TlsTrust:
    """Explicit, per-origin trust: one CA (PEM), the expected server name, an optional leaf pin."""

    ca_pem: str
    server_name: str
    leaf_sha256: str | None = None

    def context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context(cadata=self.ca_pem)  # cadata given → no system trust store
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx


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
    tls: dict[str, Any] | None = None
    routed_via: str | None = None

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
            "tls": self.tls,
            "routed_via": self.routed_via,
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
        routes: dict[str, tuple[str, int]] | None = None,
        tls: dict[str, TlsTrust] | None = None,
        uds_routes: dict[str, str] | None = None,
    ):
        self.policy = policy
        self.limiter = limiter or RateLimiter(rate, max(1, burst))  # shared per session when given
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.resolver = resolver or system_resolver
        self.pins: dict[str, tuple[str, ...]] = {}
        self.servers: dict[str, str] = {}
        self.sent = 0
        #: "host:port" of a logical origin → loopback (address, port) of a relay.
        self.routes = dict(routes or {})
        #: "host:port" of a logical origin → private Unix socket of a relay (R-48: no TCP listener).
        self.uds_routes = dict(uds_routes or {})
        #: "host:port" of an HTTPS origin → its explicit trust.
        self.tls = dict(tls or {})
        self.observed_leaf: dict[str, str] = {}
        self._client = httpx.Client(follow_redirects=False, trust_env=False, timeout=timeout, transport=transport)
        self._tls_clients: dict[str, httpx.Client] = {}

    def close(self) -> None:
        self._client.close()
        for c in self._tls_clients.values():
            c.close()

    def _client_for(self, origin: str, trust: TlsTrust | None, uds: str | None) -> httpx.Client:
        if trust is None and uds is None:
            return self._client
        if origin not in self._tls_clients:
            verify = trust.context() if trust is not None else True
            transport = httpx.HTTPTransport(uds=uds, verify=verify) if uds else None
            self._tls_clients[origin] = httpx.Client(
                follow_redirects=False, trust_env=False, timeout=self.timeout, verify=verify, transport=transport
            )
        return self._tls_clients[origin]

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
        host = (parts.hostname or "").lower()
        port = parts.port or DEFAULT_PORTS.get(parts.scheme, 0)
        origin = f"{host}:{port}"
        if parts.scheme not in ("http", "https"):
            raise DestinationDenied(DestinationCheck(DestinationDecision.INVALID_URL, "unsupported scheme"), url)
        if parts.scheme == "https" and origin not in self.tls:
            raise DestinationDenied(
                DestinationCheck(
                    DestinationDecision.INVALID_URL,
                    "HTTPS needs an explicit trust configuration for this origin (no system trust, no verify-off)",
                ),
                url,
            )
        decision, resolved = self.check(method, url)
        if not decision.allowed:
            raise DestinationDenied(decision, url)
        self.pins.setdefault(host, resolved)
        addr = resolved[0]
        route = self.routes.get(origin)
        uds = self.uds_routes.get(origin)
        c_addr, c_port = route if route else (addr, port)
        if (route or uds) and addr not in ("127.0.0.1", "::1"):
            raise DestinationDenied(
                DestinationCheck(DestinationDecision.ADDRESS_NOT_ALLOWED, "route without loopback"), url
            )
        netloc = f"[{c_addr}]:{c_port}" if ":" in c_addr else f"{c_addr}:{c_port}"
        pinned_url = urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))
        hdrs = {"Host": parts.netloc, "User-Agent": "SAFE-dynamic/0.1", **(headers or {})}
        trust = self.tls.get(origin) if parts.scheme == "https" else None
        client = self._client_for(origin, trust, uds)
        ext = {"sni_hostname": trust.server_name} if trust else None
        self.limiter.acquire()
        started = time.monotonic()
        self.sent += 1
        with client.stream(method, pinned_url, headers=hdrs, content=body, extensions=ext) as resp:
            tls_info = self._verify_leaf(origin, trust, resp) if trust else None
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
                tls=tls_info,
                routed_via="private Unix-socket relay (docker exec)"
                if uds
                else ("loopback relay (docker exec)" if route else None),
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

    def _verify_leaf(self, origin: str, trust: TlsTrust, resp: httpx.Response) -> dict[str, Any]:
        """The handshake already verified chain and name against the explicit CA; also pin the leaf."""
        stream = resp.extensions.get("network_stream")
        sslobj = stream.get_extra_info("ssl_object") if stream is not None else None
        der = sslobj.getpeercert(True) if sslobj is not None else None
        if not der or sslobj is None:
            raise CertificateChanged("TLS peer certificate unavailable; the action is stopped")
        leaf = hashlib.sha256(der).hexdigest()
        expected = trust.leaf_sha256 or self.observed_leaf.get(origin)
        if expected is not None and leaf != expected:
            raise CertificateChanged(f"TLS leaf certificate changed ({expected[:16]}… → {leaf[:16]}…); action stopped")
        self.observed_leaf.setdefault(origin, leaf)
        return {
            "server_name": trust.server_name,
            "version": sslobj.version(),
            "cipher": (sslobj.cipher() or ("",))[0],
            "leaf_sha256": leaf,
            "pinned": trust.leaf_sha256 is not None,
            "trust": "explicit per-environment CA (system trust store not used)",
        }
