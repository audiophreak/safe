"""Relay into an environment's internal network over ``docker exec`` stdio (R-44 mitigation, R-48 hardening).

M5 exposed the target through a gateway container joined to an edge bridge. On Docker Desktop that bridge
gives outbound IP connectivity, so the gateway had a route to the Internet and the LAN. M6 removed the gateway
and the edge network: **every container of an environment sits only on its ``--internal`` network**, and SAFE
reaches services there through this relay. Each accepted connection spawns ``docker exec -i <relay-container>
nc <alias> <port>`` (argument list, own process group) and bytes are pumped both ways. The relay container is a
SAFE-owned instance of the digest-pinned base image, joined only to the internal network. The destination
(container, alias, port) is fixed by SAFE at creation; nothing a client sends can change it.

**Local access control (R-48, M7).** The host side of the relay is exposed through one of two transports:

``unix`` (default; SAFE's own HTTP client)
    A Unix-domain socket in a private directory (``0700``, created with ``mkdtemp``). Other local users
    cannot traverse the directory, browsers cannot open Unix sockets (so web pages and DNS rebinding cannot
    reach it), and every accepted connection's **kernel-reported peer PID must be this SAFE process**
    (``LOCAL_PEERPID`` on macOS, ``SO_PEERCRED`` on Linux). Unknown peers are closed before any
    ``docker exec`` is spawned. Unsupported platforms fail closed.
``tcp_token`` (Playwright's DevTools connection, which needs TCP)
    A ``127.0.0.1`` listener. The first HTTP request on every connection must carry
    ``X-SAFE-Relay-Token: <random 256-bit token held only in this process>`` (constant-time comparison),
    a loopback ``Host`` and **no** ``Origin`` header (browsers always send ``Origin`` on cross-site and
    WebSocket requests, and cannot attach a custom header to a cross-origin request without a CORS preflight,
    which is itself refused). Nothing is forwarded until the check passes.

Both transports bound the number of concurrent connections, each connection's lifetime and its idle time,
and live only as long as the SAFE process that owns them. Child processes are terminated through validated
identities.
"""

from __future__ import annotations

import contextlib
import hmac
import os
import secrets
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from safe_framework.supervision import identity

TOKEN_HEADER = "X-SAFE-Relay-Token"  # noqa: S105 - a header name, not a secret
MAX_HEAD_BYTES = 16384
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "[::1]"}


def peer_pid(conn: socket.socket) -> int | None:
    """Kernel-reported PID of the process at the other end of a Unix-domain socket, or None if unknown."""
    platform: str = sys.platform  # a runtime value (keeps both branches reachable for type checking)
    try:
        if platform == "darwin":
            sol_local, local_peerpid = 0, 0x002
            return int(conn.getsockopt(sol_local, local_peerpid))
        if platform.startswith("linux"):
            so_peercred = getattr(socket, "SO_PEERCRED", 17)
            raw = conn.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
            return int(struct.unpack("3i", raw)[0])
    except OSError:
        return None
    return None


def check_http_head(head: bytes, token: str) -> str | None:
    """Return None if the request head may pass the token-checked TCP relay, else the refusal reason."""
    try:
        text = head.decode("latin-1")
    except UnicodeDecodeError:  # pragma: no cover - latin-1 decodes every byte
        return "undecodable request"
    lines = text.split("\r\n")
    if not lines or len(lines[0].split(" ")) != 3:
        return "not an HTTP request"
    headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        if not line:
            continue
        name, sep, value = line.partition(":")
        if not sep:
            return "malformed header"
        headers.setdefault(name.strip().lower(), []).append(value.strip())
    if "origin" in headers:
        return "browser-origin request refused"
    tokens = headers.get(TOKEN_HEADER.lower(), [])
    if len(tokens) != 1 or not hmac.compare_digest(tokens[0].encode(), token.encode()):
        return "missing or invalid relay token"
    hosts = headers.get("host", [])
    if len(hosts) != 1:
        return "missing or duplicate Host"
    host = hosts[0].rsplit(":", 1)[0] if not hosts[0].startswith("[") else hosts[0].split("]")[0] + "]"
    if host.lower() not in LOOPBACK_HOSTS:
        return "non-loopback Host refused (DNS rebinding)"
    return None


@dataclass
class Relay:
    docker_exe: str
    container: str
    host: str
    port: int
    env: dict[str, str] | None = None  # sanitized Docker CLI environment
    transport: Literal["unix", "tcp_token"] = "unix"
    max_connections: int = 16
    max_lifetime_seconds: float = 900.0
    idle_timeout_seconds: float = 300.0
    allowed_peer_pids: frozenset[int] = field(default_factory=lambda: frozenset({os.getpid()}))
    # never in repr/logs (R-48 condition: no token leakage)
    token: str = field(default_factory=lambda: secrets.token_urlsafe(32), repr=False)
    listen_port: int = 0
    uds_path: str = ""
    connections: int = 0
    refused: list[str] = field(default_factory=list)
    _sock: socket.socket | None = None
    _dir: str | None = None
    _stop: threading.Event = field(default_factory=threading.Event)
    _children: list[tuple[subprocess.Popen[bytes], identity.ProcessIdentity | None]] = field(default_factory=list)
    _active: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    # -- lifecycle -------------------------------------------------------------------------------------------
    def start(self) -> Relay:
        if self.transport == "unix":
            self._dir = tempfile.mkdtemp(prefix="safe-relay-")  # 0700, owned by this user
            path = os.path.join(self._dir, "r.sock")
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(path)
            os.chmod(path, 0o600)
            self.uds_path = path
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            self.listen_port = s.getsockname()[1]
        s.listen(16)
        s.settimeout(0.2)
        self._sock = s
        threading.Thread(target=self._accept, daemon=True, name=f"safe-relay-{self.transport}").start()
        return self

    @property
    def alive(self) -> bool:
        return self._sock is not None and not self._stop.is_set()

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            with contextlib.suppress(OSError):
                self._sock.close()
        with self._lock:
            children = list(self._children)
        for proc, ident in children:
            self._end(proc, ident)
        with self._lock:
            self._children.clear()
        if self._dir is not None:
            with contextlib.suppress(OSError):
                Path(self.uds_path).unlink()
            with contextlib.suppress(OSError):
                os.rmdir(self._dir)
            self._dir = None

    def __enter__(self) -> Relay:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()

    # -- accept and admission --------------------------------------------------------------------------------
    def _refuse(self, conn: socket.socket, reason: str) -> None:
        with self._lock:
            self.refused.append(reason)
            del self.refused[:-100]
        with contextlib.suppress(OSError):
            conn.close()

    def _accept(self) -> None:
        assert self._sock is not None  # noqa: S101
        while not self._stop.is_set():
            try:
                conn, addr = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            if self.transport == "unix":
                pid = peer_pid(conn)
                if pid is None or pid not in self.allowed_peer_pids:
                    self._refuse(conn, "peer process is not the SAFE process")
                    continue
            elif addr[0] != "127.0.0.1":  # bound to loopback already; defence in depth
                self._refuse(conn, "non-loopback client")
                continue
            with self._lock:
                if self._active >= self.max_connections:
                    full = True
                else:
                    full = False
                    self._active += 1
            if full:
                self._refuse(conn, "connection limit reached")
                continue
            threading.Thread(target=self._admit, args=(conn,), daemon=True).start()

    def _admit(self, conn: socket.socket) -> None:
        try:
            head = b""
            if self.transport == "tcp_token":
                conn.settimeout(5.0)
                try:
                    while b"\r\n\r\n" not in head:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        head += chunk
                        if len(head) > MAX_HEAD_BYTES:
                            break
                except OSError:
                    head = b""
                end = head.find(b"\r\n\r\n")
                reason = "incomplete request head" if end < 0 else check_http_head(head[:end], self.token)
                if reason is not None:
                    self._refuse(conn, reason)
                    return
            self._serve(conn, head)
        finally:
            with self._lock:
                self._active -= 1

    # -- forwarding ------------------------------------------------------------------------------------------
    def _serve(self, conn: socket.socket, prefix: bytes) -> None:
        # The destination is SAFE's, fixed at creation: client bytes are payload only.
        proc = subprocess.Popen(
            [self.docker_exe, "exec", "-i", self.container, "nc", self.host, str(self.port)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            env=self.env,
        )
        ident = identity.capture(proc.pid)
        with self._lock:
            self.connections += 1
            self._children = [(p, i) for p, i in self._children if p.poll() is None]
            self._children.append((proc, ident))
        started = time.monotonic()
        last = [started]
        done = threading.Event()

        def up() -> None:
            try:
                assert proc.stdin is not None  # noqa: S101
                if prefix:
                    proc.stdin.write(prefix)
                    proc.stdin.flush()
                conn.settimeout(0.5)
                while not done.is_set():
                    try:
                        data = conn.recv(65536)
                    except TimeoutError:
                        continue
                    if not data:
                        break
                    last[0] = time.monotonic()
                    proc.stdin.write(data)
                    proc.stdin.flush()
            except (OSError, ValueError):
                pass
            finally:
                with contextlib.suppress(OSError, ValueError):
                    if proc.stdin is not None:
                        proc.stdin.close()

        def watchdog() -> None:
            while not done.wait(0.5):
                now = time.monotonic()
                if now - started > self.max_lifetime_seconds or now - last[0] > self.idle_timeout_seconds:
                    with self._lock:
                        self.refused.append("connection closed: lifetime or idle limit")
                    with contextlib.suppress(OSError):
                        conn.shutdown(socket.SHUT_RDWR)
                    self._end(proc, ident)
                    return

        threading.Thread(target=up, daemon=True).start()
        threading.Thread(target=watchdog, daemon=True).start()
        try:
            assert proc.stdout is not None  # noqa: S101
            while True:
                data = proc.stdout.read1(65536)  # type: ignore[attr-defined]  # BufferedReader
                if not data:
                    break
                last[0] = time.monotonic()
                conn.sendall(data)
        except (OSError, ValueError):
            pass
        finally:
            done.set()
            with contextlib.suppress(OSError):
                conn.shutdown(socket.SHUT_RDWR)
            conn.close()
            self._end(proc, ident)

    def _end(self, proc: subprocess.Popen[bytes], ident: identity.ProcessIdentity | None) -> None:
        if proc.poll() is None and ident is not None:
            identity.signal_group(ident, signal.SIGTERM)
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=5)
        if proc.poll() is None and ident is not None:
            identity.signal_group(ident, signal.SIGKILL)
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=5)
        for s in (proc.stdin, proc.stdout):
            with contextlib.suppress(OSError, ValueError):
                if s is not None:
                    s.close()
