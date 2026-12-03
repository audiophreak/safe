"""Loopback relay into an environment's internal network over ``docker exec`` stdio (R-44 mitigation).

M5 exposed the target through a gateway container joined to an edge bridge. On Docker Desktop
that bridge gives outbound IP connectivity (masquerade cannot be switched off effectively), so the
gateway had a route to the Internet and the LAN.

M6 removes the gateway and the edge network: **every container of an environment sits only on its
``--internal`` network.** SAFE reaches services there through this relay:

1. a listener bound to ``127.0.0.1:0`` inside the SAFE process;
2. each accepted connection spawns ``docker exec -i <relay-container> nc <alias> <port>`` (argument
   list, own process group);
3. bytes are pumped both ways.

The relay container is a SAFE-owned instance of the digest-pinned base image (its ``nc`` comes from
there, never from the target image). It joins only the internal network and is hardened like every
other container. The relay forwards to exactly one destination fixed at creation. It accepts only
loopback clients and lives only as long as the SAFE process that owns it. Its child processes are
terminated through validated identities.
"""

from __future__ import annotations

import contextlib
import signal
import socket
import subprocess
import threading
from dataclasses import dataclass, field

from safe_framework.supervision import identity


@dataclass
class Relay:
    docker_exe: str
    container: str
    host: str
    port: int
    bind: str = "127.0.0.1"
    env: dict[str, str] | None = None  # sanitized Docker CLI environment
    listen_port: int = 0
    connections: int = 0
    _sock: socket.socket | None = None
    _stop: threading.Event = field(default_factory=threading.Event)
    _children: list[tuple[subprocess.Popen[bytes], identity.ProcessIdentity | None]] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def start(self) -> Relay:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind((self.bind, 0))
        s.listen(16)
        s.settimeout(0.2)
        self._sock = s
        self.listen_port = s.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True, name=f"safe-relay-{self.listen_port}").start()
        return self

    def _accept(self) -> None:
        assert self._sock is not None  # noqa: S101
        while not self._stop.is_set():
            try:
                conn, addr = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            if addr[0] != "127.0.0.1":  # defence in depth: bound to loopback already
                conn.close()
                continue
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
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

        def up() -> None:
            try:
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    assert proc.stdin is not None  # noqa: S101
                    proc.stdin.write(data)
                    proc.stdin.flush()
            except OSError:
                pass
            finally:
                with contextlib.suppress(OSError):
                    if proc.stdin is not None:
                        proc.stdin.close()

        t = threading.Thread(target=up, daemon=True)
        t.start()
        try:
            assert proc.stdout is not None  # noqa: S101
            while True:
                data = proc.stdout.read1(65536)  # type: ignore[attr-defined]  # BufferedReader
                if not data:
                    break
                conn.sendall(data)
        except OSError:
            pass
        finally:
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
            proc.wait(timeout=5)
        for s in (proc.stdin, proc.stdout):
            with contextlib.suppress(OSError):
                if s is not None:
                    s.close()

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

    def __enter__(self) -> Relay:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()
