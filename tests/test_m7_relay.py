"""R-48 relay hardening (M7): admission control on both host-side transports, bounded connections and a fixed
destination. A stand-in 'docker' records its arguments and echoes, so no Docker is needed; the Docker-backed
end-to-end tests (HTTPS replica, browser over CDP) exercise the same code paths against real containers."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from safe_framework.runtime.relay import TOKEN_HEADER, Relay, check_http_head, peer_pid


def fake_docker(tmp_path: Path, *, delay: float = 0.0) -> tuple[str, Path]:
    log = tmp_path / "argv.jsonl"
    fake = tmp_path / "fake-docker"
    fake.write_text(
        f"#!{sys.executable}\n"
        "import json, sys, time\n"
        f"open({str(log)!r}, 'a').write(json.dumps(sys.argv[1:]) + '\\n')\n"
        f"time.sleep({delay})\n"
        "while True:\n"
        "    d = sys.stdin.buffer.read1(65536)\n"
        "    if not d: break\n"
        "    sys.stdout.buffer.write(b'echo:' + d); sys.stdout.flush()\n"
    )
    fake.chmod(0o700)
    return str(fake), log


def argvs(log: Path) -> list[list[str]]:
    return [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []


def uds_roundtrip(path: str, data: bytes) -> bytes:
    """Send, half-close, read to EOF. A refused connection reads as b"" (it may also reset mid-send)."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(path)
        out = b""
        try:
            s.sendall(data)
            s.shutdown(socket.SHUT_WR)
            while chunk := s.recv(4096):
                out += chunk
        except OSError:  # reset, broken pipe or "not connected" after the relay closed it
            return b""
        return out


def wait_for(cond, timeout: float = 5.0) -> bool:  # type: ignore[no-untyped-def]
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


def test_unix_relay_admits_only_this_process(tmp_path: Path) -> None:
    exe, log = fake_docker(tmp_path)
    with Relay(exe, "ctr", "webapp", 8080) as r:
        assert uds_roundtrip(r.uds_path, b"hello") == b"echo:hello"
        # Another process of the same user (stand-in for same-user malware) is refused by peer PID.
        code = (
            "import socket,sys\n"
            "s=socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(sys.argv[1]); s.sendall(b'x')\n"
            "s.shutdown(socket.SHUT_WR); print(repr(s.recv(100)))\n"
        )
        out = subprocess.run(
            [sys.executable, "-I", "-c", code, r.uds_path], capture_output=True, text=True, check=False, timeout=30
        )
        assert out.stdout.strip() in ("b''", "") or "Error" in out.stderr
        assert wait_for(lambda: "peer process is not the SAFE process" in r.refused)
    assert len(argvs(log)) == 1  # the refused peer never caused a docker exec


def test_peer_pid_reports_this_process() -> None:
    a, b = socket.socketpair(socket.AF_UNIX)
    with a, b:
        assert peer_pid(a) == __import__("os").getpid()


def test_destination_is_fixed_regardless_of_client_payload(tmp_path: Path) -> None:
    exe, log = fake_docker(tmp_path)
    with Relay(exe, "ctr-1", "webapp", 8080) as r:
        payload = b"CONNECT 10.0.0.1:22 HTTP/1.1\r\nHost: host.docker.internal\r\n\r\n"
        assert uds_roundtrip(r.uds_path, payload) == b"echo:" + payload
    assert argvs(log) == [["exec", "-i", "ctr-1", "nc", "webapp", "8080"]]


def _tcp(port: int, head: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(head)
        s.shutdown(socket.SHUT_WR)
        out = b""
        try:
            while chunk := s.recv(4096):
                out += chunk
        except ConnectionResetError:
            pass
        return out


@pytest.mark.parametrize(
    ("headers", "allowed"),
    [
        ("Host: 127.0.0.1:9222\r\n{tok}", True),
        ("Host: localhost:1234\r\n{tok}", True),
        ("Host: 127.0.0.1:9222\r\n", False),  # no token
        ("Host: 127.0.0.1:9222\r\nX-SAFE-Relay-Token: wrong\r\n", False),
        ("Host: 127.0.0.1\r\n{tok}Origin: http://evil.example\r\n", False),  # browser-origin request
        ("Host: rebind.attacker.example:9222\r\n{tok}", False),  # DNS rebinding
        ("{tok}", False),  # no Host
        ("Host: 127.0.0.1\r\nHost: 127.0.0.1\r\n{tok}", False),
        ("Host: 127.0.0.1\r\n{tok}{tok}", False),  # duplicate token header
    ],
)
def test_tcp_token_relay_admission(tmp_path: Path, headers: str, allowed: bool) -> None:
    exe, log = fake_docker(tmp_path)
    with Relay(exe, "ctr", "127.0.0.1", 9222, transport="tcp_token") as r:
        assert r.uds_path == "" and r.listen_port > 0
        head = (
            "GET /json/version HTTP/1.1\r\n" + headers.format(tok=f"{TOKEN_HEADER}: {r.token}\r\n") + "\r\n"
        ).encode()
        out = _tcp(r.listen_port, head)
        if allowed:
            assert out == b"echo:" + head  # the checked head is forwarded unchanged
            assert len(argvs(log)) == 1
        else:
            assert out == b""
            assert argvs(log) == []  # nothing spawned for a refused request


def test_tcp_token_relay_refuses_non_http_and_oversized_heads(tmp_path: Path) -> None:
    exe, log = fake_docker(tmp_path)
    with Relay(exe, "ctr", "127.0.0.1", 9222, transport="tcp_token") as r:
        assert _tcp(r.listen_port, b"\x16\x03\x01garbage") == b""
        assert _tcp(r.listen_port, b"GET / HTTP/1.1\r\nX: " + b"a" * 20000 + b"\r\n\r\n") == b""
    assert argvs(log) == []


def test_tokens_are_per_relay_and_high_entropy(tmp_path: Path) -> None:
    exe, _ = fake_docker(tmp_path)
    with Relay(exe, "c", "h", 1, transport="tcp_token") as a, Relay(exe, "c", "h", 1, transport="tcp_token") as b:
        assert a.token != b.token and len(a.token) >= 43
        assert check_http_head(f"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n{TOKEN_HEADER}: {a.token}".encode(), b.token)


def test_connection_limit_and_lifetime_bounds(tmp_path: Path) -> None:
    exe, log = fake_docker(tmp_path)
    with Relay(exe, "ctr", "webapp", 8080, max_connections=1, idle_timeout_seconds=1.0) as r:
        held = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        held.settimeout(10)
        held.connect(r.uds_path)
        assert wait_for(lambda: r.connections == 1)
        # second concurrent connection is refused while the first is open
        assert uds_roundtrip(r.uds_path, b"x") == b""
        assert "connection limit reached" in r.refused
        # the idle connection is closed by the watchdog
        t0 = time.monotonic()
        assert held.recv(10) == b""
        assert time.monotonic() - t0 < 8
        held.close()
        assert wait_for(lambda: "connection closed: lifetime or idle limit" in r.refused)
        # the slot is free again
        assert wait_for(lambda: uds_roundtrip(r.uds_path, b"y") == b"echo:y")


def test_stopped_relay_removes_its_private_directory(tmp_path: Path) -> None:
    exe, _ = fake_docker(tmp_path)
    r = Relay(exe, "ctr", "webapp", 8080).start()
    d = Path(r.uds_path).parent
    assert d.is_dir()
    r.stop()
    assert not d.exists()


def test_http_client_uses_the_unix_route_and_keeps_destination_checks(tmp_path: Path) -> None:
    import http.server
    import socketserver
    import threading

    from safe_framework.dynamic.http import DestinationDenied, SafeHttpClient
    from safe_framework.schemas.network import Destination, DestinationPolicy

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = f"host={self.headers.get('Host')}".encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a: object) -> None:
            pass

    class UnixHTTP(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

        def get_request(self):  # type: ignore[no-untyped-def]
            conn, _ = super().get_request()
            return conn, ("127.0.0.1", 0)  # BaseHTTPRequestHandler expects an address tuple

    import tempfile

    short = tempfile.mkdtemp(prefix="safe-t-")  # AF_UNIX paths are limited to ~104 bytes
    path = str(Path(short) / "s.sock")
    srv = UnixHTTP(path, H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        policy = DestinationPolicy(
            destinations=(
                Destination(
                    target_name="replica",
                    scheme="http",
                    host="webapp.safe.test",
                    port=8080,
                    methods=frozenset({"GET"}),
                    allowed_addresses=("127.0.0.1/32",),
                ),
            )
        )

        def resolver(host: str) -> tuple[str, ...]:
            if host == "webapp.safe.test":
                return ("127.0.0.1",)
            raise OSError("no resolution")

        with SafeHttpClient(policy, rate=50.0, resolver=resolver, uds_routes={"webapp.safe.test:8080": path}) as c:
            ex = c.request("GET", "http://webapp.safe.test:8080/")
            assert ex.status == 200 and ex.body == b"host=webapp.safe.test:8080"
            assert ex.routed_via == "private Unix-socket relay (docker exec)"
            with pytest.raises(DestinationDenied):
                c.request("GET", "http://other.example:8080/")
    finally:
        srv.shutdown()
        srv.server_close()
        Path(path).unlink()
        Path(short).rmdir()
