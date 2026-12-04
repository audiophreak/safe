"""R-48 conditional acceptance (M8): every protection *outside* the accepted residual is tested independently.

Accepted residual (owner, 2026-12-03, conditional): malicious same-user software that can already debug or
inject code into the SAFE process. NOT accepted, and tested here: ordinary unauthorized local connections,
token leakage, malicious web origins, cross-assessment / cross-environment access, arbitrary network
destinations. (Process compromise vulnerabilities are not accepted either: they are a defect class, tested by
the supervision and isolation suites.)
"""

from __future__ import annotations

import json
import logging
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from safe_framework.runtime.environment import RuntimeBlocked
from safe_framework.runtime.relay import TOKEN_HEADER, Relay
from tests.test_m7_relay import _tcp, argvs, fake_docker, uds_roundtrip, wait_for


def test_ordinary_unauthorized_local_connection_is_refused(tmp_path: Path) -> None:
    exe, log = fake_docker(tmp_path)
    with Relay(exe, "ctr", "webapp", 8080) as r:
        code = (
            "import socket,sys\ns=socket.socket(socket.AF_UNIX); s.settimeout(5)\n"
            "try:\n  s.connect(sys.argv[1]); s.sendall(b'GET / HTTP/1.1\\r\\n\\r\\n'); print(repr(s.recv(100)))\n"
            "except OSError as e: print('ERR', e.__class__.__name__)\n"
        )
        out = subprocess.run(
            [sys.executable, "-I", "-c", code, r.uds_path], capture_output=True, text=True, check=False, timeout=30
        )
        assert out.stdout.strip() in ("b''", "ERR ConnectionResetError", "ERR BrokenPipeError")
        # the DevTools TCP transport: a local process without the token gets nothing either
    with Relay(exe, "ctr", "127.0.0.1", 9222, transport="tcp_token") as t:
        assert _tcp(t.listen_port, b"GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n") == b""
    assert argvs(log) == []  # no docker exec was ever spawned for an unauthorized peer


def test_relay_socket_directory_is_private_to_the_owner(tmp_path: Path) -> None:
    exe, _ = fake_docker(tmp_path)
    with Relay(exe, "ctr", "webapp", 8080) as r:
        d = Path(r.uds_path).parent
        assert (d.stat().st_mode & 0o777) == 0o700 and (Path(r.uds_path).stat().st_mode & 0o077) == 0


def test_token_never_leaks_into_repr_logs_or_refusal_records(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    exe, _ = fake_docker(tmp_path)
    with caplog.at_level(logging.DEBUG), Relay(exe, "ctr", "127.0.0.1", 9222, transport="tcp_token") as r:
        logging.getLogger("test").info("relay %r", r)
        assert r.token not in repr(r) and r.token not in str(r)
        _tcp(
            r.listen_port, f"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n{TOKEN_HEADER}: wrong-{r.token[:5]}\r\n\r\n".encode()
        )
        assert wait_for(lambda: bool(r.refused))
        assert all(r.token not in x for x in r.refused)
        assert r.token not in caplog.text


@pytest.mark.parametrize(
    "extra",
    [
        "Origin: https://evil.example\r\n",
        "Origin: null\r\n",
        "Origin: http://127.0.0.1:9222\r\n",  # even a same-host origin is a browser request
    ],
)
def test_malicious_web_origins_are_refused_even_with_the_token(tmp_path: Path, extra: str) -> None:
    exe, log = fake_docker(tmp_path)
    with Relay(exe, "ctr", "127.0.0.1", 9222, transport="tcp_token") as r:
        head = f"GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\n{TOKEN_HEADER}: {r.token}\r\n{extra}\r\n".encode()
        assert _tcp(r.listen_port, head) == b""
    assert argvs(log) == []


class _Docker:
    """Stand-in Docker exposing the same ownership query the environment manager uses."""

    exe = "/usr/bin/false"

    def __init__(self, objects: dict[str, dict[str, Any]]) -> None:
        self.objects = objects

    def owned(self, ref: str, kind: str, environment_id: str) -> dict[str, Any] | None:
        data = self.objects.get(ref)
        labels = ((data or {}).get("Config") or {}).get("Labels") or {}
        if data and labels.get("safe.owner") == "safe" and labels.get("safe.environment") == environment_id:
            return data
        return None

    def _env(self) -> dict[str, str]:
        return {}


def test_cross_assessment_relay_access_is_refused(engine: Any) -> None:
    """A relay is built only for the environment's own, running, SAFE-labelled relay container."""
    from safe_framework.runtime.environment import EnvironmentManager, prefix_of

    env_a, env_b = "env_" + "a" * 20, "env_" + "b" * 20
    relay_b = {
        "Id": "c" * 64,
        "State": {"Running": True},
        "Config": {"Labels": {"safe.owner": "safe", "safe.environment": env_b, "safe.role": "relay"}},
    }
    mgr = EnvironmentManager(engine, _Docker({f"{prefix_of(env_a)}-relay": relay_b}))  # type: ignore[arg-type]
    with pytest.raises(RuntimeBlocked):  # env B's relay container under env A's name is refused
        mgr.relay(env_a, "webapp", 8080)
    not_relay = {
        **relay_b,
        "Config": {"Labels": {**relay_b["Config"]["Labels"], "safe.environment": env_a, "safe.role": "target"}},
    }
    with pytest.raises(RuntimeBlocked):
        EnvironmentManager(engine, _Docker({f"{prefix_of(env_a)}-relay": not_relay})).relay(env_a, "webapp", 8080)  # type: ignore[arg-type]
    stopped = {
        **not_relay,
        "State": {"Running": False},
        "Config": {"Labels": {**not_relay["Config"]["Labels"], "safe.role": "relay"}},
    }
    with pytest.raises(RuntimeBlocked):
        EnvironmentManager(engine, _Docker({f"{prefix_of(env_a)}-relay": stopped})).relay(env_a, "webapp", 8080)  # type: ignore[arg-type]


def test_arbitrary_destinations_cannot_be_reached_through_the_relay(tmp_path: Path) -> None:
    exe, log = fake_docker(tmp_path)
    with Relay(exe, "ctr-a", "webapp", 8080) as r:
        for payload in (
            b"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
            b"GET http://192.168.1.1/ HTTP/1.1\r\nHost: 192.168.1.1\r\n\r\n",
            b"\x05\x01\x00",  # SOCKS5 greeting
        ):
            uds_roundtrip(r.uds_path, payload)
    assert {tuple(a) for a in argvs(log)} == {("exec", "-i", "ctr-a", "nc", "webapp", "8080")}


def test_the_accepted_residual_requires_process_compromise(tmp_path: Path) -> None:
    """Document the precondition: without the token or the SAFE PID, a same-user process gets nothing; with
    the in-memory token (i.e. after debugging/injecting into SAFE) it could. That last case is the accepted
    residual, and only that."""
    exe, log = fake_docker(tmp_path)
    with Relay(exe, "ctr", "127.0.0.1", 9222, transport="tcp_token") as r:
        head = f"GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\n{TOKEN_HEADER}: {r.token}\r\n\r\n".encode()
        assert _tcp(r.listen_port, head) == b"echo:" + head
    assert len(argvs(log)) == 1
    record = json.loads(
        (Path(__file__).resolve().parent.parent / "docs" / "risk-acceptances" / "R-48.json").read_text()
    )
    assert record["scope"]["accepted"] and set(record["scope"]["not_accepted"]) >= {
        "ordinary unauthorized local connections",
        "token leakage",
        "malicious web origins",
        "cross-assessment access",
        "arbitrary network destinations",
        "vulnerabilities permitting unauthorized process compromise",
    }
    assert socket.AF_UNIX
