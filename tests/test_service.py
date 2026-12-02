"""Real local service (uvicorn subprocess): loopback bind, single instance, launch flow, SSE replay,
client disconnects, service crash/restart during an assessment (AC-M1-06/07/08, HOST-09/10)."""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from tests.conftest import BASE_CONFIG, deep_merge, wait_for, write_config

pytestmark = pytest.mark.slow


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def safe(*args: str, timeout: float = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "safe_framework.cli.main", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=os.environ.copy(),
        check=False,
    )


@pytest.fixture
def service(engine: Engine, target: str) -> Iterator[dict[str, Any]]:
    write_config(
        deep_merge(
            BASE_CONFIG, {"simulation": {"work_unit_seconds": 0.4}, "service": {"reconcile_interval_seconds": 1}}
        )
    )
    port = free_port()
    r = safe("serve", "--detach", "--port", str(port), "--json")
    assert r.returncode == 0, r.stderr + r.stdout
    info = json.loads(r.stdout)
    yield {"port": port, "url": info["url"], "engine": controller.open_engine()}
    while CLIENTS:
        CLIENTS.pop().close()
    safe("shutdown", "--json")
    svc = controller.open_engine().layout.service_file
    if svc.exists():  # last resort: the recorded, identity-validated service process only
        from safe_framework.service.server import terminate_service

        terminate_service(controller.open_engine().layout)


CLIENTS: list[httpx.Client] = []


def login(url: str) -> tuple[httpx.Client, str]:
    r = safe("open", "--print-url", "--json")
    assert r.returncode == 0, r.stderr
    launch_url = json.loads(r.stdout)["url"]
    assert "#t=safel_" in launch_url and "?" not in launch_url  # token only in the fragment
    token = launch_url.split("#t=", 1)[1]
    c = httpx.Client(base_url=url, headers={"origin": url}, timeout=10)
    CLIENTS.append(c)
    resp = c.post("/auth/launch", json={"token": token})
    assert resp.status_code == 200, resp.text
    assert c.post("/auth/launch", json={"token": token}).status_code == 403  # replay
    return c, resp.json()["csrf_token"]


def read_sse(
    c: httpx.Client, path: str, n: int, headers: dict[str, str] | None = None, timeout: float = 30
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    deadline = time.monotonic() + timeout
    with c.stream("GET", path, headers=headers or {}, timeout=httpx.Timeout(10, read=15)) as r:
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/event-stream")
        cur: dict[str, Any] = {}
        for line in r.iter_lines():
            if line.startswith("id: "):
                cur["id"] = int(line[4:])
            elif line.startswith("data: ") and "id" in cur:
                cur["data"] = json.loads(line[6:])
            elif line == "" and "data" in cur:
                out.append(cur)
                cur = {}
                if len(out) >= n:
                    break
            if time.monotonic() > deadline:
                break
    return out


def test_service_end_to_end(service: dict[str, Any]) -> None:
    url, eng = service["url"], service["engine"]
    assert url == f"http://127.0.0.1:{service['port']}"
    st = safe("status", "--service", "--json")
    assert st.returncode == 0 and json.loads(st.stdout)["running"] is True
    # second instance refused (instance lock), nothing else touched
    dup = safe("serve", "--port", str(free_port()))
    assert dup.returncode == 6, dup.stderr
    c, csrf = login(url)
    assert c.get("/api/v1/assessments").status_code == 200
    raw = httpx.get(f"{url}/api/v1/assessments", timeout=5)
    assert raw.status_code == 401
    assert httpx.get(f"{url}/api/v1/health", headers={"host": "evil.example"}, timeout=5).status_code == 421
    assert httpx.get(f"{url}/api/v1/events/stream", timeout=5).status_code == 401
    assert c.get("/api/v1/events/stream", headers={"origin": "http://evil.example"}).status_code == 403
    r = c.post("/api/v1/assessments", json={"target": "example-app", "simulate": True}, headers={"x-safe-csrf": csrf})
    assert r.status_code == 201, r.text
    aid = r.json()["assessment_id"]
    first = read_sse(c, f"/api/v1/assessments/{aid}/events/stream", 8)
    assert len(first) == 8 and [e["id"] for e in first] == sorted(e["id"] for e in first)
    last = first[-1]["id"]
    # the client disconnected; the assessment keeps running in its own runner process
    assert controller.get_status(eng, aid)["state"] in ("PREPARING", "RUNNING")
    resumed = read_sse(c, f"/api/v1/assessments/{aid}/events/stream", 3, headers={"last-event-id": str(last)})
    assert resumed and resumed[0]["id"] > last  # replay continues after the last seen id, no duplicates

    # kill -9 the service mid-assessment: the runner continues (AC-M1-06)
    info = json.loads(eng.layout.service_file.read_text())
    os.kill(int(info["pid"]), signal.SIGKILL)
    assert wait_for(lambda: httpx_down(url), 10)
    done_before = controller.get_status(eng, aid, reconcile_first=False)["work_units"]["completed"]
    assert wait_for(
        lambda: controller.get_status(eng, aid, reconcile_first=False)["work_units"]["completed"] > done_before, 30
    )
    r2 = safe("serve", "--detach", "--port", str(service["port"]), "--json")
    assert r2.returncode == 0, r2.stderr
    st2 = c.get(f"/api/v1/assessments/{aid}").json()  # the session survives the restart
    assert st2["state"] in ("RUNNING", "COMPLETED_WITH_LIMITATIONS")
    if st2["state"] == "RUNNING":
        assert st2["runner"]["identity_verified_alive"] is True
    assert wait_for(lambda: c.get(f"/api/v1/assessments/{aid}").json()["state"] == "COMPLETED_WITH_LIMITATIONS", 90)

    # graceful shutdown leaves no service record behind
    sd = safe("shutdown", "--json")
    assert sd.returncode == 0 and json.loads(sd.stdout)["stopped"] is True
    assert not eng.layout.service_file.exists()
    assert httpx_down(url)


def httpx_down(url: str) -> bool:
    # An explicit client is closed deterministically even when the request fails mid-shutdown
    # (the module-level httpx.get could leave a socket for the garbage collector: ResourceWarning).
    with httpx.Client(timeout=0.5) as client:
        try:
            client.get(f"{url}/api/v1/health")
        except httpx.HTTPError:
            return True
    return False


def test_shutdown_does_not_stop_assessments(service: dict[str, Any]) -> None:
    url, eng = service["url"], service["engine"]
    c, csrf = login(url)
    aid = c.post(
        "/api/v1/assessments", json={"target": "example-app", "simulate": True}, headers={"x-safe-csrf": csrf}
    ).json()["assessment_id"]
    assert safe("shutdown").returncode == 0
    assert wait_for(lambda: controller.get_status(eng, aid)["state"] == "COMPLETED_WITH_LIMITATIONS", 90)


def test_shutdown_with_stop_assessments(service: dict[str, Any]) -> None:
    eng = service["engine"]
    write_config(deep_merge(BASE_CONFIG, {"simulation": {"work_unit_seconds": 30}}))
    eng = controller.open_engine()
    row, _ = controller.create_assessment(eng, "example-app", "quick", simulate=True)
    controller.start_assessment(eng, row["id"])
    assert wait_for(lambda: controller.get_status(eng, row["id"])["state"] == "RUNNING", 30)
    assert safe("shutdown", "--stop-assessments").returncode == 0
    assert wait_for(lambda: controller.get_status(eng, row["id"])["state"] == "STOPPED", 60)


def test_non_loopback_configuration_refused(engine: Engine) -> None:
    cfg = deep_merge(BASE_CONFIG, {"service": {"host": "0.0.0.0"}})
    write_config(cfg)
    port = free_port()
    r = safe("serve", "--port", str(port))
    assert r.returncode == 2 and "loopback" in r.stderr
    with socket.socket() as s:
        assert s.connect_ex(("127.0.0.1", port)) != 0


def test_port_in_use_is_reported_not_killed(engine: Engine) -> None:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        port = s.getsockname()[1]
        r = safe("serve", "--port", str(port))
        assert r.returncode == 6 and "in use" in r.stderr
        s.settimeout(0.1)  # our listener is still alive and untouched
        assert s.fileno() != -1


def test_open_and_shutdown_require_service(engine: Engine) -> None:
    assert safe("open", "--print-url").returncode == 3
    assert safe("shutdown").returncode == 3
    assert safe("status", "--service").returncode == 3
