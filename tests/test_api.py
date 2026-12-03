"""Local API security gateway and routes (AC-M1-07), positive and negative, in-process."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.service.app import create_app
from safe_framework.service.security import (
    SECURITY_HEADERS,
    GatewaySettings,
    create_launch_token,
    sha256_hex,
)
from safe_framework.store.db import write_tx
from tests.conftest import ConfigWriter, make_repo, wait_for
from tests.synthetic_secrets import assemble

PORT = 48765
BASE = f"http://127.0.0.1:{PORT}"
ORIGIN = {"origin": BASE}
CLI_TOKEN = assemble("safec_", "t" * 43)


def make_client(engine: Engine, **over: Any) -> TestClient:
    settings = GatewaySettings(
        port=PORT,
        max_request_bytes=over.get("max_request_bytes", 65536),
        mutations_per_minute=over.get("mutations_per_minute", 1000),
        session_idle_hours=1.0,
        cli_token_sha256=sha256_hex(CLI_TOKEN),
    )
    return TestClient(create_app(engine, settings), base_url=BASE)


@pytest.fixture
def client(engine: Engine) -> TestClient:
    return make_client(engine)


def launch(engine: Engine, client: TestClient) -> str:
    conn = engine.conn()
    tok = create_launch_token(conn, 60)
    conn.close()
    r = client.post("/auth/launch", json={"token": tok}, headers=ORIGIN)
    assert r.status_code == 200, r.text
    return str(r.json()["csrf_token"])


@pytest.fixture
def session(engine: Engine, client: TestClient) -> Iterator[tuple[TestClient, str]]:
    csrf = launch(engine, client)
    return client, csrf


def mut(csrf: str) -> dict[str, str]:
    return {**ORIGIN, "x-safe-csrf": csrf}


# ------------------------------------------------------------------ Host / Origin / CORS / upgrade


@pytest.mark.parametrize("host", ["evil.example:48765", "127.0.0.1:1234", "127.0.0.1", "rebind.example"])
def test_foreign_host_421(client: TestClient, host: str) -> None:
    r = client.get("/api/v1/health", headers={"host": host})
    assert r.status_code == 421


@pytest.mark.parametrize("host", ["127.0.0.1:48765", "localhost:48765", "[::1]:48765"])
def test_allowed_hosts(client: TestClient, host: str) -> None:
    assert client.get("/api/v1/health", headers={"host": host}).status_code == 200


def test_duplicate_host_header_rejected(client: TestClient) -> None:
    r = client.get("/api/v1/health", headers=[("host", "127.0.0.1:48765"), ("host", "evil.example")])
    assert r.status_code in (400, 421)


def test_cors_preflight_and_headers(session: tuple[TestClient, str]) -> None:
    c, _ = session
    assert (
        c.options("/api/v1/assessments", headers={**ORIGIN, "access-control-request-method": "POST"}).status_code == 403
    )
    assert c.get("/api/v1/assessments", headers={"access-control-request-headers": "x"}).status_code == 403
    r = c.get("/api/v1/assessments", headers={"origin": "http://evil.example"})
    assert r.status_code == 403
    ok = c.get("/api/v1/assessments")
    assert ok.status_code == 200
    assert not [h for h in ok.headers if h.lower().startswith("access-control-")]
    for name, value in SECURITY_HEADERS:
        assert ok.headers[name.decode()] == value.decode()


@pytest.mark.parametrize("origin", ["http://evil.example", "null", "http://127.0.0.1:1234", "https://127.0.0.1:48765"])
def test_foreign_origin_mutation_403(session: tuple[TestClient, str], origin: str) -> None:
    c, csrf = session
    r = c.post("/api/v1/assessments", json={"target": "x"}, headers={"origin": origin, "x-safe-csrf": csrf})
    assert r.status_code == 403


def test_sec_fetch_site_cross_site_rejected(session: tuple[TestClient, str]) -> None:
    c, _ = session
    assert c.get("/api/v1/assessments", headers={"sec-fetch-site": "cross-site"}).status_code == 403
    assert c.get("/api/v1/assessments", headers={"sec-fetch-site": "same-site"}).status_code == 403
    assert c.get("/api/v1/assessments", headers={"sec-fetch-site": "same-origin"}).status_code == 200


def test_upgrade_rejected(session: tuple[TestClient, str]) -> None:
    c, _ = session
    r = c.get("/api/v1/assessments", headers={"upgrade": "websocket", "connection": "Upgrade"})
    assert r.status_code == 400


# ------------------------------------------------------------------ authentication / CSRF


def test_no_session_401(client: TestClient) -> None:
    for path in (
        "/api/v1/assessments",
        "/api/v1/targets",
        "/api/v1/service",
        "/auth/session",
        "/api/v1/events/stream",
        "/api/v1/assessments/asm_abc/events/stream",
    ):
        assert client.get(path).status_code == 401, path
    assert client.post("/api/v1/assessments", json={}, headers=ORIGIN).status_code == 401
    client.cookies.set("safe_session", "safes_forged")
    assert client.get("/api/v1/assessments").status_code == 401


def test_sse_with_foreign_origin_403(session: tuple[TestClient, str]) -> None:
    c, _ = session
    r = c.get("/api/v1/events/stream", headers={"origin": "http://evil.example"})
    assert r.status_code == 403


def test_csrf_enforced(session: tuple[TestClient, str], target_name: str) -> None:
    c, csrf = session
    body = {"target": target_name, "simulate": True}
    assert c.post("/api/v1/assessments", json=body, headers=ORIGIN).status_code == 403  # missing token
    assert c.post("/api/v1/assessments", json=body, headers={**ORIGIN, "x-safe-csrf": "wrong"}).status_code == 403
    assert c.post("/api/v1/assessments", json=body, headers={"x-safe-csrf": csrf}).status_code == 403  # no Origin
    r = c.post("/api/v1/assessments", json=body, headers=mut(csrf))
    assert r.status_code == 201, r.text


def test_launch_token_single_use_and_expiry(engine: Engine, client: TestClient) -> None:
    conn = engine.conn()
    tok = create_launch_token(conn, 60)
    r = client.post("/auth/launch", json={"token": tok}, headers=ORIGIN)
    assert r.status_code == 200
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/" in cookie
    assert tok not in r.text
    client.cookies.clear()  # the remaining checks model a browser without a session
    # replay
    assert client.post("/auth/launch", json={"token": tok}, headers=ORIGIN).status_code == 403
    # expired
    tok2 = create_launch_token(conn, 60)
    with write_tx(conn):
        conn.execute("UPDATE launch_tokens SET expires_at='2000-01-01T00:00:00+00:00' WHERE used_at IS NULL")
    assert client.post("/auth/launch", json={"token": tok2}, headers=ORIGIN).status_code == 403
    # launch requires Origin, rejects malformed tokens
    tok3 = create_launch_token(conn, 60)
    assert client.post("/auth/launch", json={"token": tok3}).status_code == 403
    assert client.post("/auth/launch", json={"token": "not-a-launch-token"}, headers=ORIGIN).status_code == 403
    assert client.post("/auth/launch", json={"token": tok3, "x": 1}, headers=ORIGIN).status_code == 422
    conn.close()


def test_session_expiry_and_logout(engine: Engine, session: tuple[TestClient, str]) -> None:
    c, csrf = session
    assert c.get("/auth/session").json()["principal"] == "session"
    conn = engine.conn()
    with write_tx(conn):
        conn.execute("UPDATE sessions SET expires_at='2000-01-01T00:00:00+00:00'")
    assert c.get("/api/v1/assessments").status_code == 401
    with write_tx(conn):
        conn.execute("UPDATE sessions SET expires_at='2999-01-01T00:00:00+00:00'")
    conn.close()
    assert c.get("/api/v1/assessments").status_code == 200
    assert c.post("/auth/logout", headers=mut(csrf)).status_code == 200
    assert c.get("/api/v1/assessments").status_code == 401


def test_cli_bearer_token(client: TestClient) -> None:
    auth = {"authorization": f"Bearer {CLI_TOKEN}"}
    assert client.get("/api/v1/assessments", headers=auth).status_code == 200
    assert client.post("/api/v1/service/shutdown", json={}, headers=auth).status_code == 200  # no Origin/CSRF
    assert client.get("/api/v1/assessments", headers={"authorization": "Bearer safec_wrong"}).status_code == 401
    assert client.get("/api/v1/assessments", headers={**auth, "origin": "http://evil.example"}).status_code == 403


# ------------------------------------------------------------------ bounds and error hygiene


def test_request_size_limit(engine: Engine) -> None:
    c = make_client(engine, max_request_bytes=2048)
    csrf = launch(engine, c)
    big = {"target": "x" * 10, "ref": "y" * 4000}
    assert c.post("/api/v1/assessments", json=big, headers=mut(csrf)).status_code == 413

    def chunks() -> Iterator[bytes]:
        yield b'{"target": "' + b"a" * 1500
        yield b"b" * 1500 + b'"}'

    r = c.post("/api/v1/assessments", content=chunks(), headers={**mut(csrf), "content-type": "application/json"})
    assert r.status_code == 413


def test_rate_limit(engine: Engine) -> None:
    c = make_client(engine, mutations_per_minute=3)
    csrf = launch(engine, c)
    codes = [c.post("/api/v1/assessments/asm_x/stop", json={}, headers=mut(csrf)).status_code for _ in range(5)]
    assert 429 in codes


def test_errors_do_not_echo_input_or_trace(session: tuple[TestClient, str]) -> None:
    c, csrf = session
    secret = assemble("ghp_", "s" * 36)
    r = c.post("/api/v1/assessments", json={"target": secret, "simulate": True}, headers=mut(csrf))
    assert r.status_code == 404 and secret not in r.text
    r = c.post("/api/v1/assessments", json={"target": "a", "depth": secret}, headers=mut(csrf))
    assert r.status_code == 422 and secret not in r.text and "Traceback" not in r.text
    r = c.post("/api/v1/assessments", json={"target": "a", "unexpected": 1}, headers=mut(csrf))
    assert r.status_code == 422
    assert c.get("/api/v1/assessments/../../etc/passwd").status_code in (400, 404)
    assert c.get("/api/v1/assessments/not-an-id").status_code == 400
    assert c.get("/api/v1/assessments/asm_0000000000000000000a").status_code == 404
    assert c.get("/docs").status_code in (401, 404) and c.get("/openapi.json").status_code in (401, 404)
    assert c.get("/static/../config.yaml").status_code == 404


# ------------------------------------------------------------------ routes


@pytest.fixture
def target_name(target: str) -> str:
    return target


def test_assessment_routes(engine: Engine, session: tuple[TestClient, str], target_name: str) -> None:
    c, csrf = session
    r = c.post("/api/v1/assessments", json={"target": target_name}, headers=mut(csrf))
    assert r.status_code == 412 and "NO security analysis" in r.json()["error"]["message"]
    body = {"target": target_name, "simulate": True, "idempotency_key": "api-1"}
    r = c.post("/api/v1/assessments", json=body, headers=mut(csrf))
    assert r.status_code == 201 and r.json()["created"] is True and r.json()["simulated"] is True
    aid = r.json()["assessment_id"]
    again = c.post("/api/v1/assessments", json=body, headers=mut(csrf))
    assert again.status_code == 200 and again.json()["assessment_id"] == aid
    assert wait_for(lambda: c.get(f"/api/v1/assessments/{aid}").json()["state"] == "COMPLETED_WITH_LIMITATIONS", 60)
    evs = c.get(f"/api/v1/assessments/{aid}/events").json()["events"]
    assert evs and [e["seq"] for e in evs] == sorted(e["seq"] for e in evs)
    later = c.get(f"/api/v1/assessments/{aid}/events", params={"after": evs[5]["seq"]}).json()["events"]
    assert later[0]["seq"] == evs[6]["seq"]  # replay from a position
    assert c.get("/api/v1/assessments").json()["assessments"][0]["id"] == aid
    r = c.post(f"/api/v1/assessments/{aid}/stop", json={}, headers=mut(csrf))
    assert r.status_code == 409
    r = c.post(f"/api/v1/assessments/{aid}/resume", json={}, headers=mut(csrf))
    assert r.status_code == 409
    svc = c.get("/api/v1/service").json()
    caps = svc["capabilities"]
    assert caps["assessment_modes"][0].startswith("simulated") and caps["security_verdict"].startswith("NOT_ASSESSED")
    assert caps["native_macos_runtime"].startswith("unavailable") and "disabled" in caps["ai_providers"]


def test_api_stop_and_resume(configure: ConfigWriter, target_name: str) -> None:
    eng = configure(simulation={"work_unit_seconds": 30})
    c = make_client(eng)
    csrf = launch(eng, c)
    aid = c.post("/api/v1/assessments", json={"target": target_name, "simulate": True}, headers=mut(csrf)).json()[
        "assessment_id"
    ]
    assert wait_for(lambda: c.get(f"/api/v1/assessments/{aid}").json()["state"] == "RUNNING", 30)
    r = c.post(f"/api/v1/assessments/{aid}/stop", json={"force": True}, headers=mut(csrf))
    assert r.status_code == 400  # force needs confirmation
    r = c.post(f"/api/v1/assessments/{aid}/stop", json={"grace_seconds": 2}, headers=mut(csrf))
    assert r.status_code == 200 and r.json()["state"] in ("STOP_REQUESTED", "STOPPING", "STOPPED")
    assert wait_for(lambda: c.get(f"/api/v1/assessments/{aid}").json()["state"] == "STOPPED", 30)
    r = c.post(f"/api/v1/assessments/{aid}/resume", json={}, headers=mut(csrf))
    assert r.status_code == 200 and r.json()["run_epoch"] == 2
    assert r.json()["state"] in ("QUEUED", "PREPARING", "RUNNING")
    r = c.post(f"/api/v1/assessments/{aid}/stop", json={"grace_seconds": 2}, headers=mut(csrf))
    assert r.status_code == 200
    assert wait_for(lambda: c.get(f"/api/v1/assessments/{aid}").json()["state"] == "STOPPED", 30)


def test_target_registration_via_api(configure: ConfigWriter, tmp_path: Path) -> None:
    eng = controller.open_engine()
    c = make_client(eng)
    csrf = launch(eng, c)
    repo = make_repo(tmp_path / "roots" / "app")
    outside = make_repo(tmp_path / "outside")
    body = {"path": str(repo), "name": "via-api", "attest": True}
    r = c.post("/api/v1/targets", json=body, headers=mut(csrf))
    assert r.status_code == 403 and "disabled" in r.json()["error"]["message"]
    eng = configure(targets={"api_registration_roots": [str(tmp_path / "roots")]})
    c = make_client(eng)
    csrf = launch(eng, c)
    os.symlink(outside, tmp_path / "roots" / "link")
    for bad in (str(outside), str(tmp_path / "roots" / ".." / "outside"), str(tmp_path / "roots" / "link")):
        r = c.post("/api/v1/targets", json={**body, "path": bad}, headers=mut(csrf))
        assert r.status_code == 403, bad
    assert c.post("/api/v1/targets", json={**body, "attest": False}, headers=mut(csrf)).status_code == 400
    r = c.post("/api/v1/targets", json=body, headers=mut(csrf))
    assert r.status_code == 201 and r.json()["name"] == "via-api"
    assert [t["name"] for t in c.get("/api/v1/targets").json()["targets"]] == ["via-api"]


def test_static_console_is_public_but_inert(client: TestClient) -> None:
    r = client.get("/")
    assert r.status_code == 200 and "SAFE Console" in r.text
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert client.get("/static/console.js").status_code == 404  # M1 placeholder replaced by the M6 console
    assert client.get("/static/other.js").status_code == 404
    page = client.get("/auth/launch")
    assert page.status_code == 200 and "launch.js" in page.text
