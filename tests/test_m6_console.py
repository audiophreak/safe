"""M6 SAFE Console backend: static export serving, strict CSP with exact script hashes, read models,
authorization of every console route, CSRF on console mutations, assessment-scoped evidence, hostile content
as data (in-process, synthetic data only)."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.service.app import CONSOLE_DIR, console_file, script_hashes
from safe_framework.service.security import CSP, csp_with_hashes, is_console_asset
from safe_framework.store import repo
from safe_framework.store.db import write_tx
from tests.conftest import make_repo
from tests.synthetic_secrets import assemble
from tests.test_api import CLI_TOKEN, ORIGIN, launch, make_client, mut

PAGES = [
    "/",
    "/new",
    "/assessment-list",
    "/assessment",
    "/approvals",
    "/findings",
    "/targets",
    "/audit",
    "/settings",
    "/dynamic",
    "/reports",
    "/governance",
]
HOSTILE = '<img src=x onerror="window.__safe_xss=1"><script>window.__safe_xss=2</script>{{7*7}}${7*7}'

needs_export = pytest.mark.skipif(
    not (CONSOLE_DIR / "index.html").is_file(),
    reason="console export not built (tools/build_console.py): NOT validated",
)


@pytest.fixture
def client(engine: Engine) -> TestClient:
    return make_client(engine)


# ------------------------------------------------------------------ serving and CSP


@needs_export
@pytest.mark.parametrize("page", PAGES)
def test_every_page_is_served_with_exact_script_hashes(client: TestClient, page: str) -> None:
    r = client.get(page)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    csp = r.headers["content-security-policy"]
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp and "default-src 'none'" in csp
    inline = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", r.text, re.S)
    expected = {"'sha256-" + base64.b64encode(hashlib.sha256(s.encode()).digest()).decode() + "'" for s in inline if s}
    script_src = re.search(r"script-src ([^;]+);", csp)
    assert script_src is not None
    allowed = set(script_src.group(1).split()) - {"'self'"}
    assert allowed == expected  # exactly the page's own inline scripts, nothing else
    assert "x-safe-csp-script-hashes" not in r.headers  # internal header never leaks
    assert 'style="' not in r.text and "<style" not in r.text  # style-src 'self' only


@needs_export
def test_assets_are_typed_and_traversal_or_links_are_refused(client: TestClient, tmp_path: Path) -> None:
    html = client.get("/").text
    js = re.findall(r'src="(/_next/static/[^"]+\.js)"', html)
    css = re.findall(r'href="(/_next/static/[^"]+\.css)"', html)
    assert js and css
    assert client.get(js[0]).headers["content-type"].startswith("text/javascript")
    assert client.get(css[0]).headers["content-type"].startswith("text/css")
    for bad in (
        "/../pyproject.toml",
        "/%2e%2e/pyproject.toml",
        "/_next/../../app.py",
        "/app.py",
        "/console-manifest.json",
        "/.env",
        "/index.html.bak",
        "/new.HTML",
        "/api/v1/nope",
        "/auth/nope",
    ):
        assert client.get(bad).status_code in (404, 401), bad
    # a symlink inside the export root is refused even when it points to another export file
    root = tmp_path / "export"
    (root / "sub").mkdir(parents=True)
    (root / "index.html").write_text("<html>ok</html>")
    (root / "secret.txt").write_text("outside")
    (root / "sub" / "link.txt").symlink_to(root / "secret.txt")
    assert console_file("sub/link.txt", root).status_code == 404
    assert console_file("secret.txt", root).status_code == 200
    assert console_file("", root).status_code == 200


def test_csp_composition_accepts_only_well_formed_hashes() -> None:
    good = "'sha256-" + base64.b64encode(b"x" * 32).decode() + "'"
    assert csp_with_hashes(good) == CSP.replace("script-src 'self';", f"script-src 'self' {good};")
    for bad in ("'unsafe-inline'", "'sha256-abc'", good + "; script-src *", "https://evil.example", "'none'"):
        assert csp_with_hashes(bad) == CSP
    assert is_console_asset("/_next/static/chunks/a.js") and is_console_asset("/new")
    for p in ("/api/v1/assessments", "/auth/session", "/a/../b", "/a%2f"):
        assert not is_console_asset(p)


def test_script_hash_extraction(tmp_path: Path) -> None:
    f = tmp_path / "p.html"
    f.write_text('<script src="/a.js"></script><script>alert(1)</script><script id="x">b()</script><script></script>')
    hashes = script_hashes(f).split()
    exp = {"'sha256-" + base64.b64encode(hashlib.sha256(s).digest()).decode() + "'" for s in (b"alert(1)", b"b()")}
    assert set(hashes) == exp


# ------------------------------------------------------------------ authorization


GET_ROUTES = [
    "/api/v1/dashboard",
    "/api/v1/plan?target=x",
    "/api/v1/runtime",
    "/api/v1/runtime/environments/env_" + "0" * 20,
    "/api/v1/ai/providers",
    "/api/v1/settings",
    "/api/v1/audit",
    "/api/v1/assessments/asm_x/overview",
    "/api/v1/assessments/asm_x/findings/unified",
    "/api/v1/assessments/asm_x/evidence/evd_" + "0" * 20,
]
POST_ROUTES = [
    ("/api/v1/dynamic/sessions", {"assessment": "asm_x", "runtime_spec": "a: 1", "manifest": "b: 2"}),
    ("/api/v1/dynamic/sessions/dyn_" + "0" * 20 + "/run", {}),
    ("/api/v1/dynamic/sessions/dyn_" + "0" * 20 + "/finish", {}),
    ("/api/v1/dynamic/sessions/dyn_" + "0" * 20 + "/resume", {}),
]


@pytest.mark.parametrize("path", GET_ROUTES)
def test_console_reads_require_a_session(client: TestClient, path: str) -> None:
    assert client.get(path).status_code == 401
    assert client.get(path, headers={"cookie": "safe_session=safes_forged"}).status_code == 401


@pytest.mark.parametrize(("path", "body"), POST_ROUTES)
def test_console_mutations_require_session_origin_and_csrf(
    engine: Engine, client: TestClient, path: str, body: dict[str, object]
) -> None:
    assert client.post(path, json=body, headers=ORIGIN).status_code == 401
    csrf = launch(engine, client)
    assert client.post(path, json=body).status_code == 403  # no Origin
    assert client.post(path, json=body, headers=ORIGIN).status_code == 403  # no CSRF token
    assert client.post(path, json=body, headers={**ORIGIN, "x-safe-csrf": "safex_wrong"}).status_code == 403
    r = client.post(path, json=body, headers={**ORIGIN, "origin": "http://evil.example"})
    assert r.status_code == 403
    # with every check satisfied the request reaches the engine, which validates it (never 2xx for bogus ids)
    r = client.post(path, json=body, headers=mut(csrf))
    assert r.status_code in (400, 404, 409, 412, 422), (r.status_code, r.text)


def test_cli_token_reaches_console_reads(client: TestClient) -> None:
    r = client.get("/api/v1/settings", headers={"authorization": f"Bearer {CLI_TOKEN}"})
    assert r.status_code == 200
    body = r.json()
    text = json.dumps(body)
    assert body["read_only"] is False and "governance.owner_identity" in body["editable_in_console"]
    for marker in ("safec_", "safes_", "safex_", "safel_", "sk-ant", "/Users/", "/home/"):
        assert marker not in text, marker  # no credential material or personal paths in the settings view


# ------------------------------------------------------------------ read models


def _assessment(engine: Engine, tmp_path: Path, name: str = "app") -> str:
    from safe_framework.policy.targets import register_target

    repo_dir = make_repo(tmp_path / "targets" / name)
    conn = engine.conn()
    try:
        register_target(conn, engine.layout, str(repo_dir), name, attested=True)
    finally:
        conn.close()
    row, _ = controller.create_assessment(engine, name, "quick", simulate=True)
    return str(row["id"])


def _evidence(engine: Engine, aid: str, content: bytes) -> str:
    from safe_framework.ai.session import _store_evidence
    from safe_framework.fsutil import ensure_private_dir

    ensure_private_dir(engine.layout.assessment_dir(aid))
    conn = engine.conn()
    try:
        return _store_evidence(conn, engine, aid, "probe.json", content, kind="test_hostile", simulated=False)
    finally:
        conn.close()


def test_evidence_is_assessment_scoped_redacted_and_json(engine: Engine, client: TestClient, tmp_path: Path) -> None:
    a1 = _assessment(engine, tmp_path, "one")
    a2 = _assessment(engine, tmp_path, "two")
    secret = assemble("ghp_", "A" * 36)
    e1 = _evidence(engine, a1, json.dumps({"html": HOSTILE, "token": secret}).encode())
    csrf = launch(engine, client)
    assert csrf
    r = client.get(f"/api/v1/assessments/{a1}/evidence/{e1}")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    body = r.json()
    assert body["content"]["html"] == HOSTILE  # returned as a JSON string; the console renders text nodes only
    assert secret not in r.text  # redacted
    # another assessment's evidence is indistinguishable from a missing one
    assert client.get(f"/api/v1/assessments/{a2}/evidence/{e1}").status_code == 404
    assert client.get(f"/api/v1/assessments/{a1}/evidence/evd_" + "f" * 20).status_code == 404
    for bad in ("../x", "evd_../../x", "evd_ZZ", "evd_" + "0" * 21):
        assert client.get(f"/api/v1/assessments/{a1}/evidence/{bad}").status_code in (400, 404, 422)


def test_unified_findings_overview_and_audit_return_hostile_text_as_data(
    engine: Engine, client: TestClient, tmp_path: Path
) -> None:
    aid = _assessment(engine, tmp_path)
    conn = engine.conn()
    try:
        with write_tx(conn):
            repo.append_event(conn, aid, "warning", {"message": HOSTILE})
    finally:
        conn.close()
    launch(engine, client)
    u = client.get(f"/api/v1/assessments/{aid}/findings/unified").json()
    assert u["simulated"] is True and u["security_verdict"] == "NOT_ASSESSED" and "M7" in u["note"]
    ov = client.get(f"/api/v1/assessments/{aid}/overview").json()
    assert ov["simulated"] is True and set(ov["capabilities"]) == {"stop", "force_stop", "resume", "retry_failed"}
    audit = client.get(f"/api/v1/audit?assessment={aid}").json()["events"]
    assert any(e["payload"].get("message") == HOSTILE for e in audit)
    assert client.get("/api/v1/audit?type=<script>").status_code == 422
    assert client.get("/api/v1/audit?assessment=../../x").status_code == 400


@pytest.mark.skipif(
    __import__("safe_framework.scanners.sandbox", fromlist=["x"]).sandbox_available() is not None,
    reason="static assessments need the macOS scanner sandbox (Linux: NOT validated)",
)
def test_static_assessments_are_no_longer_labelled_simulated(engine: Engine, tmp_path: Path) -> None:
    from safe_framework.policy.targets import register_target

    repo_dir = make_repo(tmp_path / "targets" / "st")
    conn = engine.conn()
    try:
        register_target(conn, engine.layout, str(repo_dir), "st", attested=True)
    finally:
        conn.close()
    row, _ = controller.create_assessment(engine, "st", "quick", simulate=False, static=True)
    st = controller.get_status(engine, row["id"], reconcile_first=False)
    assert st["mode"] == "static" and st["simulated"] is False and st["security_verdict"] == "NOT_ASSESSED"
    assert [a["simulated"] for a in controller.list_assessments(engine) if a["id"] == row["id"]] == [False]


def test_dashboard_runtime_settings_and_providers(engine: Engine, client: TestClient) -> None:
    launch(engine, client)
    d = client.get("/api/v1/dashboard").json()
    assert d["metered_authorization_usd"] == "0"
    assert d["storage"]["source"] in ("measured", "unavailable")
    assert {p["provider"] for p in d["providers"]} == {"fake", "manual", "claude_code", "anthropic_api"}
    assert all(not p["enabled"] for p in d["providers"] if p["provider"] in ("claude_code", "anthropic_api"))
    assert d["runtime"]["native_vm"]["available"] is False
    rt = client.get("/api/v1/runtime").json()
    assert rt["native_vm"]["available"] is False and "relay" in rt["isolation"]["network"]
    s = client.get("/api/v1/settings").json()
    assert s["read_only"] is False and "no tokens" in s["browser_storage"]
    assert "provider enablement" in s["how_to_change"]  # never editable from the browser
    assert "SAFE state directory" in s["paths"]["state_dir"]  # no absolute personal paths in the payload
    providers = client.get("/api/v1/ai/providers").json()
    assert "disabled" in providers["real_inference"]


def test_plan_endpoint_shows_the_actual_static_plan(engine: Engine, client: TestClient, tmp_path: Path) -> None:
    from safe_framework.policy.targets import register_target

    repo_dir = make_repo(tmp_path / "targets" / "pl")
    conn = engine.conn()
    try:
        register_target(conn, engine.layout, str(repo_dir), "pl", attested=True)
    finally:
        conn.close()
    launch(engine, client)
    p = client.get("/api/v1/plan?target=pl&depth=quick&policy=P1").json()
    assert p["target"] == "pl" and p["depth"] == "quick" and p["phases"]
    p2 = client.get("/api/v1/plan?target=pl&depth=deep&policy=P1").json()
    # depth never expands permission: the same capabilities run at every depth
    assert [c for c in p["capabilities"] if c["runs"]] == [c for c in p2["capabilities"] if c["runs"]]
    assert client.get("/api/v1/plan?target=pl&depth=extreme").status_code == 422


def test_safe_console_print_url_issues_a_usable_one_time_link(engine: Engine, monkeypatch: pytest.MonkeyPatch) -> None:
    """`safe console --print-url --json` must emit the usable single-use token (not a redacted one)."""
    from safe_framework.cli import main as cli_main

    monkeypatch.setattr("safe_framework.service.server.service_running", lambda layout: {"url": "http://127.0.0.1:1"})
    from typer.testing import CliRunner

    r = CliRunner().invoke(cli_main.app, ["console", "--print-url", "--json"])
    assert r.exit_code == 0, r.stdout
    d = json.loads(r.stdout)
    assert re.fullmatch(r"http://127\.0\.0\.1:1/auth/launch#t=safel_[A-Za-z0-9_-]{20,}", d["sign_in_url"])
    assert d["service_started"] is False and d["expires_in_seconds"] > 0
    token = d["sign_in_url"].split("#t=", 1)[1]
    from safe_framework.service.security import consume_launch_token

    conn = engine.conn()
    try:
        assert consume_launch_token(conn, token) is True and consume_launch_token(conn, token) is False
    finally:
        conn.close()
