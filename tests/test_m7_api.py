"""M7 console API: authorization of governance writes (session + CSRF + typed confirmation; never the CLI
bearer token), report downloads, validated settings, multi-target groups and the P5 scope view."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from safe_framework.engine.controller import Engine
from safe_framework.store.db import write_tx
from tests.m7_fixtures import HOSTILE, SECRET, seed, target_and_assessment
from tests.test_api import CLI_TOKEN, ORIGIN, launch, make_client, mut

ACCEPT = {
    "justification": "compensating WAF rule blocks the payload class until the fix ships",
    "compensating_controls": ["WAF rule 9001"],
    "residual_risk": "WAF bypass remains possible",
    "expires_at": "2027-02-01T00:00:00Z",
    "review_by": "2027-01-15T00:00:00Z",
}


@pytest.fixture
def client(engine: Engine) -> TestClient:
    return make_client(engine)


def test_reads_need_authentication(engine: Engine, client: TestClient, tmp_path: Path) -> None:
    s = seed(engine, tmp_path)
    for path in (
        f"/api/v1/assessments/{s['aid']}/report",
        f"/api/v1/assessments/{s['aid']}/report/html",
        f"/api/v1/assessments/{s['aid']}/gate",
        f"/api/v1/assessments/{s['aid']}/verify",
        "/api/v1/risk-acceptances",
        "/api/v1/remediation",
        "/api/v1/governance/audit",
    ):
        assert client.get(path).status_code == 401, path


def test_cli_token_can_read_but_never_make_governance_decisions(
    engine: Engine, client: TestClient, tmp_path: Path
) -> None:
    s = seed(engine, tmp_path)
    auth = {"authorization": f"Bearer {CLI_TOKEN}"}
    assert client.get(f"/api/v1/assessments/{s['aid']}/gate", headers=auth).status_code == 200
    for path, body in (
        (
            f"/api/v1/assessments/{s['aid']}/risk-acceptances",
            {**ACCEPT, "refs": [s["refs"]["runtime_confirmed"]], "confirm": "ACCEPT"},
        ),
        (
            f"/api/v1/assessments/{s['aid']}/findings/disposition",
            {"ref": s["refs"]["static_scanner"], "disposition": "false_positive", "reason": "automation decided this"},
        ),
        (f"/api/v1/assessments/{s['aid']}/gate/decisions", {"confirm": "RECORD NO-GO"}),
        (f"/api/v1/assessments/{s['aid']}/exports", {"profile": "private"}),
    ):
        r = client.post(path, json=body, headers={**auth, **ORIGIN})
        assert r.status_code == 403 and r.json()["error"]["code"] == "governance_owner_only", (path, r.text)
    r = client.put("/api/v1/settings", json={"keep_awake": True}, headers={**auth, **ORIGIN})
    assert r.status_code == 403


def test_owner_session_flow_with_csrf_and_typed_confirmations(
    engine: Engine, client: TestClient, tmp_path: Path
) -> None:
    s = seed(engine, tmp_path)
    aid = s["aid"]
    csrf = launch(engine, client)
    ref = s["refs"]["runtime_confirmed"]
    body = {**ACCEPT, "refs": [ref], "confirm": "ACCEPT"}
    # missing CSRF → refused by the gateway
    assert client.post(f"/api/v1/assessments/{aid}/risk-acceptances", json=body, headers=ORIGIN).status_code == 403
    r = client.post(f"/api/v1/assessments/{aid}/risk-acceptances", json={**body, "confirm": "yes"}, headers=mut(csrf))
    assert r.status_code == 400 and r.json()["error"]["code"] == "confirmation_required"
    r = client.post(f"/api/v1/assessments/{aid}/risk-acceptances", json=body, headers=mut(csrf))
    assert r.status_code == 400 and r.json()["error"]["code"] == "owner_identity_missing"
    r = client.put("/api/v1/settings", json={"owner_identity": "Release Owner"}, headers=mut(csrf))
    assert r.status_code == 200, r.text
    r = client.post(f"/api/v1/assessments/{aid}/risk-acceptances", json=body, headers=mut(csrf))
    assert r.status_code == 201, r.text
    assert r.json()["owner_identity"] == "Release Owner"
    gate = client.get(f"/api/v1/assessments/{aid}/gate").json()["gate"]
    assert ref in gate["accepted_refs"]
    r = client.post(f"/api/v1/assessments/{aid}/gate/decisions", json={"confirm": "RECORD GO"}, headers=mut(csrf))
    assert r.status_code == 400
    r = client.post(
        f"/api/v1/assessments/{aid}/gate/decisions", json={"confirm": f"RECORD {gate['decision']}"}, headers=mut(csrf)
    )
    assert r.status_code == 201
    r = client.post(
        f"/api/v1/assessments/{aid}/findings/disposition",
        json={
            "ref": s["refs"]["static_scanner"],
            "disposition": "false_positive",
            "reason": "fixture code, never deployed",
        },
        headers=mut(csrf),
    )
    assert r.status_code == 200
    r = client.post(
        f"/api/v1/assessments/{aid}/exports",
        json={"profile": "shareable", "formats": ["json", "csv"]},
        headers=mut(csrf),
    )
    assert r.status_code == 201 and sorted(r.json()["files"]) == ["findings.csv", "report.json"]
    assert "evidence directory" in r.json()["directory"]  # no local path leaves the API
    audit = client.get(f"/api/v1/governance/audit?assessment={aid}").json()
    assert audit["chain"]["ok"] and [e["action"] for e in audit["entries"]] == [
        "risk.accept",
        "release.decision",
        "finding.disposition",
        "report.export",
    ]
    assert all(e["actor"].startswith("owner-console:session:") for e in audit["entries"])
    assert client.get(f"/api/v1/assessments/{aid}/verify").json()["ok"] is True


def test_report_downloads_are_attachments_and_inert(engine: Engine, client: TestClient, tmp_path: Path) -> None:
    s = seed(engine, tmp_path)
    launch(engine, client)
    for fmt, media in (
        ("html", "text/html"),
        ("md", "text/markdown"),
        ("csv", "text/csv"),
        ("sarif", "application/sarif+json"),
        ("json", "application/json"),
    ):
        r = client.get(f"/api/v1/assessments/{s['aid']}/report/{fmt}")
        assert r.status_code == 200 and r.headers["content-type"].startswith(media)
        assert r.headers["content-disposition"].startswith("attachment;")
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["content-security-policy"].startswith("sandbox; default-src 'none'")
        assert "x-safe-csp-sandbox" not in r.headers
        assert SECRET not in r.text
        if fmt in ("html", "md"):
            assert "<script" not in r.text and "<img" not in r.text
    assert client.get(f"/api/v1/assessments/{s['aid']}/report/pdf").status_code == 422
    assert client.get("/api/v1/assessments/asm_..%2f..%2fx/report").status_code in (400, 404, 422)
    doc = client.get(f"/api/v1/assessments/{s['aid']}/report?profile=shareable").json()
    assert doc["scope"]["targets"][0]["name"] == "target-1"
    assert any(HOSTILE in f["title"] for f in client.get(f"/api/v1/assessments/{s['aid']}/report").json()["findings"])


def test_settings_are_validated_and_limited(engine: Engine, client: TestClient) -> None:
    csrf = launch(engine, client)
    for bad in (
        {"enabled_providers": ["claude_code"]},
        {"budget": {"metered_authorization_usd": "5"}},
        {"release_policy_file": "/tmp/x.yaml"},
        {"ai_routes": {"standard_review": {"provider": "openai", "model": "x", "effort": "high"}}},
        {"ai_routes": {"standard_review": {"provider": "manual", "model": "Bad Model!", "effort": "high"}}},
        {"max_concurrent_assessments": 99},
        {"owner_identity": "<script>x</script>"},
        {},
    ):
        r = client.put("/api/v1/settings", json=bad, headers=mut(csrf))
        assert r.status_code in (400, 422), (bad, r.text)
    r = client.put(
        "/api/v1/settings",
        json={
            "ai_routes": {"deep_review": {"provider": "claude_code", "model": "claude-fable-5-2", "effort": "xhigh"}},
            "keep_awake": True,
        },
        headers=mut(csrf),
    )
    assert r.status_code == 200, r.text
    assert r.json()["routes_with_disabled_provider"] == {"deep_review": "claude_code"}
    assert engine.config.ai.routes["deep_review"].effort == "xhigh"
    assert "claude_code" not in engine.config.ai.enabled_providers  # never enabled from the browser
    saved = engine.layout.config_file.read_text()
    assert "claude-fable-5-2" in saved and (engine.layout.config_file.stat().st_mode & 0o777) == 0o600


def test_groups_create_one_assessment_per_target_with_roles(engine: Engine, client: TestClient, tmp_path: Path) -> None:
    target_and_assessment(engine, tmp_path, "frontend")
    target_and_assessment(engine, tmp_path, "backend")
    csrf = launch(engine, client)
    for bad in (
        {"targets": [{"target": "frontend", "role": "component"}]},  # no primary
        {"targets": [{"target": "frontend", "role": "primary"}, {"target": "frontend", "role": "component"}]},
        {"targets": [{"target": "frontend", "role": "primary"}], "capabilities": ["sast", "made_up"]},
        {"targets": [{"target": "frontend", "role": "boss"}]},
    ):
        assert client.post(
            "/api/v1/assessment-groups", json={**bad, "mode": "simulate"}, headers=mut(csrf)
        ).status_code in (400, 422)
    r = client.post(
        "/api/v1/assessment-groups",
        json={
            "targets": [{"target": "frontend", "role": "primary"}, {"target": "backend", "role": "component"}],
            "mode": "simulate",
            "depth": "quick",
            "capabilities": ["secrets"],
        },
        headers=mut(csrf),
    )
    assert r.status_code == 201, r.text
    g = r.json()
    assert [m["role"] for m in g["members"]] == ["primary", "component"]
    detail = client.get(f"/api/v1/assessment-groups/{g['group_id']}").json()
    assert {m["target"] for m in detail["members"]} == {"frontend", "backend"}
    assert all(m["capabilities"] == ["secrets"] for m in detail["members"])


def test_scope_view_shows_p5_rules_ceilings_and_production_limit(
    engine: Engine, client: TestClient, tmp_path: Path
) -> None:
    aid = target_and_assessment(engine, tmp_path, "scoped")
    manifest = {
        "scope": "synthetic replica only",
        "authorized_by": "Owner",
        "valid_until": "2027-01-01T00:00:00Z",
        "targets": [{"name": "scoped"}],
        "environments": [{"id": "env-a", "environment_class": "isolated_replica", "policy_ceiling": "P5"}],
        "p5_rules": [
            {
                "id": "rule-1",
                "environment_id": "env-a",
                "technique_classes": ["reflected_xss_probe"],
                "targets": ["scoped"],
                "max_actions": 5,
                "window_end": "2026-12-31T00:00:00Z",
            }
        ],
    }
    conn = engine.conn()
    try:
        tid = conn.execute("SELECT target_id FROM assessments WHERE id=?", (aid,)).fetchone()[0]
        with write_tx(conn):
            for sid, cls, pol in (
                ("dyn_scope00000001", "isolated_replica", "P5"),
                ("dyn_scope00000002", "production", "P4"),
            ):
                conn.execute(
                    "INSERT INTO dynamic_sessions(id, assessment_id, target_id, state, selected_policy, provider,"
                    " manifest_sha256, manifest_json, runtime_spec_sha256, runtime_spec_json, created_at, updated_at)"
                    " VALUES (?,?,?,'READY',?,'synthetic','m',?,'s',?,'t','t')",
                    (sid, aid, tid, pol, json.dumps(manifest), json.dumps({"environment_class": cls})),
                )
    finally:
        conn.close()
    launch(engine, client)
    a = client.get("/api/v1/dynamic/sessions/dyn_scope00000001/scope").json()
    assert (
        a["effective_policy"] == "P5"
        and a["p5_rules"][0]["max_actions"] == 5
        and a["manifest_seconds_remaining"] is not None
    )
    b = client.get("/api/v1/dynamic/sessions/dyn_scope00000002/scope").json()
    assert b["production_restricted"] is True and b["effective_policy"] == "P2"
    assert client.get("/api/v1/dynamic/sessions/../scope").status_code in (400, 404)
