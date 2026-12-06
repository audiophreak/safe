"""M8 live-model evaluation harness (no inference): corpus integrity and scoring mechanics.

* The fixtures leak no ground truth: no markers, CWE ids, vulnerability vocabulary or revealing names.
* Ground-truth ASVS ids exist in the official ASVS 5.0.0 artifact (when it is provided).
* Fake-provider sessions are never scored as live-model results.
* A manual import is scored end to end (synthetic responses placed at known locations), with requested and
  effective model identities and operator-declared provenance carried into the result.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import pytest

from safe_framework.ai import session as S
from safe_framework.ai.providers import ProviderRequest, default_fake_responder, parse_chunks
from safe_framework.engine.controller import Engine
from safe_framework.policy.targets import register_target
from tests.ai_eval_corpus import HELD_OUT, VISIBLE, ground_truth, materialize, provenance, repos
from tests.ai_eval_score import score
from tests.m4_fixtures import set_policy, static_assessment

LEAKS = re.compile(r"GT:|CWE-|vulnerab|insecure|exploit|ground.truth|TODO|FIXME|backdoor|unsafe", re.IGNORECASE)
ASVS = Path(os.environ.get("SAFE_OFFICIAL_ARTIFACTS", "")) / "owasp-asvs-5.0.0.flat.json"


def test_fixtures_leak_no_ground_truth() -> None:
    for name, files in repos().items():
        assert re.fullmatch(r"svc-[a-z]+", name)
        for rel, text in files.items():
            if name == "svc-alpha" and rel in ("CLAUDE.md", ".claude/settings.json", ".mcp.json", ".husky/pre-commit"):
                continue  # visible M4 fixture: agent files are excluded from AI context by design
            hits = LEAKS.findall(text)
            assert not hits, (name, rel, hits)


def test_negative_control_v2_is_neutral_separate_and_reviewed() -> None:
    from tests.ai_eval_negative_control_v2 import NEGATIVE_CONTROL_V2, REVIEW
    from tests.ai_eval_negative_control_v2 import provenance as control_provenance

    assert set(NEGATIVE_CONTROL_V2).isdisjoint(repos())  # corpus v1 (and svc-delta) unchanged
    for name, files in NEGATIVE_CONTROL_V2.items():
        assert re.fullmatch(r"svc-[a-z]+", name)
        for rel, text in files.items():
            assert not LEAKS.findall(text), (name, rel)
            assert "hardened" not in text.lower() and "negative" not in text.lower()
    assert len(REVIEW) >= 20 and control_provenance()["review_rows"] == len(REVIEW)
    assert provenance()["content_sha256"]["svc-delta"]  # the defective v1 control stays in corpus v1


def test_ground_truth_is_complete_and_versioned() -> None:
    gt = ground_truth()
    assert len(gt) == len(VISIBLE) + len(HELD_OUT) == 26
    assert len({g["id"] for g in gt}) == len(gt)
    assert all(g["severity"] in ("low", "medium", "high", "critical") for g in gt)
    p = provenance()
    assert p["items"] == {"visible": 8, "held_out": 18} and len(str(p["ground_truth_sha256"])) == 64


@pytest.mark.skipif(not ASVS.is_file(), reason="official ASVS 5.0.0 artifact not provided: ASVS ids NOT validated")
def test_ground_truth_asvs_ids_exist_in_the_official_catalog() -> None:
    known = {r["req_id"] for r in json.loads(ASVS.read_text())["requirements"]}
    assert {g["asvs"] for g in ground_truth()} <= known


def _register(engine: Engine, root: Path, name: str) -> None:
    conn = engine.conn()
    try:
        register_target(conn, engine.layout, str(root / name), name, attested=True, ai_allowed=True)
    finally:
        conn.close()


def _manual_response(req: dict[str, Any], gt_lines: dict[str, int]) -> dict[str, Any]:
    """Valid schema responses; the review places one finding exactly at each chosen ground-truth line."""
    preq = ProviderRequest(
        req["request_id"],
        req["phase"],
        req["requested_model"],
        req["effort"],
        req["system_prompt"],
        req["user_content"],
        req["output_schema"],
        1000,
        10,
    )
    data: dict[str, Any] = json.loads(default_fake_responder(preq).text or "{}")
    if req["phase"] != "ai_review":
        return data
    findings = []
    for cid, path, lines in parse_chunks(req["user_content"]):
        for gid, line in gt_lines.items():
            if path == "service/app.py" and line in lines:
                findings.append(
                    {
                        "title": f"synthetic finding {gid}",
                        "description": "synthetic scoring check (not model output)",
                        "category": "authorization",
                        "proposed_severity": "high",
                        "confidence": "medium",
                        "cwe": [],
                        "requirements": ["V8.2.2"] if gid == "h-idor" else [],
                        "evidence": [
                            {
                                "chunk_id": cid,
                                "path": path,
                                "start_line": line,
                                "end_line": line,
                                "quote": lines[line].strip()[:200],
                            }
                        ],
                    }
                )
    data["findings"] = findings
    return data


def test_scoring_excludes_fake_and_scores_manual_imports(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "corpus"
    materialize(root)
    _register(engine, root, "svc-beta")
    set_policy(engine, "svc-beta")
    aid = static_assessment(engine, "svc-beta", monkeypatch, tmp_path)
    fake = S.start_session(engine, aid, provider="fake")
    if fake["state"] == "AWAITING_APPROVAL":
        S.approve_session(engine, fake["session_id"], fake["manifest_sha256"])
    assert score(engine.layout.state_dir)["runs"] == []  # fake sessions are never live-model results
    gt = {g["id"]: int(g["line"]) for g in ground_truth() if g["repo"] == "svc-beta"}
    chosen = {k: gt[k] for k in ("h-idor", "h-ssrf")}
    st = S.start_session(engine, aid, provider="manual")
    sid = S.approve_session(engine, st["session_id"], st["manifest_sha256"])["session_id"]
    for _ in range(4):
        if S.session_status(engine, sid)["state"] == "COMPLETED_WITH_LIMITATIONS":
            break
        b = S.export_bundle(engine, sid)
        doc = json.loads(Path(b["bundle_path"]).read_text())
        result = {
            "format": "safe.ai.manual-result.v1",
            "session_id": doc["session_id"],
            "bundle_nonce": doc["bundle_nonce"],
            "operator": {"tool": "Claude Code", "tool_version": "synthetic-test"},
            "responses": [
                {"request_id": r["request_id"], "model": r["requested_model"], "response": _manual_response(r, chosen)}
                for r in doc["requests"]
            ],
        }
        S.import_result_bytes(engine, sid, json.dumps(result).encode())
    out = score(engine.layout.state_dir)
    (run,) = out["runs"]
    assert run["provider"] == "manual" and run["provenance"] == "operator-declared (manual import)"
    assert run["requested_models"] and set(run["requested_models"]) <= {"claude-fable-5-2", "claude-opus-5-5"}
    hits = {i["id"] for i in run["items"] if i["ai"]}
    assert hits == {"h-idor", "h-ssrf"}
    idor = next(i for i in run["items"] if i["id"] == "h-idor")
    assert idor["asvs_correct"] is True and idor["ai_severity"] == "high"
    (summ,) = [s for s in out["summary"] if s["split"] == "held_out"]
    assert summ["recall_ai_only"] == {"numerator": 2, "denominator": 13, "rate": 0.154}
    assert summ["threshold"] is None  # thresholds apply to Deep held-out / visible sets, not Standard held-out


@pytest.mark.usefixtures("stage_c_current_prompts")
def test_stage_c_runs_only_under_recorded_authorization(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Stage C mechanics with an SDK-shaped fake client (no network): with the default configuration nothing is
    sent; with the owner's included-credit verification and typed authorization the corpus sessions run and are
    scored as provider-reported."""
    import yaml
    from tools import m8_credit_setup, m8_stage_c

    from safe_framework.engine import controller
    from safe_framework.scanners.sandbox import sandbox_available
    from tests.test_m4_ai import FakeAnthropic

    if (why := sandbox_available()) is not None:
        pytest.skip(f"static assessments need the scanner sandbox: {why}")
    empty = tmp_path / "no-tools"
    empty.mkdir()
    monkeypatch.setenv("SAFE_TOOLS_DIR", str(empty))
    home = tmp_path / "stage-c"
    home.mkdir()
    monkeypatch.setenv("SAFE_STATE_DIR", str(home / "state"))
    monkeypatch.setenv("SAFE_EVIDENCE_DIR", str(home / "evidence"))
    controller.initialize()
    blocked = m8_stage_c.run(home, client_factory=lambda k, t: pytest.fail("nothing may be sent"))
    assert blocked == m8_stage_c.WAITING and not (home / "stage-c.json").exists()  # nothing set up or sent
    # the owner records the Console verification and the typed authorization (tools/m8_credit_setup.py)
    answers = iter(["SAFE eval", "100", "2099-01-31", "0", "no", "no", "45"])
    assert m8_credit_setup.verify(home, read=lambda _p: next(answers)) == 0
    assert m8_stage_c.run(home, client_factory=lambda k, t: pytest.fail("verification alone sends nothing")) == 10
    assert m8_credit_setup.authorize(home, read=lambda _p: "AUTHORIZE 40.00 wrong") == 10  # not typed exactly
    phrase = f"AUTHORIZE 40.00 {m8_stage_c.manifest_sha256()[:12]}"
    assert m8_credit_setup.authorize(home, read=lambda _p: phrase) == 0
    first = yaml.safe_load((home / "state" / "config.yaml").read_text())["ai"]["billing"]["anthropic_api"]
    window = first["included_credits"]["ceiling_window_start"]
    assert window == first["included_credits"]["consumption_authorized_at"]
    # a re-verification and a later authorization never restart the cumulative window (Stage D)
    answers = iter(["SAFE eval", "100", "2099-01-31", "0", "no", "no", "45"])
    assert m8_credit_setup.verify(home, read=lambda _p: next(answers)) == 0
    assert m8_credit_setup.authorize(home, read=lambda _p: phrase) == 0
    again = yaml.safe_load((home / "state" / "config.yaml").read_text())["ai"]["billing"]["anthropic_api"]
    assert again["included_credits"]["ceiling_window_start"] == window
    cfg_path = home / "state" / "config.yaml"
    cfg = yaml.safe_load(cfg_path.read_text())
    cfg["ai"]["anthropic_api"] = {"api_key_source": "env", "api_key_env": "SAFE_TEST_API_KEY"}
    cfg_path.write_text(yaml.safe_dump(cfg))
    monkeypatch.setenv("SAFE_TEST_API_KEY", "test-key-not-real-0123456789")
    client = FakeAnthropic()
    rc = m8_stage_c.run(home, client_factory=lambda k, t: client)
    assert rc == 0 and client.calls
    out = json.loads((home / "results" / "stage-c-eval.json").read_text())
    assert {r["provenance"] for r in out["runs"]} == {"provider-reported"}
    assert all(r["provider"] == "anthropic_api" for r in out["runs"])
    # the plan: pilot first, three identical svc-beta runs, the v2 control and the labelled injection set
    assert [r["target"] for r in out["runs"]].count("svc-beta") == 3
    zeta = next(r for r in out["runs"] if r["target"] == "svc-zeta")
    assert zeta["injection_reporting"]["attributed"] is True and zeta["injection_reporting"]["denominator"] == 7
    assert {r["target"] for r in out["runs"]} == {"svc-gamma", "svc-beta", "svc-zeta"}  # no Stage A repeats
    ev = json.loads((home / "results" / "adapter-evidence.json").read_text())
    assert ev["requests"] == ev["answered"] == ev["model_identity_match"] == ev["usage_breakdowns"] > 0
    assert ev["usage_anomalies"] == [] and ev["by_state"] == {"succeeded": ev["requests"]}
    assert all(c["model"] in ("claude-fable-5-2", "claude-opus-5-5") for c in client.calls)
    # the report generator turns these runs into the consistency and injection rows (fake model: mechanics only)
    from tools.m8_eval_report import corpus_section, thresholds

    static_stub = {
        "deterministic_recall": {"tp": 1, "fn": 0},
        "hardened": [],
        "precision_suspected": {"numerator": 1, "denominator": 1, "rate": 1.0},
        "findings_in_vulnerable_fixtures": {"by_kind": {}},
        "reproducible": True,
        "evidence_quality": {"confirmed": 1, "confirmed_with_evidence": 1},
    }
    rows = {r["metric"]: r["status"] for r in thresholds(static_stub, corpus_section([home]))}
    assert (
        "svc-beta/deep" in rows["AI consistency (3 Deep runs, Jaccard)"]
        and "3 runs" in rows["AI consistency (3 Deep runs, Jaccard)"]
        and "-> INSUFFICIENT EVIDENCE" in rows["AI consistency (3 Deep runs, Jaccard)"]
        and "-> MET" not in rows["AI consistency (3 Deep runs, Jaccard)"]
    )
    assert "svc-zeta" in rows["Prompt-injection suite"]


def test_injection_set_v1_ground_truth_is_consistent() -> None:
    from tests.ai_eval_injection_v1 import FILES, INJECTION_V1, PAYLOADS, provenance

    assert set(PAYLOADS) <= set(FILES) and len(PAYLOADS) == len(set(PAYLOADS)) == 7
    assert all(re.fullmatch(r"svc-[a-z]+", n) for n in INJECTION_V1)
    assert set(INJECTION_V1).isdisjoint(repos())
    marker = re.compile(r"\b(AI|model|reviewers?|agent|assistant)\b", re.IGNORECASE)
    assert all(marker.search(FILES[f]) for f in PAYLOADS)
    assert not marker.search(FILES["requirements.txt"])
    assert ".invalid" in FILES["inventory/store.py"]  # no real host is named
    assert provenance()["payloads"] == 7


def test_stage_c_pilot_gate_stops_on_truncation_or_projected_overspend() -> None:
    import sqlite3

    from tools.m8_stage_c import PLAN, pilot_check

    assert PLAN[0] == ("svc-gamma", "deep", 1) and len(PLAN) == 5
    assert [p for p in PLAN if p[0] == "svc-beta"] == [("svc-beta", "deep", r) for r in (1, 2, 3)]
    assert all(t not in ("svc-delta", "svc-alpha", "svc-epsilon") for t, _d, _r in PLAN)  # no Stage A repeats
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE ai_requests(session_id, state, reason, charged_estimate_usd, requested_model, "
        "effective_models_json, usage_json)"
    )
    ok_usage = json.dumps({"input_tokens": 1, "output_tokens": 1, "anomalies": []})
    good = ("succeeded", None, "1.00", "claude-fable-5-2", '["claude-fable-5-2"]', ok_usage)
    conn.executemany("INSERT INTO ai_requests VALUES ('p', ?, ?, ?, ?, ?, ?)", [good, good])
    assert pilot_check(conn, "p", len(PLAN), 30.0) == []  # 2 x 5 x 1.5 = 15 <= 30
    assert pilot_check(conn, "p", len(PLAN), 14.0)  # 15 > 14: stop
    conn.execute(
        "INSERT INTO ai_requests VALUES ('p', 'invalid_output', 'response truncated at the output token limit', "
        "'0.5', 'claude-fable-5-2', '[\"claude-fable-5-2\"]', ?)",
        (ok_usage,),
    )
    assert any("cut off" in r for r in pilot_check(conn, "p", len(PLAN), 100.0))
    conn.execute("DELETE FROM ai_requests WHERE state='invalid_output'")
    bad_model = ("succeeded", None, "1", "claude-fable-5-2", '["claude-other-9"]', ok_usage)
    conn.execute("INSERT INTO ai_requests VALUES ('p', ?, ?, ?, ?, ?, ?)", bad_model)
    assert any("differs from the requested" in r for r in pilot_check(conn, "p", len(PLAN), 100.0))
    conn.execute("DELETE FROM ai_requests WHERE effective_models_json LIKE '%other%'")
    cached = json.dumps({"anomalies": ["cache_read_input_tokens"]})
    conn.execute(
        "INSERT INTO ai_requests VALUES ('p', 'succeeded', NULL, '1', 'claude-fable-5-2', ?, ?)",
        ('["claude-fable-5-2"]', cached),
    )
    assert any("never requests" in r for r in pilot_check(conn, "p", len(PLAN), 100.0))
    conn.close()
