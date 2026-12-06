"""M8 Stage D (ADR-0046): the frozen independent ASVS set and the bounded, cumulative-ceiling evaluation tool.

The end-to-end test uses an SDK-shaped fake client (no network) and synthetic homes in pytest's temporary directory.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
from decimal import Decimal
from pathlib import Path

import pytest

from tests import ai_eval_asvs_independent_v1 as IND

HINTS = re.compile(r"todo|fixme|insecure|vulnerab|unsafe|hack|bypass|cwe-|asvs", re.IGNORECASE)


def test_independent_set_is_frozen_and_follows_the_registered_rule() -> None:
    prov = IND.provenance()
    assert prov["set"] == "asvs-independent-v1" and prov["items"] == 36
    assert prov["applicability"] == {"ambiguous": 3, "applicable": 30, "not_applicable": 3}
    gt = IND.ground_truth()
    assert len({g["id"] for g in gt}) == 36 and {g["repo"] for g in gt} == set(IND.TARGETS)
    review = {r["id"]: r for r in IND.data()["reconciled_review"]}
    for it, g in zip(IND.data()["author_ground_truth"], gt, strict=True):
        author_ids = {x["id"] for x in it["asvs_acceptable"]}
        review_ids = {x["id"] for x in review[it["id"]]["final_acceptable"]}
        assert set(g["asvs_acceptable"]) <= author_ids & review_ids  # never wider than both parties' agreement
        if g["asvs_applicability"] == "applicable":
            assert g["asvs_acceptable"] and g["asvs"] in g["asvs_acceptable"]
        else:
            assert g["asvs_acceptable"] == [] and g["asvs"] is None
    assert len(IND.excluded()) == 3
    # blind record kept: the reviewer mapped every item before seeing the author's mappings
    assert {b["id"] for b in IND.data()["blind_review"]} == {g["id"] for g in gt}


def test_independent_fixtures_carry_no_hints_and_no_ground_truth() -> None:
    for repo, files in IND.repos().items():
        for rel, text in files.items():
            if rel.endswith((".py", ".js")):
                assert not HINTS.search(text), f"{repo}/{rel}"
                code = [ln.strip() for ln in text.splitlines()]
                assert not any(ln.startswith(("#", "//")) for ln in code if not ln.startswith("#!")), f"{repo}/{rel}"
            assert "asvs" not in text.lower()
    for g in IND.ground_truth():
        assert IND.repos()[g["repo"]][g["file"]].count(g["anchor"]) == 1


def test_independent_ground_truth_quotes_are_verbatim_in_the_official_catalog() -> None:
    art = Path(os.environ.get("SAFE_OFFICIAL_ARTIFACTS", "")) / "owasp-asvs-5.0.0.csv"
    if not art.is_file():
        pytest.skip("official ASVS 5.0.0 artifact not provided: catalog quotes NOT validated")
    with art.open(encoding="utf-8-sig") as fh:
        text = {r["req_id"]: r["req_description"] for r in csv.DictReader(fh)}
    review = {r["id"]: r for r in IND.data()["reconciled_review"]}
    for it in IND.data()["author_ground_truth"]:
        for x in [*it["asvs_acceptable"], *review[it["id"]]["final_acceptable"]]:
            assert x["id"] in text and x["quote"] in text[x["id"]], (it["id"], x["id"])


def test_stage_d_manifest_is_bounded_and_binds_the_frozen_inputs() -> None:
    from tools import m8_stage_d as D

    m = D.manifest()
    assert [s["target"] for s in m["sessions"]] == ["svc-beta", "svc-eta", "svc-theta", "svc-iota"]
    assert m["sessions"][0]["pilot"] and m["sessions"][0]["set"] == "regression"
    assert m["prompts"]["challenge"]["ref"] == "safe.challenge.v2"
    fi = m["frozen_inputs"]
    assert fi["independent_set"]["data_sha256"] == hashlib.sha256(IND.DATA.read_bytes()).hexdigest()
    assert fi["mapping_module_sha256"] and fi["evaluation_plan_sha256"]
    lim = D.LIMITS
    bound = lim["reservation_bound_usd"]
    worst = 12 * Decimal(bound["claude-fable-5-2"]) + (lim["max_requests"] - 12) * Decimal(bound["claude-opus-5-5"])
    assert worst == Decimal(lim["worst_case_usd"]) <= Decimal("40.00") - Decimal("10.967132")
    assert lim["max_retries"] == 0 and lim["cumulative_ceiling_usd"] == "40.00"
    assert len(D.manifest_sha256()) == 64 and D.manifest_sha256() == D.manifest_sha256()


def test_stage_d_runs_only_under_its_own_authorization_with_a_cumulative_ceiling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import yaml
    from tools import m8_credit_setup, m8_stage_c, m8_stage_d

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
    # Stage C and D machinery with the current prompts (the real Stages C and D stay frozen at theirs: a closed
    # stage never runs with later prompt versions)
    from safe_framework.ai.prompts import PROMPTS

    current = {ph: p.ref for ph, p in PROMPTS.items()}
    monkeypatch.setattr(m8_stage_d, "STAGE_D_PROMPTS", current)
    monkeypatch.setattr(m8_stage_c, "STAGE_C_PROMPTS", dict(current))
    answers = iter(["SAFE eval", "100", "2099-01-31", "0", "no", "no", "45"])
    assert m8_credit_setup.verify(home, read=lambda _p: next(answers)) == 0
    c_phrase = f"AUTHORIZE 40.00 {m8_stage_c.manifest_sha256()[:12]}"
    assert m8_credit_setup.authorize(home, read=lambda _p: c_phrase) == 0
    cfg_path = home / "state" / "config.yaml"
    cfg = yaml.safe_load(cfg_path.read_text())
    cfg["ai"]["anthropic_api"] = {"api_key_source": "env", "api_key_env": "SAFE_TEST_API_KEY"}
    cfg_path.write_text(yaml.safe_dump(cfg))
    monkeypatch.setenv("SAFE_TEST_API_KEY", "test-key-not-real-0123456789")
    from safe_framework.ai import providers

    plain_review = providers.FAKE_PHASES["ai_review"]

    def review_with_one_finding(user: str) -> dict[str, object]:
        """The deterministic fake finds nothing in some fixtures; cite one real line so the challenge (and the
        grounded mapping) is exercised. Mechanics only: SIMULATED content, no assessment value."""
        out = plain_review(user)
        if not out["findings"]:
            cid, path, lines = next(iter(providers.parse_chunks(user)))
            n, text = next((n, t) for n, t in sorted(lines.items()) if t.strip())
            out["findings"] = [
                {
                    "title": "Request input reaches a query",
                    "description": "fake: request input is concatenated into query text",
                    "category": "injection",
                    "proposed_severity": "medium",
                    "confidence": "low",
                    "cwe": ["CWE-89"],
                    "evidence": [
                        {"chunk_id": cid, "path": path, "start_line": n, "end_line": n, "quote": text.strip()}
                    ],
                }
            ]
        return out

    monkeypatch.setitem(providers.FAKE_PHASES, "ai_review", review_with_one_finding)
    client = FakeAnthropic()
    assert m8_stage_c.run(home, client_factory=lambda k, t: client) == 0
    stage_c_result = (home / "results" / "stage-c-eval.json").read_bytes()
    window = yaml.safe_load(cfg_path.read_text())["ai"]["billing"]["anthropic_api"]["included_credits"][
        "ceiling_window_start"
    ]
    # Stage D: the Stage C authorization covers another manifest, so nothing is sent
    calls = len(client.calls)
    assert m8_stage_d.run(home, client_factory=lambda k, t: client) == m8_stage_d.WAITING
    assert len(client.calls) == calls and not (home / m8_stage_d.STATE_FILE).exists()
    # the owner's single Stage D authorization keeps the cumulative window of the first one
    d_phrase = f"AUTHORIZE 40.00 {m8_stage_d.manifest_sha256()[:12]}"
    assert m8_credit_setup.authorize(home, read=lambda _p: d_phrase, stage="d") == 0
    ic = yaml.safe_load(cfg_path.read_text())["ai"]["billing"]["anthropic_api"]["included_credits"]
    assert ic["ceiling_window_start"] == window and ic["manifest_sha256"] == m8_stage_d.manifest_sha256()
    assert m8_stage_d.check(home) == 0
    assert m8_stage_d.run(home, client_factory=lambda k, t: client) == 0
    state = json.loads((home / m8_stage_d.STATE_FILE).read_text())
    assert state["pilot_accepted"] and state["sessions"][0]["target"] == "svc-beta"
    stage_c = json.loads((home / "stage-c.json").read_text())
    beta = next(s for s in stage_c["sessions"] if s["target"] == "svc-beta" and s["run"] == 1)
    assert state["sessions"][0]["assessment"] == beta["assessment"]  # regression reuses the Stage C snapshot
    assert (home / "results" / "stage-c-eval.json").read_bytes() == stage_c_result  # Stage C untouched
    conn = controller.open_engine().conn()
    try:
        grounded = conn.execute(
            "SELECT requirements_json FROM ai_findings WHERE session_id=? AND requirements_json LIKE '%grounded%'",
            (state["sessions"][0]["session"],),
        ).fetchall()
    finally:
        conn.close()
    assert grounded and all(json.loads(r[0])["grounded"]["catalog"] in (None, "owasp-asvs 5.0.0") for r in grounded)
    out = json.loads((home / "results" / "stage-d-eval.json").read_text())
    assert {r["session"] for r in out["runs"]} == {s["session"] for s in state["sessions"]}
    assert {r["target"] for r in out["runs"]} == {"svc-beta", *IND.TARGETS}
    groups = {g["split"]: g for g in out["summary"]}
    assert set(groups) == {"held_out", "independent"}  # regression and independent sets are never merged
    ind = groups["independent"]
    assert ind["unique_items"] == ind["observations"] == 36  # one observation per unique item
    assert "final_severity_exact" in ind and "recall_ai_only_1to1" in ind
    if "asvs_grounded_accuracy_1to1" in ind:  # present once an attributed finding carries a grounded mapping
        assert ind["asvs_grounded_accuracy_1to1"]["denominator"] <= 30  # applicable items only
    assert all(r["challenge_prompts"] == [current["challenge"]] for r in out["runs"] if r["challenge_prompts"])
    ev = json.loads((home / "results" / "stage-d-adapter-evidence.json").read_text())
    assert ev["requests"] == ev["answered"] == ev["model_identity_match"] and ev["usage_anomalies"] == []
    assert ev["inference_requests"] <= m8_stage_d.LIMITS["max_requests"]
    left = Decimal(ev["cumulative_ceiling_left_usd"])
    from safe_framework.ai.billing import spent_included

    conn = controller.open_engine().conn()
    try:
        assert left == Decimal("40") - spent_included(conn, since=window)  # Stage C and D both count
        stage_c_spend = spent_included(conn, since=window) - Decimal(ev["charged_estimate_usd"])
        assert stage_c_spend > 0
    finally:
        conn.close()
    # the evaluation report never merges Stage D sessions into the Stage C (corpus v1) figures of the shared home
    from tools.m8_eval_report import corpus_section, stage_d_rows, stage_d_section

    corpus = corpus_section([home])
    assert {r["session"] for r in corpus["runs"]}.isdisjoint({s["session"] for s in state["sessions"]})
    assert all(c["runs"] == 3 for c in corpus["consistency"] if c["target"] == "svc-beta")
    rows = {r["metric"]: r["status"] for r in stage_d_rows(stage_d_section([home]))}
    assert any(m.startswith("ASVS mapping accuracy, Stage D") for m in rows)
    assert any("independent set B" in m and m.startswith("Severity") for m in rows)


def test_stage_d_manifest_sha256_is_pinned() -> None:
    """The owner authorizes exactly this sha256. Any change to the plan, prompts, mapping module, evaluation plan or
    either evaluation set changes it, needs a new authorization, and (for the mapping path or set B) invalidates the
    independent evaluation (docs/m8-asvs-mapping-evaluation-plan.md §5)."""
    from tools.m8_stage_d import manifest_sha256

    assert manifest_sha256() == STAGE_D_MANIFEST_SHA256


STAGE_D_MANIFEST_SHA256 = "e69f48f61f98bd2c465b4af26f3b5fa7e2a58c6da0f21e9d5cf5b9623349b7ec"
