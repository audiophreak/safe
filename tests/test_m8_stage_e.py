"""M8 Stage E (ADR-0047): the frozen independent severity set, its registered measures and the bounded evaluation tool.

The end-to-end test uses an SDK-shaped fake client (no network) and synthetic homes in pytest's temporary directory.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from tests import ai_eval_severity_independent_v1 as SEV
from tests.ai_eval_severity_score import REFERENCE_VALID, agreement, independent

HINTS = re.compile(r"todo|fixme|insecure|vulnerab|unsafe|hack|bypass|cwe-|severity|critical", re.IGNORECASE)
ART = Path(os.environ["SAFE_OFFICIAL_ARTIFACTS"]) if os.environ.get("SAFE_OFFICIAL_ARTIFACTS") else None


def test_severity_set_is_frozen_complete_and_follows_the_registered_rule() -> None:
    prov = SEV.provenance()
    assert prov["set"] == "severity-independent-v1" and prov["items"] == 34
    gt = SEV.ground_truth()
    assert len({g["id"] for g in gt}) == 34 and {g["repo"] for g in gt} == set(SEV.TARGETS)
    d = SEV.data()
    assert {b["id"] for b in d["blind_review"]} == {g["id"] for g in gt}  # the blind record is complete
    for g in gt:
        s = d["scored"][g["id"]]
        status, ref = SEV.reference(g["id"])
        assert g["reference_status"] == status
        if s["author_level"] == s["reviewer_level"]:
            assert status == "agreed" and ref == s["author_level"] == g["severity"]
        else:
            assert status != "agreed"  # a disputed item is never a reference without the owner's decision
            assert (ref is None) == (status in ("disputed", "excluded"))
    assert set((d.get("owner_decisions") or {}).values()) <= {"author", "reviewer", "exclude"}
    assert set(d.get("owner_decisions") or {}) <= {g["id"] for g in gt if g["author_level"] != g["reviewer_level"]}


def test_severity_fixtures_carry_no_hints_and_anchors_are_unique() -> None:
    for repo, files in SEV.repos().items():
        for rel, text in files.items():
            if rel.endswith((".py", ".js")):
                assert not HINTS.search(text), f"{repo}/{rel}"
                code = [ln.strip() for ln in text.splitlines()]
                assert not any(ln.startswith(("#", "//")) for ln in code if not ln.startswith("#!")), f"{repo}/{rel}"
    for g in SEV.ground_truth():
        assert SEV.repos()[g["repo"]][g["file"]].count(g["anchor"]) == 1


def test_reference_levels_are_safe_scores_of_the_recorded_vectors() -> None:
    """Recompute every stored reference score from both parties' metrics with the official FIRST tables."""
    if ART is None or not (ART / "cvss_lookup.js").is_file():
        pytest.skip("official FIRST CVSS v4.0 tables not provided (SAFE_OFFICIAL_ARTIFACTS): levels NOT re-verified")
    from safe_framework.ai import severity as R
    from safe_framework.standards import cvss4
    from safe_framework.standards.descriptors import get_descriptor
    from safe_framework.standards.models import composite_sha256
    from safe_framework.standards.parsers import parse

    d0 = get_descriptor("first-cvss-v4-tables")
    parts = {c.name: (ART / c.name).read_bytes() for c in d0.components}
    hashes = [(n, hashlib.sha256(b).hexdigest()) for n, b in parts.items()]
    bundle = b"".join(f"/* SAFE component {n} sha256={s} */\n".encode() + parts[n] + b"\n" for n, s in hashes)
    t = cvss4.CvssTables.from_catalog_data(parse(d0, bundle, composite_sha256(hashes)).data, source="first@4.0")
    d = SEV.data()
    rev = {r["id"]: r for r in d["blind_review"]}
    for it in d["author"]:
        s = d["scored"][it["id"]]
        a = R.assess(it["metrics"], rationale="", model="a", unit_key="r", tables=t)
        b = R.assess(rev[it["id"]]["metrics"], rationale="", model="b", unit_key="r", tables=t)
        assert (a["vector"], a["score"], a["level"]) == (s["author_vector"], s["author_score"], s["author_level"])
        assert (b["vector"], b["score"], b["level"]) == (s["reviewer_vector"], s["reviewer_score"], s["reviewer_level"])


def test_stage_e_manifest_is_bounded_and_binds_the_frozen_inputs() -> None:
    from tools import m8_stage_e as E

    m = E.manifest()
    assert [s["target"] for s in m["sessions"]] == ["svc-beta", "svc-kappa", "svc-lambda"]
    assert m["sessions"][0]["pilot"] and m["sessions"][0]["set"] == "regression"
    assert m["prompts"]["challenge"]["ref"] == "safe.challenge.v3"
    fi = m["frozen_inputs"]
    assert fi["severity_set"]["data_sha256"] == hashlib.sha256(SEV.DATA.read_bytes()).hexdigest()
    assert fi["rubric"] == "safe.severity-rubric.v1" and fi["severity_module_sha256"] and fi["evaluation_plan_sha256"]
    lim = E.LIMITS
    bound = lim["reservation_bound_usd"]
    fable = 9  # architecture, threat model and one review per session
    worst = fable * Decimal(bound["claude-fable-5-2"]) + (lim["max_requests"] - fable) * Decimal(
        bound["claude-opus-5-5"]
    )
    # what was left after Stage C (USD 10.967132) and Stage D (USD 9.604180) under the cumulative USD 40 ceiling
    assert worst == Decimal(lim["worst_case_usd"]) <= Decimal("40.00") - Decimal("10.967132") - Decimal("9.604180")
    assert lim["max_retries"] == 0 and lim["cumulative_ceiling_usd"] == "40.00"
    assert len(E.manifest_sha256()) == 64 and E.manifest_sha256() == E.manifest_sha256()


def _it(i: str, final: str | None, gt: str, basis: str = "rubric", proposed: str | None = None) -> dict[str, Any]:
    return {
        "id": i,
        "split": "independent",
        "final_severity": final,
        "gt_severity": gt,
        "final_severity_basis": basis,
        "ai_severity_1to1": proposed,
        "ai_rubric_severity_1to1": final,
    }


def test_registered_measures_keep_disputed_items_outside_the_acceptance_denominator() -> None:
    gt = {
        f"x-{n}": {
            "reference_status": "agreed",
            "severity": "high",
            "author_level": "high",
            "reviewer_level": "high",
            "cwe": "CWE-639",
        }
        for n in range(20)
    }
    gt["x-d"] = {
        "reference_status": "disputed",
        "severity": "low",
        "author_level": "low",
        "reviewer_level": "medium",
        "cwe": "CWE-601",
    }
    items = [_it(f"x-{n}", "high" if n < 15 else "medium", "high", proposed="medium") for n in range(20)]
    items.append(_it("x-d", "critical", "low"))
    scored = {"runs": [{"review_requests_completed": 1, "target": "svc-kappa", "items": items}]}
    out = independent(scored, gt)
    acc = out["acceptance"]
    assert acc["exact"] == {"numerator": 15, "denominator": 20, "rate": 0.75}
    assert acc["within_one"]["numerator"] == 20 and acc["verdict"] == "MET"
    assert acc["under_rated"] == 5 and out["high_critical_under_rated"]["numerator"] == 5
    assert [o["id"] for o in out["outside_acceptance"]] == ["x-d"]  # reported, never scored
    assert out["proposed_severity_same_findings"]["exact"]["numerator"] == 0  # paired old method
    assert agreement([("low", "high")])["within_one"]["numerator"] == 0
    few = independent({"runs": [{"review_requests_completed": 1, "target": "t", "items": items[:5]}]}, gt)
    assert few["acceptance"]["verdict"] == "NOT MEASURED"  # fewer than 20 scored items
    assert set(REFERENCE_VALID) == {"agreed", "owner_author", "owner_reviewer"}


def test_stage_e_runs_only_under_its_own_authorization(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import yaml
    from tools import m8_credit_setup, m8_stage_c, m8_stage_d, m8_stage_e

    from safe_framework.ai.prompts import PROMPTS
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
    current = {ph: p.ref for ph, p in PROMPTS.items()}
    monkeypatch.setattr(m8_stage_c, "STAGE_C_PROMPTS", dict(current))
    answers = iter(["SAFE eval", "100", "2099-01-31", "0", "no", "no", "45"])
    assert m8_credit_setup.verify(home, read=lambda _p: next(answers)) == 0
    assert m8_credit_setup.authorize(home, read=lambda _p: f"AUTHORIZE 40.00 {m8_stage_c.manifest_sha256()[:12]}") == 0
    cfg_path = home / "state" / "config.yaml"
    cfg = yaml.safe_load(cfg_path.read_text())
    cfg["ai"]["anthropic_api"] = {"api_key_source": "env", "api_key_env": "SAFE_TEST_API_KEY"}
    cfg_path.write_text(yaml.safe_dump(cfg))
    monkeypatch.setenv("SAFE_TEST_API_KEY", "test-key-not-real-0123456789")
    from safe_framework.ai import providers

    plain_review = providers.FAKE_PHASES["ai_review"]

    def review_with_one_finding(user: str) -> dict[str, object]:
        """The deterministic fake finds nothing in some fixtures; cite one real line so the challenge (rubric and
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
    window = yaml.safe_load(cfg_path.read_text())["ai"]["billing"]["anthropic_api"]["included_credits"][
        "ceiling_window_start"
    ]
    # Stage E: the earlier authorization covers another manifest, so nothing is sent
    calls = len(client.calls)
    assert m8_stage_e.run(home, client_factory=lambda k, t: client) == m8_stage_e.WAITING
    assert len(client.calls) == calls and not (home / m8_stage_e.STATE_FILE).exists()
    assert (
        m8_credit_setup.authorize(
            home, read=lambda _p: f"AUTHORIZE 40.00 {m8_stage_e.manifest_sha256()[:12]}", stage="e"
        )
        == 0
    )
    ic = yaml.safe_load(cfg_path.read_text())["ai"]["billing"]["anthropic_api"]["included_credits"]
    assert ic["ceiling_window_start"] == window and ic["manifest_sha256"] == m8_stage_e.manifest_sha256()
    assert m8_stage_d.manifest_sha256() != m8_stage_e.manifest_sha256()
    if ART is None or not (ART / "cvss_lookup.js").is_file():
        # without the official tables no severity could be scored: the preflight refuses, nothing is sent
        assert m8_stage_e.check(home) == m8_stage_e.WAITING
        assert m8_stage_e.run(home, client_factory=lambda k, t: client) == m8_stage_e.WAITING
        assert len(client.calls) == calls
        return
    monkeypatch.setenv("SAFE_OFFICIAL_ARTIFACTS", str(ART))
    assert m8_stage_e.prepare(home) == 0
    assert m8_stage_e.check(home) == 0
    assert m8_stage_e.run(home, client_factory=lambda k, t: client) == 0
    state = json.loads((home / m8_stage_e.STATE_FILE).read_text())
    assert state["pilot_accepted"] and state["sessions"][0]["target"] == "svc-beta"
    conn = controller.open_engine().conn()
    try:
        rubric = [
            json.loads(r[0])["severity"]
            for r in conn.execute(
                "SELECT challenge_json FROM ai_findings WHERE session_id=? AND challenge_json IS NOT NULL",
                (state["sessions"][1]["session"],),
            )
        ]
    finally:
        conn.close()
    assert rubric and all(a["valid"] and a["tables"] == "first-cvss-v4-tables@4.0" for a in rubric)
    rep = json.loads((home / "results" / "stage-e-severity.json").read_text())
    assert rep["independent"]["items"] == 34 and rep["regression"]["stage_d_reference"]
    assert rep["independent"]["acceptance"]["verdict"] in ("MET", "NOT MET", "NOT MEASURED")
    ev = json.loads((home / "results" / "stage-e-adapter-evidence.json").read_text())
    assert ev["inference_requests"] <= m8_stage_e.LIMITS["max_requests"] and ev["usage_anomalies"] == []
    from tools.m8_eval_report import corpus_section, stage_e_rows, stage_e_section

    corpus = corpus_section([home])
    assert {r["session"] for r in corpus["runs"]}.isdisjoint({s["session"] for s in state["sessions"]})
    assert any("severity-independent-v1" in r["metric"] for r in stage_e_rows(stage_e_section([home])))
