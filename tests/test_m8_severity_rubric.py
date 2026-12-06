"""M8 severity remediation (ADR-0047): SAFE's contextual severity rubric for AI findings.

The challenge model answers eleven CVSS v4.0 base metric questions; SAFE validates them, builds the vector, scores it
with the pinned FIRST tables and keeps the reviewer's proposal, the rubric assessment and the final severity apart.
Severity never changes a status or evidence class, and the rubric vector is never reported as a CVSS score.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from safe_framework.ai import session as S
from safe_framework.ai import severity as R
from safe_framework.ai.prompts import PROMPTS
from safe_framework.ai.providers import ProviderRequest, default_fake_responder
from safe_framework.ai.schemas import output_schema, parse_response
from safe_framework.ai.wire import anthropic_wire_schema
from safe_framework.engine.controller import Engine
from safe_framework.errors import ValidationFailed
from safe_framework.standards import cvss4
from tests.m4_fixtures import (
    add_scanner_findings,
    make_target,
    set_policy,
    standard_scanner_findings,
    static_assessment,
)
from tests.test_m4_ai import findings, reply

M_CRIT = dict(zip(R.BASE_METRICS, ["N", "L", "N", "N", "N", "H", "H", "H", "N", "N", "N"], strict=True))
M_LOW = dict(zip(R.BASE_METRICS, ["L", "L", "N", "L", "N", "L", "N", "N", "N", "N", "N"], strict=True))
M_NONE = dict(zip(R.BASE_METRICS, ["N", "L", "N", "N", "N", "N", "N", "N", "N", "N", "N"], strict=True))

ART = Path(os.environ.get("SAFE_OFFICIAL_ARTIFACTS", "")) if os.environ.get("SAFE_OFFICIAL_ARTIFACTS") else None


def official_tables() -> cvss4.CvssTables:
    """The reviewed FIRST tables, parsed from the owner's official artifacts (skips when they are not provided)."""
    if ART is None or not (ART / "cvss_lookup.js").exists():
        pytest.skip("official FIRST CVSS v4.0 tables not provided (SAFE_OFFICIAL_ARTIFACTS): scores NOT validated")
    import hashlib

    from safe_framework.standards.descriptors import get_descriptor
    from safe_framework.standards.models import composite_sha256
    from safe_framework.standards.parsers import parse

    d = get_descriptor("first-cvss-v4-tables")
    parts = {c.name: (ART / c.name).read_bytes() for c in d.components}
    hashes = [(n, hashlib.sha256(b).hexdigest()) for n, b in parts.items()]
    bundle = b"".join(f"/* SAFE component {n} sha256={s} */\n".encode() + parts[n] + b"\n" for n, s in hashes)
    cat = parse(d, bundle, composite_sha256(hashes))
    return cvss4.CvssTables.from_catalog_data(cat.data, source=f"{d.catalog_id}@{d.version}")


STUB = cvss4.CvssTables({}, {}, {}, "stub", False)


@pytest.fixture
def stub_scores(monkeypatch: pytest.MonkeyPatch) -> None:
    """Mechanics without FIRST data: a fixed score per vector (never used for a real severity)."""
    table = {R.vector(M_CRIT): 9.3, R.vector(M_LOW): 2.1, R.vector(M_NONE): 0.0}

    def fake_score(vec: str, tables: cvss4.CvssTables) -> cvss4.CvssResult:
        s = table.get(vec, 5.3)
        return cvss4.CvssResult(vec, s, cvss4.severity_rating(s), "000000", "CVSS-B", tables.source, False)

    monkeypatch.setattr(R.cvss4, "score", fake_score)


# ------------------------------------------------------------------------------------------- validation


def test_vector_is_built_by_safe_in_the_specification_order() -> None:
    assert R.vector(M_CRIT) == "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    cvss4.parse_vector(R.vector(M_LOW))  # SAFE's own parser accepts every vector it builds


@pytest.mark.parametrize(
    ("change", "msg"),
    [
        ({"AV": None}, "missing"),
        ({"E": "A"}, "unexpected"),
        ({"AV": "X"}, "invalid value"),
        ({"SI": "S"}, "invalid value"),  # "S" exists only as an environmental (MSI) value
    ],
)
def test_incomplete_or_invalid_answers_never_yield_a_severity(change: dict[str, Any], msg: str) -> None:
    m = {k: v for k, v in (M_CRIT | change).items() if v is not None}
    with pytest.raises(ValidationFailed, match=msg):
        R.vector(m)
    a = R.assess(m, rationale="r", model="m", unit_key="chl-001", tables=STUB)
    assert a["valid"] is False and msg in a["reason"] and a["level"] is None and a["score"] is None


def test_without_official_tables_no_severity_is_derived() -> None:
    a = R.assess(M_CRIT, rationale="r", model="m", unit_key="u", tables=None)
    assert a["valid"] is False and "not imported" in a["reason"] and a["vector"] is not None
    syn = cvss4.CvssTables({}, {}, {}, "synthetic", True)
    b = R.assess(M_CRIT, rationale="r", model="m", unit_key="u", tables=syn)
    assert b["valid"] is False and "synthetic" in b["reason"]
    assert R.final_severity("medium", a) == ("medium", "proposed")


@pytest.mark.usefixtures("stub_scores")
def test_final_severity_is_the_rubric_level_and_the_proposal_is_kept() -> None:
    a = R.assess(M_CRIT, rationale="r", model="m", unit_key="u", tables=STUB)
    assert a["valid"] and a["level"] == "critical" and a["score"] == 9.3
    assert R.final_severity("medium", a) == ("critical", "rubric")
    none = R.assess(M_NONE, rationale="r", model="m", unit_key="u", tables=STUB)
    assert none["level"] == "info"  # CVSS NONE maps to info
    assert R.final_severity("high", None) == ("high", "proposed")


def test_official_scores_and_levels() -> None:
    t = official_tables()
    crit = R.assess(M_CRIT, rationale="r", model="m", unit_key="u", tables=t)
    assert (crit["score"], crit["level"]) == (9.3, "critical")  # FIRST: AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H
    high = R.assess(M_CRIT | {"PR": "L"}, rationale="r", model="m", unit_key="u", tables=t)
    assert (high["score"], high["level"]) == (8.7, "high")
    none = R.assess(M_NONE, rationale="r", model="m", unit_key="u", tables=t)
    assert (none["score"], none["level"]) == (0.0, "info")
    assert crit["tables"] == "first-cvss-v4-tables@4.0"


# ------------------------------------------------------------------------------------ schema and prompt


def test_the_model_answers_metrics_only_never_a_score_or_level() -> None:
    schema = json.dumps(output_schema("challenge"))
    assert '"AV"' in schema and '"SA"' in schema and "safe.ai.challenge.v3" in schema
    base = {"finding_ref": "F1", "verdict": "upheld", "rationale": "r"}
    std = {"status": "unresolved", "requirements": [], "rationale": "r"}
    ok = {
        "schema": "safe.ai.challenge.v3",
        "verdicts": [base | {"standards": std, "severity": {"metrics": M_LOW, "rationale": "r"}}],
    }
    assert parse_response("challenge", ok).schema_id == "safe.ai.challenge.v3"  # type: ignore[attr-defined]
    for extra in ({"score": 9.8}, {"level": "critical"}):
        bad = json.loads(json.dumps(ok))
        bad["verdicts"][0]["severity"] |= extra
        with pytest.raises(ValidationFailed):
            parse_response("challenge", bad)
    no_sev = json.loads(json.dumps(ok))
    del no_sev["verdicts"][0]["severity"]
    with pytest.raises(ValidationFailed):
        parse_response("challenge", no_sev)  # a v3 answer must answer the rubric
    v2 = {"schema": "safe.ai.challenge.v2", "verdicts": [base | {"standards": std}]}
    assert parse_response("challenge", v2).schema_id == "safe.ai.challenge.v2"  # type: ignore[attr-defined]
    wire = json.dumps(anthropic_wire_schema(output_schema("challenge")))
    assert '"AV"' in wire and "requirement_quote" in wire


def test_prompt_separates_severity_from_confidence_and_states_the_assumptions() -> None:
    text = PROMPTS["challenge"].text
    assert PROMPTS["challenge"].ref == "safe.challenge.v3"
    for phrase in (
        "It is not confidence",
        "never lower a value because the\nevidence is incomplete or unconfirmed",
        "deployed as its own code, configuration and\ndocumentation describe",
        "Do not give a score or a severity level; SAFE computes them.",
    ):
        assert phrase in text, phrase


def test_rubric_document_and_prompt_agree_on_the_registered_version() -> None:
    doc = (Path(__file__).resolve().parents[1] / "docs" / "m8-severity-rubric.md").read_text()
    assert f"`{R.RUBRIC}`" in doc and "never fills the `cvss` field" in doc


# --------------------------------------------------------------------------------- session (fake provider)


@pytest.fixture
def aid(engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    t = make_target(engine, tmp_path)
    a = static_assessment(engine, t, monkeypatch, tmp_path)
    add_scanner_findings(engine, a, standard_scanner_findings())
    set_policy(engine, t)
    return a


@pytest.mark.usefixtures("stub_scores")
def test_session_records_rubric_severity_without_touching_status_or_cvss(
    engine: Engine, aid: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(S, "cvss_tables", lambda conn, engine: STUB)

    # every finding is answered with the critical vector, whatever the reviewer proposed
    def responder(req: ProviderRequest) -> Any:
        rep = default_fake_responder(req)
        if req.phase != "challenge":
            return rep
        data = json.loads(rep.text or "{}")
        for v in data["verdicts"]:
            v["severity"] = {"metrics": M_CRIT, "rationale": "scripted"}
        return reply(req, data)

    st = S.start_session(engine, aid, provider="fake")
    st = S.run_session(engine, st["session_id"], responder=responder)
    fs = findings(engine, st["session_id"])
    assessed = [f for f in fs if f["severity_assessment"]]
    assert assessed, "no finding was challenged"
    for f in assessed:
        assert f["severity"] == "critical" and f["severity_source"] == "rubric"
        assert f["proposed_severity"] in ("critical", "high", "medium", "low", "info")  # kept unchanged
        assert f["severity_assessment"]["vector"] == R.vector(M_CRIT) and f["severity_assessment"]["model"]
        assert f["cvss"] is None  # the rubric vector is never a CVSS score of the finding
        # status follows the verdict rules only (fake verdicts: upheld or insufficient_evidence)
        assert f["status"] in ("model_corroborated", "source_supported", "ai_suspected")
    conn = engine.conn()
    try:
        from safe_framework.reporting.collect import collect_findings

        rep = [x for x in collect_findings(conn, aid) if x["source"] == "ai" and x["severity_basis"]["rubric"]]
    finally:
        conn.close()
    assert rep and all(x["severity"] == "critical" and x["cvss"] is None for x in rep)
    assert all(x["severity_basis"]["source"] == "rubric" and x["severity_basis"]["proposed"] for x in rep)


def test_session_without_tables_keeps_the_proposed_severity(engine: Engine, aid: str) -> None:
    st = S.start_session(engine, aid, provider="fake")
    st = S.run_session(engine, st["session_id"])
    fs = findings(engine, st["session_id"])
    assessed = [f for f in fs if f["severity_assessment"]]
    assert assessed
    for f in assessed:
        assert f["severity_assessment"]["valid"] is False and "not imported" in f["severity_assessment"]["reason"]
        assert (f["severity"], f["severity_source"]) == (f["proposed_severity"], "proposed")
