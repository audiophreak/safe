"""Standards-grounded requirement mapping (M8 Stage D, ADR-0046).

Catalogs here are synthetic, in the ASVS CSV format, with invented requirement texts; no official requirement text and
nothing from any evaluation set is used. The session tests run the deterministic fake provider and scripted
challenge answers: nothing leaves the machine.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from safe_framework.ai import session as S
from safe_framework.ai.findings import _requirements
from safe_framework.ai.providers import ProviderRequest, default_fake_responder
from safe_framework.ai.schemas import RESPONSE_MODELS, output_schema, parse_response
from safe_framework.ai.wire import anthropic_wire_schema
from safe_framework.engine.controller import Engine
from safe_framework.errors import ValidationFailed
from safe_framework.standards import mapping as M
from safe_framework.standards.models import CatalogDescriptor, NormalizedCatalog
from safe_framework.standards.parsers import parse
from tests.ai_eval_score import _grounded_fields, _grounded_summary
from tests.m4_fixtures import (
    add_scanner_findings,
    make_target,
    set_policy,
    standard_scanner_findings,
    static_assessment,
)
from tests.test_m4_ai import all_request_text, findings, reply

ASVS_LIKE = (
    "chapter_id,chapter_name,section_id,section_name,req_id,req_description,L\n"
    "V1,Shell Handling,V1.1,Process Launch,V1.1.1,Verify that operating system command execution never builds a "
    "command line from request input and passes arguments as a list.,1\n"
    "V1,Shell Handling,V1.1,Process Launch,V1.1.2,Verify that process launch failures are reported without "
    "exposing internal paths.,2\n"
    "V2,Secret Storage,V2.1,Key Material,V2.1.1,Verify that credentials and keys are not stored in source code "
    "and are loaded from a protected secret store.,1\n"
    "V2,Secret Storage,V2.1,Key Material,V2.1.2,Verify that secret comparisons take constant time and never "
    "short-circuit on the first differing byte.,3\n"
    "V3,Query Construction,V3.2,Database Access,V3.2.1,Verify that database queries use parameter binding and "
    "never concatenate request input into query text.,1\n"
    "V3,Query Construction,V3.2,Database Access,V3.2.2,Verify that markup like <b> in stored values is encoded "
    "on output.,2\n"
    "V4,File Access,V4.1,Paths,V4.1.1,Verify that file paths derived from request input are resolved and checked "
    "against an allowed base directory.,1\n"
)
CWE_LIKE_TEXT = {
    "CWE-208": ("Observable Timing Discrepancy", "Two separate operations take different amounts of time."),
}


def asvs_like() -> NormalizedCatalog:
    d = CatalogDescriptor.model_validate(
        {
            "catalog_id": "owasp-asvs",
            "title": "ASVS-format test catalog (invented requirement texts)",
            "version": "5.0.0",
            "status": "final",
            "kind": "requirements",
            "source_url": "https://example.invalid/asvs-like.csv",
            "homepage": "https://example.invalid/",
            "expected_sha256": None,
            "artifact_format": "csv",
            "licence": "CC0-1.0",
            "attribution": "Synthetic test catalog in the ASVS CSV format; not a real standard.",
            "redistribution": "permitted_with_attribution",
            "parser": "asvs_csv",
        }
    )
    return parse(d, ASVS_LIKE.encode(), "0" * 64)


def cwe_like() -> NormalizedCatalog:
    from safe_framework.standards.models import CatalogItem

    base = asvs_like()
    items = tuple(CatalogItem(id=k, title=t, text=x) for k, (t, x) in CWE_LIKE_TEXT.items())
    return base.model_copy(update={"catalog_id": "mitre-cwe", "kind": "weaknesses", "items": items})


# ------------------------------------------------------------------------------------- identifiers


@pytest.mark.parametrize(
    ("raw", "expect"),
    [
        ("V2.1.2", "2.1.2"),
        ("v2.1.2", "2.1.2"),
        ("2.1.2", "2.1.2"),
        ("V02.01.02", "2.1.2"),
        ("v5.0.0-2.1.2", "2.1.2"),
        ("ASVS 2.1.2", "2.1.2"),
        ("OWASP-ASVS-V2.1.2", "2.1.2"),
        ("V9.9.9", None),  # well-formed but not in this catalog version
        ("V2.1", None),
        ("CWE-208", None),
        ("", None),
    ],
)
def test_identifiers_are_canonicalized_per_catalog(raw: str, expect: str | None) -> None:
    assert M.canonical_id(asvs_like(), raw) == expect


def test_reviewer_identifiers_validate_in_canonical_form() -> None:
    """Before ADR-0046 every 'V'-prefixed ASVS id was recorded as unknown (verbatim comparison with '1.2.3')."""
    rec = _requirements(["V2.1.2", "1.1.1", "V9.9.9"], [asvs_like()])
    assert rec["validated"] == ["V2.1.2", "1.1.1"] and rec["unknown"] == ["V9.9.9"]


# --------------------------------------------------------------------------------------- retrieval


def test_retrieval_is_deterministic_and_uses_the_cwe_catalog_text() -> None:
    index = M.RequirementIndex(asvs_like())
    q_plain = M.finding_query(
        title="Key check", description="the check returns early", category="crypto", cwes=["CWE-208"], cwe_catalog=None
    )
    q_cwe = M.finding_query(
        title="Key check",
        description="the check returns early",
        category="crypto",
        cwes=["CWE-208"],
        cwe_catalog=cwe_like(),
    )
    assert "time" in q_cwe and "time" not in q_plain  # from the CWE catalog's own text, not the finding
    a = M.candidates(index, q_cwe)
    assert a == M.candidates(index, q_cwe)  # deterministic
    assert a[0].display_id == "V2.1.2" and a[0].source == "retrieval"
    assert all(c.text and c.catalog_id == "owasp-asvs" and c.version == "5.0.0" for c in a)


def test_reviewer_proposals_become_candidates_only_when_they_exist() -> None:
    index = M.RequirementIndex(asvs_like())
    q = M.tokens("database query built by concatenating request input")
    got = M.candidates(index, q, ["V4.1.1", "V9.9.9", "nonsense"], k=1)
    assert [(c.display_id, c.source) for c in got] == [("V3.2.1", "retrieval"), ("V4.1.1", "reviewer_proposed")]
    many = M.candidates(index, q, [f"V{c}.1.1" for c in range(1, 5)], k=8)
    assert len(many) <= M.MAX_CANDIDATES


def test_retrieval_parameters_are_the_registered_ones() -> None:
    """Fixed a priori (docs/m8-asvs-mapping-evaluation-plan.md §5); a change invalidates the frozen Stage D set."""
    assert (M.RETRIEVED_CANDIDATES, M.MAX_CANDIDATES, M.MAX_MAPPED, M.MIN_QUOTE_CHARS) == (8, 10, 3, 12)
    assert (M.BM25_K1, M.BM25_B) == (1.2, 0.75)


# -------------------------------------------------------------------------------------- validation


def _offered() -> list[dict[str, Any]]:
    index = M.RequirementIndex(asvs_like())
    return [c.public() for c in M.candidates(index, M.tokens("secret comparison constant time"))]


def sel(i: str, quote: str, relation: str = "the key check returns at the first difference") -> dict[str, str]:
    return {"id": i, "requirement_quote": quote, "relation": relation}


def test_a_mapping_needs_a_candidate_a_catalog_id_and_the_requirement_text() -> None:
    cat, offered = asvs_like(), _offered()
    ok = M.validate_selection("mapped", [sel("V2.1.2", "secret comparisons take constant time")], offered, cat)
    assert ok["status"] == "mapped" and [m["id"] for m in ok["mapped"]] == ["V2.1.2"]
    assert ok["mapped"][0]["catalog"] == "owasp-asvs 5.0.0"
    not_offered = M.validate_selection("mapped", [sel("V4.1.1", "resolved and checked against")], offered, cat)
    assert not_offered["status"] == "unsupported" and "not among the candidates" in not_offered["rejected"][0]["reason"]
    unknown = M.validate_selection("mapped", [sel("V9.9.9", "secret comparisons take constant time")], offered, cat)
    assert unknown["status"] == "unsupported" and "not an identifier" in unknown["rejected"][0]["reason"]
    invented = M.validate_selection("mapped", [sel("V2.1.2", "secrets must be rotated every day")], offered, cat)
    assert invented["status"] == "unsupported" and "cited phrase" in invented["rejected"][0]["reason"]
    short = M.validate_selection("mapped", [sel("V2.1.2", "time")], offered, cat)
    assert short["status"] == "unsupported"
    mixed = M.validate_selection(
        "mapped",
        [sel("V2.1.2", "never short-circuit on the first differing byte"), sel("V9.9.9", "anything at all here")],
        offered,
        cat,
    )
    assert mixed["status"] == "mapped" and len(mixed["mapped"]) == 1 and len(mixed["rejected"]) == 1


def test_escaped_requirement_text_can_be_cited() -> None:
    cat = asvs_like()
    index = M.RequirementIndex(cat)
    offered = [c.public() for c in M.candidates(index, M.tokens("markup stored values encoded output"))]
    for quote in (
        "markup like &lt;b> in stored values",
        "markup like &lt;b&gt; in stored values",
        "like <b> in stored",
    ):
        got = M.validate_selection("mapped", [sel("V3.2.2", quote)], offered, cat)
        assert got["status"] == "mapped", quote


def test_abstentions_are_kept_and_never_carry_requirements() -> None:
    cat, offered = asvs_like(), _offered()
    na = M.validate_selection("not_applicable", [sel("V2.1.2", "secret comparisons take constant time")], offered, cat)
    assert na["status"] == "not_applicable" and na["mapped"] == [] and na["rejected"]
    assert M.validate_selection("unresolved", [], offered, cat) == {
        "status": "unresolved",
        "mapped": [],
        "rejected": [],
    }
    none = M.validate_selection("mapped", [sel("V2.1.2", "secret comparisons take constant time")], offered, None)
    assert none["status"] == "unsupported"


def test_at_most_three_requirements_are_mapped() -> None:
    cat = asvs_like()
    offered = [c.public() for c in M.candidates(M.RequirementIndex(cat), M.tokens(ASVS_LIKE), k=8)]
    assert len(offered) > M.MAX_MAPPED
    sels = [sel(str(c["id"]), " ".join(str(c["text"]).split()[1:6])) for c in offered]
    got = M.validate_selection("mapped", sels, offered, cat)
    assert len(got["mapped"]) == M.MAX_MAPPED and any("more than" in r["reason"] for r in got["rejected"])


# ---------------------------------------------------------------------------------------- schemas


def test_challenge_v2_schema_requires_a_mapping_and_v1_answers_still_parse() -> None:
    v2 = {
        "schema": "safe.ai.challenge.v2",
        "verdicts": [
            {
                "finding_ref": "F1",
                "verdict": "upheld",
                "rationale": "r",
                "standards": {"status": "unresolved", "requirements": [], "rationale": "loose fit"},
            }
        ],
    }
    assert parse_response("challenge", v2).schema_id == "safe.ai.challenge.v2"  # type: ignore[attr-defined]
    missing = json.loads(json.dumps(v2))
    del missing["verdicts"][0]["standards"]
    with pytest.raises(ValidationFailed):
        parse_response("challenge", missing)
    v1 = {"schema": "safe.ai.challenge.v1", "verdicts": [{"finding_ref": "F1", "verdict": "upheld", "rationale": "r"}]}
    assert parse_response("challenge", v1).schema_id == "safe.ai.challenge.v1"  # type: ignore[attr-defined]
    bad = json.loads(json.dumps(v2))
    bad["verdicts"][0]["standards"]["status"] = "probably"
    with pytest.raises(ValidationFailed):
        parse_response("challenge", bad)


def test_challenge_v2_wire_schema_passes_the_provider_audit() -> None:
    assert "challenge" in RESPONSE_MODELS
    wire = anthropic_wire_schema(output_schema("challenge"))
    text = json.dumps(wire)
    assert "standards" in text and "requirement_quote" in text

    def keys(node: Any) -> set[str]:
        if isinstance(node, dict):
            return set(node) | {k for v in node.values() for k in keys(v)}
        return {k for v in node for k in keys(v)} if isinstance(node, list) else set()

    assert not keys(wire) & {"maxLength", "minLength", "maxItems"}  # moved into descriptions by the SDK


# ---------------------------------------------------------------------------------- session (fake)


@pytest.fixture
def aid(engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    t = make_target(engine, tmp_path)
    a = static_assessment(engine, t, monkeypatch, tmp_path)
    add_scanner_findings(engine, a, standard_scanner_findings())
    set_policy(engine, t)
    return a


@pytest.fixture
def asvs_pinned(monkeypatch: pytest.MonkeyPatch) -> None:
    cats = [asvs_like()]  # the CWE catalog's part in retrieval is covered by the unit test above
    monkeypatch.setattr(S, "pinned_catalogs", lambda conn, engine, aid: cats)


#: the standards block's opening, as it appears JSON-encoded in the request evidence (the prompt only names it)
MARKER = 'kind=\\"standards-candidates\\"'


def _standards_block(user: str) -> dict[str, list[dict[str, Any]]]:
    m = re.search(r'kind="standards-candidates"[^>]*>\n(.*?)\n</untrusted_data>', user, re.S)
    assert m, "the challenge request carries no standards candidates"
    return {d["ref"]: d["candidates"] for d in (json.loads(x.replace("&lt;", "<")) for x in m.group(1).splitlines())}


@pytest.mark.usefixtures("asvs_pinned")
def test_challenge_requests_carry_catalog_text_and_findings_record_the_grounded_mapping(
    engine: Engine, aid: str
) -> None:
    st = S.start_session(engine, aid, provider="fake")
    st = S.run_session(engine, st["session_id"])
    assert st["state"] == "COMPLETED_WITH_LIMITATIONS"
    sent = all_request_text(engine, aid)
    assert MARKER in sent and 'catalog=\\"owasp-asvs 5.0.0\\"' in sent
    fs = findings(engine, st["session_id"])
    grounded = [f["requirements"]["grounded"] for f in fs if "grounded" in f["requirements"]]
    assert grounded, "no finding carries a grounded mapping"
    for g in grounded:
        assert g["method"].startswith("ADR-0046") and g["catalog"] == "owasp-asvs 5.0.0"
        assert g["status"] in ("mapped", "not_applicable", "unresolved", "unsupported")
        offered = {c["id"] for c in g["candidates"]}
        assert {m["id"] for m in g["mapped"]} <= offered
    assert any(g["status"] == "mapped" for g in grounded)


@pytest.mark.usefixtures("asvs_pinned")
def test_selections_outside_the_candidates_or_text_are_recorded_as_unsupported(engine: Engine, aid: str) -> None:
    def responder(req: ProviderRequest) -> Any:
        if req.phase != "challenge":
            return default_fake_responder(req)
        block = _standards_block(req.user)
        verdicts = []
        for i, (ref, cands) in enumerate(sorted((r, c) for r, c in block.items() if c)):
            first = cands[0]
            if i % 3 == 0:  # valid: an offered id, citing its own text
                reqs = [sel(first["id"], " ".join(str(first["text"]).split()[1:7]))]
            elif i % 3 == 1:  # an id SAFE did not offer for this finding
                outside = next(f"V{n}.1.1" for n in range(1, 5) if f"V{n}.1.1" not in {c["id"] for c in cands})
                reqs = [sel(outside, "this phrase was never in any requirement")]
            else:  # an offered id with an invented citation
                reqs = [sel(first["id"], "an invented citation that is not in the text")]
            verdicts.append(
                {
                    "finding_ref": ref,
                    "verdict": "upheld",
                    "rationale": "scripted",
                    "standards": {"status": "mapped", "requirements": reqs, "rationale": "scripted"},
                }
            )
        return reply(req, {"schema": "safe.ai.challenge.v2", "verdicts": verdicts})

    st = S.start_session(engine, aid, provider="fake")
    st = S.run_session(engine, st["session_id"], responder=responder)
    grounded = [
        f["requirements"]["grounded"] for f in findings(engine, st["session_id"]) if "grounded" in f["requirements"]
    ]
    statuses = [g["status"] for g in grounded]
    assert "mapped" in statuses
    if len(grounded) >= 2:
        assert "unsupported" in statuses
        reasons = " ".join(r["reason"] for g in grounded for r in g["rejected"])
        assert "not among the candidates" in reasons or "cited phrase" in reasons


def test_without_a_pinned_requirements_catalog_no_candidates_are_sent(engine: Engine, aid: str) -> None:
    st = S.start_session(engine, aid, provider="fake")
    st = S.run_session(engine, st["session_id"])
    assert MARKER not in all_request_text(engine, aid)
    for f in findings(engine, st["session_id"]):
        g = f["requirements"].get("grounded")
        assert g is None or (g["status"] == "unresolved" and not g["mapped"])


# ------------------------------------------------------------------------------------------ scoring


def _f(grounded: dict[str, Any] | None, proposed: list[str] | None = None) -> dict[str, Any]:
    req: dict[str, Any] = {"proposed": proposed or []}
    if grounded is not None:
        req["grounded"] = grounded
    return {"requirements": req}


def _g(status: str, ids: list[str], cands: list[str], rejected: int = 0) -> dict[str, Any]:
    return {
        "status": status,
        "mapped": [{"id": i} for i in ids],
        "rejected": [{"id": "x", "reason": "r"}] * rejected,
        "candidates": [{"id": c} for c in cands],
    }


def test_scoring_follows_the_registered_rules() -> None:
    item = {"id": "i1", "asvs": "V2.1.2", "asvs_acceptable": ["V2.1.2", "V1.1.1"], "asvs_applicability": "applicable"}
    ok = _grounded_fields(item, None, _f(_g("mapped", ["V1.1.1", "V3.2.1"], ["V1.1.1", "V3.2.1"]), ["V9.9.9"]))
    assert ok["asvs_grounded_correct_1to1"] is True and ok["asvs_grounded_extra_ids_1to1"] == 1
    assert ok["asvs_grounded_candidate_hit_1to1"] is True and ok["asvs_recollection_correct_1to1"] is False
    wrong = _grounded_fields(item, None, _f(_g("mapped", ["V3.2.1"], ["V3.2.1"])))
    assert wrong["asvs_grounded_correct_1to1"] is False and wrong["asvs_grounded_candidate_hit_1to1"] is False
    abstain = _grounded_fields(item, None, _f(_g("unresolved", [], ["V2.1.2"])))
    assert abstain["asvs_grounded_correct_1to1"] is False  # an abstention on an applicable item is not correct
    old = _grounded_fields(item, None, _f(None, ["V2.1.2"]))  # Stage C finding: no grounded mapping recorded
    assert old["asvs_grounded_status_1to1"] == "not_recorded" and old["asvs_recollection_correct_1to1"] is True
    missed = _grounded_fields(item, None, None)
    assert missed["asvs_grounded_correct_1to1"] is None  # not detected: outside the mapping denominator
    na = {"id": "i2", "asvs": None, "asvs_applicability": "not_applicable"}
    assert _grounded_fields(na, None, _f(_g("not_applicable", [], ["V1.1.1"])))["asvs_na_respected_1to1"] is True
    assert _grounded_fields(na, None, _f(_g("mapped", ["V1.1.1"], ["V1.1.1"])))["asvs_na_respected_1to1"] is False
    v1 = {"id": "i3", "asvs": "V2.1.2"}  # frozen corpus v1 item: one acceptable id
    assert _grounded_fields(v1, None, _f(_g("mapped", ["V2.1.2"], ["V2.1.2"])))["asvs_grounded_correct_1to1"] is True


def test_summary_reports_every_registered_measure_with_denominators() -> None:
    item = {"id": "i1", "asvs": "V2.1.2", "asvs_applicability": "applicable"}
    rows = [
        {"id": "i1", **_grounded_fields(item, None, _f(_g("mapped", ["V2.1.2"], ["V2.1.2"])))},
        {"id": "i2", **_grounded_fields({**item, "id": "i2"}, None, _f(_g("mapped", ["V1.1.1"], ["V1.1.1"], 1)))},
        {"id": "i3", **_grounded_fields({**item, "id": "i3"}, None, _f(_g("unresolved", [], ["V2.1.2"])))},
    ]
    s = _grounded_summary(rows)
    assert s["asvs_grounded_accuracy_1to1"] == {"numerator": 1, "denominator": 3, "rate": 0.333}
    assert s["asvs_grounded_completeness_1to1"]["numerator"] == 2
    assert s["asvs_grounded_incorrect_1to1"]["numerator"] == 1
    assert s["asvs_grounded_rejected_selections_1to1"] == 1
    assert s["asvs_grounded_candidate_recall_1to1"]["numerator"] == 2
    assert _grounded_summary([{"id": "x", **_grounded_fields(item, None, _f(None))}]) == {}  # Stage C groups: none


def test_challenge_prompts_v2_and_v3_name_no_requirement_or_weakness() -> None:
    from safe_framework.ai.prompts import PROMPT_HISTORY, PROMPTS

    assert PROMPTS["challenge"].ref == "safe.challenge.v3"  # v3 keeps the grounded mapping and adds the rubric
    for ref in ("safe.challenge.v2", "safe.challenge.v3"):
        text = PROMPT_HISTORY[ref].text
        assert not re.search(r"V\d+\.\d+\.\d+|CWE-\d|ASVS", text)  # generic: any pinned requirements catalog


def test_mapping_module_is_standard_agnostic() -> None:
    src = Path(M.__file__).read_text()
    assert src.count("owasp-asvs") == 1  # only the identifier-form registry names a standard
