"""R4 (SAFE 1.2.0): requirement-level ASVS verification from deterministic scanner evidence.

Synthetic catalogs and synthetic scanner records only. The official ASVS 5.0.0 check runs when the owner's official
artifacts are provided (``SAFE_OFFICIAL_ARTIFACTS``); otherwise it is SKIPPED and reported as not validated.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import pytest

from safe_framework.engine.controller import Engine
from safe_framework.scanners.adapters import RawFinding
from safe_framework.scanners.findings import Enrichment, persist_scan
from safe_framework.standards.coverage import coverage_matrix
from safe_framework.standards.methods import (
    NO_METHOD_REASON,
    LoadedMethodSet,
    check_against,
    load_method_sets,
    method_results_for,
)
from safe_framework.standards.models import CoverageState, NormalizedCatalog
from safe_framework.standards.parsers import parse
from safe_framework.store import repo
from safe_framework.store.db import write_tx
from safe_framework.timeutil import now_iso
from tests.m4_fixtures import make_target, static_assessment
from tests.test_m2_standards import official_like

ASVS = load_method_sets()[("owasp-asvs", "5.0.0")]
EXTRA = ("6.2.1", "8.2.1")  # requirements with no SAFE method


def synthetic_asvs(ids: tuple[str, ...] | None = None) -> NormalizedCatalog:
    """An ASVS-5.0.0-shaped synthetic catalog containing every method requirement plus two without a method."""
    wanted = ids if ids is not None else (*(m.requirement for m in ASVS.methods.methods), *EXTRA)
    lines = ["chapter_id,chapter_name,section_id,section_name,req_id,req_description,L"]
    for rid in wanted:
        ch, sec = rid.split(".")[0], ".".join(rid.split(".")[:2])
        lines.append(f"V{ch},Chapter {ch},V{sec},Section {sec},V{rid},Verify synthetic requirement {rid}.,1")
    d = official_like("asvs_csv", "csv", catalog_id="owasp-asvs", version="5.0.0")
    return parse(d, ("\n".join(lines) + "\n").encode(), "0" * 64)


def _assessment(engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    tmp_path.mkdir(parents=True, exist_ok=True)
    name = make_target(engine, tmp_path, f"r4{abs(hash(str(tmp_path))) % 10**8}", {"app.py": "print('x')\n"})
    return static_assessment(engine, name, monkeypatch, tmp_path)


def _run(
    engine: Engine,
    aid: str,
    adapter: str,
    outcome: str,
    *,
    coverage: dict[str, Any] | None = None,
    findings: list[RawFinding] = (),  # type: ignore[assignment]
    epoch_offset: int = 0,
) -> str:
    conn = engine.conn()
    try:
        epoch = int(conn.execute("SELECT run_epoch FROM assessments WHERE id=?", (aid,)).fetchone()[0]) + epoch_offset
        with write_tx(conn):
            ev = repo.new_id("evd")
            conn.execute(
                "INSERT INTO evidence(id, assessment_id, work_unit_id, kind, relpath, sha256, size_bytes, sensitivity,"
                " simulated, created_at) VALUES (?,?,NULL,'scanner_report',?, ?, 1, 'internal', 0, ?)",
                (ev, aid, f"scans/{ev}.json", "0" * 64, now_iso()),
            )
            run_id = repo.new_id("scn")
            conn.execute(
                "INSERT INTO scanner_runs(id, assessment_id, work_unit_id, run_epoch, adapter_id, tool_id,"
                " tool_version, tool_sha256, inputs_json, outcome, reason, coverage_json, evidence_ids_json,"
                " sandbox_profile_sha256,"
                " snapshot_sha256, created_at) VALUES (?,?,NULL,?,?,?,'0',NULL,'{}',?,'synthetic',?,?,NULL,NULL,?)",
                (
                    run_id,
                    aid,
                    epoch,
                    adapter,
                    adapter,
                    outcome,
                    json.dumps(coverage or {}),
                    json.dumps([ev]),
                    now_iso(),
                ),
            )
            persist_scan(
                conn,
                assessment_id=aid,
                run_id=run_id,
                findings=list(findings),
                checks=[],
                evidence_id=ev,
                enrichment=Enrichment(None, None, None),
            )
        return run_id
    finally:
        conn.close()


def _langs(**n: int) -> dict[str, Any]:
    base = dict.fromkeys(("python", "javascript", "bash", "swift", "objective-c"), 0)
    return {"files_scanned": sum(n.values()), "languages_scanned": {**base, **n}}


def _sast(rule: str, cwe: str, severity: str = "high", tool: str = "semgrep") -> RawFinding:
    return RawFinding(tool, rule, "sast", "scanner_observation", rule, severity, "app.py", 1, 1, cwe_claimed=(cwe,))


def _states(engine: Engine, aid: str, cat: NormalizedCatalog) -> dict[str, tuple[str, str, tuple[str, ...]]]:
    conn = engine.conn()
    try:
        results, reasons = method_results_for(conn, aid, cat, ASVS)
        evidence = {r["id"] for r in conn.execute("SELECT id FROM evidence WHERE assessment_id=?", (aid,))}
        findings = {r["id"] for r in conn.execute("SELECT id FROM findings WHERE assessment_id=?", (aid,))}
    finally:
        conn.close()
    reqs = [i for i in cat.items if i.text]
    m = coverage_matrix(
        aid,
        cat,
        reqs,
        [],
        results,
        assessment_evidence_ids=evidence,
        assessment_finding_ids=findings,
        not_tested_reasons=reasons,
    )
    return {r.requirement_id: (r.state.value, r.reason, r.gaps) for r in m.rows}


# ------------------------------------------------------------------------------------------ inventory


def test_inventory_is_partial_only_and_well_formed() -> None:
    ms = ASVS.methods
    assert ms.catalog_id == "owasp-asvs" and ms.catalog_version == "5.0.0" and ms.severity_floor == "medium"
    assert all(m.scope == "partial" for m in ms.methods)  # no deterministic method claims full verification
    assert all(re.fullmatch(r"\d+\.\d+\.\d+", m.requirement) for m in ms.methods)
    assert re.fullmatch(r"[0-9a-f]{64}", ASVS.sha256)


def test_inventory_requirements_exist_in_the_official_asvs() -> None:
    root = os.environ.get("SAFE_OFFICIAL_ARTIFACTS")
    if not root or not (Path(root) / "owasp-asvs-5.0.0.csv").is_file():
        pytest.skip("official ASVS 5.0.0 artifact not provided (SAFE_OFFICIAL_ARTIFACTS): NOT validated")
    from safe_framework.standards.descriptors import get_descriptor

    data = (Path(root) / "owasp-asvs-5.0.0.csv").read_bytes()
    cat = parse(get_descriptor("owasp-asvs"), data, "0" * 64)
    assert check_against(ASVS, cat) == []


def _rule_inventory() -> list[tuple[str, set[int]]] | None:
    """(tool_rule, CWEs) of every rule SAFE can run for the method languages: pinned Semgrep community rules for
    Python, JavaScript and Bash, SAFE's own rules, and Bandit's tests (CWEs as published by Bandit 1.9.4)."""
    import yaml

    from safe_framework.scanners.adapters import safe_rules_dir

    tools = Path(os.environ.get("SAFE_TEST_TOOLS_DIR", str(Path.home() / "Library/Application Support/SAFE/tools")))
    roots = sorted((tools / "semgrep-rules").glob("*/content")) if (tools / "semgrep-rules").is_dir() else []
    if not roots:
        return None
    out: list[tuple[str, set[int]]] = []

    def cwes(meta: dict[str, Any]) -> set[int]:
        raw = meta.get("cwe") or []
        return {
            int(m.group(1)) for c in (raw if isinstance(raw, list) else [raw]) if (m := re.search(r"(\d+)", str(c)))
        }

    for lang in ("python", "javascript", "bash"):
        for f in sorted((roots[-1] / lang).rglob("*.yaml")):
            if f.name.endswith(".test.yaml"):
                continue
            try:
                doc = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
            except yaml.YAMLError:
                continue
            base = ".".join(f.relative_to(roots[-1]).with_suffix("").parts[:-1])
            for r in doc.get("rules") or []:
                out.append((f"semgrep:{base}.{r['id']}", cwes(r.get("metadata") or {})))
    for f in sorted(safe_rules_dir().glob("*.yaml")):
        for r in yaml.safe_load(f.read_text(encoding="utf-8"))["rules"]:
            out.append(
                (f"semgrep:{(r.get('metadata') or {}).get('safe_rule', r['id'])}", cwes(r.get("metadata") or {}))
            )
    bandit = {
        "B102": 78, "B105": 259, "B106": 259, "B107": 259, "B201": 94, "B301": 502, "B302": 502, "B303": 327,
        "B304": 327, "B305": 327, "B307": 78, "B308": 79, "B310": 22, "B311": 330, "B312": 319, "B313": 20,
        "B314": 20, "B315": 20, "B316": 20, "B317": 20, "B318": 20, "B319": 20, "B320": 20, "B321": 319,
        "B323": 295, "B324": 327, "B501": 295, "B502": 327, "B503": 327, "B504": 327, "B505": 326, "B506": 20,
        "B507": 295, "B508": 319, "B509": 319, "B601": 78, "B602": 78, "B604": 78, "B605": 78, "B606": 78,
        "B608": 89, "B610": 89, "B611": 89, "B701": 94, "B702": 80, "B704": 79,
    }  # fmt: skip
    out += [(f"bandit:{k}", {v}) for k, v in bandit.items()]
    return out


def test_every_method_is_backed_by_at_least_one_pinned_rule() -> None:
    """A method with no rule that can produce its evidence would turn every clean scan into vacuous coverage."""
    rules = _rule_inventory()
    if rules is None:
        pytest.skip("pinned Semgrep community rules not installed: NOT validated")
    vacuous = []
    for m in ASVS.methods.methods:
        c = m.findings
        if c.any_finding:
            continue
        backed = [
            r
            for r, cw in rules
            if r.split(":")[0] in {"semgrep", "bandit"}
            and r.split(":")[0] in c.adapters
            and not any(re.search(p, r) for p in c.exclude_rules)
            and (c.require_rule_match is None or re.search(c.require_rule_match, r))
            and (set(c.cwe) & cw or any(re.search(p, r) for p in c.include_rules))
        ]
        if not backed:
            vacuous.append(m.requirement)
    assert vacuous == []


# ------------------------------------------------------------------------------------------ derivation


def test_findings_clean_runs_and_missing_methods(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    aid = _assessment(engine, tmp_path, monkeypatch)
    _run(
        engine,
        aid,
        "semgrep",
        "succeeded_findings",
        coverage=_langs(python=3),
        findings=[
            _sast("python.lang.security.audit.formatted-sql-query", "CWE-89", "medium"),
            # informational or excluded results never make a requirement FAIL
            _sast("python.lang.security.audit.dangerous-subprocess-use", "CWE-78"),
            _sast("python.lang.security.insecure-hash-algorithm-md5", "CWE-327", "low"),
        ],
    )
    _run(engine, aid, "gitleaks", "succeeded_clean")
    _run(engine, aid, "osv-scanner", "partial")  # e.g. a stale database
    s = _states(engine, aid, synthetic_asvs())
    assert s["1.2.4"][0] == "FAIL" and "unconfirmed" in s["1.2.4"][1] and "triage pending" in s["1.2.4"][2][0]
    assert s["1.2.5"][0] == "PARTIALLY VERIFIED"  # the excluded audit rule does not count
    assert s["11.4.1"][0] == "PARTIALLY VERIFIED"  # below the severity floor
    assert s["13.3.1"][0] == "PARTIALLY VERIFIED" and "secrets-management" in s["13.3.1"][2][0]
    assert s["15.2.1"][0] == "NOT TESTED" and "osv-scanner: partial" in s["15.2.1"][1]
    assert s["6.2.1"] == ("NOT TESTED", NO_METHOD_REASON, ())
    assert all(state != "PASS" for state, _, _ in s.values())  # a clean scanner result is never PASS
    assert any("python only" in g for g in s["1.2.5"][2])


def test_language_and_run_failures_give_not_tested(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    aid = _assessment(engine, tmp_path, monkeypatch)
    _run(engine, aid, "semgrep", "succeeded_clean", coverage=_langs())  # files scanned, none in a SAST language
    _run(engine, aid, "bandit", "tool_error")
    _run(engine, aid, "osv-scanner", "succeeded_clean")
    s = _states(engine, aid, synthetic_asvs())
    assert s["1.2.4"][0] == "NOT TESTED"
    assert "semgrep: no files in python, javascript" in s["1.2.4"][1] and "bandit: tool_error" in s["1.2.4"][1]
    assert s["15.2.1"][0] == "PARTIALLY VERIFIED" and "remediation time frame" in s["15.2.1"][2][0]
    aid2 = _assessment(engine, tmp_path / "b", monkeypatch)
    _run(engine, aid2, "semgrep", "succeeded_clean", coverage={"files_scanned": 4})  # pre-1.2.0 record
    s2 = _states(engine, aid2, synthetic_asvs())
    assert s2["3.3.1"][0] == "NOT TESTED" and "predates SAFE 1.2.0" in s2["3.3.1"][1]


def test_bandit_alone_covers_python(engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    aid = _assessment(engine, tmp_path, monkeypatch)
    _run(engine, aid, "semgrep", "tool_error")
    _run(engine, aid, "bandit", "succeeded_findings", findings=[_sast("B608", "CWE-89", "medium", tool="bandit")])
    s = _states(engine, aid, synthetic_asvs())
    assert s["1.2.4"][0] == "FAIL"
    assert s["1.5.2"][0] == "PARTIALLY VERIFIED"  # bandit ran on Python with no deserialization finding
    assert s["1.3.6"][0] == "NOT TESTED"  # SSRF has only Semgrep rules, and Semgrep failed


def test_false_positive_disposition_withdraws_fail(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from safe_framework.governance import store as gov

    aid = _assessment(engine, tmp_path, monkeypatch)
    _run(
        engine,
        aid,
        "semgrep",
        "succeeded_findings",
        coverage=_langs(javascript=2),
        findings=[_sast("x.ssrf", "CWE-918")],
    )
    assert _states(engine, aid, synthetic_asvs())["1.3.6"][0] == "FAIL"
    conn = engine.conn()
    try:
        fp = conn.execute("SELECT fingerprint FROM findings WHERE assessment_id=?", (aid,)).fetchone()[0]
        gov.set_disposition(
            conn, gov.OwnerActor("cli"), aid, f"static:{fp}", "false_positive", "synthetic: not reachable"
        )
    finally:
        conn.close()
    assert _states(engine, aid, synthetic_asvs())["1.3.6"][0] == "PARTIALLY VERIFIED"


def test_only_the_current_epoch_counts(engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    aid = _assessment(engine, tmp_path, monkeypatch)
    _run(engine, aid, "semgrep", "succeeded_findings", coverage=_langs(python=1), findings=[_sast("x.sqli", "CWE-89")],
         epoch_offset=-1)  # fmt: skip
    assert _states(engine, aid, synthetic_asvs())["1.2.4"][0] == "NOT TESTED"


def test_method_set_is_never_applied_to_a_catalog_without_its_ids() -> None:
    cat = synthetic_asvs(("1.2.4", "6.2.1"))
    missing = check_against(ASVS, cat)
    assert "1.2.5" in missing and "1.2.4" not in missing
    assert isinstance(ASVS, LoadedMethodSet) and ASVS.identity()["methods"] == len(ASVS.methods.methods)


def test_failing_requirement_reason_distinguishes_scanner_indication_from_confirmation() -> None:
    from safe_framework.standards.coverage import _combine
    from safe_framework.standards.models import RequirementResult, ResultOutcome

    method = RequirementResult(
        assessment_id="asm_abcdef1", catalog_id="c", requirement_id="1", outcome=ResultOutcome.FAIL,
        finding_ids=("f",), source="method safe-asvs-methods@1.0.0",
    )  # fmt: skip
    check = method.model_copy(update={"source": "check safe.x"})
    assert _combine([method])[0] is CoverageState.FAIL and "unconfirmed" in _combine([method])[1]
    assert _combine([method, check])[1] == "confirmed non-conformance"
