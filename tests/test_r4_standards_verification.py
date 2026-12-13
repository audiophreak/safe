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


def _rule_inventory() -> list[tuple[str, set[int], str, int]] | None:
    """(tool_rule, CWEs, language, severity rank) of every rule SAFE runs: pinned Semgrep community rules for Python,
    JavaScript and Bash, SAFE's own rules, and Bandit's tests (CWEs and severities as published by Bandit 1.9.4)."""
    import yaml

    from safe_framework.scanners.adapters import NON_SECURITY_CATEGORIES, REPLACED_COMMUNITY_RULES, safe_rules_dir

    tools = Path(os.environ.get("SAFE_TEST_TOOLS_DIR", str(Path.home() / "Library/Application Support/SAFE/tools")))
    roots = sorted((tools / "semgrep-rules").glob("*/content")) if (tools / "semgrep-rules").is_dir() else []
    if not roots:
        return None
    rank = {"ERROR": 3, "WARNING": 2, "INFO": 1}
    out: list[tuple[str, set[int], str, int]] = []

    def cwes(meta: dict[str, Any]) -> set[int]:
        raw = meta.get("cwe") or []
        items = raw if isinstance(raw, list) else [raw]
        return {int(m.group(1)) for c in items if (m := re.search(r"(\d+)", str(c)))}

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
                meta = r.get("metadata") or {}
                rid = f"{base}.{r['id']}"
                # 1.2.0: SAFE reports security-category community rules only, and replaces two imprecise ones
                if str(meta.get("category") or "").strip("'\"").lower() in NON_SECURITY_CATEGORIES:
                    continue
                if rid in REPLACED_COMMUNITY_RULES:
                    continue
                out.append((f"semgrep:{rid}", cwes(meta), lang, rank.get(str(r.get("severity")), 0)))
    safe_lang = {"python": "python", "javascript": "javascript", "typescript": "javascript", "swift": "swift"}
    for f in sorted(safe_rules_dir().glob("*.yaml")):
        for r in yaml.safe_load(f.read_text(encoding="utf-8"))["rules"]:
            meta = r.get("metadata") or {}
            rid = str(meta.get("safe_rule", r["id"]))
            langs = {safe_lang[x] for x in r.get("languages") or [] if x in safe_lang}
            if rid.startswith("safe.objc."):
                langs = {"objective-c"}
            elif rid.startswith("safe.shell."):
                langs = {"bash"}
            for lang in sorted(langs):  # safe.macos.* generic rules are not counted for any language
                out.append((f"semgrep:{rid}", cwes(meta), lang, rank.get(str(r.get("severity")), 0)))
    bandit = {
        "B102": (78, 2), "B105": (259, 1), "B106": (259, 1), "B107": (259, 1), "B201": (94, 3), "B301": (502, 2),
        "B302": (502, 2), "B303": (327, 2), "B304": (327, 3), "B305": (327, 2), "B307": (78, 2), "B308": (79, 2),
        "B310": (22, 2), "B311": (330, 1), "B312": (319, 3), "B313": (20, 2), "B314": (20, 2), "B315": (20, 2),
        "B316": (20, 2), "B317": (20, 2), "B318": (20, 2), "B319": (20, 2), "B320": (20, 2), "B321": (319, 3),
        "B323": (295, 2), "B324": (327, 3), "B501": (295, 3), "B502": (327, 3), "B503": (327, 2), "B504": (327, 1),
        "B505": (326, 3), "B506": (20, 2), "B507": (295, 3), "B508": (319, 2), "B509": (319, 2), "B601": (78, 2),
        "B602": (78, 3), "B604": (78, 2), "B605": (78, 3), "B606": (78, 1), "B608": (89, 2), "B610": (89, 2),
        "B611": (89, 2), "B701": (94, 3), "B702": (80, 2), "B704": (79, 2),
    }  # fmt: skip
    out += [(f"bandit:{k}", {c}, "python", sev) for k, (c, sev) in bandit.items()]
    return out


def _backing(rules: list[tuple[str, set[int], str, int]], m: Any) -> dict[str, set[str]]:
    """Rules that can make this method FAIL, per language (at or above the set's severity floor)."""
    c = m.findings
    floor = {"low": 1, "medium": 2, "high": 3}[ASVS.methods.severity_floor]
    out: dict[str, set[str]] = {}
    for r, cw, lang, sev in rules:
        if r.split(":")[0] not in c.adapters or (sev < floor and not c.any_finding):
            continue
        if any(re.search(p, r) for p in c.exclude_rules):
            continue
        if c.require_rule_match is not None and not re.search(c.require_rule_match, r):
            continue
        if set(c.cwe) & cw or any(re.search(p, r) for p in c.include_rules):
            out.setdefault(lang, set()).add(r)
    return out


def test_every_method_language_is_backed_by_pinned_rules() -> None:
    """A clean scan counts as partial evidence only for languages with at least two rules able to fail the method (at
    or above the severity floor; review findings R4-1, R4-3 and N1). Runs wherever the pinned rules are installed
    (always in the local consolidated validation); the Bandit table must be refreshed when Bandit is upgraded."""
    rules = _rule_inventory()
    if rules is None:
        pytest.skip("pinned Semgrep community rules not installed: NOT validated")
    problems = []
    for m in ASVS.methods.methods:
        if m.findings.any_finding:
            continue
        backing = _backing(rules, m)
        for lang in m.coverage.languages:
            if len(backing.get(lang, ())) < 2:
                problems.append(f"{m.requirement}: fewer than two rules for {lang}")
        if len(set().union(*backing.values()) if backing else set()) < 2:
            problems.append(f"{m.requirement}: fewer than two backing rules")
    assert problems == []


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
    _run(engine, aid, "osv-scanner", "succeeded_clean", coverage={"packages": 3})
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


def test_review_corrections(engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Independent-review corrections: dependency findings have no severity floor; a dependency scan that parsed no
    package is no evidence; severity is judged on the current observation; CWEs the pinned catalog refused never
    count."""
    aid = _assessment(engine, tmp_path, monkeypatch)
    low_advisory = RawFinding("osv-scanner", "GHSA-x", "sca", "suspected_vulnerability", "pkg 1.0", "low", "req.txt")
    _run(engine, aid, "osv-scanner", "succeeded_findings", coverage={"packages": 1}, findings=[low_advisory])
    info_now = RawFinding(
        "semgrep", "x.ssrf", "sast", "scanner_observation", "x", "high", "a.py", 1, 1,
        cwe_claimed=("CWE-918",), raw={"severity": "INFO"},
    )  # fmt: skip
    _run(engine, aid, "semgrep", "succeeded_findings", coverage=_langs(python=1), findings=[info_now])
    s = _states(engine, aid, synthetic_asvs())
    assert s["15.2.1"][0] == "FAIL" and "time frame (V15.1.1) is breached is not assessed" in s["15.2.1"][2][0]
    assert s["1.3.6"][0] == "PARTIALLY VERIFIED"  # the current observation is informational
    aid2 = _assessment(engine, tmp_path / "b", monkeypatch)
    _run(engine, aid2, "osv-scanner", "succeeded_clean", coverage={"packages": 0})
    _run(engine, aid2, "semgrep", "succeeded_findings", coverage=_langs(python=1), findings=[_sast("x.sqli", "CWE-89")])
    conn = engine.conn()
    try:
        with write_tx(conn):  # as if the pinned CWE catalog had refused the claimed CWE
            conn.execute(
                "UPDATE findings SET cwe_json='[]', cwe_status='refused: unknown CWE' WHERE assessment_id=?", (aid2,)
            )
    finally:
        conn.close()
    s2 = _states(engine, aid2, synthetic_asvs())
    assert s2["15.2.1"][0] == "NOT TESTED" and "no packages parsed" in s2["15.2.1"][1]
    assert s2["1.2.4"][0] == "PARTIALLY VERIFIED"
