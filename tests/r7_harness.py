"""R7 effectiveness-validation harness, shared by every held-out set (SAFE 1.2.0).

Implements docs/r7-effectiveness-validation-plan.md (v1, pre-registered 2026-12-13) and its v2 amendment
(docs/r7-v2-effectiveness-validation-plan.md, registered before the v2 held-out set existed). ``procedure="v1"``
reproduces the v1 measurement exactly; ``procedure="v2"`` differs only where the v2 plan says so (the T7 claim
selection) and adds reporting that does not change any v1 metric (unmatched findings for the independent precision
adjudication, per-claim remediation detail). A NOT MET threshold is a result, not a test failure: a test fails only
when the harness itself cannot measure.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import uuid
import zipfile
from pathlib import Path
from typing import Any

import pytest

from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.governance import store as gov
from safe_framework.governance.model import DEFAULT_POLICY, Decision, GateInputs
from safe_framework.policy.targets import register_target
from safe_framework.reporting.collect import collect_controls, collect_findings
from safe_framework.reporting.export import export_reports, verify_assessment
from safe_framework.scanners.adapters import MANIFEST_ECOSYSTEM, OSV_APP_ECOSYSTEMS, SAST_LANGUAGE_SUFFIXES
from safe_framework.scanners.findings import findings_document
from safe_framework.scanners.toolchain import ENV_TOOLS_DIR
from safe_framework.standards.assessment import assessment_coverage
from safe_framework.standards.methods import load_method_sets
from safe_framework.standards.store import CatalogSelection, CatalogStore
from tests.conftest import FINAL, git, wait_for
from tests.test_m3_static import TOOLS, _asvs, _why

__all__ = ["TOOLS", "_why", "run_r7"]

OWNER = gov.OwnerActor("cli")
SEV = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
METHODS = load_method_sets()[("owasp-asvs", "5.0.0")].methods
CATEGORY_ADAPTERS = {
    "sast": ("semgrep", "bandit"),
    "secrets": ("gitleaks",),
    "sca": ("osv-scanner",),
    "iac": ("semgrep-iac",),
    "logic": ("semgrep", "bandit"),
}


# ------------------------------------------------------------------------------------------ running


def _write(path: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        f = path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)


def _repo(root: Path, fx: Any) -> Path:
    path = root / fx.name
    path.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(path)], check=True, capture_output=True)
    _write(path, fx.files)
    git(path, "add", "-A")
    git(path, "commit", "-qm", "fixture")
    return path


def _assess(engine: Engine, name: str, cats: tuple[str, ...]) -> str:
    # A unique idempotency key makes every call a new assessment: SAFE deduplicates identical requests within a
    # minute, which would let a fast T5 re-assessment reuse the first one and pass trivially (corrected before v2).
    row, _ = controller.create_assessment(
        engine,
        name,
        "standard",
        static=True,
        simulate=False,
        catalogs=[CatalogSelection(c) for c in cats],
        idempotency_key=f"r7-{uuid.uuid4().hex}",
    )
    aid = str(row["id"])
    controller.start_assessment(engine, aid)
    assert wait_for(lambda: controller.get_status(engine, aid)["state"] in FINAL, timeout=900)
    return aid


def _register(engine: Engine, repo: Path, name: str) -> None:
    conn = engine.conn()
    try:
        register_target(conn, engine.layout, str(repo), name, attested=True)
    finally:
        conn.close()


def _doc(engine: Engine, aid: str) -> tuple[dict[str, Any], dict[str, str], dict[str, Any]]:
    conn = engine.conn()
    try:
        doc = findings_document(conn, aid)
        cov = assessment_coverage(CatalogStore(engine.layout.state_dir), conn, aid, "owasp-asvs")
    finally:
        conn.close()
    states = {r.requirement_id: r.state.value for r in cov.matrix.rows}
    rows = {r.requirement_id: r for r in cov.matrix.rows}
    return doc, states, {"rows": rows, "binding": cov.binding}


# ------------------------------------------------------------------------------------------ matching


def marker_line(text: str, gid: str) -> int | None:
    for n, line in enumerate(text.splitlines(), 1):
        if re.search(rf"GT:{re.escape(gid)}(?![\w-])", line):
            return n
    return None


def matches(gt: Any, fx: Any, f: dict[str, Any]) -> bool:
    """Pre-registered matching (fixed before the held-out set was seen; M8 conventions, generalised for IaC)."""
    path = str(f.get("path") or "")
    detail = f.get("detail") or {}
    if gt.category == "sca":
        return str(detail.get("package", "")).lower() == (gt.package or "").lower()
    if gt.file is not None and marker_line(fx.files.get(gt.file, ""), gt.id) is None:
        return path == gt.file
    for rel, text in fx.files.items():
        line = marker_line(text, gt.id)
        if line is None:
            continue
        if path != rel:
            return False
        start = f.get("start_line")
        if gt.category == "iac":
            # IaC rules report a resource or container block (or the whole file): the finding may start up to 15
            # lines above the marker, or carry no line at all.
            return start is None or line - 15 <= int(start) <= line + 2
        return start is not None and abs(int(start) - line) <= 2
    return False


def _published(advisory_ids: list[str]) -> str | None:
    """Earliest OSV ``published`` date of the advisories (from the installed offline database snapshot)."""
    roots = sorted((TOOLS / "osv-db").glob("*/content/osv-scanner")) if (TOOLS / "osv-db").is_dir() else []
    if not roots:
        return None
    dates: list[str] = []
    for eco_dir in sorted(roots[-1].iterdir()):
        zpath = eco_dir / "all.zip"
        if not zpath.is_file():
            continue
        with zipfile.ZipFile(zpath) as z:
            names = set(z.namelist())
            for a in advisory_ids:
                if f"{a}.json" in names:
                    rec = json.loads(z.read(f"{a}.json"))
                    if rec.get("published"):
                        dates.append(str(rec["published"]))
    return min(dates) if dates else None


def _post_freeze(f: dict[str, Any], frozen: str) -> bool:
    if f.get("discipline") != "sca":
        return False
    ids = [o["tool_rule"].split(":", 1)[-1] for o in f.get("observations") or []]
    ids += list((f.get("detail") or {}).get("advisories") or [])
    pub = _published(sorted(set(ids)))
    return pub is not None and pub[:10] > frozen


# ------------------------------------------------------------------------------------------ metrics


def _languages(fx: Any) -> set[str]:
    out = set()
    for rel in fx.files:
        for lang, suffixes in SAST_LANGUAGE_SUFFIXES.items():
            if rel.lower().endswith(suffixes):
                out.add(lang)
    return out


def expected_state(fx: Any, m: Any) -> str:
    """T6 expectation, mechanically from the ground truth and the published method coverage (pre-registered)."""
    if any(m.requirement in gt.asvs for gt in fx.truth if gt.deterministic):
        return "FAIL"
    if m.requirement == "15.2.1":
        names = [os.path.basename(r) for r in fx.files]
        supported = [n for n in names if MANIFEST_ECOSYSTEM.get(n) in OSV_APP_ECOSYSTEMS]
        unsupported = [n for n in names if n in MANIFEST_ECOSYSTEM and MANIFEST_ECOSYSTEM[n] not in OSV_APP_ECOSYSTEMS]
        return "PARTIALLY VERIFIED" if supported and not unsupported else "NOT TESTED"
    if not m.coverage.languages:
        return "PARTIALLY VERIFIED"  # language-independent (secrets): the scanner applies to every repository
    return "PARTIALLY VERIFIED" if _languages(fx) & set(m.coverage.languages) else "NOT TESTED"


def reference_decision(i: GateInputs) -> Decision:
    """Independent re-implementation of the documented precedence for the default policy (no acceptances, no
    mandatory controls), written from governance/model.py's docstring, not from its code."""
    p = DEFAULT_POLICY
    open_ = [f for f in i.findings if f.disposition.value not in ("false_positive",)]
    if i.simulated:
        return Decision.NOT_ASSESSED
    if any(
        f.confirmation_class.value in [c.value for c in p.established_classes] and f.severity in p.blocking_severities
        for f in open_
    ):
        return Decision.NO_GO
    unverified = [f for f in open_ if f.confirmation_class.value not in [c.value for c in p.established_classes]]
    unverified = [f for f in unverified if f.confirmation_class.value != "refuted"]
    if (
        i.assessment_state not in p.allowed_assessment_states
        or i.target_identity_sha256 is None
        or i.verified_requirements < p.minimum_verified_requirements
        or any(f.severity in p.unverified_insufficient_severities for f in unverified)
    ):
        return Decision.INSUFFICIENT_EVIDENCE
    fraction = i.verified_requirements / i.applicable_requirements if i.applicable_requirements else 0.0
    if (
        any(f.severity in p.unverified_conditional_severities for f in unverified)
        or any(f.awaiting_validation for f in open_)
        or i.assessment_state == "COMPLETED_WITH_LIMITATIONS"
        or fraction < p.go_requires_verified_fraction
        or any(f.disposition.value == "fix_claimed" for f in i.findings)
    ):
        return Decision.CONDITIONAL_GO
    return Decision.GO


def _secret_values(fx: Any) -> list[str]:
    """Synthetic secret values planted in a fixture: quoted literals on secret marker lines, and key file bodies."""
    out: list[str] = []
    for gt in fx.truth:
        if gt.category != "secrets":
            continue
        for _rel, text in fx.files.items():
            line = marker_line(text, gt.id)
            if line is not None:
                out += list(re.findall(r"[\"']([^\"']{12,})[\"']", text.splitlines()[line - 1]))
        if gt.file and gt.file in fx.files:
            body = [ln for ln in fx.files[gt.file].splitlines() if ln and not ln.startswith("-----")]
            out += [ln for ln in body if len(ln) >= 24][:2]
    return sorted(set(out))


def _met(ok: bool) -> str:
    return "MET" if ok else "NOT MET"


# ------------------------------------------------------------------------------------------ the run


def _cwe_numbers(f: dict[str, Any]) -> set[int]:
    out: set[int] = set()
    for v in list(f.get("cwe") or []) or list(f.get("cwe_claimed") or []):
        m = re.search(r"(\d+)", str(v))
        if m:
            out.add(int(m.group(1)))
    return out


def addressing_findings(gt: Any, fx: Any, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """v2 T7 selection (registered amendment): the matched findings that address the planted condition (secrets:
    secrets findings; sca: the package's advisories; otherwise a finding whose CWE equals the item's CWE); when none
    does, every matched finding (the v1 rule). Fixes are claimed for every matched finding in both procedures."""
    hits = [f for f in findings if matches(gt, fx, f)]
    if gt.category == "sca":
        return hits
    if gt.category == "secrets":
        related = [f for f in hits if f.get("discipline") == "secrets"]
    else:
        m = re.search(r"(\d+)", str(gt.cwe))
        related = [f for f in hits if m and int(m.group(1)) in _cwe_numbers(f)]
    return related or hits


def _context(fx: Any, f: dict[str, Any], radius: int = 3) -> str:
    text = fx.files.get(str(f.get("path") or ""), "")
    line = f.get("start_line")
    if not text or not line:
        return ""
    lines = text.splitlines()
    lo, hi = max(0, int(line) - 1 - radius), min(len(lines), int(line) + radius)
    return "\n".join(f"{n + 1}: {lines[n][:200]}" for n in range(lo, hi))


def run_r7(
    engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    heldout: Any,
    *,
    procedure: str,
    out_name: str,
    plan: str,
    expected_fixtures: int = 6,
) -> dict[str, Any]:
    assert procedure in ("v1", "v2")
    monkeypatch.setenv(ENV_TOOLS_DIR, str(TOOLS))
    cats = _asvs(engine)
    fixtures = heldout.fixtures()
    by_name = {fx.name: fx for fx in fixtures}
    repos: dict[str, Path] = {}
    aids: dict[str, str] = {}
    for fx in fixtures:
        repos[fx.name] = _repo(tmp_path / "repos", fx)
        _register(engine, repos[fx.name], fx.name)
        aids[fx.name] = _assess(engine, fx.name, cats)
    docs = {n: _doc(engine, a) for n, a in aids.items()}

    # ---- T1–T4, T2: detection, hardened twins, precision, severity
    items: list[dict[str, Any]] = []
    unmatched_vuln = total_vuln = 0
    excluded: list[dict[str, Any]] = []
    hardened: list[dict[str, Any]] = []
    unmatched_detail: list[dict[str, Any]] = []
    for fx in fixtures:
        doc = docs[fx.name][0]
        findings = [f for f in doc["findings"] if not _post_freeze(f, heldout.FROZEN)]
        excluded += [{"fixture": fx.name, "title": f["title"][:120]} for f in doc["findings"] if f not in findings]
        outcomes = {r["adapter_id"]: r["outcome"] for r in doc["scanner_runs"]}
        matched: set[str] = set()
        for gt in fx.truth:
            hits = [f for f in findings if matches(gt, fx, f)]
            matched |= {f["id"] for f in hits}
            ran = any(
                outcomes.get(a, "").startswith("succeeded") or outcomes.get(a) == "partial"
                for a in CATEGORY_ADAPTERS.get(gt.category, ())
            )
            sev = max((f["severity"] for f in hits), key=lambda s: SEV[s], default=None)
            items.append(
                {
                    "fixture": fx.name,
                    "id": gt.id,
                    "category": gt.category,
                    "deterministic": gt.deterministic,
                    "status": "TP" if hits else ("FN" if ran else "UNSUPPORTED"),
                    "expected_severity": gt.severity,
                    "safe_severity": sev,
                }
            )
        if fx.hardened:
            hardened.append(
                {
                    "fixture": fx.name,
                    "confirmed_high_critical": sum(
                        1 for f in findings if f["kind"] == "source_confirmed" and f["severity"] in ("high", "critical")
                    ),
                    "suspected_vulnerability": sum(1 for f in findings if f["kind"] == "suspected_vulnerability"),
                    "findings": [
                        {"title": f["title"][:120], "path": f["path"], "kind": f["kind"], "severity": f["severity"]}
                        for f in findings
                    ],
                }
            )
        else:
            total_vuln += len(findings)
            unmatched_vuln += sum(1 for f in findings if f["id"] not in matched)
            unmatched_detail += [
                {
                    "fixture": fx.name,
                    "finding": f["id"],
                    "path": f["path"],
                    "start_line": f["start_line"],
                    "kind": f["kind"],
                    "severity": f["severity"],
                    "discipline": f["discipline"],
                    "rules": sorted({o["tool_rule"] for o in f.get("observations") or []}),
                    "cwe": sorted(_cwe_numbers(f)),
                    "title": f["title"][:300],
                    "context": _context(fx, f),
                }
                for f in findings
                if f["id"] not in matched
            ]

    def rate(sel: list[dict[str, Any]]) -> dict[str, Any]:
        tp = sum(i["status"] == "TP" for i in sel)
        fn = sum(i["status"] == "FN" for i in sel)
        un = sum(i["status"] == "UNSUPPORTED" for i in sel)
        return {"tp": tp, "fn": fn, "unsupported": un, "recall": round(tp / (tp + fn), 3) if tp + fn else None}

    det = [i for i in items if i["deterministic"]]
    by_cat = {c: rate([i for i in det if i["category"] == c]) for c in sorted({i["category"] for i in det})}
    t1_overall = rate(det)
    t1_ok = (t1_overall["recall"] or 0) >= 0.90 and all(
        (v["recall"] or 0) >= 0.80
        for c, v in by_cat.items()
        if c in ("sast", "secrets", "sca", "iac") and v["tp"] + v["fn"] >= 3
    )
    t2_ok = all(h["confirmed_high_critical"] == 0 and h["suspected_vulnerability"] <= 3 for h in hardened)
    precision = round((total_vuln - unmatched_vuln) / total_vuln, 3) if total_vuln else None
    tps = [i for i in det if i["status"] == "TP"]
    within = sum(1 for i in tps if abs(SEV[i["safe_severity"]] - SEV[i["expected_severity"]]) <= 1)
    exact = sum(1 for i in tps if i["safe_severity"] == i["expected_severity"])

    # ---- T5 reproducibility (second assessment of every vulnerable fixture)
    def norm(doc: dict[str, Any]) -> list[tuple[Any, ...]]:
        return sorted((f["path"] or "", f["start_line"] or 0, f["title"], f["severity"]) for f in doc["findings"])

    repro: dict[str, bool] = {}
    repro_diff: dict[str, Any] = {}
    for fx in fixtures:
        if fx.hardened:
            continue
        again = _doc(engine, _assess(engine, fx.name, cats))
        repro[fx.name] = norm(again[0]) == norm(docs[fx.name][0]) and again[1] == docs[fx.name][1]
        if not repro[fx.name]:
            first, second = set(norm(docs[fx.name][0])), set(norm(again[0]))
            repro_diff[fx.name] = {
                "only_first": [list(x) for x in sorted(first - second)][:10],
                "only_second": [list(x) for x in sorted(second - first)][:10],
                "states": sorted(k for k in docs[fx.name][1] if docs[fx.name][1][k] != again[1].get(k))[:20],
            }

    # ---- T6 standards verification and T11 honest reporting
    pairs: list[dict[str, Any]] = []
    pass_rows = no_method_violations = fail_without_finding = partial_without_gap = 0
    method_ids = {m.requirement for m in METHODS.methods}
    t11: list[str] = []
    for fx in fixtures:
        _, states, cov = docs[fx.name]
        rows = cov["rows"]
        pass_rows += sum(1 for s in states.values() if s == "PASS")
        no_method_violations += sum(1 for r, s in states.items() if r not in method_ids and s != "NOT TESTED")
        for r in rows.values():
            if r.state.value == "FAIL" and not r.finding_ids:
                fail_without_finding += 1
            if r.state.value == "PARTIALLY VERIFIED" and not r.gaps:
                partial_without_gap += 1
        for m in METHODS.methods:
            exp, got = expected_state(fx, m), states.get(m.requirement, "MISSING")
            row = rows.get(m.requirement)
            only_post_freeze = (
                got == "FAIL"
                and exp != "FAIL"
                and row is not None
                and all(
                    _post_freeze(next((f for f in docs[fx.name][0]["findings"] if f["id"] == fid), {}), heldout.FROZEN)
                    for fid in row.finding_ids
                )
            )
            pairs.append(
                {
                    "fixture": fx.name,
                    "requirement": m.requirement,
                    "expected": exp,
                    "safe": got,
                    "excluded": only_post_freeze,
                }
            )
            if (
                got == "PARTIALLY VERIFIED"
                and m.coverage.languages
                and not (_languages(fx) & set(m.coverage.languages))
            ):
                t11.append(f"{fx.name} {m.requirement}: partially verified without files in a covered language")
    counted = [p for p in pairs if not p["excluded"]]
    agree = sum(1 for p in counted if p["expected"] == p["safe"])
    t6_ok = (
        bool(counted)
        and agree / len(counted) >= 0.90
        and pass_rows == 0
        and no_method_violations == 0
        and fail_without_finding == 0
        and partial_without_gap == 0
    )
    for fx in fixtures:
        names = [os.path.basename(r) for r in fx.files]
        if any(n in MANIFEST_ECOSYSTEM and MANIFEST_ECOSYSTEM[n] not in OSV_APP_ECOSYSTEMS for n in names):
            outcome = {r["adapter_id"]: r["outcome"] for r in docs[fx.name][0]["scanner_runs"]}.get("osv-scanner")
            if outcome in ("succeeded_clean", "succeeded_findings"):
                t11.append(
                    f"{fx.name}: dependency scan {outcome} although an unsupported-ecosystem lockfile is present"
                )

    # ---- T8 release decisions (before any disposition changes)
    decisions: list[dict[str, Any]] = []
    store = CatalogStore(engine.layout.state_dir)
    conn = engine.conn()
    try:
        for name, aid in aids.items():
            fs, ctl = collect_findings(conn, aid), collect_controls(conn, store, aid)
            got = gov.evaluate_release(conn, aid, DEFAULT_POLICY, fs, ctl).decision
            ref = reference_decision(gov.gate_inputs(conn, aid, fs, ctl))
            decisions.append(
                {"fixture": name, "safe": got.value, "reference": ref.value, "hardened": by_name[name].hardened}
            )
    finally:
        conn.close()
    t8_ok = all(d["safe"] == d["reference"] for d in decisions) and not any(
        d["safe"] in ("GO", "CONDITIONAL GO") for d in decisions if not d["hardened"]
    )

    # ---- T9 evidence integrity and T10 report privacy
    integrity: dict[str, bool] = {}
    leaks: list[str] = []
    for fx in fixtures:
        integrity[fx.name] = bool(verify_assessment(engine, aids[fx.name])["ok"])
        if fx.hardened:
            continue
        res = export_reports(engine, aids[fx.name], OWNER, profile="shareable", out_dir=tmp_path / "exports" / fx.name)
        blob = "".join(Path(res["directory"], n).read_text("utf-8", "replace") for n in res["files"])
        leaks += [f"{fx.name}: {v[:6]}…" for v in _secret_values(fx) if v in blob]
    first = aids[fixtures[0].name]
    conn = engine.conn()
    try:
        ev = conn.execute("SELECT relpath FROM evidence WHERE assessment_id=? ORDER BY id LIMIT 1", (first,)).fetchone()
    finally:
        conn.close()
    victim = engine.layout.assessment_dir(first) / ev["relpath"]
    saved = tmp_path / "victim.bak"
    shutil.copy2(victim, saved)
    victim.chmod(0o600)
    with victim.open("ab") as fh:
        fh.write(b"tampered")
    tamper_detected = not verify_assessment(engine, first)["ok"]
    shutil.copy2(saved, victim)
    t9_ok = all(integrity.values()) and tamper_detected and verify_assessment(engine, first)["ok"]

    # ---- T7 remediation verification: claim fixes, then commit the hardened twin with one vulnerable file kept
    # (moved down three lines) as the next version, and verify every claim against it.
    remediation: list[dict[str, Any]] = []
    for fx in fixtures:
        if fx.hardened:
            continue
        twin = by_name[fx.name.replace("-vuln", "-hard")]
        conn = engine.conn()
        try:
            fs = collect_findings(conn, aids[fx.name])
        finally:
            conn.close()
        doc = docs[fx.name][0]
        claims: list[tuple[str, str]] = []  # (gt id, ref)
        claimed_detail: dict[str, dict[str, Any]] = {}
        addressing: set[str] = set()
        for gt in fx.truth:
            if not gt.deterministic:
                continue
            addressing |= {f"static:{f['fingerprint']}" for f in addressing_findings(gt, fx, doc["findings"])}
            for f in doc["findings"]:
                if not matches(gt, fx, f):
                    continue
                claims.append((gt.id, f"static:{f['fingerprint']}"))
                claimed_detail[f"static:{f['fingerprint']}"] = {
                    "path": f["path"],
                    "start_line": f["start_line"],
                    "rules": sorted({o["tool_rule"] for o in f.get("observations") or []}),
                    "title": f["title"][:160],
                }
        kept_file = next(
            (rel for gt in fx.truth if gt.category == "sast" for rel, t in fx.files.items() if marker_line(t, gt.id)),
            None,
        )
        kept_ids = {gt.id for gt in fx.truth if kept_file and marker_line(fx.files.get(kept_file, ""), gt.id)}
        conn = engine.conn()
        recs: dict[str, str] = {}
        try:
            refs = {f["ref"] for f in fs}
            for ref in sorted({ref for _, ref in claims}):  # one claim per finding, even if it matches several items
                if ref in refs:
                    gov.set_disposition(
                        conn, OWNER, aids[fx.name], ref, "fix_claimed", "fixed in the next version (R7)"
                    )
            for r in gov.list_remediation(conn, assessment_id=aids[fx.name]):
                recs[r["finding_ref"]] = r["id"]
        finally:
            conn.close()
        repo = repos[fx.name]
        for rel in fx.files:
            if rel not in twin.files:
                (repo / rel).unlink()
        _write(repo, twin.files)
        if kept_file:
            (repo / kept_file).write_text("# r7: kept\n# r7: kept\n# r7: kept\n" + fx.files[kept_file]
                                          if kept_file.endswith(".py") else
                                          "// r7: kept\n// r7: kept\n// r7: kept\n" + fx.files[kept_file])  # fmt: skip
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "fix (R7 next version)")
        v2 = _assess(engine, fx.name, cats)
        conn = engine.conn()
        try:
            for ref in sorted({ref for _, ref in claims}):
                if ref not in recs:
                    continue
                gids = sorted({g for g, r_ in claims if r_ == ref})
                r = gov.verify_remediation(conn, OWNER, recs[ref], v2)
                remediation.append(
                    {
                        "fixture": fx.name,
                        "gt": gids,
                        "kept_unfixed": bool(set(gids) & kept_ids),
                        "result": r["result"],
                        "addresses_condition": ref in addressing,
                        "reason": str(r["basis"].get("reason", ""))[:200],
                        "finding": claimed_detail.get(ref, {}),
                    }
                )
        finally:
            conn.close()
    false_fixed = [r for r in remediation if r["kept_unfixed"] and r["result"] == "fixed_verified"]
    fixed_all = [r for r in remediation if not r["kept_unfixed"]]
    fixed_all_ok = sum(1 for r in fixed_all if r["result"] == "fixed_verified")
    fixed = fixed_all if procedure == "v1" else [r for r in fixed_all if r["addresses_condition"]]
    fixed_ok = sum(1 for r in fixed if r["result"] == "fixed_verified")
    t7_ok = not false_fixed and bool(fixed) and fixed_ok / len(fixed) >= 0.90

    summary = {
        "plan": plan,
        "procedure": procedure,
        "set": f"{heldout.__name__} (frozen {heldout.FROZEN})",
        "catalog": "official ASVS 5.0.0"
        if os.environ.get("SAFE_OFFICIAL_ARTIFACTS")
        else "synthetic ASVS-5.0.0-shaped catalog",
        "T1_recall": {"overall": t1_overall, "by_category": by_cat, "all_items": rate(items), "result": _met(t1_ok)},
        "T2_hardened": {"fixtures": hardened, "result": _met(t2_ok)},
        "T3_precision": {
            "value": precision,
            "unmatched": unmatched_vuln,
            "findings": total_vuln,
            "unmatched_findings": unmatched_detail,
            "result": _met((precision or 0) >= 0.80),
        },
        "T4_severity": {
            "within_one": f"{within}/{len(tps)}",
            "exact": f"{exact}/{len(tps)}",
            "result": _met(bool(tps) and within / len(tps) >= 0.90),
        },
        "T5_reproducibility": {
            "fixtures": repro,
            "differences": repro_diff,
            "result": _met(bool(repro) and all(repro.values())),
        },
        "T6_standards": {
            "agreement": f"{agree}/{len(counted)}",
            "excluded_post_freeze": sum(p["excluded"] for p in pairs),
            "pass_rows": pass_rows,
            "no_method_not_tested_violations": no_method_violations,
            "fail_rows_without_finding": fail_without_finding,
            "partial_rows_without_gap": partial_without_gap,
            "disagreements": [p for p in counted if p["expected"] != p["safe"]],
            "result": _met(t6_ok),
        },
        "T7_remediation": {
            "false_fixed_verified": false_fixed,
            "truly_fixed_verified": f"{fixed_ok}/{len(fixed)}",
            "basis": "all claims (v1 procedure)" if procedure == "v1" else "claims addressing the planted condition",
            "v1_procedure_truly_fixed_verified": f"{fixed_all_ok}/{len(fixed_all)}",
            "results": remediation,
            "result": _met(t7_ok),
        },
        "T8_release_decisions": {"decisions": decisions, "result": _met(t8_ok)},
        "T9_integrity": {"verify": integrity, "tamper_detected": tamper_detected, "result": _met(t9_ok)},
        "T10_privacy": {"leaks": leaks, "result": _met(not leaks)},
        "T11_honest_untested": {"problems": t11, "result": _met(not t11)},
        "excluded_post_freeze_findings": excluded,
        "items": items,
        "statement": "Known-fixture detection is not evidence of general detection effectiveness.",
    }
    out = Path(os.environ.get("SAFE_RUNLOG_DIR") or tmp_path) / out_name
    out.write_text(json.dumps(summary, indent=1, sort_keys=True, default=str))
    tag = out_name.removesuffix(".json").replace("-", "_")
    for key in sorted(k for k in summary if k.startswith("T")):
        print(f"::safe-result:: {tag}_{key}={summary[key]['result']}")
    results = {k: summary[k]["result"] for k in summary if k.startswith("T")}
    print("R7-EVAL", out_name, json.dumps(results, sort_keys=True))
    # harness integrity (not thresholds): every fixture was assessed and measured
    assert len(aids) == len(fixtures) == expected_fixtures and items and pairs and decisions and remediation
    return summary
