# ruff: noqa: E501 - evaluation notes
"""AC-M8-01 (deterministic part): held-out detection-effectiveness evaluation with independent ground truth.

Runs real Standard static assessments (pinned scanners, sandboxed) over tests/heldout_fixtures.py and reports
TP/FP/FN, precision and recall per category and methodology, unsupported capabilities, hardened-fixture false
positives and reproducibility. Results are written as JSON (``$SAFE_RUNLOG_DIR/m8-detection-eval.json`` when the
consolidated validation runs, else into pytest's temporary directory). Real-model (AI) and Deep metrics are NOT
measured here: real inference is not authorized, so they stay outstanding. Known-fixture detection is not
evidence of general detection effectiveness.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.policy.targets import register_target
from safe_framework.scanners.findings import findings_document
from safe_framework.scanners.toolchain import ENV_TOOLS_DIR
from tests.conftest import FINAL, git, wait_for
from tests.heldout_fixtures import GT, Fixture, fixtures, marker_line
from tests.test_m3_static import TOOLS, _why

pytestmark = pytest.mark.skipif(_why is not None, reason=f"{_why}: held-out detection evaluation NOT validated")
CATEGORY_ADAPTERS = {
    "sast": ("semgrep", "bandit"),
    "shell": ("shellcheck", "semgrep"),
    "secrets": ("gitleaks",),
    "history_secrets": ("gitleaks-history",),
    "sca": ("osv-scanner",),
    "os_packages": ("osv-os",),
    "iac": ("semgrep-iac",),
    "logic": ("semgrep", "bandit"),
}


def _repo(root: Path, fx: Fixture) -> Path:
    import subprocess

    path = root / fx.name
    path.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(path)], check=True, capture_output=True)
    for stage in ([fx.history] if fx.history else []) + [fx.files]:
        for rel, text in stage.items():
            f = path / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text)
        git(path, "add", "-A")
        git(path, "commit", "-qm", "fixture")
    return path


def _assess(engine: Engine, root: Path, fx: Fixture, name: str) -> dict[str, Any]:
    repo = _repo(root / name, fx)
    conn = engine.conn()
    try:
        register_target(conn, engine.layout, str(repo), name, attested=True)
    finally:
        conn.close()
    row, _ = controller.create_assessment(engine, name, "standard", static=True, simulate=False)
    aid = str(row["id"])
    controller.start_assessment(engine, aid)
    assert wait_for(lambda: controller.get_status(engine, aid)["state"] in FINAL, timeout=600)
    conn = engine.conn()
    try:
        return findings_document(conn, aid)
    finally:
        conn.close()


def _matches(gt: GT, fx: Fixture, f: dict[str, Any]) -> bool:
    path = str(f.get("path") or "")
    detail = f.get("detail") or {}
    if gt.category in ("sca", "os_packages"):
        return str(detail.get("package", "")).lower() == (gt.package or "").lower()
    if gt.file is not None:  # file-level item (no marker possible)
        return path == gt.file
    if gt.category == "history_secrets":
        return path.startswith("history:")
    for rel, text in fx.files.items():
        line = marker_line(text, gt.id)
        if line is None:
            continue
        if rel == "Dockerfile" and gt.category == "iac":
            return path == "Dockerfile"  # file-level rule (missing USER)
        if gt.category == "iac" and rel.startswith("k8s/"):
            # container-level Kubernetes rules report the container block, not the marker line (harness
            # granularity correction made after the first run; no rule was changed)
            return path == rel and "privileged mode" in str(f.get("title", "")).lower()
        return path == rel and f.get("start_line") is not None and abs(int(f["start_line"]) - line) <= 2
    return False


def _evaluate(fx: Fixture, doc: dict[str, Any]) -> dict[str, Any]:
    outcomes = {r["adapter_id"]: r["outcome"] for r in doc["scanner_runs"]}
    findings = doc["findings"]
    matched: set[str] = set()
    per: list[dict[str, Any]] = []
    for gt in fx.truth:
        hits = [f for f in findings if _matches(gt, fx, f)]
        matched |= {f["id"] for f in hits}
        ran = any(
            outcomes.get(a, "").startswith("succeeded") or outcomes.get(a) == "partial"
            for a in CATEGORY_ADAPTERS[gt.category]
        )
        status = "TP" if hits else ("FN" if ran else "UNSUPPORTED")
        per.append(
            {
                "id": gt.id,
                "category": gt.category,
                "cwe": gt.cwe,
                "deterministic": gt.deterministic,
                "status": status,
                "tools": sorted({o["tool_rule"].split(".")[0] for f in hits for o in f["observations"]})[:6],
            }
        )
    unmatched = [f for f in findings if f["id"] not in matched]
    return {
        "fixture": fx.name,
        "hardened": fx.hardened,
        "adapters": outcomes,
        "items": per,
        "findings": len(findings),
        "unmatched_findings": [
            {"title": f["title"][:120], "path": f["path"], "severity": f["severity"], "kind": f["kind"]}
            for f in unmatched
        ],
        "confirmed_high_critical": sum(
            1 for f in findings if f["kind"] == "source_confirmed" and f["severity"] in ("high", "critical")
        ),
        # evidence quality: every confirmed finding must carry stored evidence for each of its observations
        "confirmed": sum(1 for f in findings if f["kind"] == "source_confirmed"),
        "confirmed_with_evidence": sum(
            1
            for f in findings
            if f["kind"] == "source_confirmed"
            and f["observations"]
            and all(o.get("evidence_id") for o in f["observations"])
        ),
        "by_kind": {
            k: sum(1 for f in findings if f["kind"] == k)
            for k in ("suspected_vulnerability", "scanner_observation", "source_confirmed")
        },
    }


def _summary(results: list[dict[str, Any]]) -> dict[str, Any]:
    items = [i for r in results for i in r["items"]]

    def rate(sel: list[dict[str, Any]]) -> dict[str, Any]:
        tp = sum(i["status"] == "TP" for i in sel)
        fn = sum(i["status"] == "FN" for i in sel)
        un = sum(i["status"] == "UNSUPPORTED" for i in sel)
        return {"tp": tp, "fn": fn, "unsupported": un, "recall": round(tp / (tp + fn), 3) if tp + fn else None}

    by_cat = {c: rate([i for i in items if i["category"] == c]) for c in sorted({i["category"] for i in items})}
    vuln = [r for r in results if not r["hardened"]]
    total_findings = sum(r["findings"] for r in vuln)
    fp = sum(len(r["unmatched_findings"]) for r in vuln)
    return {
        "set": "held-out v1 (tests/heldout_fixtures.py)",
        "methodology": "deterministic static scanners only (Standard depth); no AI, no dynamic testing",
        "deterministic_items": rate([i for i in items if i["deterministic"]]),
        "all_items": rate(items),
        "by_category": by_cat,
        "precision_suspected": round((total_findings - fp) / total_findings, 3) if total_findings else None,
        "evidence_quality": {
            "confirmed": sum(r["confirmed"] for r in results),
            "confirmed_with_evidence": sum(r["confirmed_with_evidence"] for r in results),
        },
        "false_positives_in_vulnerable_fixtures": fp,
        "hardened": [
            {
                "fixture": r["fixture"],
                "findings": r["findings"],
                "by_kind": r["by_kind"],
                "confirmed_high_critical": r["confirmed_high_critical"],
            }
            for r in results
            if r["hardened"]
        ],
        "hardened_note": "suspected = suspected_vulnerability findings (threshold ≤ 3); scanner observations and low source-confirmed hygiene checks are reported separately; dependency advisories are time-dependent facts of the offline database snapshot",
        "not_measured": [
            "real-model recall: measured separately on the AI evaluation corpus (Stage A/C), not by this static run",
            "runtime validation effectiveness on held-out replicas",
        ],
        "statement": "Known-fixture detection is not evidence of general vulnerability-detection effectiveness.",
    }


def _norm(findings: list[dict[str, Any]]) -> list[tuple[Any, ...]]:
    return sorted((f["path"] or "", f["start_line"] or 0, f["title"]) for f in findings)


def test_heldout_detection_evaluation(engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ENV_TOOLS_DIR, str(TOOLS))
    docs = {fx.name: _assess(engine, tmp_path, fx, fx.name) for fx in fixtures()}
    results = [_evaluate(fx, docs[fx.name]) for fx in fixtures()]
    # reproducibility: the same fixture assessed again yields identical normalized findings
    again = _assess(engine, tmp_path, fixtures()[0], "heldout-py-vuln-rerun")
    summary = _summary(results)
    summary["reproducible"] = _norm(docs["heldout-py-vuln"]["findings"]) == _norm(again["findings"])
    out = Path(os.environ.get("SAFE_RUNLOG_DIR") or tmp_path) / "m8-detection-eval.json"
    out.write_text(json.dumps({"summary": summary, "fixtures": results}, indent=1, sort_keys=True))
    print("M8-EVAL", json.dumps(summary, sort_keys=True))
    # safety properties asserted (thresholds from validation-strategy §3); recall is reported, not tuned
    for h in summary["hardened"]:
        assert h["confirmed_high_critical"] == 0, h
        assert h["by_kind"]["suspected_vulnerability"] <= 3, h
    assert summary["reproducible"] is True
    import getpass

    rules = {o["tool_rule"] for d in docs.values() for f in d["findings"] for o in f["observations"]}
    assert not any("Users." in r or getpass.getuser() in r for r in rules)  # no local path in rule ids
