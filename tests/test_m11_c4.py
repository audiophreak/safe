"""M11 C4 — SAFE-authored Swift/Objective-C rule pack (G-18, AC-M11-13/14).

* AC-M11-13: every rule class is detected on SAFE's development fixtures and nothing on their hardened twins;
* AC-M11-14: one registered measurement on the held-out set ``tests/fixtures/swift_heldout_v1`` (authored by an
  isolated author before any measurement; never tuned against): recall >= 90 % of planted conditions and zero
  findings on hardened files. The recorded result below is the first and only run.

The rules run through the real pinned Semgrep when it is installed; otherwise the tests are SKIPPED (never passed).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import pytest
import yaml

from safe_framework.scanners.adapters import safe_rules_dir

FIX = Path(__file__).parent / "fixtures"
RULES = safe_rules_dir() / "safe-swift-objc.yaml"
CLASSES = {
    "CWE-78",
    "CWE-377",
    "CWE-59",
    "CWE-502",
    "CWE-295",
    "CWE-798",
    "CWE-327",
    "CWE-312",
    "CWE-732",
    "CWE-134",
}
#: AC-M11-14, recorded once after the held-out set was committed (see docs/framework-completion-plan.md §10)
RECORDED_HELDOUT: dict[str, Any] | None = {
    "conditions": 29,
    "detected": 26,
    "recall": 0.897,
    "missed": ["h-06", "h-19", "h-26"],
    "hardened_findings": 1,
}  # AC-M11-14 NOT MET (recall < 0.90; one hardened finding) — recorded as measured, not tuned


def _semgrep() -> str | None:
    env = os.environ.get("SAFE_TEST_SEMGREP")
    if env and Path(env).is_file():
        return env
    home = Path.home() / "Library/Application Support/SAFE/tools/semgrep"
    found = sorted(home.glob("*/venv/bin/semgrep")) if home.is_dir() else []
    return str(found[-1]) if found else shutil.which("semgrep")


def run_rules(fixture: Path) -> list[dict[str, Any]]:
    exe = _semgrep()
    if exe is None:
        pytest.skip("Semgrep is not installed: the Swift/Objective-C rule pack is NOT TESTED here")
    # Semgrep's default ignore list skips tests/ paths: scan a copy outside the repository, as SAFE scans snapshots
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "scan"
        shutil.copytree(fixture, root)
        proc = subprocess.run(
            [exe, "--metrics=off", "--disable-version-check", "--json", "--config", str(RULES), str(root)],
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
        data = json.loads(proc.stdout)
        assert data["errors"] == [], data["errors"]
        assert data["paths"]["scanned"], "Semgrep scanned no file: the measurement would be meaningless"
        return _results(data, root)


def _results(data: dict[str, Any], root: Path) -> list[dict[str, Any]]:
    return [
        {
            "rule": ".".join(r["check_id"].split(".")[-3:]),
            "file": str(Path(r["path"]).relative_to(root)),
            "line": r["start"]["line"],
            "end_line": r["end"]["line"],
            "cwe": r["extra"]["metadata"]["cwe"][0].split(":")[0],
        }
        for r in data["results"]
    ]


def test_rule_pack_is_well_formed_and_covers_the_ten_classes() -> None:
    doc = yaml.safe_load(RULES.read_text())
    cwes = {r["metadata"]["cwe"][0].split(":")[0] for r in doc["rules"]}
    assert cwes == CLASSES
    for r in doc["rules"]:
        assert r["id"].startswith(("safe.swift.", "safe.objc.")) and r["metadata"]["safe_rule"] == r["id"]
        if r["id"].startswith("safe.objc."):
            assert r["languages"] == ["regex"], "Objective-C has no Semgrep parser: regex rules, documented as weaker"


def test_development_fixtures_detect_every_class_and_nothing_on_hardened_twins() -> None:
    hits = run_rules(FIX / "swift_dev" / "vulnerable")
    assert {h["cwe"] for h in hits} == CLASSES
    assert run_rules(FIX / "swift_dev" / "hardened") == []


def heldout_measurement() -> dict[str, Any]:
    root = FIX / "swift_heldout_v1"
    truth = json.loads((root / "ground_truth.json").read_text())
    hits = run_rules(root / "vulnerable")
    found = []
    for c in truth["conditions"]:
        rel = str(Path(c["file"]).relative_to("vulnerable"))
        ok = any(
            h["file"] == rel and h["cwe"] == c["class"] and h["line"] - 2 <= c["line"] <= h["end_line"] + 2
            for h in hits
        )
        found.append({"id": c["id"], "class": c["class"], "detected": ok})
    hardened_hits = run_rules(root / "hardened")
    n = len(found)
    k = sum(f["detected"] for f in found)
    return {
        "conditions": n,
        "detected": k,
        "recall": round(k / n, 3) if n else None,
        "missed": [f["id"] for f in found if not f["detected"]],
        "hardened_findings": len(hardened_hits),
        "hardened_detail": [f"{h['file']}:{h['line']} {h['rule']}" for h in hardened_hits],
    }


def test_heldout_measurement_is_reproducible() -> None:
    if not (FIX / "swift_heldout_v1" / "ground_truth.json").is_file():
        pytest.skip("held-out set not present")
    res = heldout_measurement()
    if RECORDED_HELDOUT is not None:
        assert {k: res[k] for k in RECORDED_HELDOUT} == RECORDED_HELDOUT
