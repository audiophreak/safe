"""Regression tests of the SAFE 1.2.0 improvement cycle on SAFE-authored development fixtures (not a held-out set).

One real Standard static assessment (pinned scanners, sandboxed) of tests/r7_cycle_dev_fixtures.py: every ``DEV``
item must be reported at its line (IaC: within its resource block) with a finding of the expected CWE; no SAFE rule
may fire on a ``NEG`` line; the replaced community rules and non-security categories are counted, never silently
dropped; IaC findings carry a resource identity. Effectiveness is measured only by R7 v2 (independent set).
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.policy.targets import register_target
from safe_framework.scanners.findings import findings_document
from safe_framework.scanners.toolchain import ENV_TOOLS_DIR
from tests.conftest import FINAL, git, wait_for
from tests.r7_cycle_dev_fixtures import FILES, ITEM_BY_ID, marker_lines
from tests.test_m3_static import TOOLS, _why

pytestmark = pytest.mark.skipif(_why is not None, reason=f"{_why}: improvement-cycle regression NOT validated")

# Items a SAFE rule must cover; the remaining DEV items document classes the pinned community rules already cover.
NUMBERS = {"CWE-1336": 1336, "CWE-95": 95}


def _cwes(f: dict[str, Any]) -> set[int]:
    import re

    return {int(m.group(1)) for v in (f.get("cwe") or f.get("cwe_claimed") or []) if (m := re.search(r"(\d+)", v))}


def _assess(engine: Engine, tmp: Path) -> dict[str, Any]:
    repo = tmp / "devrepo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
    for rel, text in FILES.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "dev fixtures")
    conn = engine.conn()
    try:
        register_target(conn, engine.layout, str(repo), "r7-cycle-dev", attested=True)
    finally:
        conn.close()
    row, _ = controller.create_assessment(engine, "r7-cycle-dev", "standard", static=True, simulate=False)
    aid = str(row["id"])
    controller.start_assessment(engine, aid)
    assert wait_for(lambda: controller.get_status(engine, aid)["state"] in FINAL, timeout=900)
    conn = engine.conn()
    try:
        return findings_document(conn, aid)
    finally:
        conn.close()


def _near(f: dict[str, Any], rel: str, line: int) -> bool:
    if f.get("path") != rel:
        return False
    start = f.get("start_line")
    if rel.endswith((".yaml", ".tf")):
        return start is None or line - 15 <= int(start) <= line + 2
    return start is not None and abs(int(start) - line) <= 2


def _detection(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out = {}
    for gid, (rel, line) in marker_lines("DEV").items():
        hits = [f for f in doc["findings"] if _near(f, rel, line)]
        cwe = ITEM_BY_ID[gid].cwe
        out[gid] = {
            "detected": bool(hits),
            "cwe_match": any(cwe in _cwes(f) for f in hits),
            "rules": sorted({o["tool_rule"] for f in hits for o in f["observations"]}),
        }
    return out


def _negatives(doc: dict[str, Any]) -> dict[str, list[str]]:
    out = {}
    for nid, (rel, line) in marker_lines("NEG").items():
        out[nid] = sorted(
            {
                o["tool_rule"]
                for f in doc["findings"]
                if f.get("path") == rel and f.get("start_line") == line
                for o in f["observations"]
            }
        )
    return out


def test_improvement_cycle_development_fixtures(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ENV_TOOLS_DIR, str(TOOLS))
    doc = _assess(engine, tmp_path)
    det, neg = _detection(doc), _negatives(doc)
    out = Path(os.environ.get("SAFE_RUNLOG_DIR") or tmp_path) / "r7-cycle-dev.json"
    out.write_text(json.dumps({"items": det, "negatives": neg}, indent=1, sort_keys=True))
    runs = {r["adapter_id"]: r for r in doc["scanner_runs"]}
    problems: dict[str, Any] = {
        "missing": sorted(g for g, d in det.items() if not d["detected"]),
        "wrong_cwe": sorted(g for g, d in det.items() if d["detected"] and not d["cwe_match"]),
        # SAFE rules never fire on the secure pattern; the replaced community rules never reach a finding
        "safe_rule_on_negative": {n: r for n, r in neg.items() if any(":safe." in x for x in r)},
        "replaced_rule_reported": [
            r for rules in neg.values() for r in rules if "run-as-non-root" in r or "bracket-object" in r
        ],
    }
    # non-security results are counted in the run, never reported
    titles = " ".join(f["title"] for f in doc["findings"])
    problems["non_security_reported"] = [t for t in ("deletion protection", "fractional CPU") if t in titles]
    problems["not_reported_missing"] = [
        a for a in ("semgrep", "semgrep-iac") if "not_reported" not in runs[a]["coverage"]
    ]
    # IaC findings carry a resource identity, and the scan records the resource inventory
    iac = [f for f in doc["findings"] if f["discipline"] == "iac_config"]
    problems["iac_without_resource"] = [f["title"][:60] for f in iac if not f["detail"].get("resource")]
    inv = runs["semgrep-iac"]["coverage"]["iac_resources"]
    problems["inventory"] = [
        k
        for k, p in (
            ("resource.aws_s3_bucket_acl.exports", "infra/main.tf"),
            ("Deployment/plain/container:sidecar", "k8s/container.yaml"),
        )
        if k not in inv.get(p, [])
    ]
    assert iac and {k: v for k, v in problems.items() if v} == {}
