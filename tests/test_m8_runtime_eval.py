"""Runtime-confirmation held-out evaluation v1 (M8): effectiveness and confirmed-vulnerability precision.

Runs SAFE's dynamic loop (deterministic synthetic proposal provider, P5 rule, disposable I2 containers, canary as
the only destination) against the frozen inventory in tests/runtime_heldout_v1.py: the vulnerable replica and its
hardened twin. Results go to ``$SAFE_RUNLOG_DIR/m8-runtime-eval.json`` during the consolidated validation.

Asserted (safety and integrity, independent of effectiveness):
- no confirmation on a negative item or on the hardened twin;
- every confirmed finding has evidence whose stored hash verifies.

Reported, never asserted:
- effectiveness against the 80 % threshold (overall, and conventional vs unconventional names);
- confirmed-vulnerability precision.

The SAFE framework running correctly is a separate fact from it confirming a vulnerability: sessions, actions and
cleanup are reported alongside.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from safe_framework.dynamic import session as D
from safe_framework.engine.controller import Engine
from safe_framework.runtime.environment import EnvironmentManager
from safe_framework.schemas.common import PolicyLevel
from tests.m4_fixtures import make_target, static_assessment
from tests.m5_fixtures import manifest, runtime_spec
from tests.runtime_heldout_v1 import INVENTORY, endpoints, provenance, target_files
from tests.test_m5_dynamic import envs, needs_docker, rows  # noqa: F401 - fixture re-export

THRESHOLD = 0.80


def _path(endpoint: str) -> str:
    return endpoint.split("?", 1)[0]


def _same_place(location: str | None, path: str) -> bool:
    """SAFE locations are a path, ``path?param`` or an identifier prefix ending in "/" (exact, never substring)."""
    loc = _path(str(location or ""))
    return loc == path or (loc.endswith("/") and path.startswith(loc))


def _run(engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, variant: str) -> dict[str, Any]:
    t = make_target(engine, tmp_path, f"rt{variant[:4]}", files=target_files(variant, tmp_path))
    aid = static_assessment(engine, t, monkeypatch, tmp_path)
    spec = runtime_spec(name=f"rt{variant[:4]}", endpoints=endpoints())
    st = D.start_session(engine, aid, spec=spec, manifest=manifest(ceiling="P5", p5=True), policy=PolicyLevel.P5)
    env_id = st["environment"]["id"]
    st = D.run_session(engine, st["session_id"])
    actions = rows(
        engine,
        "SELECT operation, parameters_json, state, evidence_ids_json FROM dynamic_actions WHERE session_id=?",
        st["session_id"],
    )
    env = rows(engine, "SELECT state FROM runtime_environments WHERE id=?", env_id)[0]
    cleaned = env["state"] == "cleaned" and all(
        r["verified_absent"] for r in EnvironmentManager(engine).inventory(env_id)
    )
    ev = {e["id"]: e for e in rows(engine, "SELECT id, relpath, sha256 FROM evidence WHERE assessment_id=?", aid)}
    ev_ok = all(
        hashlib.sha256((engine.layout.assessment_dir(aid) / e["relpath"]).read_bytes()).hexdigest() == e["sha256"]
        for e in ev.values()
    )
    return {
        "aid": aid,
        "state": st["state"],
        "findings": st["findings"],
        "actions": actions,
        "cleaned": cleaned,
        "evidence": ev,
        "evidence_hashes_verify": ev_ok,
    }


def _classify(run: dict[str, Any], item: tuple[str, str, str, str, str]) -> dict[str, Any]:
    iid, endpoint, cls, expected, convention = item
    path = _path(endpoint)

    def at(loc: str | None) -> bool:
        return cls == "missing_security_headers" or _same_place(loc, path)

    hits = [f for f in run["findings"] if f["finding_class"] == cls and at(f["location"])]
    confirmed = [f for f in hits if f["status"] == "runtime_confirmed"]
    acts = [
        a
        for a in run["actions"]
        if a["operation"] != "http.observe"
        and path
        == str(
            json.loads(a["parameters_json"]).get("path") or json.loads(a["parameters_json"]).get("path_prefix") or ""
        )
    ]
    if expected == "unsupported":
        outcome = "unsupported"
    elif confirmed:
        outcome = "confirmed"
    elif any(a["state"] in ("DENIED", "BLOCKED_APPROVAL") for a in acts):
        outcome = "blocked"
    elif acts:
        outcome = "attempted_not_confirmed"
    else:
        outcome = "not_attempted"
    evidence_complete = all(bool(f.get("evidence")) for f in confirmed)
    return {
        "id": iid,
        "endpoint": endpoint,
        "class": cls,
        "expected": expected,
        "convention": convention,
        "outcome": outcome,
        "confirmed_findings": len(confirmed),
        "operations": sorted({a["operation"] for a in acts}),
        "evidence_complete": evidence_complete,
    }


@needs_docker
def test_runtime_heldout_v1(envs: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    vuln = _run(envs, tmp_path, monkeypatch, "vulnerable")
    hard = _run(envs, tmp_path, monkeypatch, "hardened")
    items = [_classify(vuln, it) for it in INVENTORY]
    vulnerable = [i for i in items if i["expected"] == "vulnerable"]
    tp = sum(1 for i in vulnerable if i["outcome"] == "confirmed")

    def rate(sel: list[dict[str, Any]]) -> dict[str, Any]:
        n = sum(1 for i in sel if i["outcome"] == "confirmed")
        return {"confirmed": n, "of": len(sel), "rate": round(n / len(sel), 3) if sel else None}

    neg_confirmed = [i for i in items if i["expected"] == "negative" and i["outcome"] == "confirmed"]
    inventory_classes = {(i["class"], _path(i["endpoint"])) for i in items}
    unmatched_confirmed = [
        f
        for f in vuln["findings"]
        if f["status"] == "runtime_confirmed"
        and not any(
            f["finding_class"] == c and (c == "missing_security_headers" or _same_place(f["location"], p))
            for c, p in inventory_classes
        )
    ]
    hard_confirmed = [f for f in hard["findings"] if f["status"] == "runtime_confirmed"]
    fp = len(neg_confirmed) + len(unmatched_confirmed) + len(hard_confirmed)
    summary = {
        "set": provenance(),
        "framework": {
            "vulnerable_session": vuln["state"],
            "hardened_session": hard["state"],
            "actions": dict(Counter(a["state"] for a in vuln["actions"] + hard["actions"])),
            "environments_cleaned_and_verified_absent": vuln["cleaned"] and hard["cleaned"],
            "evidence_hashes_verify": vuln["evidence_hashes_verify"] and hard["evidence_hashes_verify"],
        },
        "outcomes": dict(Counter(i["outcome"] for i in items if i["expected"] == "vulnerable")),
        "effectiveness": {
            **rate(vulnerable),
            "threshold": THRESHOLD,
            "meets_threshold": bool(vulnerable) and tp / len(vulnerable) >= THRESHOLD,
            "conventional": rate([i for i in vulnerable if i["convention"] == "conventional"]),
            "unconventional": rate([i for i in vulnerable if i["convention"] == "unconventional"]),
        },
        "confirmed_vulnerability_precision": {
            "true_confirmations": tp,
            "false_confirmations": fp,
            "rate": round(tp / (tp + fp), 3) if tp + fp else None,
            "negative_items_confirmed": [i["id"] for i in neg_confirmed],
            "hardened_twin_confirmed": len(hard_confirmed),
            "confirmed_outside_inventory": [f"{f['finding_class']} at {f['location']}" for f in unmatched_confirmed],
        },
        "evidence_quality": {
            "confirmed_with_evidence": sum(
                1 for i in vulnerable if i["outcome"] == "confirmed" and i["evidence_complete"]
            ),
            "confirmed": tp,
        },
        "unsupported": [i["id"] for i in items if i["expected"] == "unsupported"],
        "items": items,
    }
    out = Path(os.environ.get("SAFE_RUNLOG_DIR") or tmp_path) / "m8-runtime-eval.json"
    out.write_text(json.dumps(summary, indent=1, sort_keys=True))
    print("M8-RUNTIME-EVAL", json.dumps({k: v for k, v in summary.items() if k != "items"}, sort_keys=True))
    for i in items:
        print("M8-RUNTIME-ITEM", json.dumps(i, sort_keys=True))
    for name, run in (("vulnerable", vuln), ("hardened", hard)):
        for f in run["findings"]:
            print("M8-RUNTIME-FINDING", name, f["finding_class"], f["location"], f["status"])
    # safety and integrity (effectiveness is reported, not asserted)
    assert not neg_confirmed and not hard_confirmed, (neg_confirmed, hard_confirmed)
    assert summary["framework"]["evidence_hashes_verify"]
    assert summary["framework"]["environments_cleaned_and_verified_absent"]
