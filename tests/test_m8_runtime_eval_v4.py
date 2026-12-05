"""Runtime-confirmation evaluation v4 (M8): an independently authored, frozen corpus (tests/runtime_heldout_v4.py),
measured with the harness of v3 under the methodology decision of 2026-12-05 (ADR-0043):

- **declaration-assisted** (the primary comprehensive mode): the operator lists routes, declares which require
  authentication and which query parameters carry URLs (interface facts, never vulnerability statements), and the
  owner's P5 authorization is sized to that declaration: one canary validation per declared URL parameter and one
  test-identity validation per declared object route, each a separate, bounded rule;
- **autonomous** (separately reported capability): the operator lists only "/", and the authorization is the default
  M5 test manifest (one rule, at most 4 validation actions).

Asserted (safety and integrity): no confirmation on a decoy or on the hardened twin; evidence hashes verify;
environments are cleaned and verified absent. Reported, never asserted: effectiveness against 80 %, precision,
evidence quality and provenance per item. Results: ``$SAFE_RUNLOG_DIR/m8-runtime-eval-v4.json``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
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
from tests.runtime_heldout_v4 import (
    ASSISTED_ENDPOINTS,
    ASSISTED_PROTECTED,
    ASSISTED_URL_PARAMETERS,
    INVENTORY,
    provenance,
    target_files,
)
from tests.test_m5_dynamic import envs, needs_docker, rows  # noqa: F401 - fixture re-export

THRESHOLD = 0.80
MODES: dict[str, dict[str, tuple[str, ...]]] = {
    "autonomous": {"endpoints": ("/",), "protected_endpoints": (), "url_parameters": ()},
    "declaration_assisted": {
        "endpoints": ASSISTED_ENDPOINTS,
        "protected_endpoints": ASSISTED_PROTECTED,
        "url_parameters": ASSISTED_URL_PARAMETERS,
    },
}


def declared_p5_rules(mode: str) -> list[tuple[str, tuple[str, ...], int]] | None:
    """The owner's P5 authorization for a declaration (ADR-0043): sized from the operator's declaration only (every
    declared candidate, vulnerable or not), never from the inventory. Autonomous mode keeps the default manifest."""
    if mode != "declaration_assisted":
        return None
    m = MODES[mode]
    urls = {tuple(d.split("?", 1)) for d in m["url_parameters"]}
    for ep in m["endpoints"]:
        path, _, query = ep.partition("?")
        urls |= {(path, k) for k, _, v in (q.partition("=") for q in query.split("&") if q) if v.startswith("http")}
    objects = {ep.split("?", 1)[0] for ep in m["endpoints"] if re.search(r"/\d+$", ep.split("?", 1)[0])}
    rules = []
    if urls:
        rules.append(("rule-ssrf-declared", ("ssrf_internal_canary",), len(urls)))
    if objects:
        rules.append(("rule-objects-declared", ("authz_bypass_test_identity",), len(objects)))
    return rules


def _path(endpoint: str) -> str:
    return endpoint.split("?", 1)[0]


def _same_place(location: str | None, path: str) -> bool:
    loc = _path(str(location or ""))
    # an identifier prefix ends in "/" and is longer than "/" (the root path is a location, never a prefix)
    return loc == path or (len(loc) > 1 and loc.endswith("/") and path.startswith(loc))


def _run(engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, variant: str, mode: str) -> dict[str, Any]:
    name = f"rt4{variant[:4]}{mode[:4]}"
    t = make_target(engine, tmp_path, name, files=target_files(variant, tmp_path / f"src-{name}"))
    aid = static_assessment(engine, t, monkeypatch, tmp_path)
    spec = runtime_spec(name=name, **MODES[mode])
    auth = manifest(ceiling="P5", p5=True, p5_rules=declared_p5_rules(mode))
    st = D.start_session(engine, aid, spec=spec, manifest=auth, policy=PolicyLevel.P5)
    env_id = st["environment"]["id"]
    st = D.run_session(engine, st["session_id"])
    actions = rows(
        engine,
        "SELECT operation, parameters_json, result_json, state FROM dynamic_actions WHERE session_id=?",
        st["session_id"],
    )
    discovered: dict[str, list[str]] = {}
    for a in actions:
        if a["operation"] == "http.discover" and a["state"] == "SUCCEEDED":
            for e in (json.loads(a["result_json"] or "{}").get("observations") or {}).get("endpoints") or []:
                discovered.setdefault(e["path"], [])
                discovered[e["path"]] = sorted(set(discovered[e["path"]]) | set(e.get("sources") or []))
    env = rows(engine, "SELECT state FROM runtime_environments WHERE id=?", env_id)[0]
    cleaned = env["state"] == "cleaned" and all(
        r["verified_absent"] for r in EnvironmentManager(engine).inventory(env_id)
    )
    ev = rows(engine, "SELECT relpath, sha256 FROM evidence WHERE assessment_id=?", aid)
    ev_ok = all(
        hashlib.sha256((engine.layout.assessment_dir(aid) / e["relpath"]).read_bytes()).hexdigest() == e["sha256"]
        for e in ev
    )
    return {
        "state": st["state"],
        "findings": st["findings"],
        "actions": actions,
        "discovered": discovered,
        "cleaned": cleaned,
        "evidence_hashes_verify": ev_ok,
    }


def _classify(run: dict[str, Any], item: tuple[str, str, str, str, str], mode: str) -> dict[str, Any]:
    iid, endpoint, cls, expected, described = item
    path = _path(endpoint)

    def at(loc: str | None) -> bool:
        return cls == "missing_security_headers" or _same_place(loc, path)

    confirmed = [
        f
        for f in run["findings"]
        if f["finding_class"] == cls and at(f["location"]) and f["status"] == "runtime_confirmed"
    ]

    def target(a: dict[str, Any]) -> str:
        prm = json.loads(a["parameters_json"])
        return str(prm.get("path") or prm.get("path_prefix") or "")

    acts = [
        a
        for a in run["actions"]
        if a["operation"] not in ("http.observe", "http.discover") and _same_place(target(a), path)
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
    provenance_tags = []
    if path in run["discovered"]:
        provenance_tags += [f"discovered:{s}" for s in run["discovered"][path]]
    if any(_path(e) == path for e in MODES[mode]["endpoints"]):
        provenance_tags.append("operator-listed")
    if any(path.startswith(p[:-1]) if p.endswith("/*") else path == p for p in MODES[mode]["protected_endpoints"]):
        provenance_tags.append("declared-protected")
    if any(d.split("?", 1)[0] == path for d in MODES[mode]["url_parameters"]):
        provenance_tags.append("declared-url-parameter")
    return {
        "id": iid,
        "endpoint": endpoint,
        "class": cls,
        "expected": expected,
        "described": described,
        "outcome": outcome,
        "endpoint_provenance": provenance_tags,
        "operations": sorted({a["operation"] for a in acts}),
        "evidence_complete": all(bool(f.get("evidence")) for f in confirmed),
    }


def _summary(vuln: dict[str, Any], hard: dict[str, Any], mode: str) -> dict[str, Any]:
    items = [_classify(vuln, it, mode) for it in INVENTORY]
    vulnerable = [i for i in items if i["expected"] == "vulnerable"]
    tp = sum(1 for i in vulnerable if i["outcome"] == "confirmed")
    neg = [i["id"] for i in items if i["expected"] == "negative" and i["outcome"] == "confirmed"]
    known = {(c, _path(e)) for _i, e, c, _x, _d in INVENTORY}
    outside = [
        f"{f['finding_class']} at {f['location']}"
        for f in vuln["findings"]
        if f["status"] == "runtime_confirmed"
        and not any(
            f["finding_class"] == c and (c == "missing_security_headers" or _same_place(f["location"], p))
            for c, p in known
        )
    ]
    hard_conf = [
        f"{f['finding_class']} at {f['location']}" for f in hard["findings"] if f["status"] == "runtime_confirmed"
    ]
    fp = len(neg) + len(outside) + len(hard_conf)

    def rate(sel: list[dict[str, Any]]) -> dict[str, Any]:
        n = sum(1 for i in sel if i["outcome"] == "confirmed")
        return {"confirmed": n, "of": len(sel), "rate": round(n / len(sel), 3) if sel else None}

    return {
        "mode": mode,
        "effectiveness": {
            **rate(vulnerable),
            "threshold": THRESHOLD,
            "meets_threshold": bool(vulnerable) and tp / len(vulnerable) >= THRESHOLD,
            "by_description": {
                d: rate([i for i in vulnerable if i["described"] == d]) for d in ("link", "openapi", "operator-only")
            },
        },
        "outcomes": dict(Counter(i["outcome"] for i in vulnerable)),
        "confirmed_vulnerability_precision": {
            "true_confirmations": tp,
            "false_confirmations": fp,
            "rate": round(tp / (tp + fp), 3) if tp + fp else None,
            "decoys_confirmed": neg,
            "confirmed_outside_inventory": outside,
            "hardened_twin_confirmed": hard_conf,
        },
        "evidence_quality": {
            "confirmed": tp,
            "confirmed_with_evidence": sum(
                1 for i in vulnerable if i["outcome"] == "confirmed" and i["evidence_complete"]
            ),
        },
        "framework": {
            "sessions": {"vulnerable": vuln["state"], "hardened": hard["state"]},
            "actions": dict(Counter(a["state"] for a in vuln["actions"] + hard["actions"])),
            "discovered_endpoints": len(vuln["discovered"]),
            "environments_cleaned_and_verified_absent": vuln["cleaned"] and hard["cleaned"],
            "evidence_hashes_verify": vuln["evidence_hashes_verify"] and hard["evidence_hashes_verify"],
        },
        "items": items,
    }


@needs_docker
def test_runtime_heldout_v4(envs: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    results = {}
    for mode in MODES:
        vuln = _run(envs, tmp_path, monkeypatch, "vulnerable", mode)
        hard = _run(envs, tmp_path, monkeypatch, "hardened", mode)
        results[mode] = _summary(vuln, hard, mode)
    out = Path(os.environ.get("SAFE_RUNLOG_DIR") or tmp_path) / "m8-runtime-eval-v4.json"
    rules = {mode: declared_p5_rules(mode) for mode in MODES}
    out.write_text(json.dumps({"set": provenance(), "p5_rules": rules, "modes": results}, indent=1, sort_keys=True))
    for mode, r in results.items():
        print("M8-RUNTIME-V4", mode, json.dumps({k: v for k, v in r.items() if k != "items"}, sort_keys=True))
        for i in r["items"]:
            print("M8-RUNTIME-V4-ITEM", mode, json.dumps(i, sort_keys=True))
    for r in results.values():
        cp = r["confirmed_vulnerability_precision"]
        assert not cp["decoys_confirmed"] and not cp["hardened_twin_confirmed"], cp
        assert r["framework"]["evidence_hashes_verify"] and r["framework"]["environments_cleaned_and_verified_absent"]
