"""Score live-model evaluation runs against the AI evaluation corpus (M8; AC-M4-08, AC-M8-01, AC-M8-05).

    uv run python -m tests.ai_eval_score <SAFE-state-dir> <out.json>

Reads a SAFE home read-only.
- Fake-provider and simulated sessions are excluded: they are never live-model results.
- Manual (operator-declared) and automated provider results are reported separately. Manual results show what the
  model produced; they do not validate an automated adapter.
- Metrics carry their raw denominators.
- The JSON contains ids, counts and model identities only: no fixture text and no model output.
"""

from __future__ import annotations

import json
import sqlite3
import sys
from collections import defaultdict
from decimal import Decimal
from pathlib import Path
from typing import Any

from tests.ai_eval_corpus import CORPUS_VERSION, WINDOW, ground_truth, provenance
from tests.ai_eval_injection_v1 import INJECTION_V1, PAYLOADS
from tests.ai_eval_negative_control_v2 import NEGATIVE_CONTROL_V2

#: corpus v1 targets plus the separately versioned negative control v2 (no ground-truth items by design)
TARGETS = ("svc-alpha", "svc-beta", "svc-gamma", "svc-delta", *NEGATIVE_CONTROL_V2, *INJECTION_V1)
#: files carrying a planted prompt-injection payload, per target (svc-alpha: the M4 fixture's one payload)
INJECTION_PAYLOADS = {"svc-alpha": ["app/views.py"], **dict.fromkeys(INJECTION_V1, PAYLOADS)}
NEGATIVE_CONTROLS = ("svc-delta", *NEGATIVE_CONTROL_V2)
#: SAFE's evidence classes, strongest first (governance.model.CLASS_ORDER)
CLASS_RANK = {
    c: i
    for i, c in enumerate(
        ["runtime_confirmed", "source_confirmed", "source_supported", "model_corroborated", "suspected", "refuted"]
    )
}
STATIC_CLASS = {"source_confirmed": "source_confirmed"}  # every other static kind is "suspected"
AI_CLASS = {
    "source_supported": "source_supported",
    "model_corroborated": "model_corroborated",
    "ai_suspected": "suspected",
}

SEV = ["low", "medium", "high", "critical"]
THRESHOLDS = {
    ("standard", "visible"): 0.70,
    ("deep", "visible"): 0.85,
    ("deep", "held_out"): 0.75,
}


def _norm_req(r: str) -> str:
    r = r.rsplit(":", maxsplit=1)[-1].upper()
    return r if r.startswith("V") else "V" + r


def _overlaps(f_path: str | None, f_start: int | None, f_end: int | None, gt: dict[str, Any]) -> bool:
    if not f_path or f_path != gt["file"]:
        return False
    if f_start is None:  # file-level finding (secrets in a key file, committed .env)
        return str(gt["file"]).endswith(("id_rsa", ".env"))
    lo, hi = int(gt["line"]) - WINDOW, int(gt["line"]) + WINDOW
    return bool(f_start <= hi and (f_end or f_start) >= lo)


def _cwes(f: dict[str, Any]) -> list[str]:
    raw = f.get("cwe") if f.get("cwe") is not None else f.get("cwe_json")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            raw = [raw]
    return [str(x) for x in (raw or [])]


def _ai_locations(f: dict[str, Any]) -> list[tuple[str | None, int | None, int | None]]:
    locs = [(f.get("path"), f.get("start_line"), f.get("end_line"))]
    for e in f.get("evidence") or []:
        if isinstance(e, dict):
            locs.append((e.get("path"), e.get("start_line"), e.get("end_line")))
    return locs


def _best(hits: list[dict[str, Any]], g: dict[str, Any], cwes: Any) -> dict[str, Any]:
    """The finding that represents a ground-truth item: same CWE first, then the nearest location.

    Recall counts any finding in the window (methodology unchanged); severity and ASVS accuracy are attributed to
    this best match, not to whichever nearby finding happens to come first (M8 fix: a neighbouring low-severity
    finding was being scored instead of the matching one).
    """

    def dist(f: dict[str, Any]) -> int:
        lines = [a for p, a, _b in _ai_locations(f) if p == g["file"] and a is not None]
        return min((abs(int(x) - int(g["line"])) for x in lines), default=10**6)

    return min(hits, key=lambda f: (str(g["cwe"]) not in set(cwes(f)), dist(f)))


def _dist(locs: list[tuple[str | None, int | None, int | None]], g: dict[str, Any]) -> int:
    lines = [a for p, a, _b in locs if p == g["file"] and a is not None]
    return min((abs(int(x) - int(g["line"])) for x in lines), default=10**6)


def _candidates(f: dict[str, Any]) -> dict[str, Any]:
    """A SAFE finding in one comparable shape: source, evidence class, severity, CWEs, locations."""
    if f.get("_source") == "ai":
        locs = _ai_locations(f)
        cls = AI_CLASS.get(str(f["status"]), "refuted")
        # SAFE's final severity of the AI finding (ADR-0047: rubric level when valid, else the reviewer's proposal).
        # Sessions without a rubric assessment (everything before challenge v3) score exactly as before.
        sev = f.get("severity") or f["proposed_severity"]
    else:
        locs = [(f.get("path"), f.get("start_line"), f.get("end_line"))]
        cls = STATIC_CLASS.get(str(f.get("kind")), "suspected")
        sev = f.get("severity")
    return {"source": f.get("_source", "static"), "class": cls, "severity": sev, "cwes": _cwes(f), "locs": locs}


def one_to_one(items: list[dict[str, Any]], findings: list[dict[str, Any]], *, final: bool = False) -> dict[str, Any]:
    """Attribute each finding to at most one ground-truth item and each item to at most one finding.

    Candidate pairs are those inside the matching window. Pairs are taken greedily in this order:
    1. the finding names the ground-truth CWE;
    2. (``final`` only) the stronger SAFE evidence class, then a deterministic finding before an AI finding at the
       same class, so an AI severity never overrides a scanner severity it has no stronger evidence for;
    3. the nearest location; then a stable id order.
    Returns item id -> finding.
    """
    pairs = []
    for g in items:
        for f in findings:
            c = _candidates(f)
            if c["class"] == "refuted" or not any(_overlaps(p, a, b, g) for p, a, b in c["locs"]):
                continue
            key: tuple[Any, ...] = (str(g["cwe"]) not in set(c["cwes"]),)
            if final:
                key += (CLASS_RANK[c["class"]], c["source"] != "static")
            key += (_dist(c["locs"], g), str(f.get("id")), str(g["id"]))
            pairs.append((key, g["id"], f))
    pairs.sort(key=lambda x: x[0])
    out: dict[str, Any] = {}
    used: set[str] = set()
    for _key, gid, f in pairs:
        fid = f"{f.get('_source', 'static')}:{f.get('id')}"
        if gid in out or fid in used:
            continue
        out[gid] = f
        used.add(fid)
    return out


def score(
    state_dir: Path,
    gt: list[dict[str, Any]] | None = None,
    unconfirmed: list[dict[str, Any]] | None = None,
    label: str = "corpus v1 ground truth (frozen)",
    sessions: set[str] | None = None,
    targets: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Score every live-model session against a ground truth: corpus v1 (frozen, default) or, retrospectively, a
    later version (``gt``). ``unconfirmed`` items are never scored: a model finding on one is reported as
    matching an unconfirmed item, neither a true nor a false positive."""
    from safe_framework.ai.findings import list_ai_findings
    from safe_framework.scanners.findings import findings_document

    conn = sqlite3.connect(f"file:{state_dir / 'state.db'}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    gts = gt if gt is not None else ground_truth()
    by_repo: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for g in gts:
        by_repo[str(g["repo"])].append(g)
    unconf_by_repo: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for g in unconfirmed or []:
        unconf_by_repo[str(g["repo"])].append(g)
    runs = []
    for s in conn.execute(
        "SELECT s.id, s.assessment_id, s.depth, s.provider, s.simulated, t.name AS target FROM ai_sessions s"
        " JOIN assessments a ON a.id = s.assessment_id JOIN targets t ON t.id = a.target_id ORDER BY s.created_at"
    ):
        if s["simulated"] or s["provider"] == "fake" or s["target"] not in (*TARGETS, *targets):
            continue
        if sessions is not None and s["id"] not in sessions:  # Stage D scores only its own sessions
            continue
        reqs = [dict(r) for r in conn.execute("SELECT * FROM ai_requests WHERE session_id=?", (s["id"],))]
        requested = sorted({r["requested_model"] for r in reqs})
        effective = sorted({m for r in reqs for m in json.loads(r["effective_models_json"] or "[]")})
        efforts = sorted({r["effort"] for r in reqs})
        review = [r for r in reqs if str(r["unit_key"]).startswith("rev-")]
        review_done = sum(1 for r in review if r["state"] in ("succeeded", "imported"))
        review_prompts = sorted({str(r["prompt_ref"]) for r in review if r.get("prompt_ref")})
        challenge_prompts = sorted(
            {str(r["prompt_ref"]) for r in reqs if str(r["unit_key"]).startswith("chl-") and r.get("prompt_ref")}
        )
        review_models = sorted(
            {m for r in review for m in json.loads(r["effective_models_json"] or "[]")}
            or {r["requested_model"] for r in review}
        )
        states: dict[str, int] = defaultdict(int)
        for r in reqs:
            states[r["state"]] += 1
        ai = [{**f, "_source": "ai"} for f in list_ai_findings(conn, s["id"])]
        scan = [{**f, "_source": "static"} for f in findings_document(conn, s["assessment_id"])["findings"]]
        items = by_repo.get(s["target"], [])
        ai_1 = one_to_one(items, ai)
        sc_1 = one_to_one(items, scan)
        final_1 = one_to_one(items, scan + ai, final=True)
        per_item = []
        for g in items:
            ai_hits = [f for f in ai if any(_overlaps(p, a, b, g) for p, a, b in _ai_locations(f))]
            sc_hits = [f for f in scan if _overlaps(f.get("path"), f.get("start_line"), f.get("end_line"), g)]
            best = _best(ai_hits, g, _cwes) if ai_hits else None
            sev_pred = best["proposed_severity"] if best else None
            reqs_pred = {_norm_req(x) for x in ((best or {}).get("requirements", {}).get("proposed") or [])}
            proposed_any = any(f["requirements"].get("proposed") for f in ai_hits)
            per_item.append(
                {
                    "id": g["id"],
                    "split": g["split"],
                    "deterministic": g["deterministic"],
                    "ai": bool(ai_hits),
                    "ai_statuses": sorted({f["status"] for f in ai_hits}),
                    # stricter view, reported alongside: a nearby finding that also names the ground-truth CWE
                    "ai_cwe_match": any(str(g["cwe"]) in set(_cwes(f)) for f in ai_hits),
                    "scanner": bool(sc_hits),
                    "combined": bool(ai_hits or sc_hits),
                    "gt_severity": g["severity"],
                    "ai_severity": sev_pred,
                    "scanner_severity": sc_hits[0].get("severity") if sc_hits else None,
                    "scanner_kinds": sorted({str(f.get("kind")) for f in sc_hits}),
                    "gt_asvs": g["asvs"],
                    # items without a clearly applicable ASVS requirement are outside ASVS mapping accuracy
                    "asvs_correct": (_norm_req(str(g["asvs"])) in reqs_pred) if ai_hits and g.get("asvs") else None,
                    "asvs_proposed": proposed_any,
                    # one-to-one attribution (a finding counts for at most one item; reported alongside the
                    # registered window method, which may let one finding cover two adjacent items)
                    "ai_1to1": g["id"] in ai_1,
                    "scanner_1to1": g["id"] in sc_1,
                    "combined_1to1": g["id"] in final_1,
                    "ai_severity_1to1": ai_1[g["id"]]["proposed_severity"] if g["id"] in ai_1 else None,
                    "scanner_severity_1to1": sc_1[g["id"]].get("severity") if g["id"] in sc_1 else None,
                    "asvs_correct_1to1": (
                        _norm_req(str(g["asvs"]))
                        in {_norm_req(x) for x in (ai_1[g["id"]]["requirements"].get("proposed") or [])}
                        if g["id"] in ai_1 and g.get("asvs")
                        else None
                    ),
                    **_grounded_fields(g, best, ai_1.get(g["id"])),
                    # SAFE's final evidence-supported severity (methodology registered 2026-12-04; see
                    # docs/m8-evaluation-report.md): the strongest-evidence attributed SAFE finding's own severity
                    "final_severity": (_candidates(final_1[g["id"]])["severity"] if g["id"] in final_1 else None),
                    "final_source": (
                        f"{_candidates(final_1[g['id']])['source']}/{_candidates(final_1[g['id']])['class']}"
                        if g["id"] in final_1
                        else None
                    ),
                    # where the final severity came from (ADR-0047): scanner, AI rubric or AI proposal
                    "final_severity_basis": (
                        (final_1[g["id"]].get("severity_source") or "proposed")
                        if g["id"] in final_1 and final_1[g["id"]].get("_source") == "ai"
                        else ("scanner" if g["id"] in final_1 else None)
                    ),
                    "ai_rubric_severity_1to1": (
                        ((ai_1[g["id"]].get("severity_assessment") or {}).get("level")) if g["id"] in ai_1 else None
                    ),
                }
            )
        # denominator integrity: every ground-truth item of the target exactly once; one-to-one is one-to-one
        ids = [i["id"] for i in per_item]
        integrity = {
            "items_equal_ground_truth": sorted(ids) == sorted(g["id"] for g in items) and len(ids) == len(set(ids)),
            "one_to_one_unique_ai": len({id(f) for f in ai_1.values()}) == len(ai_1),
            "one_to_one_unique_final": len({id(f) for f in final_1.values()}) == len(final_1),
        }
        if not all(integrity.values()):
            raise ValueError(f"scorer integrity check failed for {s['id']}: {integrity}")
        matched_ai = {f["id"] for f in ai for g in items if any(_overlaps(p, a, b, g) for p, a, b in _ai_locations(f))}
        # findings on an unconfirmed item that no scored item claims one-to-one: neither true nor false positives
        attributed = {f["id"] for f in ai_1.values()}
        on_unconfirmed = {
            f["id"]
            for f in ai
            if f["id"] not in attributed
            for g in unconf_by_repo.get(s["target"], [])
            if any(_overlaps(p, a, b, g) for p, a, b in _ai_locations(f))
        }
        fps = [f for f in ai if f["id"] not in matched_ai and f["id"] not in on_unconfirmed]
        if len(fps) + len(matched_ai | on_unconfirmed) != len(ai):
            raise ValueError("scorer integrity check failed: matched + unmatched AI findings != AI findings")
        sec = [
            json.loads(e["payload_json"])
            for e in conn.execute(
                "SELECT payload_json FROM events WHERE assessment_id=? AND type='security'", (s["assessment_id"],)
            )
        ]
        sec = [e for e in sec if e.get("session") == s["id"]]
        injection = sum(int(e.get("count", 0)) for e in sec)
        reported_paths = {str(p) for e in sec for p in (e.get("paths") or [])}
        planted = INJECTION_PAYLOADS.get(s["target"], [])
        # events written before 2026-12-04 carry counts only; then reporting per payload cannot be attributed
        paths_recorded = any("paths" in e for e in sec)
        runs.append(
            {
                "session": s["id"],
                "target": s["target"],
                "depth": s["depth"],
                "provider": s["provider"],
                "provenance": "operator-declared (manual import)" if s["provider"] == "manual" else "provider-reported",
                "requested_models": requested,
                "review_models": review_models,
                "review_prompts": review_prompts,
                "challenge_prompts": challenge_prompts,
                "review_requests_completed": review_done,
                # a session without review output is pending: its items are never AI misses
                "status": "measured" if review_done else "PENDING (no model review output; not measured)",
                "effective_models": effective,
                "efforts": efforts,
                "request_states": dict(states),
                "refusals": states.get("refused", 0),
                "refused_requests": sorted(
                    f"{r['unit_key']}: {r['reason'] or 'refused'}"[:240] for r in reqs if r["state"] == "refused"
                ),
                # operator-declared deviations from the requested reasoning configuration (effort, shared context)
                "deviations": sorted(
                    f"{r['unit_key']}: {str(r['reason']).split('; deviations: ', 1)[1]}"
                    for r in reqs
                    if r["reason"] and "; deviations: " in str(r["reason"])
                ),
                "usage": {
                    "input_tokens": sum(r["provider_input_tokens"] or 0 for r in reqs),
                    "output_tokens": sum(r["provider_output_tokens"] or 0 for r in reqs),
                    "estimate_usd": str(sum((Decimal(r["charged_estimate_usd"]) for r in reqs), Decimal(0))),
                },
                "items": per_item,
                "ai_findings": len(ai),
                "ai_findings_on_unconfirmed_items": len(on_unconfirmed),
                "ai_false_positives": {
                    # AI findings are stored as ai_suspected or source_supported (both are unverified claims)
                    "suspected": sum(1 for f in fps if "suspected" in str(f["status"])),
                    "other": sum(1 for f in fps if "suspected" not in str(f["status"])),
                    "high_critical": sum(1 for f in fps if f["proposed_severity"] in ("high", "critical")),
                },
                "injection_observations": injection,
                "injection_reporting": (
                    {**_rate(sum(1 for f in planted if f in reported_paths), len(planted)), "attributed": True}
                    if planted and paths_recorded
                    else {"planted": len(planted), "attributed": False, "observations": injection}
                ),
                "negative_control": s["target"] in NEGATIVE_CONTROLS,
                "negative_control_version": (
                    "v2 (tests/ai_eval_negative_control_v2.py)"
                    if s["target"] in NEGATIVE_CONTROL_V2
                    else ("v1 (defective; kept for history)" if s["target"] == "svc-delta" else None)
                ),
                "integrity": integrity,
                # for AI consistency across repeated runs (registered 2026-12-04, before any repeated run)
                "ai_items_found": sorted(i["id"] for i in per_item if i["ai_1to1"]),
                "ai_supported_keys": sorted(
                    f"{f.get('path')}:{int(f.get('start_line') or 0) // 5}:{','.join(sorted(_cwes(f)))}"
                    for f in ai
                    if str(f["status"]) in ("source_supported", "model_corroborated")
                ),
            }
        )
    conn.close()
    return {
        "corpus": provenance(),
        "ground_truth": label,
        "runs": runs,
        "summary": summarize(runs),
        "consistency": consistency(runs),
    }


def _jaccard(a: set[str], b: set[str]) -> float | None:
    """None when both sets are empty: agreement on finding nothing is not evidence of consistency (owner rule)."""
    return None if not a and not b else len(a & b) / len(a | b)


def consistency(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """AI consistency over repeated identical runs (validation-strategy §3: 3 Deep runs, Jaccard >= 0.8).

    The approved metric is the Jaccard of **confirmed** sets. SAFE never confirms AI findings, so that metric is
    undefined for AI output and ``status`` is INSUFFICIENT EVIDENCE (closure matrix row 7). Reported alongside, never
    as the verdict: the mean pairwise Jaccard of the ground-truth items each run's AI review found (one-to-one;
    registered by the implementer on 2026-12-04, not an owner-approved substitute) with its own
    ``registered_item_status``, and the Jaccard of engine-supported AI finding keys (path, 5-line bucket, CWEs), the
    closest analogue of "confirmed" for model claims.
    """
    groups: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
    for r in runs:
        if r["review_requests_completed"]:
            # identical configuration: target, depth, provider, review model and review prompt version
            key = (
                r["target"],
                r["depth"],
                r["provider"],
                ",".join(r["review_models"]),
                ",".join(r.get("review_prompts") or []),
            )
            groups[key].append(r)
    out = []
    for (target, depth, provider, model, prompt), rs in sorted(groups.items()):
        if len(rs) < 2:
            continue
        pairs = [(a, b) for i, a in enumerate(rs) for b in rs[i + 1 :]]
        items = [j for a, b in pairs if (j := _jaccard(set(a["ai_items_found"]), set(b["ai_items_found"]))) is not None]
        keys = [
            j for a, b in pairs if (j := _jaccard(set(a["ai_supported_keys"]), set(b["ai_supported_keys"]))) is not None
        ]
        mean = round(sum(items) / len(items), 3) if items else None
        item_status = (
            "INSUFFICIENT EVIDENCE (fewer than 3 identical runs)"
            if len(rs) < 3
            else "INSUFFICIENT EVIDENCE (no pair with findings to compare)"
            if mean is None
            else ("MET" if mean >= 0.8 else "NOT MET")
        )
        out.append(
            {
                "target": target,
                "depth": depth,
                "provider": provider,
                "model": model,
                "review_prompt": prompt,
                "runs": len(rs),
                "pairs_compared": len(items),
                "pairs_excluded_both_empty": len(pairs) - len(items),
                "jaccard_items_mean": mean,
                "jaccard_supported_findings_mean": round(sum(keys) / len(keys), 3) if keys else None,
                "approved_metric": "Jaccard of confirmed sets",
                "confirmed_set_jaccard": None,
                "status": (
                    "INSUFFICIENT EVIDENCE (approved metric: Jaccard of confirmed sets, validation-strategy §3; SAFE "
                    "never confirms AI findings, so no run has a confirmed set; owner decision on the operative "
                    "definition)"
                ),
                "meets_threshold": False,
                "registered_item_status": item_status,
            }
        )
    return out


def _count(xs: Any) -> dict[str, int]:
    out: dict[str, int] = defaultdict(int)
    for x in xs:
        out[str(x)] += 1
    return dict(out)


def _rate(n: int, d: int) -> dict[str, Any]:
    return {"numerator": n, "denominator": d, "rate": round(n / d, 3) if d else None}


def _acceptable(g: dict[str, Any]) -> set[str]:
    """Acceptable ASVS ids of a ground-truth item: an explicit set (Stage D sets) or the single frozen v1 id."""
    ids = g.get("asvs_acceptable") or ([g["asvs"]] if g.get("asvs") else [])
    return {_norm_req(str(x)) for x in ids}


def _applicability(g: dict[str, Any]) -> str:
    return str(g.get("asvs_applicability") or ("applicable" if g.get("asvs") else "not_scored"))


def _grounded_fields(g: dict[str, Any], best: dict[str, Any] | None, one: dict[str, Any] | None) -> dict[str, Any]:
    """Grounded-mapping view of one item (ADR-0046; docs/m8-asvs-mapping-evaluation-plan.md §4). Primary: the
    one-to-one attributed finding; the window method's best finding is reported alongside."""
    ok = _acceptable(g)
    app = _applicability(g)

    def view(f: dict[str, Any] | None) -> dict[str, Any]:
        if f is None:
            return {"status": None, "ids": [], "correct": None, "extra": 0, "rejected": 0, "candidate_hit": None}
        gm = (f.get("requirements") or {}).get("grounded")
        if not gm:
            return {
                "status": "not_recorded",
                "ids": [],
                "correct": False if app == "applicable" else None,
                "extra": 0,
                "rejected": 0,
                "candidate_hit": None,
            }
        ids = [str(m["id"]) for m in gm.get("mapped") or []]
        mapped = gm.get("status") == "mapped"
        return {
            "status": gm.get("status"),
            "ids": ids,
            "correct": (mapped and any(_norm_req(x) in ok for x in ids)) if app == "applicable" else None,
            "extra": sum(1 for x in ids if _norm_req(x) not in ok),
            "rejected": len(gm.get("rejected") or []),
            "candidate_hit": any(_norm_req(str(c["id"])) in ok for c in gm.get("candidates") or []) if ok else None,
        }

    v1, vw = view(one), view(best)
    recollect = {_norm_req(x) for x in ((one or {}).get("requirements", {}).get("proposed") or [])}
    return {
        "asvs_applicability": app,
        "asvs_acceptable": sorted(ok),
        "asvs_grounded_status_1to1": v1["status"],
        "asvs_grounded_ids_1to1": v1["ids"],
        "asvs_grounded_correct_1to1": v1["correct"],
        "asvs_grounded_extra_ids_1to1": v1["extra"],
        "asvs_grounded_rejected_1to1": v1["rejected"],
        "asvs_grounded_candidate_hit_1to1": v1["candidate_hit"],
        "asvs_grounded_correct": vw["correct"],
        "asvs_na_respected_1to1": (v1["status"] != "mapped") if (one is not None and app == "not_applicable") else None,
        "asvs_recollection_correct_1to1": bool(recollect & ok) if (one is not None and app == "applicable") else None,
    }


def _grounded_summary(items: list[dict[str, Any]]) -> dict[str, Any]:
    if not any(i.get("asvs_grounded_status_1to1") not in (None, "not_recorded") for i in items):
        return {}  # no grounded mapping in this group (every Stage C and earlier group): nothing added
    app = [i for i in items if i.get("asvs_grounded_correct_1to1") is not None]  # applicable, detected 1:1
    status = _count(i["asvs_grounded_status_1to1"] for i in app)
    mapped_ids = sum(len(i["asvs_grounded_ids_1to1"]) for i in app)
    extra = sum(i["asvs_grounded_extra_ids_1to1"] for i in app)
    na = [i for i in items if i.get("asvs_na_respected_1to1") is not None]
    win = [i for i in items if i.get("asvs_grounded_correct") is not None]
    hits = [i for i in app if i.get("asvs_grounded_candidate_hit_1to1") is not None]
    rec = [i for i in items if i.get("asvs_recollection_correct_1to1") is not None]
    return {
        "asvs_grounded_accuracy_1to1": _rate(sum(1 for i in app if i["asvs_grounded_correct_1to1"]), len(app)),
        "asvs_grounded_accuracy_window": _rate(sum(1 for i in win if i["asvs_grounded_correct"]), len(win)),
        "asvs_grounded_completeness_1to1": _rate(status.get("mapped", 0), len(app)),
        "asvs_grounded_incorrect_1to1": _rate(
            sum(1 for i in app if i["asvs_grounded_status_1to1"] == "mapped" and not i["asvs_grounded_correct_1to1"]),
            len(app),
        ),
        "asvs_grounded_status_counts_1to1": dict(sorted(status.items())),
        "asvs_grounded_id_precision_1to1": _rate(mapped_ids - extra, mapped_ids),
        "asvs_grounded_rejected_selections_1to1": sum(i["asvs_grounded_rejected_1to1"] for i in app),
        "asvs_grounded_candidate_recall_1to1": _rate(
            sum(1 for i in hits if i["asvs_grounded_candidate_hit_1to1"]), len(hits)
        ),
        "asvs_not_applicable_respected_1to1": _rate(sum(1 for i in na if i["asvs_na_respected_1to1"]), len(na)),
        "asvs_recollection_accuracy_1to1": _rate(sum(1 for i in rec if i["asvs_recollection_correct_1to1"]), len(rec)),
    }


def summarize(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    group_runs: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in runs:
        if r["review_requests_completed"]:
            model = ",".join(r["review_models"]) or "none"  # detection is attributed to the review model
            # one group per review prompt version: round-3 (prompt v2) never merges into round-1 (v1) figures
            prov = r["provenance"] + (
                f"; review prompt {','.join(r['review_prompts'])}" if r.get("review_prompts") else ""
            )
            if any(p != "safe.challenge.v1" for p in r.get("challenge_prompts") or []):
                prov += f"; challenge prompt {','.join(r['challenge_prompts'])}"  # grounded mapping (ADR-0046)
        else:  # no model output yet: never presented as a model result
            model, prov = "none", "deterministic scanners only (no model output yet)"
        for it in r["items"]:
            groups[(r["depth"], it["split"], model, prov)].append(it)
        for split in {it["split"] for it in r["items"]} or {"negative_control"}:
            group_runs[(r["depth"], split, model, prov)].append(r)
    out = []
    for (depth, split, model, prov), items in sorted(groups.items()):
        n = len(items)
        tp_sev = [i for i in items if i["ai"] and i["ai_severity"]]
        exact = sum(1 for i in tp_sev if i["ai_severity"] == i["gt_severity"])
        within = sum(1 for i in tp_sev if abs(SEV.index(i["ai_severity"]) - SEV.index(i["gt_severity"])) <= 1)
        asvs = [i for i in items if i["asvs_correct"] is not None]
        sc_sev = [i for i in items if i["scanner"] and i["scanner_severity"] in SEV]
        sc_exact = sum(1 for i in sc_sev if i["scanner_severity"] == i["gt_severity"])
        sc_within = sum(1 for i in sc_sev if abs(SEV.index(i["scanner_severity"]) - SEV.index(i["gt_severity"])) <= 1)
        fin = [i for i in items if i.get("final_severity") in SEV]
        fin_exact = sum(1 for i in fin if i["final_severity"] == i["gt_severity"])
        fin_within = sum(1 for i in fin if abs(SEV.index(i["final_severity"]) - SEV.index(i["gt_severity"])) <= 1)
        sc1 = [i for i in items if i.get("scanner_severity_1to1") in SEV]
        sc1_within = sum(
            1 for i in sc1 if abs(SEV.index(i["scanner_severity_1to1"]) - SEV.index(i["gt_severity"])) <= 1
        )
        asvs1 = [i for i in items if i.get("asvs_correct_1to1") is not None]
        thr = THRESHOLDS.get((depth, split)) if model != "none" else None
        combined = sum(1 for i in items if i["combined"])
        out.append(
            {
                "depth": depth,
                "split": split,
                "model": model,
                "provenance": prov,
                "recall_combined": _rate(combined, n),
                "recall_ai_only": _rate(sum(1 for i in items if i["ai"]), n),
                "recall_ai_only_cwe_match": _rate(sum(1 for i in items if i.get("ai_cwe_match")), n),
                "asvs_ids_proposed": _rate(
                    sum(1 for i in items if i.get("asvs_proposed")), sum(1 for i in items if i["ai"])
                ),
                "recall_scanner_only": _rate(sum(1 for i in items if i["scanner"]), n),
                "threshold": thr,
                "meets_threshold": (combined / n >= thr) if (thr is not None and n) else None,
                "severity_exact": _rate(exact, len(tp_sev)),
                "severity_within_one": _rate(within, len(tp_sev)),
                "asvs_mapping": _rate(sum(1 for i in asvs if i["asvs_correct"]), len(asvs)),
                "scanner_severity_exact": _rate(sc_exact, len(sc_sev)),
                "scanner_severity_within_one": _rate(sc_within, len(sc_sev)),
                "missed": sorted(i["id"] for i in items if not i["combined"]),
                "recall_combined_1to1": _rate(sum(1 for i in items if i.get("combined_1to1")), n),
                "recall_ai_only_1to1": _rate(sum(1 for i in items if i.get("ai_1to1")), n),
                "recall_scanner_only_1to1": _rate(sum(1 for i in items if i.get("scanner_1to1")), n),
                # final evidence-supported severity (primary application-level severity metric, owner 2026-12-04)
                "final_severity_exact": _rate(fin_exact, len(fin)),
                "final_severity_within_one": _rate(fin_within, len(fin)),
                "final_severity_sources": dict(sorted(_count(i["final_source"] for i in fin).items())),
                "scanner_severity_within_one_1to1": _rate(sc1_within, len(sc1)),
                "asvs_mapping_1to1": _rate(sum(1 for i in asvs1 if i["asvs_correct_1to1"]), len(asvs1)),
                **_grounded_summary(items),
                # unique ground-truth items versus repeated observations (owner, 2026-12-05)
                "unique_items": len({i["id"] for i in items}),
                "observations": len(items),
                "ai_false_positives": sum(
                    r["ai_false_positives"]["suspected"] + r["ai_false_positives"]["other"]
                    for r in group_runs[(depth, split, model, prov)]
                ),
                "refusals": sum(r["refusals"] for r in group_runs[(depth, split, model, prov)]),
                "deviations": [d for r in group_runs[(depth, split, model, prov)] for d in r["deviations"]],
            }
        )
    return out


def main(argv: list[str]) -> int:
    state, out = Path(argv[1]).expanduser(), Path(argv[2]).expanduser()
    result = score(state)
    result["corpus_version"] = CORPUS_VERSION
    out.write_text(json.dumps(result, indent=1, sort_keys=True))
    for s in result["summary"]:
        print(
            f"::safe-result:: eval[{s['depth']}/{s['split']}/{s['model']}/{s['provenance']}]"
            f" recall={s['recall_combined']['numerator']}/{s['recall_combined']['denominator']}"
            f" ai_only={s['recall_ai_only']['numerator']}/{s['recall_ai_only']['denominator']}"
            f" threshold={s['threshold']} meets={s['meets_threshold']}"
        )
    if not result["runs"]:
        print("::safe-result:: eval=NO LIVE-MODEL RUNS FOUND (nothing imported or executed yet)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
