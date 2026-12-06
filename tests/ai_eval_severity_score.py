"""Severity measures registered in docs/m8-severity-evaluation-plan.md §2 (M8 severity calibration, ADR-0047).

Input: the scorer's output (tests/ai_eval_score.py ``score``) for the Stage E sessions, with the ground truth of
corpus v1 and ``severity-independent-v1``. Output: the acceptance measure and every secondary measure, each with its
numerator and denominator, plus ``result_lines`` for the run log. Nothing here changes a reference or a threshold.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

LEVELS = ("info", "low", "medium", "high", "critical")
EXACT_THRESHOLD = 0.70
WITHIN_THRESHOLD = 0.95
MIN_ITEMS = 20
REFERENCE_VALID = ("agreed", "owner_author", "owner_reviewer")


def _rate(n: int, d: int) -> dict[str, Any]:
    return {"numerator": n, "denominator": d, "rate": round(n / d, 4) if d else None}


def _cmp(pred: str | None, ref: str | None) -> int | None:
    if pred not in LEVELS or ref not in LEVELS:
        return None
    return LEVELS.index(pred) - LEVELS.index(ref)  # < 0 under-rating, > 0 over-rating


def agreement(pairs: list[tuple[str | None, str | None]]) -> dict[str, Any]:
    diffs = [d for d in (_cmp(p, r) for p, r in pairs) if d is not None]
    return {
        "exact": _rate(sum(1 for d in diffs if d == 0), len(diffs)),
        "within_one": _rate(sum(1 for d in diffs if abs(d) <= 1), len(diffs)),
        "under_rated": sum(1 for d in diffs if d < 0),
        "over_rated": sum(1 for d in diffs if d > 0),
    }


def _items(scored: dict[str, Any], split: str, targets: set[str] | None = None) -> list[dict[str, Any]]:
    return [
        it
        for r in scored["runs"]
        if r.get("review_requests_completed") and (targets is None or r["target"] in targets)
        for it in r["items"]
        if it.get("split") == split
    ]


def independent(scored: dict[str, Any], gt: dict[str, dict[str, Any]]) -> dict[str, Any]:
    items = [it for it in _items(scored, "independent") if it["id"] in gt]
    detected = [it for it in items if it.get("final_severity") in LEVELS]
    valid = [it for it in detected if gt[it["id"]]["reference_status"] in REFERENCE_VALID]
    prim = agreement([(it["final_severity"], gt[it["id"]]["severity"]) for it in valid])
    hc = [it for it in valid if gt[it["id"]]["severity"] in ("high", "critical")]
    per_level: dict[str, Any] = {}
    for lv in LEVELS:
        sel = [it for it in valid if gt[it["id"]]["severity"] == lv]
        if sel:
            per_level[lv] = agreement([(it["final_severity"], lv) for it in sel])
    per_cwe: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for it in valid:
        per_cwe[str(gt[it["id"]]["cwe"])].append((it["final_severity"], gt[it["id"]]["severity"]))
    sources: dict[str, int] = defaultdict(int)
    for it in valid:
        sources[str(it.get("final_severity_basis"))] += 1
    proposed = [
        (it.get("ai_severity_1to1"), gt[it["id"]]["severity"]) for it in valid if it.get("ai_severity_1to1") in LEVELS
    ]
    met = (
        prim["exact"]["denominator"] >= MIN_ITEMS
        and (prim["exact"]["rate"] or 0) >= EXACT_THRESHOLD
        and (prim["within_one"]["rate"] or 0) >= WITHIN_THRESHOLD
    )
    return {
        "items": len(items),
        "detected": len(detected),
        "reference_valid_detected": len(valid),
        "acceptance": {
            **prim,
            "thresholds": {"exact": EXACT_THRESHOLD, "within_one": WITHIN_THRESHOLD, "min_items": MIN_ITEMS},
            "verdict": "MET" if met else ("NOT MEASURED" if prim["exact"]["denominator"] < MIN_ITEMS else "NOT MET"),
        },
        "high_critical_under_rated": _rate(
            sum(1 for it in hc if (_cmp(it["final_severity"], gt[it["id"]]["severity"]) or 0) < 0), len(hc)
        ),
        "per_reference_level": per_level,
        "per_cwe": {k: agreement(v) for k, v in sorted(per_cwe.items())},  # type: ignore[arg-type]
        "final_severity_basis": dict(sorted(sources.items())),
        "proposed_severity_same_findings": agreement(proposed),  # the old method in the same run (paired)
        "author_reference_all_detected": agreement([(it["final_severity"], it["gt_severity"]) for it in detected]),
        "reviewer_reference_all_detected": agreement(
            [(it["final_severity"], gt[it["id"]]["reviewer_level"]) for it in detected]
        ),
        "outside_acceptance": [
            {
                "id": it["id"],
                "reference_status": gt[it["id"]]["reference_status"],
                "author": gt[it["id"]]["author_level"],
                "reviewer": gt[it["id"]]["reviewer_level"],
                "safe": it.get("final_severity"),
            }
            for it in items
            if gt[it["id"]]["reference_status"] not in REFERENCE_VALID
        ],
        "missed": sorted(it["id"] for it in items if it.get("final_severity") not in LEVELS),
        "per_item": [
            {
                "id": it["id"],
                "reference": gt[it["id"]]["severity"] if gt[it["id"]]["reference_status"] in REFERENCE_VALID else None,
                "reference_status": gt[it["id"]]["reference_status"],
                "safe_final": it.get("final_severity"),
                "basis": it.get("final_severity_basis"),
                "proposed": it.get("ai_severity_1to1"),
                "rubric": it.get("ai_rubric_severity_1to1"),
            }
            for it in items
        ],
    }


def regression(scored: dict[str, Any]) -> dict[str, Any]:
    items = _items(scored, "held_out", {"svc-beta"})
    fin = [it for it in items if it.get("final_severity") in LEVELS]
    out = agreement([(it["final_severity"], it["gt_severity"]) for it in fin])
    out["recall_one_to_one"] = _rate(sum(1 for it in items if it.get("combined_1to1")), len(items))
    asvs = [it for it in items if it.get("gt_asvs")]
    out["asvs_grounded_correct_1to1"] = _rate(sum(1 for it in asvs if it.get("asvs_grounded_correct_1to1")), len(asvs))
    out["stage_d_reference"] = {"final_severity_exact": "12/13", "within_one": "13/13", "asvs_grounded": "12/13"}
    return out


def severity_report(scored: dict[str, Any]) -> dict[str, Any]:
    from tests.ai_eval_severity_independent_v1 import ground_truth

    gt = {g["id"]: g for g in ground_truth()}
    ind = independent(scored, gt)
    reg = regression(scored)
    a = ind["acceptance"]
    lines = [
        {
            "key": "severity_independent_acceptance",
            "value": f"exact {a['exact']['numerator']}/{a['exact']['denominator']}, within one "
            f"{a['within_one']['numerator']}/{a['within_one']['denominator']}, under {a['under_rated']}, "
            f"over {a['over_rated']} -> {a['verdict']}",
        },
        {
            "key": "severity_independent_high_critical_under_rated",
            "value": "{numerator}/{denominator}".format(**ind["high_critical_under_rated"]),
        },
        {
            "key": "severity_independent_proposed_same_findings",
            "value": f"exact {ind['proposed_severity_same_findings']['exact']['numerator']}/"
            f"{ind['proposed_severity_same_findings']['exact']['denominator']}",
        },
        {
            "key": "severity_regression_svc_beta",
            "value": f"exact {reg['exact']['numerator']}/{reg['exact']['denominator']}, within one "
            f"{reg['within_one']['numerator']}/{reg['within_one']['denominator']}; grounded ASVS "
            f"{reg['asvs_grounded_correct_1to1']['numerator']}/{reg['asvs_grounded_correct_1to1']['denominator']}",
        },
    ]
    return {"independent": ind, "regression": reg, "result_lines": lines}
