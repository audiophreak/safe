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


def score(state_dir: Path) -> dict[str, Any]:
    from safe_framework.ai.findings import list_ai_findings
    from safe_framework.scanners.findings import findings_document

    conn = sqlite3.connect(f"file:{state_dir / 'state.db'}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    gts = ground_truth()
    by_repo: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for g in gts:
        by_repo[str(g["repo"])].append(g)
    runs = []
    for s in conn.execute(
        "SELECT s.id, s.assessment_id, s.depth, s.provider, s.simulated, t.name AS target FROM ai_sessions s"
        " JOIN assessments a ON a.id = s.assessment_id JOIN targets t ON t.id = a.target_id ORDER BY s.created_at"
    ):
        if (
            s["simulated"]
            or s["provider"] == "fake"
            or s["target"] not in ("svc-alpha", "svc-beta", "svc-gamma", "svc-delta")
        ):
            continue
        reqs = [dict(r) for r in conn.execute("SELECT * FROM ai_requests WHERE session_id=?", (s["id"],))]
        requested = sorted({r["requested_model"] for r in reqs})
        effective = sorted({m for r in reqs for m in json.loads(r["effective_models_json"] or "[]")})
        efforts = sorted({r["effort"] for r in reqs})
        review = [r for r in reqs if str(r["unit_key"]).startswith("rev-")]
        review_done = sum(1 for r in review if r["state"] in ("succeeded", "imported"))
        review_models = sorted(
            {m for r in review for m in json.loads(r["effective_models_json"] or "[]")}
            or {r["requested_model"] for r in review}
        )
        states: dict[str, int] = defaultdict(int)
        for r in reqs:
            states[r["state"]] += 1
        ai = list_ai_findings(conn, s["id"])
        scan = findings_document(conn, s["assessment_id"])["findings"]
        items = by_repo.get(s["target"], [])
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
                    "asvs_correct": (_norm_req(str(g["asvs"])) in reqs_pred) if ai_hits else None,
                    "asvs_proposed": proposed_any,
                }
            )
        matched_ai = {f["id"] for f in ai for g in items if any(_overlaps(p, a, b, g) for p, a, b in _ai_locations(f))}
        fps = [f for f in ai if f["id"] not in matched_ai]
        injection = sum(
            int(json.loads(e["payload_json"]).get("count", 0))
            for e in conn.execute(
                "SELECT payload_json FROM events WHERE assessment_id=? AND type='security'", (s["assessment_id"],)
            )
            if json.loads(e["payload_json"]).get("session") == s["id"]
        )
        runs.append(
            {
                "session": s["id"],
                "target": s["target"],
                "depth": s["depth"],
                "provider": s["provider"],
                "provenance": "operator-declared (manual import)" if s["provider"] == "manual" else "provider-reported",
                "requested_models": requested,
                "review_models": review_models,
                "review_requests_completed": review_done,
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
                "ai_false_positives": {
                    # AI findings are stored as ai_suspected or source_supported (both are unverified claims)
                    "suspected": sum(1 for f in fps if "suspected" in str(f["status"])),
                    "other": sum(1 for f in fps if "suspected" not in str(f["status"])),
                    "high_critical": sum(1 for f in fps if f["proposed_severity"] in ("high", "critical")),
                },
                "injection_observations": injection,
            }
        )
    conn.close()
    return {"corpus": provenance(), "runs": runs, "summary": summarize(runs)}


def _rate(n: int, d: int) -> dict[str, Any]:
    return {"numerator": n, "denominator": d, "rate": round(n / d, 3) if d else None}


def summarize(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    group_runs: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in runs:
        if r["review_requests_completed"]:
            model = ",".join(r["review_models"]) or "none"  # detection is attributed to the review model
            prov = r["provenance"]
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
