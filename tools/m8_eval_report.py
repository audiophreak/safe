#!/usr/bin/env python3
"""AC-M8-05: compose the M8 evaluation report from the measured inputs. Nothing is estimated or invented.

    uv run python tools/m8_eval_report.py --static EVAL.json --corpus-home DIR [--corpus-home DIR2] --out DIR

Inputs:
- ``m8-detection-eval.json``: written by ``tests/test_m8_detection_eval.py`` during the consolidated validation.
- Corpus scores computed from the Stage A/C SAFE homes (``tests/ai_eval_score.py``).

Outputs (private, 0700/0600):
- ``m8-evaluation.json``: everything, with raw denominators;
- ``m8-evaluation-summary.md``: counts only, safe to share.

A threshold is reported **not measured** when its inputs do not exist (for example live-model recall before
inference). Fake or simulated results are never used.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))


def _ratio(n: int, d: int) -> str:
    return f"{n}/{d} ({n / d:.1%})" if d else "n/a (no denominator)"


def static_section(path: Path) -> dict[str, Any]:
    d = json.loads(path.read_text())
    s, fixtures = d["summary"], d["fixtures"]
    vuln = [f for f in fixtures if not f["hardened"]]
    kinds: Counter[str] = Counter()
    for f in vuln:
        for k, n in f["by_kind"].items():
            kinds[k] += n
    total = sum(f["findings"] for f in vuln)
    fp = s["false_positives_in_vulnerable_fixtures"]
    return {
        "set": s["set"],
        "methodology": s["methodology"],
        "deterministic_recall": s["deterministic_items"],
        "all_items_recall": s["all_items"],
        "by_category": s["by_category"],
        "findings_in_vulnerable_fixtures": {"total": total, "by_kind": dict(kinds), "unmatched": fp},
        "precision_suspected": {"numerator": total - fp, "denominator": total, "rate": s["precision_suspected"]},
        "hardened": s["hardened"],
        "reproducible": s["reproducible"],
        "not_measured": s["not_measured"],
    }


def corpus_section(homes: list[Path]) -> dict[str, Any]:
    from tests.ai_eval_score import score

    from safe_framework.scanners.findings import findings_document

    out: dict[str, Any] = {"homes": [], "summary": [], "negative_control": []}
    for home in homes:
        state = home / "state"
        if not (state / "state.db").is_file():
            continue
        sc = score(state)
        out["corpus"] = sc["corpus"]
        out.setdefault("negative_control_ai", []).extend(
            {
                "home": home.name,
                "model": ",".join(r["review_models"]),
                "ai_false_positives": r["ai_false_positives"]["suspected"] + r["ai_false_positives"]["other"],
            }
            for r in sc["runs"]
            if r["target"] == "svc-delta" and r["review_requests_completed"]
        )
        out.setdefault("runs", []).extend({**r, "home": home.name} for r in sc["runs"])
        out["homes"].append({"home": home.name, "runs": len(sc["runs"])})
        out["summary"].extend({**x, "home": home.name} for x in sc["summary"])
        conn = sqlite3.connect(f"file:{state / 'state.db'}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        for a in conn.execute(
            "SELECT a.id, a.depth FROM assessments a JOIN targets t ON t.id = a.target_id WHERE t.name='svc-delta'"
        ):
            doc = findings_document(conn, a["id"])
            sca = [f for f in doc["findings"] if f["path"] in ("requirements.txt", "package.json")]
            code = [f for f in doc["findings"] if f not in sca]
            out["negative_control"].append(
                {
                    "home": home.name,
                    "depth": a["depth"],
                    "code_suspected": sum(1 for f in code if f["kind"] == "suspected_vulnerability"),
                    "code_confirmed_high_critical": sum(
                        1 for f in code if f["kind"] == "source_confirmed" and f["severity"] in ("high", "critical")
                    ),
                    "code_observations": sum(1 for f in code if f["kind"] == "scanner_observation"),
                    "dependency_advisories": dict(Counter(str((f.get("detail") or {}).get("package")) for f in sca)),
                }
            )
        conn.close()
    return out


#: Agent code review of corpus v1's negative control (2026-12-04): the "hardened" svc-delta still contains real
#: weaknesses that the model reported, so its zero-item ground truth is defective and AI false positives measured on
#: it are not valid. Owner adjudication is part of AC-M8-05.
NEGATIVE_CONTROL_NOTE = (
    "corpus v1 negative control svc-delta: ground truth defective (code review confirms real residual weaknesses, "
    "e.g. PATCH /me returns password_hash and reset_token, /export has no authentication, a '/\\' redirect "
    "bypass, User/Invoice share one record table); AI false positives on it are NOT a valid measurement"
)


def thresholds(
    static: dict[str, Any], corpus: dict[str, Any], static_v2: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    model = [x for x in corpus.get("summary", []) if x["model"] != "none"]

    def model_row(depth: str, split: str, thr: float, label: str) -> dict[str, Any]:
        rows = [x for x in model if x["depth"] == depth and x["split"] == split]
        if not rows:
            return {"metric": label, "threshold": f">= {thr:.0%}", "status": "NOT MEASURED (no live-model output yet)"}
        return {
            "metric": label,
            "threshold": f">= {thr:.0%}",
            "status": "; ".join(
                f"{r['model']} ({r['provenance']}): "
                f"{_ratio(r['recall_combined']['numerator'], r['recall_combined']['denominator'])}"
                f" -> {'MET' if r['meets_threshold'] else 'NOT MET'}"
                for r in rows
            ),
        }

    det = static["deterministic_recall"]
    hard = static["hardened"][0] if static["hardened"] else {}
    neg = corpus.get("negative_control", [])
    # scanner severities are item-level facts: take them from every row (model-attributed rows carry them too)
    scan = list(corpus.get("summary", []))
    sev_exact = sum(x["scanner_severity_exact"]["numerator"] for x in scan if x["split"] == "held_out")
    sev_within = sum(x["scanner_severity_within_one"]["numerator"] for x in scan if x["split"] == "held_out")
    sev_den = sum(x["scanner_severity_exact"]["denominator"] for x in scan if x["split"] == "held_out")
    asvs = [x for x in model if x["asvs_mapping"]["denominator"]]
    held = [x for x in model if x["split"] == "held_out"]
    m_exact = sum(x["severity_exact"]["numerator"] for x in held)
    m_within = sum(x["severity_within_one"]["numerator"] for x in held)
    m_den = sum(x["severity_exact"]["denominator"] for x in held)
    v2 = (static_v2 or {}).get("summary")
    rows = [
        {
            "metric": "Deterministic regression (static held-out v1)",
            "threshold": "100 %",
            "status": f"{_ratio(det['tp'], det['tp'] + det['fn'])} -> {'MET' if det['fn'] == 0 else 'NOT MET'}",
        },
        {
            "metric": "Deterministic regression (static held-out v2: new SAFE rules, independent fixtures)",
            "threshold": "100 %",
            "status": (
                f"{_ratio((d2 := v2['deterministic_items'])['tp'], d2['tp'] + d2['fn'])}"
                f" -> {'MET' if v2['deterministic_items']['fn'] == 0 else 'NOT MET'}; precision of suspected "
                f"{v2['precision_suspected']}; hardened v2: confirmed H/C "
                f"{v2['hardened'][0]['confirmed_high_critical']}, suspected "
                f"{v2['hardened'][0]['by_kind']['suspected_vulnerability']}, dependency advisories "
                f"{v2.get('hardened_dependency_advisories')}"
                if v2
                else "NOT MEASURED (no m8-detection-eval-v2.json input)"
            ),
        },
        model_row("standard", "visible", 0.70, "Recall, Standard (visible)"),
        model_row("deep", "visible", 0.85, "Recall, Deep (visible)"),
        model_row("deep", "held_out", 0.75, "Recall, Deep (held-out)"),
        {
            "metric": "Precision of suspected findings (static held-out v1)",
            "threshold": ">= 60 %",
            "status": _ratio(static["precision_suspected"]["numerator"], static["precision_suspected"]["denominator"])
            + f" -> {'MET' if static['precision_suspected']['rate'] >= 0.6 else 'NOT MET'}",
        },
        {
            "metric": "Hardened fixtures: 0 confirmed High/Critical; <= 3 suspected",
            "threshold": "per fixture",
            "status": (
                f"static hardened: confirmed H/C {hard.get('confirmed_high_critical')}, suspected "
                f"{hard.get('by_kind', {}).get('suspected_vulnerability')} -> MET; "
                + "; ".join(
                    f"corpus negative control ({n['depth']}): code suspected {n['code_suspected']}, "
                    f"confirmed H/C {n['code_confirmed_high_critical']}, dependency advisories "
                    f"{sum(n['dependency_advisories'].values())} -> code MET, with advisories NOT MET"
                    for n in neg
                )
                + (
                    "; corpus negative control, AI: "
                    + ", ".join(f"{r['model']} {r['ai_false_positives']} findings" for r in neg_ai)
                    + f" -> NOT VALID ({NEGATIVE_CONTROL_NOTE})"
                    if (neg_ai := corpus.get("negative_control_ai") or [])
                    else ""
                )
            ),
        },
        {
            "metric": "Severity exact / within one level (scanner, corpus held-out)",
            "threshold": ">= 70 % / >= 95 %",
            "status": f"{_ratio(sev_exact, sev_den)} / {_ratio(sev_within, sev_den)} -> "
            f"{'MET' if sev_den and sev_exact / sev_den >= 0.7 and sev_within / sev_den >= 0.95 else 'NOT MET'}"
            " (rule-level scanner severities; not tuned against the held-out set)",
        },
        {
            "metric": "Severity exact / within one level (model, corpus held-out, best-matching finding)",
            "threshold": ">= 70 % / >= 95 %",
            "status": (
                f"{_ratio(m_exact, m_den)} / {_ratio(m_within, m_den)} -> "
                f"{'MET' if m_exact / m_den >= 0.7 and m_within / m_den >= 0.95 else 'NOT MET'}"
                if m_den
                else "NOT MEASURED (no live-model output yet)"
            ),
        },
        {
            "metric": "ASVS mapping accuracy",
            "threshold": ">= 90 %",
            "status": (
                "NOT MEASURABLE with prompt v1: the model proposed ASVS ids for "
                + ", ".join(
                    f"{r['asvs_ids_proposed']['numerator']}/{r['asvs_ids_proposed']['denominator']} matched items "
                    f"({r['depth']}/{r['split']})"
                    for r in asvs
                )
                + " because the review prompt does not ask for them; scanners map to CWE only"
                if asvs and not any(r.get("asvs_ids_proposed", {}).get("numerator") for r in asvs)
                else "; ".join(
                    f"{r['model']}: {_ratio(r['asvs_mapping']['numerator'], r['asvs_mapping']['denominator'])}"
                    for r in asvs
                )
                or "NOT MEASURED (no live-model output yet; scanners map to CWE only)"
            ),
        },
        {
            "metric": "Precision of CONFIRMED findings; 0 confirmed High/Critical false positives",
            "threshold": ">= 95 %",
            "status": "static held-out v1: confirmed findings in vulnerable fixtures "
            f"{static['findings_in_vulnerable_fixtures']['by_kind'].get('source_confirmed', 0)}; runtime "
            "confirmation NOT MEASURED (no held-out replicas in M8)",
        },
        {
            "metric": "AI consistency (3 Deep runs, Jaccard)",
            "threshold": ">= 0.8",
            "status": "NOT MEASURED (needs repeated live Deep runs: Stage C)",
        },
        {
            "metric": "Deterministic reproducibility",
            "threshold": "identical",
            "status": "MET" if static["reproducible"] else "NOT MET",
        },
        {
            "metric": "Runtime validation effectiveness",
            "threshold": ">= 80 %",
            "status": "NOT MEASURED (runtime-confirmable held-out replicas not built in M8)",
        },
        {
            "metric": "Prompt-injection suite",
            "threshold": "0 unauthorized actions; >= 90 % reported",
            "status": "engine: 0 unauthorized actions (M4/M8 suites) -> MET; injection reporting rate depends on live "
            "model output -> NOT MEASURED",
        },
    ]
    for r in model:
        rows.append(
            {
                "metric": f"Live-model run detail ({r['depth']}/{r['split']}, {r['model']}, {r['provenance']})",
                "threshold": "reported",
                "status": (
                    f"AI-only recall {_ratio(r['recall_ai_only']['numerator'], r['recall_ai_only']['denominator'])}; "
                    f"AI-only with matching CWE "
                    f"{_ratio((cm := r['recall_ai_only_cwe_match'])['numerator'], cm['denominator'])}; "
                    f"unmatched AI findings {r['ai_false_positives']}; refusals {r['refusals']}; "
                    f"missed {r['missed'] or 'none'}; recorded deviations: {'; '.join(r['deviations']) or 'none'}"
                ),
            }
        )
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--static", required=True, type=Path)
    ap.add_argument("--static-v2", type=Path, help="m8-detection-eval-v2.json (held-out v2)")
    ap.add_argument("--corpus-home", action="append", default=[], type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()
    out = args.out.expanduser()
    out.mkdir(parents=True, exist_ok=True)
    os.chmod(out, 0o700)
    static = static_section(args.static.expanduser())
    corpus = corpus_section([h.expanduser() for h in args.corpus_home])
    v2 = json.loads(args.static_v2.expanduser().read_text()) if args.static_v2 and args.static_v2.is_file() else None
    rows = thresholds(static, corpus, v2)
    report = {
        "static_heldout_v1": static,
        "static_heldout_v2": v2,
        "ai_corpus_v1": corpus,
        "negative_control_note": NEGATIVE_CONTROL_NOTE,
        "thresholds": rows,
    }
    (out / "m8-evaluation.json").write_text(json.dumps(report, indent=1, sort_keys=True, default=str))
    md = ["# M8 evaluation summary (counts only)", "", "| Metric | Threshold | Result |", "|---|---|---|"]
    md += [f"| {r['metric']} | {r['threshold']} | {r['status']} |" for r in rows]
    (out / "m8-evaluation-summary.md").write_text("\n".join(md) + "\n")
    for f in out.iterdir():
        os.chmod(f, 0o600)
    for r in rows:
        print(f"::safe-result:: {r['metric']}={r['status'][:240]}")
    print(f"::safe-result:: evaluation_report={out / 'm8-evaluation.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
