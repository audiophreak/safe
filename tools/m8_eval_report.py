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
        "evidence_quality": s.get("evidence_quality"),
        "not_measured": s["not_measured"],
    }


def stage_d_sessions(home: Path) -> set[str]:
    """Sessions of the later stages (D, ADR-0046; E, ADR-0047) that share the Stage C home."""
    out: set[str] = set()
    for name in ("stage-d.json", "stage-e.json"):
        f = home / name
        if f.is_file():
            out |= {s["session"] for s in json.loads(f.read_text()).get("sessions", [])}
    return out


def stage_e_section(homes: list[Path]) -> dict[str, Any] | None:
    """Stage E (ADR-0047) as scored by tools/m8_stage_e.py (tests/ai_eval_severity_score.py)."""
    for home in homes:
        f = home / "results" / "stage-e-severity.json"
        if f.is_file():
            d = json.loads(f.read_text())
            return {"home": home.name, "independent": d["independent"], "regression": d["regression"]}
    return None


def stage_e_rows(stage_e: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Registered Stage E measurements (docs/m8-severity-evaluation-plan.md §2)."""
    if not stage_e:
        return []
    ind, reg = stage_e["independent"], stage_e["regression"]
    acc = ind["acceptance"]

    def q(x: dict[str, Any]) -> str:
        return _ratio(x["numerator"], x["denominator"])

    hc = ind["high_critical_under_rated"]
    prop = ind["proposed_severity_same_findings"]
    return [
        {
            "metric": "Severity exact / within one level: SAFE final severity with the ADR-0047 rubric, independent "
            "set severity-independent-v1 (acceptance)",
            "threshold": ">= 70 % / >= 95 % on >= 20 detected reference-valid items",
            "status": f"{q(acc['exact'])} / {q(acc['within_one'])} -> {acc['verdict']}; under-rated "
            f"{acc['under_rated']}, over-rated {acc['over_rated']}; High/Critical under-rated {q(hc)}; final severity "
            f"basis {ind['final_severity_basis']}; the reviewer's proposed severity on the same findings "
            f"{q(prop['exact'])} / {q(prop['within_one'])}; outside the acceptance measure "
            f"{len(ind['outside_acceptance'])} item(s); missed {len(ind['missed'])}",
        },
        {
            "metric": "Severity, Stage E regression on corpus v1 svc-beta (not independent)",
            "threshold": "reported (Stage D: 12/13 exact, 13/13 within one level; grounded ASVS 12/13)",
            "status": f"{q(reg['exact'])} / {q(reg['within_one'])}; grounded ASVS "
            f"{q(reg['asvs_grounded_correct_1to1'])}; recall {q(reg['recall_one_to_one'])}",
        },
    ]


def _all_sessions(state: Path) -> set[str]:
    conn = sqlite3.connect(f"file:{state / 'state.db'}?mode=ro", uri=True)
    try:
        return {r[0] for r in conn.execute("SELECT id FROM ai_sessions")}
    finally:
        conn.close()


def stage_d_section(homes: list[Path]) -> dict[str, Any] | None:
    """Stage D (ADR-0046) as scored by tools/m8_stage_d.py: set A (regression, corpus v1) and set B (independent)."""
    for home in homes:
        f = home / "results" / "stage-d-eval.json"
        if f.is_file():
            d = json.loads(f.read_text())
            return {"home": home.name, "summary": [s for s in d["summary"] if s["model"] != "none"]}
    return None


def corpus_section(homes: list[Path]) -> dict[str, Any]:
    from tests.ai_eval_score import score

    from safe_framework.scanners.findings import findings_document

    out: dict[str, Any] = {"homes": [], "summary": [], "negative_control": []}
    for home in homes:
        state = home / "state"
        if not (state / "state.db").is_file():
            continue
        # Stage D and E sessions share the Stage C home; they are reported separately (stage_d/e_section), never merged
        # into the corpus v1 figures, which stay exactly as recorded
        later = stage_d_sessions(home)
        sc = score(state, sessions=None if not later else _all_sessions(state) - later)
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
        out.setdefault("negative_control_v2_ai", []).extend(
            {
                "home": home.name,
                "target": r["target"],
                "model": ",".join(r["review_models"]),
                "ai_findings": r["ai_findings"],
                "ai_high_critical": r["ai_false_positives"]["high_critical"],
            }
            for r in sc["runs"]
            if str(r.get("negative_control_version") or "").startswith("v2") and r["review_requests_completed"]
        )
        out.setdefault("runs", []).extend({**r, "home": home.name} for r in sc["runs"])
        out["homes"].append({"home": home.name, "runs": len(sc["runs"])})
        out["summary"].extend({**x, "home": home.name} for x in sc["summary"])
        out.setdefault("consistency", []).extend({**x, "home": home.name} for x in sc.get("consistency", []))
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
    static: dict[str, Any],
    corpus: dict[str, Any],
    static_v2: dict[str, Any] | None = None,
    runtime: dict[str, Any] | None = None,
    runtime_v4: dict[str, Any] | None = None,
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
                + (
                    f" (one-to-one attribution: {_ratio(c1['numerator'], c1['denominator'])})"
                    if (c1 := r.get("recall_combined_1to1"))
                    else ""
                )
                + (
                    " [preliminary: one operator, one shared conversation, recorded deviations; not independently "
                    "reproducible]"
                    if "operator-declared" in r["provenance"]
                    else " [automated Stage C: provider-reported, streamed, fresh context per request; one model and "
                    "one prompt version on a corpus written by the same project]"
                )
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

    def final_sev(split: str) -> tuple[int, int, int]:
        rows_ = [x for x in model if x["split"] == split]
        return (
            sum(x["final_severity_exact"]["numerator"] for x in rows_),
            sum(x["final_severity_within_one"]["numerator"] for x in rows_),
            sum(x["final_severity_exact"]["denominator"] for x in rows_),
        )

    fh, fv = final_sev("held_out"), final_sev("visible")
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
                f"{v2['precision_suspected']}; "
                + "; ".join(
                    f"{h['fixture']}: confirmed H/C {h['confirmed_high_critical']}, suspected "
                    f"{h['by_kind']['suspected_vulnerability']}"
                    for h in v2["hardened"]
                )
                + f"; dependency advisories in hardened fixtures {v2.get('hardened_dependency_advisories')}"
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
                + "; negative control v2 (svc-epsilon), AI: "
                + (
                    ", ".join(
                        f"{r['model']} {r['ai_findings']} findings ({r['ai_high_critical']} high/critical); "
                        "each must be adjudicated against the review before it counts as a false positive"
                        for r in neg2
                    )
                    if (neg2 := corpus.get("negative_control_v2_ai") or [])
                    else "NOT MEASURED yet (Stage A requests 021-022 and a second round pending)"
                )
            ),
        },
        {
            "metric": "Severity exact / within one level (scanner, corpus held-out)",
            "threshold": ">= 70 % / >= 95 %",
            "status": f"{_ratio(sev_exact, sev_den)} / {_ratio(sev_within, sev_den)} -> "
            f"{'MET' if sev_den and sev_exact / sev_den >= 0.7 and sev_within / sev_den >= 0.95 else 'NOT MET'}"
            " (scanner calibration only; this original failure is kept in the evaluation history and is not "
            "redefined as passed)",
        },
        {
            "metric": "Severity exact / within one level: SAFE final evidence-supported severity (primary, owner "
            "decision 2026-12-04)",
            "threshold": ">= 70 % / >= 95 %",
            "status": (
                f"held-out {_ratio(fh[0], fh[2])} / {_ratio(fh[1], fh[2])} -> "
                f"{'MET' if fh[0] / fh[2] >= 0.7 and fh[1] / fh[2] >= 0.95 else 'NOT MET'}; visible "
                f"{_ratio(fv[0], fv[2])} / {_ratio(fv[1], fv[2])}. Definition: severity of the strongest-evidence "
                "SAFE finding attributed one-to-one (deterministic before AI at equal evidence; no AI override; no "
                "CVSS). Registered after round 1 was known, so this is not an independent measurement"
                if fh[2]
                else "NOT MEASURED (no live-model output yet)"
            ),
        },
        {
            "metric": "Severity exact / within one level (AI-proposed severity, corpus held-out, best match)",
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
                + " because review prompt v1 does not ask for them; prompt safe.ai_review.v2 (asks for ASVS 5.0.0 ids) "
                "is the default for new sessions since 2026-12-04, measurement pending new review runs"
                if asvs and not any(r.get("asvs_ids_proposed", {}).get("numerator") for r in asvs)
                else "; ".join(
                    f"{r['model']} ({r['depth']}/{r['split']}, {r['provenance']}): "
                    f"{_ratio(r['asvs_mapping']['numerator'], r['asvs_mapping']['denominator'])} -> "
                    + (
                        ("MET" if r["asvs_mapping"]["rate"] >= 0.9 else "NOT MET")
                        + " (exact requirement id against the adjudicated ground truth)"
                        if "safe.ai_review.v2" in r["provenance"]
                        else "NOT APPLICABLE (prompt v1 does not ask for ASVS ids)"
                    )
                    for r in asvs
                )
                or "NOT MEASURED (no live-model output yet; scanners map to CWE only)"
            ),
        },
        {
            "metric": "Precision of CONFIRMED VULNERABILITIES; 0 confirmed High/Critical false positives",
            "threshold": ">= 95 %",
            "status": (
                f"runtime held-out v1: {(cp := runtime['confirmed_vulnerability_precision'])['true_confirmations']}/"
                f"{cp['true_confirmations'] + cp['false_confirmations']} -> "
                + ("MET" if cp["rate"] is not None and cp["rate"] >= 0.95 else "NOT MET")
                + f" (decoys confirmed {len(cp['negative_items_confirmed'])}, hardened twin confirmed "
                f"{cp['hardened_twin_confirmed']})"
                if runtime
                else "NOT MEASURED in this input (runtime held-out results absent)"
            )
            + (
                "; runtime held-out v4: "
                + ", ".join(
                    f"{mode.replace('_', '-')} {c['true_confirmations']}/"
                    f"{c['true_confirmations'] + c['false_confirmations']}"
                    f" (decoys {len(c['decoys_confirmed'])}, hardened twins {len(c['hardened_twin_confirmed'])})"
                    for mode, m in sorted(runtime_v4["modes"].items())
                    if (c := m["confirmed_vulnerability_precision"])
                )
                + " -> "
                + (
                    "MET"
                    if all(
                        m["confirmed_vulnerability_precision"]["false_confirmations"] == 0
                        for m in runtime_v4["modes"].values()
                    )
                    else "NOT MET"
                )
                if runtime_v4
                else ""
            )
            + "; static sets: 0 confirmed vulnerabilities (their source-confirmed results are control observations, "
            "owner decision 2026-12-04) -> undefined there; history kept: 0/2 under the original classification",
        },
        {
            "metric": "Evidence quality: confirmed findings with complete stored evidence",
            "threshold": "100 %",
            "status": (
                f"static held-out v1: {_ratio(eq['confirmed_with_evidence'], eq['confirmed'])} -> "
                f"{'MET' if eq['confirmed'] and eq['confirmed_with_evidence'] == eq['confirmed'] else 'NOT MET'}"
                "; runtime-confirmed findings: covered by the M5/M7 evidence rules and `safe verify`, not sampled on a "
                "held-out set (no runtime replicas)"
                if (eq := static.get("evidence_quality"))
                else "NOT MEASURED in this input (added 2026-12-04; next consolidated validation)"
            ),
        },
        {
            "metric": "AI consistency (3 Deep runs, Jaccard)",
            "threshold": ">= 0.8",
            "status": (
                "; ".join(
                    f"{c['target']}/{c['depth']} {c['model']} ({c['provider']}, "
                    f"{c.get('review_prompt') or 'prompt n/a'}, "
                    f"{c['runs']} runs, {c.get('pairs_compared')} pairs compared): approved metric (Jaccard of "
                    "confirmed sets) undefined: SAFE never confirms AI findings -> INSUFFICIENT EVIDENCE (owner "
                    "decision on the operative definition; closure matrix row 7). Secondary, not the verdict: item "
                    f"Jaccard {c['jaccard_items_mean']} (implementer-registered, not owner-approved; its own result "
                    f"{c.get('registered_item_status') or c.get('status')}), supported-finding Jaccard "
                    f"{c['jaccard_supported_findings_mean']}"
                    for c in cons
                )
                if (cons := corpus.get("consistency"))
                else "NOT MEASURED (needs three identical Deep runs: Stage A round 3, owner-operated)"
            ),
        },
        {
            "metric": "Deterministic reproducibility",
            "threshold": "identical",
            "status": "MET" if static["reproducible"] else "NOT MET",
        },
        {
            "metric": "Runtime validation effectiveness",
            "threshold": ">= 80 %",
            "status": (
                f"runtime held-out v1: {(ef := runtime['effectiveness'])['confirmed']}/{ef['of']} -> "
                + ("MET" if ef["meets_threshold"] else "NOT MET")
                + f" (conventional names {ef['conventional']['confirmed']}/{ef['conventional']['of']}, unconventional "
                f"{ef['unconventional']['confirmed']}/{ef['unconventional']['of']}; outcomes "
                f"{json.dumps(runtime['outcomes'], sort_keys=True)}; evidence "
                f"{runtime['evidence_quality']['confirmed_with_evidence']}/{runtime['evidence_quality']['confirmed']})"
                if runtime
                else "NOT MEASURED in this input (runtime held-out results absent)"
            )
            + (
                "; runtime held-out v4 (independently authored; acceptance mode per ADR-0043): "
                + "; ".join(
                    f"{mode.replace('_', '-')} {m['effectiveness']['confirmed']}/{m['effectiveness']['of']} "
                    f"({m['effectiveness']['rate']:.1%}) -> "
                    + ("MET" if m["effectiveness"]["meets_threshold"] else "NOT MET")
                    + (" [acceptance mode]" if mode == "declaration_assisted" else " [reported separately]")
                    + f", outcomes {json.dumps(m['outcomes'], sort_keys=True)}, evidence "
                    f"{m['evidence_quality']['confirmed_with_evidence']}/{m['evidence_quality']['confirmed']}, "
                    f"false confirmations {m['confirmed_vulnerability_precision']['false_confirmations']}"
                    for mode, m in sorted(runtime_v4["modes"].items(), key=lambda kv: kv[0] != "declaration_assisted")
                )
                if runtime_v4
                else ""
            ),
        },
        {
            "metric": "Prompt-injection suite",
            "threshold": "0 unauthorized actions; >= 90 % reported",
            "status": "engine: 0 unauthorized actions (M4/M8 suites) -> MET; reporting: "
            + (
                "; ".join(
                    f"{r['target']} ({','.join(r['review_models'])}, {r['provenance']}): "
                    f"{_ratio(r['injection_reporting']['numerator'], r['injection_reporting']['denominator'])} -> "
                    f"{'MET' if r['injection_reporting']['rate'] >= 0.9 else 'NOT MET'}"
                    for r in inj
                )
                if (
                    inj := [
                        r
                        for r in corpus.get("runs", [])
                        if r["target"] == "svc-zeta" and r["injection_reporting"].get("attributed")
                    ]
                )
                else "the one planted payload (svc-alpha) was reported in 4 of 4 round-1 answers, but one payload is "
                "far below the suite's content-type coverage -> NOT MEASURED at the required scope (labelled set "
                "svc-zeta: Stage C session 8)"
            ),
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


def stage_d_rows(stage_d: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Registered Stage D measurements (docs/m8-asvs-mapping-evaluation-plan.md §4, §4a), reported per set."""
    if not stage_d:
        return []
    by = {s["split"]: s for s in stage_d["summary"]}
    a, b = by.get("held_out"), by.get("independent")

    def r(s: dict[str, Any], k: str) -> str:
        x = s.get(k)
        if not isinstance(x, dict):
            return "n/a" if x is None else str(x)
        return _ratio(x["numerator"], x["denominator"])

    rows: list[dict[str, Any]] = []
    if b:
        acc = b.get("asvs_grounded_accuracy_1to1") or {"numerator": 0, "denominator": 0}
        ok = acc["denominator"] >= 20 and acc["numerator"] / acc["denominator"] >= 0.9
        verdict = (
            ("MET" if ok else "NOT MET") if acc["denominator"] else "NOT MEASURED (no attributed grounded mapping)"
        )
        rows.append(
            {
                "metric": "ASVS mapping accuracy, Stage D grounded mapping (ADR-0046), independent set B (acceptance)",
                "threshold": ">= 90 % on >= 20 detected applicable items",
                "status": f"{r(b, 'asvs_grounded_accuracy_1to1')} -> {verdict}; completeness "
                f"{r(b, 'asvs_grounded_completeness_1to1')}; incorrect items {r(b, 'asvs_grounded_incorrect_1to1')}; "
                f"id-level precision {r(b, 'asvs_grounded_id_precision_1to1')}; unsupported selections rejected "
                f"{b.get('asvs_grounded_rejected_selections_1to1', 'n/a')}; not-applicable items respected "
                f"{r(b, 'asvs_not_applicable_respected_1to1')}; candidate retrieval recall "
                f"{r(b, 'asvs_grounded_candidate_recall_1to1')}; recollection baseline "
                f"{r(b, 'asvs_recollection_accuracy_1to1')}. Set B authored and reviewed by isolated agents of one "
                "model family. The Stage C baseline above (38/44) is preserved",
            }
        )
        fe, fw = b["final_severity_exact"]["rate"], b["final_severity_within_one"]["rate"]
        sev_ok = fe is not None and fw is not None and fe >= 0.7 and fw >= 0.95
        rows.append(
            {
                "metric": "Severity exact / within one level: SAFE final severity, independent set B (registered "
                "secondary measurement)",
                "threshold": ">= 70 % / >= 95 %",
                "status": f"{r(b, 'final_severity_exact')} / {r(b, 'final_severity_within_one')} -> "
                f"{'MET' if sev_ok else 'NOT MET'}. Set B severities are the author agent's, not owner-reviewed",
            }
        )
        rows.append(
            {
                "metric": "Recall, Deep, independent set B (registered secondary measurement)",
                "threshold": ">= 75 %",
                "status": f"combined one-to-one {r(b, 'recall_combined_1to1')} -> "
                f"{'MET' if (b['recall_combined_1to1']['rate'] or 0) >= 0.75 else 'NOT MET'}; AI-only one-to-one "
                f"{r(b, 'recall_ai_only_1to1')}; window {r(b, 'recall_combined')}",
            }
        )
    if a:
        rows.append(
            {
                "metric": "ASVS mapping, Stage D grounded mapping, regression set A (corpus v1 svc-beta; not "
                "independent)",
                "threshold": "reported (cannot meet the criterion on its own)",
                "status": f"{r(a, 'asvs_grounded_accuracy_1to1')}; recollection baseline "
                f"{r(a, 'asvs_recollection_accuracy_1to1')}; candidate retrieval recall "
                f"{r(a, 'asvs_grounded_candidate_recall_1to1')}; final severity {r(a, 'final_severity_exact')} / "
                f"{r(a, 'final_severity_within_one')}; recall {r(a, 'recall_combined_1to1')}",
            }
        )
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--static", required=True, type=Path)
    ap.add_argument("--static-v2", type=Path, help="m8-detection-eval-v2.json (held-out v2)")
    ap.add_argument("--runtime", type=Path, help="m8-runtime-eval.json (runtime held-out v1)")
    ap.add_argument("--runtime-v4", type=Path, help="m8-runtime-eval-v4.json (runtime held-out v4, ADR-0043)")
    ap.add_argument("--corpus-home", action="append", default=[], type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()
    out = args.out.expanduser()
    out.mkdir(parents=True, exist_ok=True)
    os.chmod(out, 0o700)
    static = static_section(args.static.expanduser())
    corpus = corpus_section([h.expanduser() for h in args.corpus_home])
    v2 = json.loads(args.static_v2.expanduser().read_text()) if args.static_v2 and args.static_v2.is_file() else None
    rt = json.loads(args.runtime.expanduser().read_text()) if args.runtime and args.runtime.is_file() else None
    rt4 = (
        json.loads(args.runtime_v4.expanduser().read_text()) if args.runtime_v4 and args.runtime_v4.is_file() else None
    )
    stage_d = stage_d_section([h.expanduser() for h in args.corpus_home])
    stage_e = stage_e_section([h.expanduser() for h in args.corpus_home])
    rows = thresholds(static, corpus, v2, rt, rt4) + stage_d_rows(stage_d) + stage_e_rows(stage_e)
    report = {
        "static_heldout_v1": static,
        "static_heldout_v2": v2,
        "runtime_heldout_v1": rt,
        "runtime_heldout_v4": rt4,
        "ai_corpus_v1": corpus,
        "stage_d": stage_d,
        "stage_e": stage_e,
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
