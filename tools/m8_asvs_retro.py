"""Retrospective reconciliation of the ASVS identifier-normalization defect against the historical Stage C scores.

Read-only and offline: it reads a *copy* of the Stage C state database and the stored Stage C evaluation, and writes
one JSON file to ``--out``. Nothing in the Stage C home is changed. No model is called.

It reports, side by side and without replacing anything:

1. **As recorded** (original): what SAFE stored for every AI finding's proposed requirement ids. Before ADR-0046,
   SAFE's catalog check compared ids verbatim (catalog ``8.2.2`` against model ``V8.2.2``), so it recorded the ids
   as unknown.
2. **Corrected retrospectively:** the same proposed ids checked in canonical form against the official ASVS 5.0.0
   catalog.
3. **Historical score, recomputed:** the Stage C held-out ASVS score recomputed now by the scorer from the same
   database, compared with the stored value (38/44). The scorer always normalized the ``V`` prefix, so the defect
   did not enter that score; this recomputation verifies that rather than asserting it.
4. **Unique-item view** of the same observations.

Usage (paths are the operator's; nothing is published):
    uv run python tools/m8_asvs_retro.py --state-db COPY.db --stage-c-eval stage-c-eval.json \
        --catalog-csv owasp-asvs-5.0.0.csv --out retro.json
"""

from __future__ import annotations

import argparse
import csv
import json
import shutil
import sqlite3
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from safe_framework.standards.mapping import _asvs_id  # noqa: E402


def catalog_ids(csv_path: Path) -> set[str]:
    with csv_path.open(encoding="utf-8-sig") as fh:
        return {cid for r in csv.DictReader(fh) if (cid := _asvs_id(r["req_id"])) is not None}


def recorded_vs_corrected(db: Path, ids: set[str], sessions: set[str]) -> dict[str, Any]:
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        rows = conn.execute("SELECT session_id, requirements_json FROM ai_findings").fetchall()
    finally:
        conn.close()
    t: dict[str, int] = defaultdict(int)
    for sid, raw in rows:
        if sid not in sessions:
            continue
        req = json.loads(raw or "{}")
        proposed = req.get("proposed") or []
        t["findings"] += 1
        t["findings_with_proposals"] += bool(proposed)
        t["ids_proposed"] += len(proposed)
        t["recorded_validated"] += len(req.get("validated") or [])
        t["recorded_unknown"] += len(req.get("unknown") or [])
        known = [p for p in proposed if (c := _asvs_id(p)) is not None and c in ids]
        t["corrected_validated"] += len(known)
        t["corrected_unknown"] += len(proposed) - len(known)
    return dict(t)


def rescore(db: Path) -> dict[str, Any]:
    from tests.ai_eval_score import score

    with tempfile.TemporaryDirectory() as tmp:
        shutil.copy2(db, Path(tmp) / "state.db")
        return score(Path(tmp))


def held_out(summary: list[dict[str, Any]]) -> dict[str, Any]:
    s = next(x for x in summary if x["split"] == "held_out" and x["model"] != "none")
    return {k: s[k] for k in ("asvs_mapping", "asvs_mapping_1to1", "asvs_ids_proposed")}


def unique_items(runs: list[dict[str, Any]]) -> dict[str, Any]:
    per: dict[str, list[bool]] = defaultdict(list)
    for r in runs:
        if not r.get("review_requests_completed"):
            continue
        for it in r["items"]:
            if it.get("split") == "held_out" and it.get("gt_asvs"):
                per[it["id"]].append(bool(it.get("asvs_correct_1to1")))
    consistent = {k: v for k, v in per.items() if len(set(v)) == 1}
    return {
        "observations": sum(len(v) for v in per.values()),
        "unique_items": len(per),
        "unique_items_correct_in_every_observation": sum(all(v) for v in per.values()),
        "unique_items_missed_in_every_observation": sorted(k for k, v in per.items() if not any(v)),
        "items_with_identical_outcome_across_observations": len(consistent),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--state-db", type=Path, required=True, help="a COPY of the Stage C state.db")
    ap.add_argument("--stage-c-eval", type=Path, required=True)
    ap.add_argument("--catalog-csv", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    stored = json.loads(a.stage_c_eval.read_text())
    sessions = {r["session"] for r in stored["runs"] if r.get("review_requests_completed")}
    recomputed = rescore(a.state_db)
    before, after = held_out(stored["summary"]), held_out(recomputed["summary"])
    out = {
        "method": "tools/m8_asvs_retro.py (read-only; offline; no model calls)",
        "catalog": "owasp-asvs 5.0.0 (official CSV)",
        "safe_catalog_validation": {
            "scope": "AI findings of the Stage C sessions that completed a review",
            **recorded_vs_corrected(a.state_db, catalog_ids(a.catalog_csv), sessions),
        },
        "historical_score_stored": before,
        "historical_score_recomputed": after,
        "historical_score_identical": before == after,
        "unique_item_view": unique_items(stored["runs"]),
    }
    a.out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    a.out.write_text(json.dumps(out, indent=1, sort_keys=True))
    a.out.chmod(0o600)
    v = out["safe_catalog_validation"]
    print(f"::safe-result:: recorded_validation=validated {v['recorded_validated']}, unknown {v['recorded_unknown']}")
    print(
        f"::safe-result:: corrected_validation=validated {v['corrected_validated']}, unknown {v['corrected_unknown']}"
    )
    m = after["asvs_mapping_1to1"]
    print(
        f"::safe-result:: historical_score=stored {before['asvs_mapping_1to1']['numerator']}/"
        f"{before['asvs_mapping_1to1']['denominator']}, recomputed {m['numerator']}/{m['denominator']}, "
        f"identical {out['historical_score_identical']}"
    )
    u = out["unique_item_view"]
    print(
        f"::safe-result:: unique_items={u['unique_items_correct_in_every_observation']}/{u['unique_items']} correct "
        f"({u['observations']} observations); missed {u['unique_items_missed_in_every_observation']}"
    )
    return 0 if out["historical_score_identical"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
