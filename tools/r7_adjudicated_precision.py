#!/usr/bin/env python3
"""Adjudicated precision for R7 v2 (docs/r7-v2-effectiveness-validation-plan.md §4.1; reported beside strict T3).

Inputs: the run's ``r7-v2-effectiveness.json`` and the independent adjudicator's ``adjudication.json``, a list of
``{"fixture", "finding", "class", "reason"}`` with class ``valid_security`` | ``valid_non_security`` |
``false_positive`` for every unmatched finding on the vulnerable fixtures. Adjudicated precision =
(matched + valid_security) / all findings. Strict precision and its threshold are unchanged; this value never replaces
it. Every unmatched finding must be adjudicated exactly once, or the tool fails.

    python3 tools/r7_adjudicated_precision.py RUN_DIR/r7-v2-effectiveness.json adjudication.json [--json]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

CLASSES = ("valid_security", "valid_non_security", "false_positive")


def compute(result: dict[str, object], adjudication: list[dict[str, str]]) -> dict[str, object]:
    t3 = result["T3_precision"]
    assert isinstance(t3, dict)
    total, unmatched = int(t3["findings"]), list(t3["unmatched_findings"])
    keys = [(u["fixture"], u["finding"]) for u in unmatched]
    given = [(a["fixture"], a["finding"]) for a in adjudication]
    if sorted(keys) != sorted(given) or len(set(given)) != len(given):
        missing, extra = sorted(set(keys) - set(given)), sorted(set(given) - set(keys))
        raise SystemExit(f"adjudication does not cover the unmatched findings exactly once: {missing=} {extra=}")
    bad = [a for a in adjudication if a["class"] not in CLASSES or not str(a.get("reason", "")).strip()]
    if bad:
        raise SystemExit(f"invalid class or missing reason: {bad[:3]}")
    counts = Counter(a["class"] for a in adjudication)
    matched = total - len(unmatched)
    return {
        "findings": total,
        "matched_to_ground_truth": matched,
        "unmatched": len(unmatched),
        "adjudicated": dict(sorted(counts.items())),
        "strict_precision": t3["value"],
        "adjudicated_precision": round((matched + counts["valid_security"]) / total, 3) if total else None,
        "note": "Reported beside strict T3 precision (threshold 0.80 on strict precision only); never replaces it.",
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("result", type=Path)
    ap.add_argument("adjudication", type=Path)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    res = compute(json.loads(a.result.read_text()), json.loads(a.adjudication.read_text()))
    if a.json:
        print(json.dumps(res, indent=1, sort_keys=True))
    else:
        for k, v in res.items():
            print(f"{k}: {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
