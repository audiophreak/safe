"""Confirmed-set reproducibility of SAFE's confirmation pipeline across identical-configuration runs (AC-M8-01, row 7).

Offline and read-only. It takes the results directories of consolidated validation runs (``safe-m8-validate-*``),
each holding ``m8-runtime-eval-v4.json`` (the independently authored runtime held-out v4 set) and ``summary.json``.

* **Identical configuration** is checked, not assumed: every run's commit must have the same tree for the
  confirmation path (``CONFIRMATION_PATHS``). A run whose path differs is reported and excluded.
* **Metric:** the approved one, the Jaccard of confirmed sets (validation-strategy §3), pairwise over all eligible
  runs, per runtime mode. Pairs where both sets are empty are never scored (empty-set guard).

What this does and does not measure: these runs exercise the deterministic confirmation path (sandboxed static
checks and the runtime loop, whose proposal providers are deterministic in v1). They contain **no real-model
phases**. That they also bound the confirmed sets of Deep runs rests on an architectural invariant (AI output never
creates, upgrades or selects confirmed findings), enforced by ``tests/test_m8_confirmed_invariant.py``. Real-model
runtime proposals, if enabled later, would invalidate this argument and need their own measurement.

Usage:
    uv run python tools/m8_confirmed_consistency.py --out FILE RUN_DIR [RUN_DIR ...]
"""

from __future__ import annotations

import argparse
import json
import subprocess
from itertools import combinations
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
#: everything that can change which findings are confirmed in the runtime held-out evaluation
CONFIRMATION_PATHS = (
    "src/safe_framework/dynamic",
    "src/safe_framework/runtime",
    "src/safe_framework/scanners",
    "src/safe_framework/engine",
    "src/safe_framework/store",
    "src/safe_framework/supervision",
    "tests/runtime_heldout_v4.py",
    "tests/test_m8_runtime_eval_v4.py",
    "tests/m5_fixtures.py",
    "tests/m4_fixtures.py",
)
THRESHOLD = 0.8


def path_tree(commit: str) -> str:
    """A digest of the confirmation path at ``commit`` (git object ids of each listed path)."""
    out = []
    for p in CONFIRMATION_PATHS:
        r = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", f"{commit}:{p}"], capture_output=True, text=True, check=False
        )
        out.append(f"{p}={r.stdout.strip() if r.returncode == 0 else 'absent'}")
    return ";".join(out)


def jaccard(a: set[str], b: set[str]) -> float | None:
    return None if not a and not b else len(a & b) / len(a | b)


def confirmed(run: Path) -> dict[str, set[str]]:
    d = json.loads((run / "m8-runtime-eval-v4.json").read_text())
    return {
        mode: {i["id"] for i in m["items"] if i["outcome"] == "confirmed"} for mode, m in sorted(d["modes"].items())
    }


def measure(runs: list[Path]) -> dict[str, Any]:
    rows = []
    for r in runs:
        if (r / "summary.json").is_file():
            s = json.loads((r / "summary.json").read_text())
            commit, status = s["git"]["commit"], s["status"]
        else:  # the run in progress (its summary is written when it ends): the checked-out commit
            commit = subprocess.run(
                ["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
            ).stdout.strip()
            status = "IN PROGRESS"
        rows.append({"run": r.name, "commit": commit, "status": status, "path": path_tree(commit), "sets": None})
        if (r / "m8-runtime-eval-v4.json").is_file():
            rows[-1]["sets"] = confirmed(r)
    have = [x for x in rows if x["sets"] is not None]
    reference = have[-1]["path"] if have else None  # the most recent run's confirmation path
    eligible = [x for x in have if x["path"] == reference]
    out: dict[str, Any] = {
        "metric": "Jaccard of confirmed sets (validation-strategy §3), runtime held-out v4",
        "threshold": THRESHOLD,
        "confirmation_paths": list(CONFIRMATION_PATHS),
        "runs": [
            {
                "run": x["run"],
                "commit": x["commit"][:12],
                "validation_status": x["status"],
                "eligible": x in eligible,
                "reason": None
                if x in eligible
                else ("no runtime v4 result" if x["sets"] is None else "confirmation path differs"),
                "confirmed": {m: sorted(v) for m, v in (x["sets"] or {}).items()},
            }
            for x in rows
        ],
        "modes": {},
    }
    modes = sorted({m for x in eligible for m in x["sets"]})
    for mode in modes:
        sets = [x["sets"][mode] for x in eligible]
        js = [j for a, b in combinations(sets, 2) if (j := jaccard(a, b)) is not None]
        mean = round(sum(js) / len(js), 3) if js else None
        out["modes"][mode] = {
            "runs": len(sets),
            "pairs_compared": len(js),
            "pairs_excluded_both_empty": len(list(combinations(sets, 2))) - len(js),
            "confirmed_sizes": [len(s) for s in sets],
            "jaccard_min": round(min(js), 3) if js else None,
            "jaccard_mean": mean,
            "status": "INSUFFICIENT EVIDENCE (fewer than 3 identical runs)"
            if len(sets) < 3
            else "INSUFFICIENT EVIDENCE (no pair with confirmed findings)"
            if mean is None
            else ("MET" if mean >= THRESHOLD else "NOT MET"),
        }
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("runs", type=Path, nargs="+")
    a = ap.parse_args(argv)
    res = measure(a.runs)
    a.out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    a.out.write_text(json.dumps(res, indent=1, sort_keys=True))
    a.out.chmod(0o600)
    for r in res["runs"]:
        why = f" ({r['reason']})" if r["reason"] else ""
        print(f"run {r['run']} ({r['commit']}): eligible {r['eligible']}{why}")
    for mode, m in res["modes"].items():
        print(
            f"::safe-result:: confirmed_set_jaccard[{mode}]={m['runs']} identical-configuration runs, "
            f"{m['pairs_compared']} pairs, sizes {m['confirmed_sizes']}, min {m['jaccard_min']}, mean "
            f"{m['jaccard_mean']} -> {m['status']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
