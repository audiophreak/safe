"""Offline M8 closure tools: the ASVS normalization retrospective and the confirmed-set consistency measurement.

Synthetic inputs only (pytest temporary directories); no model calls, no evaluation homes.
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
from pathlib import Path

from tools import m8_asvs_retro as R
from tools import m8_confirmed_consistency as K


def test_retro_separates_recorded_and_corrected_validation(tmp_path: Path) -> None:
    db = tmp_path / "state.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE ai_findings (session_id TEXT, requirements_json TEXT)")
    rows = [
        ("s1", {"proposed": ["V8.2.2", "1.2.3"], "validated": [], "unknown": ["V8.2.2", "1.2.3"]}),
        ("s1", {"proposed": ["V99.1.1"], "validated": [], "unknown": ["V99.1.1"]}),
        ("s1", {"proposed": []}),
        ("other", {"proposed": ["V8.2.2"], "validated": [], "unknown": ["V8.2.2"]}),  # not in scope
    ]
    conn.executemany("INSERT INTO ai_findings VALUES (?, ?)", [(s, json.dumps(r)) for s, r in rows])
    conn.commit()
    conn.close()
    t = R.recorded_vs_corrected(db, {"8.2.2", "1.2.3"}, {"s1"})
    assert t["findings"] == 3 and t["findings_with_proposals"] == 2 and t["ids_proposed"] == 3
    assert (t["recorded_validated"], t["recorded_unknown"]) == (0, 3)  # the original (defective) record is kept
    assert (t["corrected_validated"], t["corrected_unknown"]) == (2, 1)  # a non-existent id stays unknown


def test_retro_unique_item_view_counts_items_not_observations() -> None:
    def run(correct: dict[str, bool]) -> dict[str, object]:
        return {
            "review_requests_completed": 1,
            "items": [
                {"id": i, "split": "held_out", "gt_asvs": "V1.1.1", "asvs_correct_1to1": c} for i, c in correct.items()
            ],
        }

    u = R.unique_items([run({"a": True, "b": False}), run({"a": True, "b": False}), run({"a": True, "c": True})])
    assert u["observations"] == 6 and u["unique_items"] == 3
    assert u["unique_items_correct_in_every_observation"] == 2
    assert u["unique_items_missed_in_every_observation"] == ["b"]


def _run_dir(root: Path, name: str, commit: str, confirmed: dict[str, list[str]]) -> Path:
    d = root / name
    d.mkdir()
    (d / "summary.json").write_text(json.dumps({"git": {"commit": commit}, "status": "PASS"}))
    modes = {
        m: {"items": [{"id": i, "outcome": "confirmed"} for i in ids] + [{"id": "X", "outcome": "blocked"}]}
        for m, ids in confirmed.items()
    }
    (d / "m8-runtime-eval-v4.json").write_text(json.dumps({"modes": modes}))
    return d


def test_confirmed_consistency_uses_the_approved_metric_with_the_empty_set_guard(tmp_path: Path) -> None:
    head = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    runs = [
        _run_dir(tmp_path, "r1", head, {"declaration_assisted": ["W-1", "W-2"], "autonomous": []}),
        _run_dir(tmp_path, "r2", head, {"declaration_assisted": ["W-1", "W-2"], "autonomous": []}),
        _run_dir(tmp_path, "r3", head, {"declaration_assisted": ["W-1"], "autonomous": []}),
    ]
    res = K.measure(runs)
    da = res["modes"]["declaration_assisted"]
    assert da["runs"] == 3 and da["pairs_compared"] == 3 and da["jaccard_mean"] == round((1 + 0.5 + 0.5) / 3, 3)
    assert da["status"] == "NOT MET"
    auto = res["modes"]["autonomous"]  # agreement on confirming nothing is never a perfect score
    assert auto["pairs_compared"] == 0 and auto["status"].startswith("INSUFFICIENT EVIDENCE")
    two = K.measure(runs[:2])["modes"]["declaration_assisted"]
    assert two["jaccard_mean"] == 1.0 and two["status"].startswith("INSUFFICIENT EVIDENCE (fewer than 3")


def test_confirmed_consistency_excludes_runs_whose_confirmation_path_differs(tmp_path: Path) -> None:
    head = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    # A well-formed commit id that no clone contains: its confirmation path resolves to "absent" everywhere. (The
    # repository's root commit is not usable here: in a shallow CI checkout the root commit is HEAD itself.)
    unknown = "0" * 40
    runs = [
        _run_dir(tmp_path, "old", unknown, {"declaration_assisted": ["W-9"]}),
        _run_dir(tmp_path, "r1", head, {"declaration_assisted": ["W-1"]}),
    ]
    res = K.measure(runs)
    by = {r["run"]: r for r in res["runs"]}
    assert by["old"]["eligible"] is False and by["old"]["reason"] == "confirmation path differs"
    assert by["r1"]["eligible"] is True and res["modes"]["declaration_assisted"]["runs"] == 1


def test_confirmed_consistency_counts_the_run_in_progress_at_the_checked_out_commit(tmp_path: Path) -> None:
    head = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    done = _run_dir(tmp_path, "r1", head, {"declaration_assisted": ["W-1"]})
    live = _run_dir(tmp_path, "r2", head, {"declaration_assisted": ["W-1"]})
    (live / "summary.json").unlink()
    res = K.measure([done, live])
    assert [r["validation_status"] for r in res["runs"]] == ["PASS", "IN PROGRESS"]
    assert all(r["eligible"] for r in res["runs"])
