"""Reproducibility stress check of the 1.2.0 improvement cycle (development only; SAFE_R7_REPRO_STRESS=1).

Assesses every vulnerable fixture of the spent v1 set and the development fixtures four times as genuinely new
assessments and records any difference in normalized findings or ASVS states in ``r7-repro-stress.json``. Not part of
the default suite; the registered reproducibility measurement is R7 v2 T5.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from safe_framework.engine.controller import Engine
from safe_framework.scanners.toolchain import ENV_TOOLS_DIR
from tests.r7_harness import TOOLS, _assess, _doc, _register, _repo, _why
from tests.test_m3_static import _asvs

pytestmark = [
    pytest.mark.skipif(_why is not None, reason=f"{_why}: not run"),
    pytest.mark.skipif(os.environ.get("SAFE_R7_REPRO_STRESS") != "1", reason="development stress check only"),
]


def test_repeated_assessments_are_identical(engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import tests.heldout_r7_v1 as v1
    from tests import r7_cycle_dev_fixtures as dev

    monkeypatch.setenv(ENV_TOOLS_DIR, str(TOOLS))
    cats = _asvs(engine)

    class Dev:
        name = "r7-cycle-dev"
        files = dev.FILES

    fixtures: list[Any] = [f for f in v1.fixtures() if not f.hardened] + [Dev()]
    out: dict[str, Any] = {}
    for fx in fixtures:
        _register(engine, _repo(tmp_path / "repos", fx), fx.name)
        runs = [_doc(engine, _assess(engine, fx.name, cats)) for _ in range(4)]
        norm = [
            sorted((f["path"] or "", f["start_line"] or 0, f["title"], f["severity"]) for f in r[0]["findings"])
            for r in runs
        ]
        diffs = []
        for i in range(1, 4):
            a, b = set(map(tuple, norm[0])), set(map(tuple, norm[i]))
            if a != b or runs[0][1] != runs[i][1]:
                diffs.append(
                    {
                        "run": i,
                        "only_first": sorted(a - b)[:10],
                        "only_other": sorted(b - a)[:10],
                        "states": sorted(k for k in runs[0][1] if runs[0][1][k] != runs[i][1].get(k))[:10],
                        "outcomes": [
                            {r["adapter_id"]: r["outcome"] for r in x[0]["scanner_runs"]} for x in (runs[0], runs[i])
                        ],
                    }
                )
        out[fx.name] = diffs
    Path(os.environ.get("SAFE_RUNLOG_DIR") or tmp_path, "r7-repro-stress.json").write_text(
        json.dumps(out, indent=1, default=str)
    )
    assert all(not d for d in out.values()), out
