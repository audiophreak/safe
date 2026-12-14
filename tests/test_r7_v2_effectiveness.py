"""R7 v2 (SAFE 1.2.0 improvement cycle): independent effectiveness re-validation over tests/heldout_r7_v2.py.

Implements docs/r7-v2-effectiveness-validation-plan.md, registered before the v2 set existed and before any
improvement-cycle change. The set is written by a new isolated author, reviewed independently and frozen after the
implementation freeze; it is measured once, in the consolidated validation, and writes ``r7-v2-effectiveness.json``.
Thresholds are the v1 thresholds. A NOT MET threshold is a result, not a test failure. Without the scanner tools or
before the set exists the test is SKIPPED and reported as not validated.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from safe_framework.engine.controller import Engine
from tests.r7_harness import _why, run_r7

pytestmark = pytest.mark.skipif(_why is not None, reason=f"{_why}: R7 v2 effectiveness validation NOT validated")
heldout = pytest.importorskip("tests.heldout_r7_v2", reason="v2 held-out set not present: R7 v2 NOT validated")


def test_r7_v2_independent_effectiveness_validation(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_r7(
        engine,
        tmp_path,
        monkeypatch,
        heldout,
        procedure="v2",
        out_name="r7-v2-effectiveness.json",
        plan="docs/r7-v2-effectiveness-validation-plan.md (registered 2026-12-13)",
    )
