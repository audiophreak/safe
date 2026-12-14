"""R7 v1 (SAFE 1.2.0): independent effectiveness validation over tests/heldout_r7_v1.py.

The pre-registered v1 measurement (docs/r7-effectiveness-validation-plan.md) ran once, in the consolidated R8
validation of 2026-12-13 on candidate 5743ea2; its results are preserved in the readiness report and are never
replaced. The harness now lives in tests/r7_harness.py (``procedure="v1"`` reproduces the v1 measurement exactly).

After that single run the v1 set is development data, not a held-out set: it runs again only when
``SAFE_R7_V1_DIAGNOSTIC=1``, writes ``r7-v1-diagnostic.json``, and its results are labelled a development diagnostic,
never independent validation. The independent measurement of the improvement cycle is R7 v2
(tests/test_r7_v2_effectiveness.py).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from safe_framework.engine.controller import Engine
from tests.r7_harness import _why, run_r7

pytestmark = [
    pytest.mark.skipif(_why is not None, reason=f"{_why}: R7 v1 diagnostic NOT run"),
    pytest.mark.skipif(
        os.environ.get("SAFE_R7_V1_DIAGNOSTIC") != "1",
        reason="R7 v1 was measured once (2026-12-13, results preserved); set SAFE_R7_V1_DIAGNOSTIC=1 for a labelled "
        "development diagnostic",
    ),
]
heldout = pytest.importorskip("tests.heldout_r7_v1", reason="v1 set not present")


def test_r7_v1_development_diagnostic(engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run_r7(
        engine,
        tmp_path,
        monkeypatch,
        heldout,
        procedure="v1",
        out_name="r7-v1-diagnostic.json",
        plan="docs/r7-effectiveness-validation-plan.md (v1 procedure; DEVELOPMENT DIAGNOSTIC, not independent)",
    )
