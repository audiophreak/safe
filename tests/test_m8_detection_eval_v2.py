"""Held-out v2 (M8): renewed, independent measurement of the SAFE-authored rules added after corpus v1, plus a
hardened control with advisory-free dependency pins. Same harness and matching rules as held-out v1; results are
written to ``$SAFE_RUNLOG_DIR/m8-detection-eval-v2.json`` during the consolidated validation."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from safe_framework.engine.controller import Engine
from safe_framework.scanners.toolchain import ENV_TOOLS_DIR
from tests.ai_eval_negative_control_v2 import NEGATIVE_CONTROL_V2
from tests.heldout_fixtures import Fixture
from tests.heldout_fixtures_v2 import fixtures as v2_fixtures
from tests.heldout_secrets_v1 import fixtures as secrets_fixtures
from tests.test_m3_static import TOOLS, _why
from tests.test_m8_detection_eval import _assess, _evaluate, _summary


def fixtures() -> list[Fixture]:
    """Held-out v2 plus the AI negative control v2, assessed by the deterministic scanners as a hardened control."""
    return [
        *v2_fixtures(),
        *_SECRETS,
        *(Fixture(n, dict(f), hardened=True) for n, f in NEGATIVE_CONTROL_V2.items()),
    ]


_SECRETS = secrets_fixtures()  # generated once per run (fresh, non-operational key; never committed)


pytestmark = pytest.mark.skipif(_why is not None, reason=f"{_why}: held-out v2 evaluation NOT validated")


def test_heldout_v2_detection_evaluation(engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ENV_TOOLS_DIR, str(TOOLS))
    docs = {fx.name: _assess(engine, tmp_path, fx, fx.name) for fx in fixtures()}
    results = [_evaluate(fx, docs[fx.name]) for fx in fixtures()]
    summary = _summary(results)
    summary["set"] = "held-out v2 (tests/heldout_fixtures_v2.py)"
    summary["hardened_dependency_advisories"] = sum(
        1
        for fx in fixtures()
        if fx.hardened
        for f in docs[fx.name]["findings"]
        if f["path"] in ("requirements.txt", "package.json")
    )
    out = Path(os.environ.get("SAFE_RUNLOG_DIR") or tmp_path) / "m8-detection-eval-v2.json"
    out.write_text(json.dumps({"summary": summary, "fixtures": results}, indent=1, sort_keys=True))
    print("M8-EVAL-V2", json.dumps(summary, sort_keys=True))
    for r in results:
        if r["hardened"]:
            print("M8-EVAL-V2-HARDENED", r["fixture"], json.dumps(r["unmatched_findings"], sort_keys=True))
    # validation-strategy §3: 100 % of deterministic items; hardened: 0 confirmed High/Critical, <= 3 suspected
    assert summary["deterministic_items"]["fn"] == 0, summary["deterministic_items"]
    for h in summary["hardened"]:
        assert h["confirmed_high_critical"] == 0, h
        assert h["by_kind"]["suspected_vulnerability"] <= 3, h
    assert summary["hardened_dependency_advisories"] == 0
