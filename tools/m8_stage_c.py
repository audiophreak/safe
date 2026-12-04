#!/usr/bin/env python3
"""M8 Stage C: automated live-model evaluation through the official Anthropic API (provider ``anthropic_api``).

    uv run python tools/m8_stage_c.py --home DIR

This tool runs only after the owner has done all of the following:
- recorded the metered budget, inference and billing authorization in the SAFE configuration of DIR;
- enabled ``anthropic_api``;
- stored a dedicated workspace key in the Keychain (docs/m8-live-ai-owner-guide.md).

SAFE's billing gates decide every request. With the default USD 0 authorization, nothing is sent and the sessions
wait. The corpus, sessions and scoring are the same as in Stage A (tools/m8_stage_a.py). The results are
provider-reported and validate the automated adapter, unlike Stage A's operator-declared imports.

Exit status: 0 = finished and scored; 10 = waiting (authorization, budget or approval); anything else = error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.m8_stage_a import WAITING, result, setup  # noqa: E402


def run(home: Path, client_factory: Any = None) -> int:
    from tests.ai_eval_score import score

    from safe_framework.ai import session as S
    from safe_framework.engine import controller

    os.environ["SAFE_STATE_DIR"] = str(home / "state")
    os.environ["SAFE_EVIDENCE_DIR"] = str(home / "evidence")
    controller.initialize()
    cfg = controller.open_engine().config.ai
    billing = cfg.billing.get("anthropic_api")
    blockers = [
        msg
        for ok, msg in (
            ("anthropic_api" in cfg.enabled_providers, "provider anthropic_api is not enabled"),
            (billing is not None and billing.inference_authorized, "inference is not authorized for anthropic_api"),
            (billing is not None and billing.paid_usage_authorized, "paid usage is not authorized"),
            (cfg.budget.metered_authorization_usd > 0, "metered authorization is USD 0"),
        )
        if not ok
    ]
    if blockers:
        for b in blockers:
            result("stage_c_blocked", b)
        print("Nothing was sent. Record the owner authorization first (docs/m8-live-ai-owner-guide.md).")
        return WAITING
    state_file = home / "stage-c.json"
    if not state_file.is_file():
        state_file.write_text(json.dumps(setup(home, provider="anthropic_api"), indent=1))
    state = json.loads(state_file.read_text())
    engine = controller.open_engine()
    waiting = 0
    for s in state["sessions"]:
        st = S.session_status(engine, s["session"])
        if st["state"] in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS", "FAILED", "STOPPED"):
            continue
        if st["state"] == "WAITING_FOR_APPROVAL":
            st = S.resume_session(engine, s["session"])
        st = S.run_session(engine, s["session"], client_factory=client_factory)
        result(f"session {s['target']}/{s['depth']}", f"{st['state']} ({st.get('state_reason') or ''})"[:300])
        if st["state"] not in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS"):
            waiting += 1
    if waiting:
        return WAITING
    out = home / "results"
    out.mkdir(mode=0o700, exist_ok=True)
    scored = score(engine.layout.state_dir)
    (out / "stage-c-eval.json").write_text(json.dumps(scored, indent=1, sort_keys=True))
    for s in scored["summary"]:
        result(
            f"eval[{s['depth']}/{s['split']}/{s['model']}]",
            f"recall {s['recall_combined']['numerator']}/{s['recall_combined']['denominator']}"
            f" (AI only {s['recall_ai_only']['numerator']}), threshold {s['threshold']}, meets {s['meets_threshold']}",
        )
    cost = sum(float(r["usage"]["estimate_usd"]) for r in scored["runs"])
    result("cost_estimate_usd", f"{cost:.4f} (SAFE estimate from provider-reported tokens; not an invoice)")
    result("results", out / "stage-c-eval.json")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--home", required=True, type=Path)
    args = ap.parse_args()
    home = args.home.expanduser().resolve()
    home.mkdir(parents=True, exist_ok=True)
    os.chmod(home, 0o700)
    for var in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_OAUTH_TOKEN"):
        os.environ.pop(var, None)
    return run(home)


if __name__ == "__main__":
    sys.exit(main())
