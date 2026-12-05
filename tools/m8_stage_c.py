#!/usr/bin/env python3
"""M8 Stage C: automated live-model evaluation through the official Anthropic API (provider ``anthropic_api``).

    uv run python tools/m8_stage_c.py --home DIR

This tool runs only after the owner has done all of the following:
- recorded the metered budget, inference and billing authorization in the SAFE configuration of DIR;
- enabled ``anthropic_api``;
- stored a dedicated workspace key in the Keychain (docs/m8-live-ai-owner-guide.md).

SAFE's billing gates decide every request. With the default USD 0 authorization, nothing is sent and the sessions
wait. The results are provider-reported and validate the automated adapter, unlike Stage A's operator-declared
imports. The session plan (``PLAN``, docs/m8-stage-c-plan.md) closes only what Stage A cannot:
- AI consistency: three identical Deep runs of svc-beta;
- ASVS mapping: new sessions use review prompt v2, which asks for ASVS ids;
- the prompt-injection reporting rate (svc-zeta);
- recorded real, streamed API responses for the automated adapter (AC-M4-01).

Sessions run in priority order. The first (pilot) session is checked before anything else is sent: if any answer was
cut off at the output limit, or the cost projected from the pilot exceeds the authorized amount, the run stops with
outcome BLOCKED for the owner's decision. Nothing is retried automatically.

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

from tools.m8_stage_a import CONFLICT, WAITING, HomeBusy, home_lock, outcome, result, setup  # noqa: E402

#: (target, depth, run) in priority order; the first entry is the pilot.
PLAN: list[tuple[str, str, int]] = [
    ("svc-gamma", "deep", 1),  # pilot: smallest held-out target; validates the automated adapter end to end
    ("svc-beta", "deep", 1),  # consistency run 1 (+ held-out recall, ASVS with review prompt v2)
    ("svc-beta", "deep", 2),  # consistency run 2
    ("svc-beta", "deep", 3),  # consistency run 3
    ("svc-zeta", "standard", 1),  # labelled prompt-injection set (tests/ai_eval_injection_v1.py)
]
# Not in the plan (owner instruction: no repetition of valid Stage A work unless an adapter or independence need):
# svc-alpha (visible recall measured in Stage A) and svc-epsilon (negative control v2, measured in Stage A).
#: projected cost = pilot cost x sessions x this margin (svc-beta is larger than the pilot target)
PROJECTION_MARGIN = 1.5


def pilot_check(conn: Any, pilot_session: str, sessions: int, authorized_usd: float) -> list[str]:
    """Reasons to stop after the pilot (empty = continue)."""
    rows = list(
        conn.execute("SELECT state, reason, charged_estimate_usd FROM ai_requests WHERE session_id=?", (pilot_session,))
    )
    stop = []
    truncated = [r for r in rows if r[0] == "invalid_output" and "output token limit" in str(r[1] or "")]
    if truncated:
        stop.append(f"{len(truncated)} pilot answer(s) were cut off at the output token limit")
    spent = sum(float(r[2] or 0) for r in rows)
    projected = spent * sessions * PROJECTION_MARGIN
    if projected > authorized_usd:
        stop.append(f"projected cost USD {projected:.2f} exceeds the authorized USD {authorized_usd:.2f}")
    return stop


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
            # every automatic retry is a new billable request: Stage C allows none (owner reruns explicitly)
            (cfg.budget.max_retries == 0, "automatic retries must be disabled for Stage C (budget.max_retries: 0)"),
        )
        if not ok
    ]
    if blockers:
        for b in blockers:
            result("stage_c_blocked", b)
        print("Nothing was sent. Record the owner authorization first (docs/m8-stage-c-plan.md).")
        outcome("BLOCKED", "Stage C is not authorized; nothing was sent")
        return WAITING
    state_file = home / "stage-c.json"
    if not state_file.is_file():
        state_file.write_text(json.dumps(setup(home, provider="anthropic_api", plan=PLAN), indent=1))
    state = json.loads(state_file.read_text())
    engine = controller.open_engine()
    waiting = 0
    for i, s in enumerate(state["sessions"]):
        if i == 1 and not state.get("pilot_accepted"):
            conn = engine.conn()
            try:
                stop = pilot_check(
                    conn,
                    state["sessions"][0]["session"],
                    len(state["sessions"]),
                    float(cfg.budget.metered_authorization_usd),
                )
            finally:
                conn.close()
            for reason in stop:
                result("pilot_stop", reason)
            if stop:
                outcome("BLOCKED", "the pilot session needs the owner's decision before anything else is sent")
                return WAITING
            state["pilot_accepted"] = True
            state_file.write_text(json.dumps(state, indent=1))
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
        outcome("INCOMPLETE", f"{waiting} session(s) waiting (authorization, budget or approval)")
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
    outcome("COMPLETE", "every Stage C session finished and the results are scored")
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
    try:
        with home_lock(home):
            return run(home)
    except HomeBusy as exc:
        print(f"active-worker conflict: another run holds this home ({exc}); nothing was sent")
        outcome("BLOCKED", "another Stage C run is active on this home; nothing was sent")
        return CONFLICT


if __name__ == "__main__":
    sys.exit(main())
