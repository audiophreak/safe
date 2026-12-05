#!/usr/bin/env python3
"""M8 Stage C: automated live-model evaluation through the official Anthropic API (provider ``anthropic_api``),
funded only by the owner's subscription-included monthly API credits (owner decision 2026-12-05).

    uv run python tools/m8_stage_c.py --home DIR --manifest   # print the bounded manifest and its sha256 (offline)
    uv run python tools/m8_stage_c.py --home DIR --check      # offline preflight: nothing is sent
    uv run python tools/m8_stage_c.py --home DIR              # run (only after the owner's authorization)
    uv run python tools/m8_stage_c.py --home DIR --recover-pilot  # bounded: replace a pilot the provider rejected
                                                              # before inference, then run (same authorization)

Nothing is sent unless the SAFE configuration of DIR records, from the owner's own terminal
(tools/m8_credit_setup.py):
- the Console billing verification: included balance and expiry, purchased credit balance USD 0, auto-reload off, not
  invoiced (so exhausting the included credits stops requests at the provider);
- the owner's authorization to consume included credits up to a ceiling, bound to this manifest's sha256;
- a dedicated workspace API key in the login Keychain (SAFE stores only where it is).
Additional expenditure stays USD 0: ``paid_usage_authorized`` and a metered authorization above 0 are refused.

The first API request is a Models API lookup (metadata, no inference). The pilot session follows and is checked before
anything else is sent: every answer streamed and complete, the effective model equal to the requested one, a full
usage breakdown with no category SAFE never requests (caching, server tools, fast mode, priority tier, a non-global
geography), and the projected consumption inside the ceiling. Then the run continues through the bounded manifest
without owner checkpoints. Nothing is retried automatically.

Exit status: 0 = finished and scored; 10 = waiting or blocked (nothing further sent); 11 = another run holds the home.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from decimal import Decimal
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


#: The bounded manifest the owner authorizes (docs/m8-stage-c-plan.md). Figures: SAFE's estimator at Fable 5.2 USD 8/40
#: and Opus 5.5 USD 4/20 per million input/output tokens (pricing page re-verified 2026-12-05), Stage A input sizes.
LIMITS: dict[str, Any] = {
    "max_output_tokens_per_request": 32_000,
    "max_retries": 0,
    "expected_requests": 23,  # 15 Fable 5.2 (architecture, review, threat model x 5 sessions) + 8 Opus 5.5 challenges
    "max_requests": 40,  # 15 Fable 5.2 + up to 25 Opus 5.5 challenges (one per 10 review findings, at most 5/session)
    "expected_usd": "13.64",
    "worst_case_usd": "37.06",
    "proposed_ceiling_usd": "40.00",
    "proposed_workspace_spend_limit_usd": "45.00",
}
MANIFEST_VERSION = "m8-stage-c-manifest-v2"
#: the prompt versions the Stage C authorization covered (2026-12-05). Frozen: later prompt versions (ADR-0046) belong
#: to later manifests, and Stage C refuses to run while the current prompts differ from these.
STAGE_C_PROMPTS = {
    "ai_review": "safe.ai_review.v2",
    "architecture": "safe.architecture.v1",
    "challenge": "safe.challenge.v1",
    "threat_model": "safe.threat_model.v1",
}


def manifest() -> dict[str, Any]:
    """Canonical description of everything the authorization covers. Any change changes the sha256, and a recorded
    authorization for another sha256 sends nothing."""
    from tests.ai_eval_corpus import provenance as corpus_provenance
    from tests.ai_eval_injection_v1 import provenance as injection_provenance

    from safe_framework.ai.prompts import PROMPT_HISTORY
    from safe_framework.config import DEFAULT_ROUTES

    corpus = corpus_provenance()
    return {
        "version": MANIFEST_VERSION,
        "provider": "anthropic_api",
        "billing": "subscription-included API credits only; additional expenditure USD 0",
        "sessions": [{"target": t, "depth": d, "run": r, "pilot": i == 0} for i, (t, d, r) in enumerate(PLAN)],
        "routes": {
            role: {"model": route.model, "effort": route.effort} for role, route in sorted(DEFAULT_ROUTES.items())
        },
        "prompts": {
            phase: {"ref": ref, "sha256": PROMPT_HISTORY[ref].sha256} for phase, ref in sorted(STAGE_C_PROMPTS.items())
        },
        "frozen_inputs": {
            "corpus": corpus["corpus"],
            "corpus_content_sha256": corpus["content_sha256"],
            "corpus_ground_truth_sha256": corpus["ground_truth_sha256"],
            "injection_content_sha256": injection_provenance()["content_sha256"],
        },
        "limits": LIMITS,
        "measures": [
            "AC-M4-01 live API adapter: streamed structured responses, effective model identity, effort, usage",
            "ASVS mapping accuracy (review prompt v2)",
            "AI consistency (svc-beta Deep x3, Jaccard, empty-set guard)",
            "prompt-injection reporting (svc-zeta, 7 labelled payloads)",
            "automated held-out recall and final severity (independent of the operator)",
            "evidence quality and response completeness",
        ],
    }


def manifest_sha256() -> str:
    return hashlib.sha256(json.dumps(manifest(), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def blockers(
    cfg: Any,
    *,
    key_present: bool | None,
    stage_manifest: Any = None,
    limits: dict[str, Any] | None = None,
    prompts: dict[str, str] | None = None,
) -> list[str]:
    """Every reason nothing may be sent (empty = the included-credit configuration is complete and authorized).
    Offline: reads configuration and, when given, whether the Keychain item exists; never the key itself.
    Stage C's manifest, limits and prompts by default; Stage D passes its own."""
    from datetime import UTC, datetime, timedelta

    from safe_framework.ai.billing import INCLUDED_AUTHORIZATION_VALID_DAYS
    from safe_framework.ai.prompts import PROMPTS
    from safe_framework.config import INCLUDED_CREDITS_VERIFICATION_MAX_AGE_HOURS, parse_instant

    manifest_fn = stage_manifest or manifest
    LIMITS = limits or globals()["LIMITS"]
    stage_prompts = prompts or STAGE_C_PROMPTS
    digest = hashlib.sha256(json.dumps(manifest_fn(), sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    billing = cfg.billing.get("anthropic_api")
    ic = billing.included_credits if billing is not None else None
    now = datetime.now(UTC)
    checks: list[tuple[bool, str]] = [
        ("anthropic_api" in cfg.enabled_providers, "provider anthropic_api is not enabled"),
        (billing is not None and billing.billing_kind == "included_credits", "billing is not included_credits"),
        (billing is not None and billing.inference_authorized, "inference is not authorized for anthropic_api"),
        (billing is None or not billing.paid_usage_authorized, "paid usage must not be authorized (USD 0)"),
        (cfg.budget.metered_authorization_usd == 0, "additional metered authorization must be USD 0"),
        (cfg.budget.max_retries == 0, "automatic retries must be disabled (budget.max_retries: 0)"),
        (
            cfg.budget.max_output_tokens_per_request == LIMITS["max_output_tokens_per_request"],
            f"budget.max_output_tokens_per_request must be {LIMITS['max_output_tokens_per_request']} (manifest)",
        ),
        (ic is not None, "no owner Console billing verification is recorded"),
        (
            {ph: p.ref for ph, p in PROMPTS.items()} == stage_prompts,
            "the current prompts differ from the manifest's prompts (a closed stage never runs with later prompts)",
        ),
        (
            {str(k): {"model": v.model, "effort": v.effort} for k, v in sorted(cfg.routes.items())}
            == manifest_fn()["routes"],
            "configured model routes differ from the manifest (no silent substitution)",
        ),
    ]
    if ic is not None:
        verified_age = now - parse_instant(ic.verified_at)
        checks += [
            (
                verified_age <= timedelta(hours=INCLUDED_CREDITS_VERIFICATION_MAX_AGE_HOURS),
                f"the Console billing verification is older than {INCLUDED_CREDITS_VERIFICATION_MAX_AGE_HOURS} h",
            ),
            (now < parse_instant(ic.included_credits_expire_at), "the verified included credits have expired"),
            (ic.consumption_authorized, "consumption of included credits is not authorized by the owner"),
            (ic.manifest_sha256 == digest, "the authorization covers a different manifest (sha256)"),
            (
                ic.consumption_ceiling_usd >= Decimal(LIMITS["worst_case_usd"])
                or ic.consumption_ceiling_usd >= Decimal("5"),
                "the ceiling does not even cover the pilot",
            ),
        ]
        if ic.consumption_authorized_at:
            age = now - parse_instant(ic.consumption_authorized_at)
            checks.append(
                (age <= timedelta(days=INCLUDED_AUTHORIZATION_VALID_DAYS), "the consumption authorization has lapsed")
            )
    if key_present is not None:
        checks.append((key_present, "no API key in the configured Keychain item"))
    return [msg for ok, msg in checks if not ok]


def pilot_check(conn: Any, pilot_session: str, sessions: int, ceiling_usd: float) -> list[str]:
    """Reasons to stop after the pilot (empty = continue): incomplete or unstreamed answers, a model other than the
    requested one, a missing or anomalous usage breakdown, or a projected consumption above the ceiling."""
    rows = list(
        conn.execute(
            "SELECT state, reason, charged_estimate_usd, requested_model, effective_models_json, usage_json "
            "FROM ai_requests WHERE session_id=?",
            (pilot_session,),
        )
    )
    stop = []
    truncated = [r for r in rows if r[0] == "invalid_output" and "output token limit" in str(r[1] or "")]
    if truncated:
        stop.append(f"{len(truncated)} pilot answer(s) were cut off at the output token limit")
    if not any(r[0] == "succeeded" for r in rows):
        stop.append("no pilot request succeeded: the live adapter is not validated")
    for r in rows:
        if r[0] in ("succeeded", "invalid_output", "refused"):
            eff = json.loads(r[4] or "[]")
            if eff != [r[3]]:
                stop.append(f"effective model {eff} differs from the requested {r[3]}")
            usage = json.loads(r[5]) if r[5] else None
            if usage is None:
                stop.append("a pilot response carried no usage breakdown")
            elif usage.get("anomalies"):
                stop.append(f"usage categories SAFE never requests were reported: {usage['anomalies']}")
        if r[0] in ("failed", "timeout", "unknown_outcome", "model_mismatch"):
            stop.append(f"pilot request ended {r[0]}: {str(r[1] or '')[:1000]}")
    spent = sum(float(r[2] or 0) for r in rows)
    projected = spent * sessions * PROJECTION_MARGIN
    if projected > ceiling_usd:
        stop.append(f"projected consumption USD {projected:.2f} exceeds the authorized ceiling USD {ceiling_usd:.2f}")
    return stop


#: the original pilot and at most one replacement (ADR-0045 recovery)
MAX_PILOT_ATTEMPTS = 2
#: the provider error that proves a request was rejected while its parameters were validated, before inference
SCHEMA_REJECTION = ("invalid_request_error", "output_config.format.schema")


def rejected_before_inference(row: Any) -> bool:
    """A request the provider refused while validating its structured-output schema: HTTP 400 invalid_request_error
    on ``output_config.format.schema``, no usage reported, no response. No model output exists for it."""
    state, reason, pin, pout, usage, resp = row
    text = str(reason or "")
    return (
        state == "failed"
        and ("HTTP 400" in text or "Error code: 400" in text)
        and all(s in text for s in SCHEMA_REJECTION)
        and pin is None
        and pout is None
        and usage is None
        and resp is None
    )


def inference_requests(conn: Any) -> int:
    """Included-credit requests that reached the provider's model (rejections before inference excluded)."""
    rows = conn.execute(
        "SELECT state, reason, provider_input_tokens, provider_output_tokens, usage_json, response_evidence_id "
        "FROM ai_requests WHERE billing_class='included_credits' AND state NOT IN ('denied')"
    ).fetchall()
    return sum(1 for r in rows if not rejected_before_inference(tuple(r)))


def wire_schema_problems() -> list[str]:
    """Offline: every phase's provider wire schema passes the documented structured-output limits (ADR-0045)."""
    from safe_framework.ai.schemas import RESPONSE_MODELS, output_schema
    from safe_framework.ai.wire import SchemaIncompatible, anthropic_wire_schema

    out = []
    for phase in RESPONSE_MODELS:
        try:
            anthropic_wire_schema(output_schema(phase))
        except SchemaIncompatible as exc:
            out.append(f"{phase}: {exc.message}")
    return out


def pilot_recovery_blockers(conn: Any, state: dict[str, Any], ic: Any) -> list[str]:
    """Reasons a replacement pilot may not be created (empty = the bounded recovery is permitted).

    Permitted only when the recorded pilot never reached inference (every request rejected while the schema was
    validated), nothing else of the manifest ran, at most one replacement, every wire schema now passes the
    documented limits, and the cumulative consumption since the authorization (including the conservative charges of
    the rejected requests) still leaves the manifest's worst case inside the authorized ceiling."""
    from safe_framework.ai.billing import spent_included

    stop: list[str] = []
    if state.get("pilot_accepted"):
        stop.append("the pilot was already accepted")
    attempts = state.get("pilot_attempts", [])
    if len(attempts) + 1 >= MAX_PILOT_ATTEMPTS:
        stop.append(f"at most {MAX_PILOT_ATTEMPTS - 1} replacement pilot is permitted")
    sessions = state.get("sessions") or []
    if not sessions:
        return [*stop, "no Stage C sessions are recorded"]
    pilot = sessions[0]["session"]
    st = conn.execute("SELECT state FROM ai_sessions WHERE id=?", (pilot,)).fetchone()
    if st is None or st[0] != "COMPLETED_WITH_LIMITATIONS":
        stop.append("the recorded pilot session is not finished (use the supported resume instead)")
    rows = list(
        conn.execute(
            "SELECT state, reason, provider_input_tokens, provider_output_tokens, usage_json, response_evidence_id "
            "FROM ai_requests WHERE session_id=?",
            (pilot,),
        )
    )
    if not rows or not all(rejected_before_inference(r) for r in rows):
        stop.append("the pilot reached inference or failed otherwise: it is evidence, not a recoverable rejection")
    others = [s["session"] for s in sessions[1:]]
    if others:
        marks = ",".join("?" * len(others))
        n = conn.execute(
            f"SELECT count(*) FROM ai_requests WHERE session_id IN ({marks})",
            others,
        ).fetchone()[0]
        if n:
            stop.append("later manifest sessions already sent requests")
    stop += [f"wire schema: {p}" for p in wire_schema_problems()]
    if ic is None or not ic.consumption_authorized_at:
        stop.append("no included-credit authorization is recorded")
    else:
        used = spent_included(conn, since=getattr(ic, "ceiling_window", None) or ic.consumption_authorized_at)
        left = ic.consumption_ceiling_usd - used
        if left < Decimal(LIMITS["worst_case_usd"]):
            stop.append(
                f"remaining ceiling USD {left:.2f} after USD {used:.2f} recorded is below the manifest worst case "
                f"USD {LIMITS['worst_case_usd']}: a new authorization is required"
            )
    return stop


def recover_pilot(home: Path) -> int:
    """Bounded recovery after a pilot the provider rejected before inference (ADR-0045). The failed session and its
    requests stay as history; a replacement session for the same manifest entry (same assessment, snapshot and
    disclosure manifest) takes its place. Nothing is sent here; ``run`` sends, under the same authorization."""
    from safe_framework.ai import session as S
    from safe_framework.engine import controller

    os.environ["SAFE_STATE_DIR"] = str(home / "state")
    os.environ["SAFE_EVIDENCE_DIR"] = str(home / "evidence")
    controller.initialize()
    engine = controller.open_engine()
    cfg = engine.config.ai
    found = blockers(cfg, key_present=None)
    state_file = home / "stage-c.json"
    state = json.loads(state_file.read_text()) if state_file.is_file() else {}
    ic = cfg.billing["anthropic_api"].included_credits if "anthropic_api" in cfg.billing else None
    conn = engine.conn()
    try:
        found += pilot_recovery_blockers(conn, state, ic)
        if found:
            for b in found:
                result("pilot_recovery_blocked", b)
            outcome("BLOCKED", "the pilot recovery is not permitted; nothing was created or sent")
            return WAITING
        old = state["sessions"][0]
        prior = conn.execute(
            "SELECT approved_manifest_sha256 FROM ai_sessions WHERE id=?", (old["session"],)
        ).fetchone()[0]
        rows = conn.execute(
            "SELECT reason, charged_estimate_usd FROM ai_requests WHERE session_id=? ORDER BY created_at",
            (old["session"],),
        ).fetchall()
        reasons = [str(r[0]) for r in rows]
        charged = sum((Decimal(r[1]) for r in rows), Decimal(0))
    finally:
        conn.close()
    st = S.start_session(engine, old["assessment"], provider="anthropic_api", depth=old["depth"])
    if st["manifest_sha256"] != prior:
        S.stop_session(engine, st["session_id"], actor="m8_stage_c recovery")
        result("pilot_recovery_blocked", "the replacement would disclose a different manifest than the approved pilot")
        outcome("BLOCKED", "the replacement pilot's disclosure differs; it was cancelled and nothing was sent")
        return WAITING
    S.approve_session(
        engine,
        st["session_id"],
        st["manifest_sha256"],
        actor=f"owner (M8 live evaluation, anthropic_api; replacement pilot for {old['session']}, same disclosure)",
    )
    state.setdefault("pilot_attempts", []).append(
        {
            "session": old["session"],
            "assessment": old["assessment"],
            "outcome": "rejected by the provider before inference (structured-output schema); preserved as history",
            "requests": len(reasons),
            "provider_errors": reasons,
            "charged_estimate_usd": f"{charged:.6f}",
            "replaced_by": st["session_id"],
        }
    )
    state["sessions"][0] = {**old, "session": st["session_id"], "replaces": old["session"]}
    state_file.write_text(json.dumps(state, indent=1))
    result("pilot_replaced", f"{old['session']} -> {st['session_id']} (same assessment and disclosure manifest)")
    result("pilot_rejected_requests_charged_usd", f"{charged:.6f} (conservative reservation; no usage was reported)")
    outcome("COMPLETE", "replacement pilot created under the existing authorization; nothing was sent")
    return 0


def adapter_evidence(conn: Any) -> dict[str, Any]:
    """AC-M4-01 evidence from SAFE's own ledger: provider-reported, streamed API requests (no content)."""
    rows = [
        dict(zip(("state", "requested", "effective", "effort", "usage", "charged", "evidence"), r, strict=True))
        for r in conn.execute(
            "SELECT state, requested_model, effective_models_json, effort, usage_json, charged_estimate_usd, "
            "response_evidence_id FROM ai_requests WHERE provider='anthropic_api' AND billing_class='included_credits'"
        )
    ]
    usage = [json.loads(r["usage"]) for r in rows if r["usage"]]
    by_state: dict[str, int] = {}
    for r in rows:
        by_state[r["state"]] = by_state.get(r["state"], 0) + 1
    answered = [r for r in rows if r["state"] in ("succeeded", "invalid_output", "refused")]
    return {
        "requests": len(rows),
        "by_state": dict(sorted(by_state.items())),
        "model_identity_match": sum(1 for r in answered if json.loads(r["effective"] or "[]") == [r["requested"]]),
        "answered": len(answered),
        "efforts": sorted({f"{r['requested']}:{r['effort']}" for r in rows}),
        "usage_breakdowns": len(usage),
        "usage_anomalies": sorted({a for u in usage for a in u.get("anomalies", [])}),
        "tokens": {
            k: sum(int(u.get(k) or 0) for u in usage)
            for k in ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
        },
        "charged_estimate_usd": f"{sum(Decimal(r['charged']) for r in rows):.6f}",
        "inference_requests": inference_requests(conn),
        "response_evidence_stored": sum(1 for r in answered if r["evidence"]),
        "note": "SAFE estimate from provider-reported usage; the Console is authoritative",
    }


def check(home: Path) -> int:
    """Offline preflight: configuration, Keychain item presence (not the key), manifest. Sends nothing."""
    from safe_framework.ai.providers import AnthropicApiProvider
    from safe_framework.engine import controller

    os.environ["SAFE_STATE_DIR"] = str(home / "state")
    os.environ["SAFE_EVIDENCE_DIR"] = str(home / "evidence")
    controller.initialize()
    cfg = controller.open_engine().config.ai
    st = AnthropicApiProvider(cfg).status()
    result("manifest_sha256", manifest_sha256())
    result("sdk_installed", st["sdk_installed"])
    result("api_key_present", f"{st['api_key_present']} ({st['api_key_location']}; the key itself is not read)")
    found = blockers(cfg, key_present=bool(st["api_key_present"]))
    for b in found:
        result("preflight_blocker", b)
    if found:
        outcome("BLOCKED", f"{len(found)} preflight blocker(s); nothing was sent")
        return WAITING
    ic = cfg.billing["anthropic_api"].included_credits
    assert ic is not None
    result("included_credit_ceiling_usd", ic.consumption_ceiling_usd)
    outcome("COMPLETE", "offline preflight passed; nothing was sent")
    return 0


def run(home: Path, client_factory: Any = None) -> int:
    from tests.ai_eval_score import score

    from safe_framework.ai import session as S
    from safe_framework.ai.providers import AnthropicApiProvider, verify_models
    from safe_framework.engine import controller

    os.environ["SAFE_STATE_DIR"] = str(home / "state")
    os.environ["SAFE_EVIDENCE_DIR"] = str(home / "evidence")
    controller.initialize()
    cfg = controller.open_engine().config.ai
    key_present = True if client_factory is not None else bool(AnthropicApiProvider(cfg).status()["api_key_present"])
    found = blockers(cfg, key_present=key_present)
    if found:
        for b in found:
            result("stage_c_blocked", b)
        print("Nothing was sent. Complete the owner checkpoint first (bash ~/Claude/safe-m8-api-setup.sh).")
        outcome("BLOCKED", "Stage C is not authorized for included credits; nothing was sent")
        return WAITING
    ic = cfg.billing["anthropic_api"].included_credits
    assert ic is not None
    result("manifest_sha256", manifest_sha256())
    result("billing", f"included credits only; SAFE ceiling USD {ic.consumption_ceiling_usd}; additional USD 0")
    state_file = home / "stage-c.json"
    state = json.loads(state_file.read_text()) if state_file.is_file() else {}
    if not state.get("models_verified"):
        models = sorted({r["model"] for r in manifest()["routes"].values()})
        mv = verify_models(cfg, models, client_factory)
        for mid, v in mv["models"].items():
            result(f"model_available[{mid}]", v.get("available"))
        if not mv["ok"]:
            outcome("BLOCKED", f"model availability: {mv['reason']}; no inference was sent")
            return WAITING
        state["models_verified"] = True
    if not state.get("pilot_accepted"):
        # ADR-0045: every wire schema is offered to the provider's token counting first (no inference, no credits);
        # a schema rejection stops here instead of spending a pilot
        from safe_framework.ai.providers import probe_wire_schemas
        from safe_framework.ai.schemas import RESPONSE_MODELS

        models = sorted({r["model"] for r in manifest()["routes"].values()})
        probe = probe_wire_schemas(cfg, [(ph, m) for ph in sorted(RESPONSE_MODELS) for m in models], client_factory)
        for k, v in probe["probes"].items():
            result(f"schema_probe[{k}]", f"{v['result']} {v.get('detail', '')}".strip()[:1000])
        state.setdefault("schema_probes", []).append({"ok": probe["ok"], "probes": probe["probes"]})
        state_file.write_text(json.dumps(state, indent=1))
        if not probe["ok"]:
            outcome("BLOCKED", f"{probe['reason']}; no inference was sent")
            return WAITING
    if "sessions" not in state:
        state.update(setup(home, provider="anthropic_api", plan=PLAN))
    state_file.write_text(json.dumps(state, indent=1))
    engine = controller.open_engine()
    waiting = 0
    for i, s in enumerate(state["sessions"]):
        if i == 1 and not state.get("pilot_accepted"):
            conn = engine.conn()
            try:
                stop = pilot_check(
                    conn, state["sessions"][0]["session"], len(state["sessions"]), float(ic.consumption_ceiling_usd)
                )
            finally:
                conn.close()
            for reason in stop:
                result("pilot_stop", reason)
            if stop:
                conn = engine.conn()
                try:
                    recoverable = not pilot_recovery_blockers(conn, state, ic)
                finally:
                    conn.close()
                if recoverable:
                    result("pilot_recovery", "permitted: the pilot was rejected before inference (--recover-pilot)")
                outcome("BLOCKED", "the pilot did not validate the live adapter; nothing further was sent")
                return WAITING
            state["pilot_accepted"] = True
            state_file.write_text(json.dumps(state, indent=1))
        st = S.session_status(engine, s["session"])
        if st["state"] in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS", "FAILED", "STOPPED"):
            continue
        conn = engine.conn()
        try:
            reached = inference_requests(conn)
        finally:
            conn.close()
        if reached >= LIMITS["max_requests"]:
            bound = LIMITS["max_requests"]
            result("stage_c_stop", f"{reached} requests reached inference: the manifest bound is {bound}")
            waiting += 1
            break
        if st["state"] == "WAITING_FOR_APPROVAL":
            st = S.resume_session(engine, s["session"])
        st = S.run_session(engine, s["session"], client_factory=client_factory)
        result(f"session {s['target']}/{s['depth']}", f"{st['state']} ({st.get('state_reason') or ''})"[:300])
        if st["state"] not in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS"):
            waiting += 1
            if i == 0:
                break  # the pilot gates everything else
    conn = engine.conn()
    try:
        evidence = adapter_evidence(conn)
    finally:
        conn.close()
    evidence["pilot_attempts"] = state.get("pilot_attempts", [])  # rejected pilots stay in the record
    out = home / "results"
    out.mkdir(mode=0o700, exist_ok=True)
    (out / "adapter-evidence.json").write_text(json.dumps(evidence, indent=1, sort_keys=True))
    for k in ("requests", "by_state", "model_identity_match", "answered", "usage_anomalies", "charged_estimate_usd"):
        result(f"adapter_{k}", evidence[k])
    if waiting:
        outcome("INCOMPLETE", f"{waiting} session(s) waiting (ceiling, refusal or provider state)")
        return WAITING
    scored = score(engine.layout.state_dir)
    (out / "stage-c-eval.json").write_text(json.dumps(scored, indent=1, sort_keys=True))
    for s in scored["summary"]:
        if s["model"] == "none":  # sessions without model output (a rejected pilot): pending, never AI misses
            result(f"eval[{s['depth']}/{s['split']}/pending]", "no model output: AI PENDING (scanner-only row)")
            continue
        result(
            f"eval[{s['depth']}/{s['split']}/{s['model']}]",
            f"recall {s['recall_combined']['numerator']}/{s['recall_combined']['denominator']}"
            f" (AI only {s['recall_ai_only']['numerator']}), threshold {s['threshold']}, meets {s['meets_threshold']}",
        )
    result("results", out / "stage-c-eval.json")
    outcome("COMPLETE", "every Stage C session finished and the results are scored")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--home", required=True, type=Path)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--manifest", action="store_true", help="print the manifest and its sha256 (offline)")
    mode.add_argument("--check", action="store_true", help="offline preflight; sends nothing")
    mode.add_argument(
        "--recover-pilot",
        action="store_true",
        help="bounded recovery: replace a pilot rejected before inference, then run (same authorization)",
    )
    args = ap.parse_args()
    if args.manifest:
        print(json.dumps(manifest(), indent=1, sort_keys=True))
        result("manifest_sha256", manifest_sha256())
        return 0
    home = args.home.expanduser().resolve()
    home.mkdir(parents=True, exist_ok=True)
    os.chmod(home, 0o700)
    for var in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_OAUTH_TOKEN"):
        os.environ.pop(var, None)
    try:
        with home_lock(home):
            if args.check:
                return check(home)
            if args.recover_pilot:
                rc = recover_pilot(home)
                if rc:
                    return rc
            return run(home)
    except HomeBusy as exc:
        print(f"active-worker conflict: another run holds this home ({exc}); nothing was sent")
        outcome("BLOCKED", "another Stage C run is active on this home; nothing was sent")
        return CONFLICT


if __name__ == "__main__":
    sys.exit(main())
