#!/usr/bin/env python3
"""M8 Stage D: bounded live evaluation of the standards-grounded ASVS mapping (ADR-0046), funded only by the owner's
subscription-included API credits, inside the cumulative USD 40 ceiling first authorized for Stage C.

    uv run python tools/m8_stage_d.py --home DIR --manifest   # print the bounded manifest and its sha256 (offline)
    uv run python tools/m8_stage_d.py --home DIR --check      # offline preflight: nothing is sent
    uv run python tools/m8_stage_d.py --home DIR              # run (only after the owner's authorization)

DIR is the Stage C evaluation home. Sharing it keeps one included-credit ledger, so the cumulative ceiling counts
Stage C's consumption, and it lets the regression session reuse Stage C's static assessment of ``svc-beta``. Stage C's
sessions, results and scores are never modified. Stage D writes ``stage-d.json`` and ``results/stage-d-*.json``.

The plan is registered in docs/m8-asvs-mapping-evaluation-plan.md:
- A. regression: one new Deep session on the Stage C ``svc-beta`` assessment, scored against the frozen corpus v1;
- B. independent: one Deep session on each target of the separately authored, blind-reviewed set
  ``asvs-independent-v1`` (tests/ai_eval_asvs_independent_v1.py).

Nothing is sent unless the configuration records the owner's authorization for **this** manifest's sha256, the Console
billing verification is current (72 h), and the manifest's worst case fits what is left of the cumulative ceiling.
Before the pilot, every wire schema is offered to token counting (no inference). The pilot is the ``svc-beta``
session. It must validate the adapter and record grounded mappings, and its projected consumption must fit the
remaining ceiling. Nothing is retried automatically.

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

from tools.m8_stage_a import CONFLICT, WAITING, HomeBusy, home_lock, outcome, result  # noqa: E402
from tools.m8_stage_c import blockers as stage_blockers  # noqa: E402
from tools.m8_stage_c import pilot_check, rejected_before_inference  # noqa: E402

#: (target, depth, set) in order; the first entry is the pilot
PLAN: list[tuple[str, str, str]] = [
    ("svc-beta", "deep", "regression"),  # pilot: corpus v1 held-out, the six Stage C misses (not independent)
    ("svc-eta", "deep", "independent"),
    ("svc-theta", "deep", "independent"),
    ("svc-iota", "deep", "independent"),
]
#: prompt versions this manifest covers (ADR-0046)
STAGE_D_PROMPTS = {
    "ai_review": "safe.ai_review.v2",
    "architecture": "safe.architecture.v1",
    "challenge": "safe.challenge.v2",
    "threat_model": "safe.threat_model.v1",
}
#: Figures from Stage C's recorded consumption (svc-beta Deep: USD 2.26 Fable 5.2, USD 0.16 Opus 5.5; reservations
#: USD 1.31–1.37 per Fable 5.2 request and USD 0.65–0.66 per Opus 5.5 request at 32k output tokens). The challenge
#: input grows by the candidate requirement texts (about 2–3 kB per finding); the reservation bound includes it.
LIMITS: dict[str, Any] = {
    "max_output_tokens_per_request": 32_000,
    "max_retries": 0,
    "expected_requests": 20,  # 12 Fable 5.2 (architecture, threat model, review x 4) + about 8 Opus 5.5 challenges
    "max_requests": 22,  # 12 Fable 5.2 + at most 10 Opus 5.5 challenges
    "reservation_bound_usd": {"claude-fable-5-2": "1.50", "claude-opus-5-5": "0.75"},
    "expected_usd": "10.50",
    "worst_case_usd": "25.50",  # 12 x 1.50 + 10 x 0.75
    "cumulative_ceiling_usd": "40.00",
}
MANIFEST_VERSION = "m8-stage-d-manifest-v1"
STATE_FILE = "stage-d.json"


def _sha_file(rel: str) -> str:
    return hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()


def manifest() -> dict[str, Any]:
    """Canonical description of everything the authorization covers. Any change changes the sha256."""
    from tests.ai_eval_asvs_independent_v1 import provenance as independent_provenance
    from tests.ai_eval_corpus import provenance as corpus_provenance

    from safe_framework.ai.prompts import PROMPT_HISTORY
    from safe_framework.config import DEFAULT_ROUTES
    from safe_framework.standards import mapping

    corpus = corpus_provenance()
    return {
        "version": MANIFEST_VERSION,
        "provider": "anthropic_api",
        "billing": "subscription-included API credits only; additional expenditure USD 0; cumulative ceiling",
        "sessions": [{"target": t, "depth": d, "set": k, "pilot": i == 0} for i, (t, d, k) in enumerate(PLAN)],
        "routes": {
            role: {"model": route.model, "effort": route.effort} for role, route in sorted(DEFAULT_ROUTES.items())
        },
        "prompts": {
            phase: {"ref": ref, "sha256": PROMPT_HISTORY[ref].sha256} for phase, ref in sorted(STAGE_D_PROMPTS.items())
        },
        "frozen_inputs": {
            "corpus": corpus["corpus"],
            "corpus_content_sha256": corpus["content_sha256"],
            "corpus_ground_truth_sha256": corpus["ground_truth_sha256"],
            "independent_set": independent_provenance(),
            "mapping_module_sha256": _sha_file("src/safe_framework/standards/mapping.py"),
            "retrieval": {
                "retrieved_candidates": mapping.RETRIEVED_CANDIDATES,
                "max_candidates": mapping.MAX_CANDIDATES,
                "max_mapped": mapping.MAX_MAPPED,
                "bm25": [mapping.BM25_K1, mapping.BM25_B],
            },
            "evaluation_plan_sha256": _sha_file("docs/m8-asvs-mapping-evaluation-plan.md"),
        },
        "limits": LIMITS,
        "measures": [
            "A (regression, not independent): grounded ASVS mapping on corpus v1 svc-beta against the frozen v1 ids",
            "B (independent): grounded ASVS mapping accuracy >= 90 % on >= 20 detected applicable items",
            "B: completeness, incorrect and unsupported mappings, not-applicable handling, candidate retrieval recall",
            "B: final evidence-supported severity and Deep detection recall (independent evidence)",
            "live adapter: streamed structured responses, model identity, usage (challenge schema v2)",
        ],
    }


def manifest_sha256() -> str:
    return hashlib.sha256(json.dumps(manifest(), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def remaining_usd(conn: Any, ic: Any) -> Decimal:
    """What is left of the cumulative ceiling: consumption since the first authorization counts (ADR-0046)."""
    from safe_framework.ai.billing import spent_included

    window = getattr(ic, "ceiling_window", None) or ic.consumption_authorized_at
    return Decimal(ic.consumption_ceiling_usd) - spent_included(conn, since=window)


def blockers(cfg: Any, conn: Any, *, key_present: bool | None) -> list[str]:
    found = stage_blockers(
        cfg, key_present=key_present, stage_manifest=manifest, limits=LIMITS, prompts=STAGE_D_PROMPTS
    )
    billing = cfg.billing.get("anthropic_api")
    ic = billing.included_credits if billing is not None else None
    if ic is not None and ic.consumption_authorized_at:
        if Decimal(ic.consumption_ceiling_usd) != Decimal(LIMITS["cumulative_ceiling_usd"]):
            found.append("the ceiling differs from the cumulative USD 40 the owner authorized (no silent change)")
        left = remaining_usd(conn, ic)
        if left < Decimal(LIMITS["worst_case_usd"]):
            found.append(
                f"USD {left:.2f} left of the cumulative ceiling is below the worst case USD {LIMITS['worst_case_usd']}"
            )
    return found


def stage_requests(conn: Any, sessions: list[str]) -> int:
    """Stage D requests that reached the provider's model (rejections before inference excluded)."""
    if not sessions:
        return 0
    marks = ",".join("?" * len(sessions))
    rows = conn.execute(
        "SELECT state, reason, provider_input_tokens, provider_output_tokens, usage_json, response_evidence_id "
        f"FROM ai_requests WHERE state NOT IN ('denied') AND session_id IN ({marks})",
        sessions,
    ).fetchall()
    return sum(1 for r in rows if not rejected_before_inference(tuple(r)))


def setup(home: Path) -> dict[str, Any]:
    """Create the Stage D sessions: the regression session on Stage C's svc-beta assessment, and the independent
    targets with their static assessments. Sends nothing (sessions are planned and approved, not run)."""
    from tests.ai_eval_asvs_independent_v1 import TARGETS, materialize
    from tests.ai_eval_asvs_independent_v1 import provenance as independent_provenance

    from safe_framework.ai import session as S
    from safe_framework.ai.disclosure import TargetAIPolicy, set_policy
    from safe_framework.engine import controller
    from safe_framework.policy.targets import get_target, register_target
    from safe_framework.standards.store import CatalogSelection

    engine = controller.open_engine()
    stage_c = json.loads((home / "stage-c.json").read_text())
    beta = next(s for s in stage_c["sessions"] if s["target"] == "svc-beta" and s["run"] == 1)
    root = home / "targets-asvs-independent-v1"
    paths = materialize(root) if not root.exists() else {t: root / t for t in TARGETS}
    conn = engine.conn()
    try:
        imported = {r[0] for r in conn.execute("SELECT catalog_id FROM standards_catalogs")}
        for name, path in paths.items():
            try:
                get_target(conn, name)
            except Exception:
                register_target(conn, engine.layout, str(path), name, attested=True, ai_allowed=True)
            t = get_target(conn, name)
            set_policy(conn, t.id, TargetAIPolicy(mode="public_code"), actor="owner (stage D, synthetic set)")
    finally:
        conn.close()
    catalogs = [CatalogSelection(c) for c in ("owasp-asvs", "mitre-cwe") if c in imported]
    sessions = []
    for target, depth, kind in PLAN:
        if kind == "regression":
            aid = beta["assessment"]
        else:
            row, _ = controller.create_assessment(
                engine,
                target,
                depth,
                simulate=False,
                static=True,
                catalogs=catalogs,
                idempotency_key=f"m8-stage-d-{target}-{depth}",
            )
            controller.start_assessment(engine, row["id"], foreground=True)
            controller.run_foreground(engine, row["id"])
            aid = str(row["id"])
        st = S.start_session(engine, aid, provider="anthropic_api", depth=depth)
        S.approve_session(engine, st["session_id"], st["manifest_sha256"], actor="owner (M8 Stage D, included credits)")
        sessions.append({"target": target, "depth": depth, "set": kind, "assessment": aid, "session": st["session_id"]})
        result(f"session {target}/{depth} ({kind})", st["session_id"])
    return {"sessions": sessions, "independent_set": independent_provenance(), "manifest_sha256": manifest_sha256()}


def _env(home: Path) -> None:
    os.environ["SAFE_STATE_DIR"] = str(home / "state")
    os.environ["SAFE_EVIDENCE_DIR"] = str(home / "evidence")


def check(home: Path) -> int:
    """Offline preflight: configuration, Keychain item presence (not the key), manifest, cumulative ceiling."""
    from safe_framework.ai.providers import AnthropicApiProvider
    from safe_framework.engine import controller

    _env(home)
    controller.initialize()
    engine = controller.open_engine()
    cfg = engine.config.ai
    st = AnthropicApiProvider(cfg).status()
    result("manifest_sha256", manifest_sha256())
    result("api_key_present", f"{st['api_key_present']} ({st['api_key_location']}; the key itself is not read)")
    conn = engine.conn()
    try:
        found = blockers(cfg, conn, key_present=bool(st["api_key_present"]))
        ic = cfg.billing["anthropic_api"].included_credits if "anthropic_api" in cfg.billing else None
        if ic is not None and ic.consumption_authorized_at:
            result("cumulative_ceiling_left_usd", f"{remaining_usd(conn, ic):.2f}")
    finally:
        conn.close()
    for b in found:
        result("preflight_blocker", b)
    if found:
        outcome("BLOCKED", f"{len(found)} preflight blocker(s); nothing was sent")
        return WAITING
    outcome("COMPLETE", "offline preflight passed; nothing was sent")
    return 0


def _pilot_stops(conn: Any, session: str, sessions: int, left: Decimal) -> list[str]:
    stop = pilot_check(conn, session, sessions, float(left))
    challenged = conn.execute(
        "SELECT count(*) FROM ai_findings WHERE session_id=? AND challenge_json IS NOT NULL", (session,)
    ).fetchone()[0]
    grounded = conn.execute(
        "SELECT count(*) FROM ai_findings WHERE session_id=? AND requirements_json LIKE '%\"grounded\"%'", (session,)
    ).fetchone()[0]
    if challenged == 0:
        stop.append("no pilot finding reached the challenge: the grounded-mapping path is not validated live")
    elif grounded == 0:
        stop.append("the pilot recorded no grounded mapping: the challenge v2 path is not validated live")
    return stop


def run(home: Path, client_factory: Any = None) -> int:
    from tests.ai_eval_asvs_independent_v1 import TARGETS
    from tests.ai_eval_asvs_independent_v1 import ground_truth as independent_ground_truth
    from tests.ai_eval_corpus import ground_truth as corpus_ground_truth
    from tests.ai_eval_score import score

    from safe_framework.ai import session as S
    from safe_framework.ai.providers import AnthropicApiProvider, probe_wire_schemas, verify_models
    from safe_framework.ai.schemas import RESPONSE_MODELS
    from safe_framework.engine import controller

    _env(home)
    controller.initialize()
    engine = controller.open_engine()
    cfg = engine.config.ai
    key_present = True if client_factory is not None else bool(AnthropicApiProvider(cfg).status()["api_key_present"])
    conn = engine.conn()
    try:
        found = blockers(cfg, conn, key_present=key_present)
    finally:
        conn.close()
    if found:
        for b in found:
            result("stage_d_blocked", b)
        outcome("BLOCKED", "Stage D is not authorized for included credits; nothing was sent")
        return WAITING
    ic = cfg.billing["anthropic_api"].included_credits
    assert ic is not None
    result("manifest_sha256", manifest_sha256())
    state_file = home / STATE_FILE
    state = json.loads(state_file.read_text()) if state_file.is_file() else {}
    models = sorted({r["model"] for r in manifest()["routes"].values()})
    if not state.get("models_verified"):
        mv = verify_models(cfg, models, client_factory)
        for mid, v in mv["models"].items():
            result(f"model_available[{mid}]", v.get("available"))
        if not mv["ok"]:
            outcome("BLOCKED", f"model availability: {mv['reason']}; no inference was sent")
            return WAITING
        state["models_verified"] = True
    if not state.get("pilot_accepted"):
        probe = probe_wire_schemas(cfg, [(ph, m) for ph in sorted(RESPONSE_MODELS) for m in models], client_factory)
        for k, v in probe["probes"].items():
            result(f"schema_probe[{k}]", f"{v['result']} {v.get('detail', '')}".strip()[:1000])
        state.setdefault("schema_probes", []).append({"ok": probe["ok"], "probes": probe["probes"]})
        state_file.write_text(json.dumps(state, indent=1))
        if not probe["ok"]:
            outcome("BLOCKED", f"{probe['reason']}; no inference was sent")
            return WAITING
    if "sessions" not in state:
        state.update(setup(home))
    state_file.write_text(json.dumps(state, indent=1))
    sids = [s["session"] for s in state["sessions"]]
    waiting = 0
    for i, s in enumerate(state["sessions"]):
        conn = engine.conn()
        try:
            if i == 1 and not state.get("pilot_accepted"):
                stop = _pilot_stops(conn, sids[0], len(sids), remaining_usd(conn, ic) + _spent(conn, sids[0]))
                for reason in stop:
                    result("pilot_stop", reason)
                if stop:
                    outcome("BLOCKED", "the pilot did not validate Stage D; nothing further was sent")
                    return WAITING
                state["pilot_accepted"] = True
                state_file.write_text(json.dumps(state, indent=1))
            reached = stage_requests(conn, sids)
        finally:
            conn.close()
        st = S.session_status(engine, s["session"])
        if st["state"] in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS", "FAILED", "STOPPED"):
            continue
        if reached >= LIMITS["max_requests"]:
            result(
                "stage_d_stop", f"{reached} requests reached inference: the manifest bound is {LIMITS['max_requests']}"
            )
            waiting += 1
            break
        if st["state"] == "WAITING_FOR_APPROVAL":
            st = S.resume_session(engine, s["session"])
        st = S.run_session(engine, s["session"], client_factory=client_factory)
        result(
            f"session {s['target']}/{s['depth']} ({s['set']})", f"{st['state']} ({st.get('state_reason') or ''})"[:300]
        )
        if st["state"] not in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS"):
            waiting += 1
            if i == 0:
                break  # the pilot gates everything else
    out = home / "results"
    out.mkdir(mode=0o700, exist_ok=True)
    conn = engine.conn()
    try:
        evidence = adapter_evidence(conn, sids)
        evidence["cumulative_ceiling_left_usd"] = f"{remaining_usd(conn, ic):.6f}"
    finally:
        conn.close()
    (out / "stage-d-adapter-evidence.json").write_text(json.dumps(evidence, indent=1, sort_keys=True))
    for k in ("requests", "by_state", "model_identity_match", "answered", "usage_anomalies", "charged_estimate_usd"):
        result(f"adapter_{k}", evidence[k])
    result("cumulative_ceiling_left_usd", evidence["cumulative_ceiling_left_usd"])
    if waiting:
        outcome("INCOMPLETE", f"{waiting} session(s) waiting (bound, ceiling, refusal or provider state)")
        return WAITING
    scored = score(
        engine.layout.state_dir,
        gt=corpus_ground_truth() + independent_ground_truth(),
        label="Stage D: corpus v1 (frozen) + asvs-independent-v1 (frozen)",
        sessions=set(sids),
        targets=tuple(TARGETS),
    )
    (out / "stage-d-eval.json").write_text(json.dumps(scored, indent=1, sort_keys=True))
    for g in scored["summary"]:
        acc = g.get("asvs_grounded_accuracy_1to1")
        if acc:
            result(
                f"grounded_asvs[{g['split']}]",
                f"{acc['numerator']}/{acc['denominator']} (completeness "
                f"{g['asvs_grounded_completeness_1to1']['numerator']}/{acc['denominator']})",
            )
    result("results", out / "stage-d-eval.json")
    outcome("COMPLETE", "every Stage D session finished and the results are scored")
    return 0


def _spent(conn: Any, session: str) -> Decimal:
    rows = conn.execute("SELECT charged_estimate_usd FROM ai_requests WHERE session_id=?", (session,)).fetchall()
    return sum((Decimal(r[0]) for r in rows), Decimal(0))


def adapter_evidence(conn: Any, sessions: list[str]) -> dict[str, Any]:
    """Live adapter evidence for Stage D's own requests (provider-reported, no content)."""
    marks = ",".join("?" * len(sessions)) or "''"
    rows = [
        dict(zip(("state", "requested", "effective", "effort", "usage", "charged", "evidence"), r, strict=True))
        for r in conn.execute(
            "SELECT state, requested_model, effective_models_json, effort, usage_json, charged_estimate_usd, "
            f"response_evidence_id FROM ai_requests WHERE session_id IN ({marks})",
            sessions,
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
        "tokens": {k: sum(int(u.get(k) or 0) for u in usage) for k in ("input_tokens", "output_tokens")},
        "charged_estimate_usd": f"{sum((Decimal(r['charged']) for r in rows), Decimal(0)):.6f}",
        "inference_requests": stage_requests(conn, sessions),
        "note": "SAFE estimate from provider-reported usage; the Console is authoritative",
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--home", required=True, type=Path)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--manifest", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = ap.parse_args()
    home = args.home.expanduser().resolve()
    if args.manifest:
        print(json.dumps(manifest(), indent=1, sort_keys=True))
        result("manifest_sha256", manifest_sha256())
        return 0
    try:
        with home_lock(home):
            return check(home) if args.check else run(home)
    except HomeBusy as exc:
        print(f"active-worker conflict: {exc}")
        outcome("BLOCKED", "another run holds this evaluation home; nothing changed")
        return CONFLICT


if __name__ == "__main__":
    sys.exit(main())
