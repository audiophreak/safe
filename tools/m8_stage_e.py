#!/usr/bin/env python3
"""M8 Stage E: bounded live evaluation of SAFE's contextual severity rubric (ADR-0047), funded only by the owner's
subscription-included API credits, inside the cumulative USD 40 ceiling first authorized for Stage C.

    uv run python tools/m8_stage_e.py --home DIR --manifest   # print the bounded manifest and its sha256 (offline)
    uv run python tools/m8_stage_e.py --home DIR --prepare    # import the pinned FIRST CVSS tables (offline)
    uv run python tools/m8_stage_e.py --home DIR --check      # offline preflight: nothing is sent
    uv run python tools/m8_stage_e.py --home DIR              # run (only after the owner's authorization)

DIR is the Stage C evaluation home, as for Stage D: one included-credit ledger, so the cumulative ceiling counts
Stage C and Stage D consumption. Earlier sessions, results and scores are never modified. Stage E writes
``stage-e.json`` and ``results/stage-e-*.json``.

The plan is registered in docs/m8-severity-evaluation-plan.md:
- regression (pilot): one new Deep session on the Stage C ``svc-beta`` assessment, scored against corpus v1;
- independent: one Deep session on each service of the frozen set ``severity-independent-v1``.

Nothing is sent unless the configuration records the owner's authorization for **this** manifest's sha256, the
Console billing verification is current (72 h) and shows enough included credits, the official FIRST tables are
imported, and the manifest's worst case fits what is left of the cumulative ceiling. The pilot must record valid
rubric assessments and grounded mappings. Nothing is retried automatically.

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
from tools.m8_stage_c import pilot_check  # noqa: E402
from tools.m8_stage_d import _spent, adapter_evidence, remaining_usd, stage_requests  # noqa: E402

#: (target, depth, set) in order; the first entry is the pilot
PLAN: list[tuple[str, str, str]] = [
    ("svc-beta", "deep", "regression"),  # pilot: corpus v1 held-out, owner-reviewed severities (not independent)
    ("svc-kappa", "deep", "independent"),
    ("svc-lambda", "deep", "independent"),
]
#: prompt versions this manifest covers (ADR-0047: challenge v3 answers the severity rubric)
STAGE_E_PROMPTS = {
    "ai_review": "safe.ai_review.v2",
    "architecture": "safe.architecture.v1",
    "challenge": "safe.challenge.v3",
    "threat_model": "safe.threat_model.v1",
}
#: Bounds from Stage D's recorded consumption: Fable 5.2 reservations USD 1.33-1.38 per request at 32k output tokens
#: (actual USD 0.46-0.95), Opus 5.5 challenge reservations USD 0.66-0.72 (actual USD 0.04-0.24). The challenge batches
#: 10 findings, so a 17-item service may need 3 challenges. SAFE's per-request reservation enforces the ceiling at run
#: time whatever these bounds say.
LIMITS: dict[str, Any] = {
    "max_output_tokens_per_request": 32_000,
    "max_retries": 0,
    "expected_requests": 15,  # 9 Fable 5.2 (architecture, threat model, review x 3) + about 6 Opus 5.5 challenges
    "max_requests": 17,  # 9 Fable 5.2 + at most 8 Opus 5.5 challenges
    "reservation_bound_usd": {"claude-fable-5-2": "1.40", "claude-opus-5-5": "0.75"},
    "expected_usd": "8.00",
    "worst_case_usd": "18.60",  # 9 x 1.40 + 8 x 0.75
    "cumulative_ceiling_usd": "40.00",
}
MANIFEST_VERSION = "m8-stage-e-manifest-v1"
STATE_FILE = "stage-e.json"
CVSS_COMPONENTS = ("cvss_lookup.js", "max_composed.js", "max_severity.js")


def _sha_file(rel: str) -> str:
    return hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()


def manifest() -> dict[str, Any]:
    """Canonical description of everything the authorization covers. Any change changes the sha256."""
    from tests.ai_eval_corpus import provenance as corpus_provenance
    from tests.ai_eval_severity_independent_v1 import provenance as severity_provenance

    from safe_framework.ai.prompts import PROMPT_HISTORY
    from safe_framework.ai.severity import RUBRIC
    from safe_framework.config import DEFAULT_ROUTES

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
            phase: {"ref": ref, "sha256": PROMPT_HISTORY[ref].sha256} for phase, ref in sorted(STAGE_E_PROMPTS.items())
        },
        "frozen_inputs": {
            "corpus": corpus["corpus"],
            "corpus_content_sha256": corpus["content_sha256"],
            "corpus_ground_truth_sha256": corpus["ground_truth_sha256"],
            "severity_set": severity_provenance(),
            "rubric": RUBRIC,
            "rubric_document_sha256": _sha_file("docs/m8-severity-rubric.md"),
            "severity_module_sha256": _sha_file("src/safe_framework/ai/severity.py"),
            "cvss_tables": "first-cvss-v4-tables 4.0 (official FIRST tables, pinned hashes)",
            "evaluation_plan_sha256": _sha_file("docs/m8-severity-evaluation-plan.md"),
        },
        "limits": LIMITS,
        "measures": [
            "independent (acceptance): final severity exact >= 70 % and within one level >= 95 % on >= 20 detected "
            "reference-valid items of severity-independent-v1",
            "independent: under/over-rating, High/Critical under-rating, per level, per category, severity source, "
            "proposed-severity comparison, author-only and reviewer-only references, disputed items, recall",
            "regression (not independent): corpus v1 svc-beta final severity, grounded ASVS mapping, recall",
            "live adapter: streamed structured responses, model identity, usage (challenge schema v3)",
        ],
    }


def manifest_sha256() -> str:
    return hashlib.sha256(json.dumps(manifest(), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _tables_imported(conn: Any) -> bool:
    row = conn.execute(
        "SELECT count(*) FROM standards_catalogs WHERE catalog_id='first-cvss-v4-tables' AND synthetic=0"
    ).fetchone()
    return bool(row[0])


def blockers(cfg: Any, conn: Any, *, key_present: bool | None) -> list[str]:
    found = stage_blockers(
        cfg, key_present=key_present, stage_manifest=manifest, limits=LIMITS, prompts=STAGE_E_PROMPTS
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
    if ic is not None and Decimal(str(ic.verified_included_balance_usd)) < Decimal(LIMITS["worst_case_usd"]):
        found.append("the verified included-credit balance in the Console does not cover the worst case")
    if not _tables_imported(conn):
        found.append(
            "the official FIRST CVSS v4.0 tables are not imported (run --prepare); no severity could be scored"
        )
    return found


def prepare(home: Path) -> int:
    """Import the pinned FIRST CVSS v4.0 tables from the owner's official artifacts (offline; hashes verified)."""
    from safe_framework.engine import controller
    from safe_framework.standards.descriptors import get_descriptor
    from safe_framework.standards.store import CatalogStore

    _env(home)
    controller.initialize()
    engine = controller.open_engine()
    art = Path(os.environ.get("SAFE_OFFICIAL_ARTIFACTS", "")).expanduser()
    conn = engine.conn()
    try:
        if _tables_imported(conn):
            result("cvss_tables", "already imported")
            outcome("COMPLETE", "FIRST CVSS v4.0 tables present; nothing sent")
            return 0
        if not all((art / c).is_file() for c in CVSS_COMPONENTS):
            outcome("BLOCKED", "SAFE_OFFICIAL_ARTIFACTS does not hold the FIRST CVSS v4.0 tables; nothing changed")
            return WAITING
        d = get_descriptor("first-cvss-v4-tables")
        parts = {c.name: (art / c.name).read_bytes() for c in d.components}
        res = CatalogStore(engine.layout.state_dir).import_components(
            conn, d, parts, retrieval="file", source="file:components"
        )
        result("cvss_tables", f"imported {d.catalog_id} {d.version} ({res})"[:300])
    finally:
        conn.close()
    outcome("COMPLETE", "FIRST CVSS v4.0 tables imported from the pinned official artifacts; nothing was sent")
    return 0


def setup(home: Path) -> dict[str, Any]:
    """Create the Stage E sessions (planned and approved, not run). Sends nothing."""
    from tests.ai_eval_severity_independent_v1 import TARGETS, materialize
    from tests.ai_eval_severity_independent_v1 import provenance as severity_provenance

    from safe_framework.ai import session as S
    from safe_framework.ai.disclosure import TargetAIPolicy, set_policy
    from safe_framework.engine import controller
    from safe_framework.policy.targets import get_target, register_target
    from safe_framework.standards.store import CatalogSelection

    engine = controller.open_engine()
    stage_c = json.loads((home / "stage-c.json").read_text())
    beta = next(s for s in stage_c["sessions"] if s["target"] == "svc-beta" and s["run"] == 1)
    root = home / "targets-severity-independent-v1"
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
            set_policy(conn, t.id, TargetAIPolicy(mode="public_code"), actor="owner (stage E, synthetic set)")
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
                idempotency_key=f"m8-stage-e-{target}-{depth}",
            )
            controller.start_assessment(engine, row["id"], foreground=True)
            controller.run_foreground(engine, row["id"])
            aid = str(row["id"])
        st = S.start_session(engine, aid, provider="anthropic_api", depth=depth)
        S.approve_session(engine, st["session_id"], st["manifest_sha256"], actor="owner (M8 Stage E, included credits)")
        sessions.append({"target": target, "depth": depth, "set": kind, "assessment": aid, "session": st["session_id"]})
        result(f"session {target}/{depth} ({kind})", st["session_id"])
    return {"sessions": sessions, "severity_set": severity_provenance(), "manifest_sha256": manifest_sha256()}


def _env(home: Path) -> None:
    os.environ["SAFE_STATE_DIR"] = str(home / "state")
    os.environ["SAFE_EVIDENCE_DIR"] = str(home / "evidence")


def check(home: Path) -> int:
    """Offline preflight: configuration, Keychain item presence (not the key), manifest, tables, cumulative ceiling."""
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
        result("cvss_tables_imported", _tables_imported(conn))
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
    rows = [
        json.loads(r[0])
        for r in conn.execute(
            "SELECT challenge_json FROM ai_findings WHERE session_id=? AND challenge_json IS NOT NULL", (session,)
        )
    ]
    grounded = conn.execute(
        "SELECT count(*) FROM ai_findings WHERE session_id=? AND requirements_json LIKE '%\"grounded\"%'", (session,)
    ).fetchone()[0]
    rubric = [c.get("severity") for c in rows if c.get("severity")]
    if not rows:
        stop.append("no pilot finding reached the challenge: the rubric path is not validated live")
    elif not rubric:
        stop.append("the pilot challenge answered no severity rubric: the challenge v3 path is not validated live")
    elif not any(a.get("valid") for a in rubric):
        stop.append("no pilot rubric answer produced a valid SAFE severity")
    elif grounded == 0:
        stop.append("the pilot recorded no grounded mapping: the ADR-0046 path regressed")
    return stop


def run(home: Path, client_factory: Any = None) -> int:
    from tests.ai_eval_corpus import ground_truth as corpus_ground_truth
    from tests.ai_eval_score import score
    from tests.ai_eval_severity_independent_v1 import TARGETS
    from tests.ai_eval_severity_independent_v1 import ground_truth as severity_ground_truth
    from tests.ai_eval_severity_score import severity_report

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
            result("stage_e_blocked", b)
        outcome("BLOCKED", "Stage E is not authorized for included credits; nothing was sent")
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
                    outcome("BLOCKED", "the pilot did not validate Stage E; nothing further was sent")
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
                "stage_e_stop", f"{reached} requests reached inference: the manifest bound is {LIMITS['max_requests']}"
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
    (out / "stage-e-adapter-evidence.json").write_text(json.dumps(evidence, indent=1, sort_keys=True))
    for k in ("requests", "by_state", "model_identity_match", "answered", "usage_anomalies", "charged_estimate_usd"):
        result(f"adapter_{k}", evidence[k])
    result("cumulative_ceiling_left_usd", evidence["cumulative_ceiling_left_usd"])
    if waiting:
        outcome("INCOMPLETE", f"{waiting} session(s) waiting (bound, ceiling, refusal or provider state)")
        return WAITING
    scored = score(
        engine.layout.state_dir,
        gt=corpus_ground_truth() + severity_ground_truth(),
        label="Stage E: corpus v1 (frozen) + severity-independent-v1 (frozen)",
        sessions=set(sids),
        targets=tuple(TARGETS),
    )
    (out / "stage-e-eval.json").write_text(json.dumps(scored, indent=1, sort_keys=True))
    report = severity_report(scored)
    (out / "stage-e-severity.json").write_text(json.dumps(report, indent=1, sort_keys=True))
    for line in report["result_lines"]:
        result(line["key"], line["value"])
    result("results", out / "stage-e-severity.json")
    outcome("COMPLETE", "every Stage E session finished and the results are scored")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--home", required=True, type=Path)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--manifest", action="store_true")
    mode.add_argument("--prepare", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = ap.parse_args()
    home = args.home.expanduser().resolve()
    if args.manifest:
        print(json.dumps(manifest(), indent=1, sort_keys=True))
        result("manifest_sha256", manifest_sha256())
        return 0
    try:
        with home_lock(home):
            if args.prepare:
                return prepare(home)
            return check(home) if args.check else run(home)
    except HomeBusy as exc:
        print(f"active-worker conflict: {exc}")
        outcome("BLOCKED", "another run holds this evaluation home; nothing changed")
        return CONFLICT


if __name__ == "__main__":
    sys.exit(main())
