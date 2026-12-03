"""Request authorization, budgets and the usage ledger (owner decision D3; BILL-01…08, AI-06).

Every request SAFE would initiate is authorized here *before* it is sent, from configuration and
the ledger only — never from model output. Fail closed:

* the provider must be enabled; SAFE-initiated inference (``claude_code``, ``anthropic_api``) also
  needs an owner authorization recorded in configuration (who, when) — none exists by default;
* billing attribution must be known; unknown → refused;
* **subscription** usage is treated as able to draw usage credits (SAFE cannot observe plan limits
  or whether extra usage is enabled), so it needs metered authorization like API usage;
* metered requests need their *upper-bound* estimate (input estimate + maximum output) to fit the
  remaining additional metered authorization, the per-assessment budget and the monthly budget —
  all default to USD 0, so no metered request is possible by default;
* request count and context-size limits apply to every provider.

The ledger keeps three amounts apart: SAFE's estimate, what the provider reported, and a verified
billed amount — which M4 never has (no billing-reconciliation source), so it is always NULL. None
of the USD limits is provider-enforced; reports say so (BILL-08). Requests whose outcome is unknown
(e.g. the executor died mid-request) are charged at their upper-bound estimate.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from safe_framework.ai.catalog import FAKE_MODEL, ModelSpec, estimate_cost_usd
from safe_framework.config import AIConfig

ENFORCEMENT_NOTE = (
    "all USD limits are SAFE ledger estimates checked before each request; none is enforced by the provider, "
    "and provider-side billing is not verified by SAFE"
)
SAFE_INITIATED = frozenset({"claude_code", "anthropic_api"})
METERED_CLASSES = frozenset({"api_metered", "usage_credits", "subscription"})
COUNTED_STATES = (
    "sent",
    "succeeded",
    "refused",
    "invalid_output",
    "model_mismatch",
    "failed",
    "timeout",
    "cancelled",
    "unknown_outcome",
)


def billing_class(ai: AIConfig, provider: str) -> str:
    if provider == "fake":
        return "none"
    if provider == "manual":
        return "user_operated"
    if provider == "anthropic_api":
        return "api_metered"
    rec = ai.billing.get(provider)
    return rec.billing_kind if rec is not None else "unknown"


@dataclass(frozen=True)
class Authorization:
    allowed: bool
    reason: str
    billing_class: str
    metered: bool
    est_cost_usd: Decimal
    remaining_usd: Decimal | None
    enforcement_note: str = ENFORCEMENT_NOTE
    #: denial needs an owner decision (budget, authorization, availability) → session waits
    needs_owner: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "billing_class": self.billing_class,
            "metered": self.metered,
            "est_cost_usd": str(self.est_cost_usd),
            "remaining_usd": None if self.remaining_usd is None else str(self.remaining_usd),
            "enforcement_note": self.enforcement_note,
        }


def _sum(conn: sqlite3.Connection, where: str, params: tuple[Any, ...]) -> Decimal:
    marks = ",".join("?" * len(COUNTED_STATES))
    rows = conn.execute(
        f"SELECT charged_estimate_usd FROM ai_requests WHERE billing_class IN ('api_metered','usage_credits',"  # noqa: S608
        f"'subscription') AND state IN ({marks}) AND {where}",
        (*COUNTED_STATES, *params),
    ).fetchall()
    return sum((Decimal(r[0]) for r in rows), Decimal(0))


def spent(conn: sqlite3.Connection, *, assessment_id: str, now: datetime | None = None) -> dict[str, Decimal]:
    now = now or datetime.now(UTC)
    month = now.strftime("%Y-%m")
    return {
        "all_time": _sum(conn, "1=1", ()),
        "assessment": _sum(conn, "assessment_id=?", (assessment_id,)),
        "month": _sum(conn, "substr(created_at,1,7)=?", (month,)),
    }


def authorize_request(
    conn: sqlite3.Connection,
    ai: AIConfig,
    *,
    session_id: str,
    assessment_id: str,
    provider: str,
    spec: ModelSpec,
    effort: str,
    est_input_tokens: int,
    max_output_tokens: int,
) -> Authorization:
    bc = billing_class(ai, provider)
    zero = Decimal(0)

    def deny(
        reason: str,
        *,
        metered: bool = False,
        cost: Decimal = zero,
        remaining: Decimal | None = None,
        owner: bool = True,
    ) -> Authorization:
        return Authorization(False, reason, bc, metered, cost, remaining, needs_owner=owner)

    if provider not in ai.enabled_providers:
        return deny(f"provider {provider} is not enabled in configuration (ai.enabled_providers)")
    if effort not in spec.efforts:
        return deny(f"effort {effort} is not supported by {spec.model_id}")
    if (provider == "fake") != (spec.model_id == FAKE_MODEL):
        return deny("the fake provider serves only the fake model, and the fake model only the fake provider")
    if est_input_tokens > min(ai.budget.max_input_tokens_per_request, spec.context_tokens):
        return deny(f"request context ({est_input_tokens} estimated tokens) exceeds the per-request limit", owner=False)
    if max_output_tokens > spec.max_output_tokens:
        return deny(f"max output tokens exceed the {spec.model_id} limit", owner=False)
    used = conn.execute(
        f"SELECT count(*) FROM ai_requests WHERE session_id=? AND state IN ({','.join('?' * len(COUNTED_STATES))})",  # noqa: S608
        (session_id, *COUNTED_STATES),
    ).fetchone()[0]
    if int(used) >= ai.budget.max_requests_per_session:
        return deny(f"request limit reached ({ai.budget.max_requests_per_session} per session)")
    if provider in ("fake", "manual"):
        why = (
            "offline fake provider: no inference, no charges"
            if provider == "fake"
            else (
                "manual workflow: SAFE initiates no inference; the owner runs the exported requests in their own "
                "Claude Code session under their own plan"
            )
        )
        return Authorization(True, why, bc, False, zero, None, enforcement_note="no SAFE-initiated spend possible")
    rec = ai.billing.get(provider)
    if rec is None or not rec.inference_authorized:
        return deny(
            f"SAFE-initiated inference with {provider} is not authorized (no owner authorization recorded in "
            "ai.billing; M4 default)"
        )
    if bc not in METERED_CLASSES:
        return deny(f"billing attribution for {provider} cannot be established ({bc}); refusing (fail closed)")
    cost = estimate_cost_usd(spec, est_input_tokens, max_output_tokens)
    s = spent(conn, assessment_id=assessment_id)
    b = ai.budget
    remaining = min(
        b.metered_authorization_usd - s["all_time"], b.per_assessment_usd - s["assessment"], b.monthly_usd - s["month"]
    )
    if rec.spend_limit_usd is not None:
        remaining = min(remaining, rec.spend_limit_usd - s["all_time"])
    if cost > remaining:
        return deny(
            f"estimated upper-bound cost USD {cost} exceeds the remaining metered authorization/budget "
            f"(USD {max(remaining, zero)}); default additional metered authorization is USD 0",
            metered=True,
            cost=cost,
            remaining=remaining,
        )
    return Authorization(True, "within SAFE's estimated budget", bc, True, cost, remaining)


def ledger_summary(conn: sqlite3.Connection, *, session_id: str | None = None) -> dict[str, Any]:
    where, params = ("session_id=?", (session_id,)) if session_id else ("1=1", ())
    sql = f"SELECT * FROM ai_requests WHERE {where} ORDER BY created_at, id"  # noqa: S608 - fixed fragments
    rows = conn.execute(sql, params).fetchall()
    by_class: dict[str, dict[str, Any]] = {}
    for r in rows:
        c = by_class.setdefault(
            r["billing_class"],
            {
                "requests": 0,
                "est_cost_usd": Decimal(0),
                "provider_reported_cost_usd": Decimal(0),
                "charged_estimate_usd": Decimal(0),
                "provider_input_tokens": 0,
                "provider_output_tokens": 0,
            },
        )
        c["requests"] += 1
        c["est_cost_usd"] += Decimal(r["est_cost_usd"])
        c["charged_estimate_usd"] += Decimal(r["charged_estimate_usd"])
        if r["provider_reported_cost_usd"] is not None:
            c["provider_reported_cost_usd"] += Decimal(r["provider_reported_cost_usd"])
        c["provider_input_tokens"] += int(r["provider_input_tokens"] or 0)
        c["provider_output_tokens"] += int(r["provider_output_tokens"] or 0)
    return {
        "requests": [
            {
                k: r[k]
                for k in (
                    "id",
                    "session_id",
                    "unit_key",
                    "attempt",
                    "provider",
                    "billing_class",
                    "requested_model",
                    "effort",
                    "state",
                    "reason",
                    "est_input_tokens",
                    "est_output_tokens",
                    "est_cost_usd",
                    "provider_input_tokens",
                    "provider_output_tokens",
                    "provider_reported_cost_usd",
                    "provider_cost_basis",
                    "charged_estimate_usd",
                    "verified_billed_usd",
                    "created_at",
                )
            }
            | {
                "effective_models": None
                if r["effective_models_json"] is None
                else json.loads(r["effective_models_json"])
            }
            for r in rows
        ],
        "by_billing_class": {
            k: {kk: str(vv) if isinstance(vv, Decimal) else vv for kk, vv in v.items()}
            for k, v in sorted(by_class.items())
        },
        "verified_billed_usd": None,
        "notes": [
            "est_cost_usd: SAFE upper-bound estimate before the request (list prices from the model catalog)",
            "provider_reported_cost_usd: what the provider tool reported (Claude Code reports a client-side "
            "estimate; the API reports tokens, which SAFE prices) — not a bill",
            "verified_billed_usd: always empty in M4; SAFE has no billing-reconciliation source",
            ENFORCEMENT_NOTE,
        ],
    }
