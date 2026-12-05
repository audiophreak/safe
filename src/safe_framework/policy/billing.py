"""Model-usage billing authorization (owner decision D3; requirements AI-06, BILL-01…08).

Fail-closed rules enforced in code, independent of any model or prompt:

* BILL-01  Paid usage needs explicit owner authorization recorded in configuration.
* BILL-02  Billing facts are tracked per provider (``billing_kind``).
* BILL-03  Paid usage needs a configured spend limit (and optional usage limit).
* BILL-04  Subscription usage and metered charges are distinct kinds and reported separately.
* BILL-05  No silent model substitution: requested ≠ effective model → refuse/pause.
* BILL-06  No automatic paid fallback (configuration invariant ``allow_paid_fallback: false``).
* BILL-07  Unknown billing attribution → refuse (fail closed).
* BILL-08  Reports state whether a limit is provider-enforced or only a SAFE estimate; an
           estimated token budget is never presented as a provider-enforced spending cap.

M1 ships no real provider. Only the deterministic offline ``fake`` provider is usable.
"""

from __future__ import annotations

from dataclasses import dataclass

from safe_framework.config import AIConfig, ProviderBilling

OFFLINE_PROVIDERS = frozenset({"fake"})
M1_IMPLEMENTED_PROVIDERS = OFFLINE_PROVIDERS


@dataclass(frozen=True)
class BillingDecision:
    allowed: bool
    provider: str
    billing_kind: str
    reason: str
    limit_enforcement: str = "none"
    enforcement_note: str = ""


def authorize_model_use(
    ai: AIConfig, provider: str, *, implemented: frozenset[str] = M1_IMPLEMENTED_PROVIDERS
) -> BillingDecision:
    if provider not in ai.enabled_providers:
        return BillingDecision(False, provider, "unknown", "provider is not enabled in configuration")
    if provider in OFFLINE_PROVIDERS:
        return BillingDecision(
            True,
            provider,
            "none",
            "deterministic offline provider; no external inference",
            "none",
            "no charges possible",
        )
    if provider not in implemented:
        return BillingDecision(
            False, provider, "unknown", "provider adapter is not available in this SAFE build (planned for M4)"
        )
    billing: ProviderBilling | None = ai.billing.get(provider)
    if billing is None or billing.billing_kind == "unknown":
        return BillingDecision(
            False,
            provider,
            "unknown",
            "billing attribution for this provider cannot be established; refusing (fail closed)",
        )
    note = {
        "provider_enforced": "spend limit is enforced by the provider",
        "safe_ledger_estimate": "spend limit is a SAFE estimate; the provider does not enforce it",
        "none": "no spend limit enforcement is verified",
    }[billing.limit_enforcement]
    if billing.billing_kind == "included_credits":
        ic = billing.included_credits
        if ic is None or not ic.consumption_authorized:
            return BillingDecision(
                False,
                provider,
                "included_credits",
                "consumption of included API credits is not authorized by the owner",
                billing.limit_enforcement,
                note,
            )
        return BillingDecision(
            True,
            provider,
            "included_credits",
            f"included API credits only (SAFE ceiling USD {ic.consumption_ceiling_usd}; additional expenditure USD 0)",
            billing.limit_enforcement,
            note,
        )
    if billing.billing_kind in ("usage_credits", "api_metered"):
        if not billing.paid_usage_authorized:
            return BillingDecision(
                False,
                provider,
                billing.billing_kind,
                "paid usage is not authorized by the owner",
                billing.limit_enforcement,
                note,
            )
        if billing.spend_limit_usd is None:
            return BillingDecision(
                False, provider, billing.billing_kind, "no spend limit configured", billing.limit_enforcement, note
            )
    return BillingDecision(True, provider, billing.billing_kind, "authorized", billing.limit_enforcement, note)


@dataclass(frozen=True)
class ModelCheck:
    ok: bool
    reason: str


def verify_effective_model(requested: str, effective: list[str]) -> ModelCheck:
    """BILL-05/AI-07: the effective model(s) reported by the provider must be exactly the request."""
    if not effective:
        return ModelCheck(False, "provider did not report the effective model; cannot verify")
    unexpected = [m for m in effective if m != requested]
    if unexpected:
        return ModelCheck(False, f"provider used a different model than requested: {', '.join(unexpected)}")
    return ModelCheck(True, "effective model matches the request")
