"""Model catalog: identities, list prices, context limits and data-retention properties.

Prices and properties are copied from Anthropic's model documentation (cached 2026-11-03, reviewed
2026-12-02) and are used **only for SAFE's own cost estimates**. They are not a bill and not a
provider-enforced cap. Re-verify before recording any spending authorization.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from decimal import Decimal

from safe_framework.errors import ValidationFailed

SOURCE = "Anthropic model documentation (claude-api reference cached 2026-11-03; reviewed 2026-12-02)"
FAKE_MODEL = "fake-deterministic-1"


@dataclass(frozen=True)
class ModelSpec:
    model_id: str
    family: str  # "fake" | "anthropic"
    input_usd_per_mtok: Decimal
    output_usd_per_mtok: Decimal
    context_tokens: int
    max_output_tokens: int
    efforts: tuple[str, ...]
    #: "none" (offline), "standard_30d" (commercial default; ZDR possible only for qualifying
    #: organizations and not verifiable by SAFE), "requires_30d" (provider requires retention;
    #: not available under zero data retention).
    retention: str
    note: str = ""

    @property
    def zdr_compatible(self) -> bool:
        """True only when SAFE can *verify* zero data retention, i.e. nothing leaves the machine."""
        return self.retention == "none"


ALL_EFFORTS = ("low", "medium", "high", "xhigh", "max")

MODELS: dict[str, ModelSpec] = {
    FAKE_MODEL: ModelSpec(
        FAKE_MODEL,
        "fake",
        Decimal(0),
        Decimal(0),
        1_000_000,
        128_000,
        ALL_EFFORTS,
        "none",
        "deterministic offline fake; no inference",
    ),
    "claude-fable-5-2": ModelSpec(
        "claude-fable-5-2",
        "anthropic",
        Decimal(8),
        Decimal(40),
        1_000_000,
        128_000,
        ALL_EFFORTS,
        "requires_30d",
        "thinking always on; 30-day retention required (not available to zero-data-retention organizations)",
    ),
    "claude-opus-5-5": ModelSpec(
        "claude-opus-5-5",
        "anthropic",
        Decimal(4),
        Decimal(20),
        1_000_000,
        128_000,
        ALL_EFFORTS,
        "standard_30d",
        "default effort medium; thinking cannot be disabled",
    ),
    "claude-sonnet-5-5": ModelSpec(
        "claude-sonnet-5-5", "anthropic", Decimal(2), Decimal(10), 1_000_000, 64_000, ALL_EFFORTS, "standard_30d"
    ),
    "claude-haiku-5-5": ModelSpec(
        "claude-haiku-5-5",
        "anthropic",
        Decimal("0.10"),
        Decimal("0.50"),
        1_000_000,
        64_000,
        ALL_EFFORTS,
        "standard_30d",
    ),
}


def get_model(model_id: str) -> ModelSpec:
    spec = MODELS.get(model_id)
    if spec is None:
        raise ValidationFailed(f"model {model_id!r} is not in SAFE's model catalog; pricing and retention unknown")
    return spec


def estimate_tokens(text: str) -> int:
    """Conservative token estimate (≈3 bytes per token, rounded up). Overestimates on purpose."""
    return max(1, math.ceil(len(text.encode("utf-8")) / 3))


def estimate_cost_usd(spec: ModelSpec, input_tokens: int, output_tokens: int) -> Decimal:
    cost = (spec.input_usd_per_mtok * input_tokens + spec.output_usd_per_mtok * output_tokens) / Decimal(1_000_000)
    return cost.quantize(Decimal("0.000001"))
