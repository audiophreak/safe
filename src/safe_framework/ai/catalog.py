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
    """Rough token estimate (≈3 bytes per token, rounded up), used only for display and chunk sizing hints. It can
    under-count by up to about 50 % (M11 G-13); every limit and cost reservation uses :func:`bound_input_tokens`."""
    return max(1, math.ceil(len(text.encode("utf-8")) / 3))


#: M11 C2 (AC-M11-06a/07/07a): SAFE's *bound* on the input tokens of one complete serialized request. SAFE cannot
#: count provider tokens offline (no tokenizer, and token-counting endpoints would disclose content), so this is a
#: conservative bound, never a measurement: ``ceil(bytes / 2.4) + 6000``. Calibrated once on the 57 recorded synthetic
#: M8 Stage C–E requests (provider-reported input tokens were 1.09–1.44 × the old bytes/3 estimate, plus up to about
#: 2.6k tokens of fixed request overhead); the bound covers all of them. The old ``bytes/3`` estimate under-counted by
#: up to 44 % on those requests (17–49 % in the field), so it is no longer used for limits or reservations.
BOUND_BYTES_PER_TOKEN = Decimal("2.4")
BOUND_FIXED_TOKENS = 6_000
INPUT_BOUND_METHOD = (
    "input tokens bound = ceil(serialized request bytes / 2.4) + 6000 (conservative bound calibrated on recorded "
    "synthetic requests; not a provider token count)"
)


def bound_input_tokens(*parts: str) -> int:
    """Conservative upper bound on the provider's input-token count for a request made of ``parts`` (system prompt,
    user content, output schema, ...). Overestimates on purpose; it is not exact."""
    size = sum(len(p.encode("utf-8")) for p in parts)
    return math.ceil(Decimal(size) / BOUND_BYTES_PER_TOKEN) + BOUND_FIXED_TOKENS


def estimate_cost_usd(spec: ModelSpec, input_tokens: int, output_tokens: int) -> Decimal:
    cost = (spec.input_usd_per_mtok * input_tokens + spec.output_usd_per_mtok * output_tokens) / Decimal(1_000_000)
    return cost.quantize(Decimal("0.000001"))


#: Multipliers SAFE applies when a response reports a non-default usage category (Anthropic pricing page, reviewed
#: 2026-12-05). SAFE never requests these; they are priced conservatively and flagged when they appear.
FAST_MODE_MULTIPLIER = Decimal(2)  # fast mode: 2x standard input and output prices
US_GEO_MULTIPLIER = Decimal("1.1")  # inference_geo "us": 1.1x every token category
CACHE_WRITE_MAX_MULTIPLIER = Decimal(2)  # 1-hour cache write: 2x input (the 5-minute write is 1.25x)
USAGE_ANOMALY_KEYS = ("cache_creation_input_tokens", "cache_read_input_tokens", "server_tool_use")


def usage_anomalies(usage: dict[str, object]) -> list[str]:
    """Billable categories SAFE never requests (caching, server tools, fast mode, priority tier, a non-global
    inference geography). Any of them means the request was not what SAFE configured: reported and charged high."""
    out = [k for k in USAGE_ANOMALY_KEYS if usage.get(k)]
    if usage.get("speed") not in (None, "standard"):
        out.append(f"speed={usage.get('speed')}")
    if usage.get("service_tier") not in (None, "standard"):
        out.append(f"service_tier={usage.get('service_tier')}")
    if usage.get("inference_geo") not in (None, "global", "not_available"):
        out.append(f"inference_geo={usage.get('inference_geo')}")
    return out


def charge_usd(spec: ModelSpec, usage: dict[str, object]) -> Decimal:
    """Upper-bound charge for one response from its full usage breakdown: cache writes at the 1-hour price, cache
    reads at the full input price, and the fast-mode and US-geography multipliers when reported."""

    def n(key: str) -> int:
        v = usage.get(key)
        return int(v) if isinstance(v, int) else 0

    writes = n("cache_creation_input_tokens") * CACHE_WRITE_MAX_MULTIPLIER
    inp = n("input_tokens") + n("cache_read_input_tokens") + writes
    cost = (spec.input_usd_per_mtok * Decimal(inp) + spec.output_usd_per_mtok * n("output_tokens")) / Decimal(1_000_000)
    if usage.get("speed") == "fast":
        cost *= FAST_MODE_MULTIPLIER
    if usage.get("inference_geo") not in (None, "global", "not_available"):
        cost *= US_GEO_MULTIPLIER
    return cost.quantize(Decimal("0.000001"))
