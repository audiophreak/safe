"""Typed, validated configuration (YAML on disk → Pydantic).

Unknown keys are rejected (``extra="forbid"``) so that typos never silently weaken a control.
Security-relevant invariants are enforced at load time:

* the service binds only to a literal loopback address (HOST-01);
* paid model usage is off by default and can never be combined with silent model substitution or
  automatic paid fallback (D3, requirements AI-06, BILL-01…08).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from safe_framework.errors import ValidationFailed
from safe_framework.fsutil import atomic_write_private, check_private_file

GiB = 1024**3
MiB = 1024**2

LOOPBACK_LITERALS = frozenset({"127.0.0.1", "::1"})


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ServiceConfig(_Strict):
    host: str = "127.0.0.1"
    port: int = Field(default=48765, ge=1024, le=65535)
    session_idle_hours: float = Field(default=12.0, gt=0, le=168)
    launch_token_ttl_seconds: int = Field(default=120, ge=10, le=600)
    max_request_bytes: int = Field(default=64 * 1024, ge=1024, le=4 * MiB)
    mutations_per_minute: int = Field(default=120, ge=1, le=10_000)
    reconcile_interval_seconds: float = Field(default=15.0, ge=0.5, le=600)
    sse_poll_seconds: float = Field(default=0.5, ge=0.05, le=10)
    sse_keepalive_seconds: float = Field(default=15.0, ge=1, le=120)

    @field_validator("host")
    @classmethod
    def _loopback_only(cls, v: str) -> str:
        # HOST-01: only literal loopback addresses; host names (even "localhost") are refused so
        # that resolver configuration can never widen the bind.
        try:
            addr = ipaddress.ip_address(v)
        except ValueError as exc:
            raise ValueError("service.host must be a literal loopback IP address (127.0.0.1 or ::1)") from exc
        if not addr.is_loopback or v not in LOOPBACK_LITERALS:
            raise ValueError(
                "non-loopback bind refused: SAFE v1 only listens on 127.0.0.1 or ::1 (requirement HOST-01)"
            )
        return v


class StorageConfig(_Strict):
    evidence_dir: str | None = None
    assessment_quota_bytes: int = Field(default=10 * GiB, ge=1 * MiB)
    preflight_free_multiplier: float = Field(default=2.0, ge=1.0, le=10.0)
    free_space_reserve_bytes: int = Field(default=5 * GiB, ge=0)
    max_worker_output_bytes: int = Field(default=1 * MiB, ge=1024, le=256 * MiB)
    max_file_bytes: int = Field(default=50 * MiB, ge=1024)
    retain_snapshot: bool = True


class ConcurrencyConfig(_Strict):
    max_concurrent_assessments: int = Field(default=2, ge=1, le=16)
    max_deep_assessments: int = Field(default=1, ge=1, le=4)
    workers_per_runner: int = Field(default=2, ge=1, le=8)


class SupervisionConfig(_Strict):
    heartbeat_interval_seconds: float = Field(default=2.0, ge=0.1, le=60)
    heartbeat_event_interval_seconds: float = Field(default=30.0, ge=1, le=3600)
    stale_heartbeat_seconds: float = Field(default=60.0, ge=1, le=3600)
    stall_progress_seconds: float = Field(default=300.0, ge=1, le=86_400)
    grace_seconds: float = Field(default=30.0, ge=1, le=300)
    term_grace_seconds: float = Field(default=10.0, ge=0.5, le=120)
    work_unit_timeout_seconds: float = Field(default=1800.0, ge=0.5, le=86_400)
    max_attempts: int = Field(default=2, ge=1, le=5)
    retry_backoff_seconds: float = Field(default=0.5, ge=0, le=600)
    runner_spawn_grace_seconds: float = Field(default=15.0, ge=1, le=300)
    disk_wait_poll_seconds: float = Field(default=5.0, ge=0.05, le=600)


FaultKind = Literal[
    "fail",  # permanent failure of the work unit
    "transient_fail_once",  # fails on the first attempt only
    "timeout",  # exceeds the work-unit timeout
    "hang",  # stops producing progress (stall) but stays alive
    "ignore_signals",  # ignores SIGINT/SIGTERM: forces SIGKILL escalation
    "escape_descendant",  # spawns a descendant that leaves the worker's process group
    "escape_descendant_late",  # the descendant leaves the group only after supervision has first seen it
    "crash_runner_before",  # runner SIGKILLs itself before dispatching the unit
    "crash_runner_during",  # runner SIGKILLs itself while the unit's worker is alive
    "crash_runner_after",  # runner SIGKILLs itself after the unit's checkpoint
]


class SimulationConfig(_Strict):
    """Deterministic simulated phases used to validate the engine (M1). Not a security capability."""

    work_units_per_phase: int = Field(default=2, ge=1, le=20)
    work_unit_seconds: float = Field(default=0.2, ge=0, le=600)
    worker_children: int = Field(default=1, ge=0, le=4)
    # Fault injection for tests: key "<phase_key>/<unit_key>" (or "*/<unit_key>").
    faults: dict[str, FaultKind] = Field(default_factory=dict)
    crash_runner_after_prepare: bool = False


BillingKind = Literal["none", "subscription", "usage_credits", "api_metered", "included_credits", "unknown"]
LimitEnforcement = Literal["none", "safe_ledger_estimate", "provider_enforced"]


#: An included-credit verification older than this cannot authorize a request: the owner's Console billing settings
#: (purchased balance, auto-reload) may have changed since they were checked.
INCLUDED_CREDITS_VERIFICATION_MAX_AGE_HOURS = 72


class IncludedCredits(_Strict):
    """Owner-verified facts about subscription-included monthly API credits, and the owner's authorization to consume
    them (M8 owner decision 2026-12-05). Consuming *included* credits is not authorization of additional expenditure:
    the record is valid only while no purchased credit balance, no auto-reload and no invoiced billing can fund
    requests, so exhausting the included credits stops requests at the provider (provider terms, reviewed
    2026-12-05: with no purchased credits, API requests stop until the next monthly credit). SAFE cannot read the
    Console billing page; every billing fact here is the owner's verification, recorded with who and when, and SAFE
    re-checks its age before every request. Additional expenditure stays USD 0 (``ai.budget.metered_authorization_usd``
    and ``paid_usage_authorized`` are refused alongside this record)."""

    source: Literal["subscription_monthly_api_credits"] = "subscription_monthly_api_credits"
    workspace: str = Field(pattern=r"^[A-Za-z0-9 ._-]{1,64}$")  # the dedicated SAFE workspace (Console)
    verified_included_balance_usd: Decimal = Field(ge=0)  # Console Billing: "Promotional credits" amount
    included_credits_expire_at: str  # ISO 8601 date or time shown with the promotional credits
    purchased_credit_balance_usd: Decimal = Field(ge=0)  # must be 0: purchased credits keep requests running
    auto_reload_enabled: bool  # must be False: auto-reload buys credits even while included credits remain
    invoiced_billing: bool  # must be False: invoiced organizations are billed beyond the credits
    workspace_spend_limit_usd: Decimal | None = Field(default=None, ge=0)  # backstop of unverified timing
    verified_by: str
    verified_at: str
    #: SAFE's local ceiling on included-credit consumption (estimate ledger, per-request upper-bound reservation)
    consumption_ceiling_usd: Decimal = Field(ge=0)
    consumption_authorized: bool = False
    consumption_authorized_by: str | None = None
    consumption_authorized_at: str | None = None
    #: the bounded evaluation manifest the authorization covers (sha256 of its canonical JSON); empty = none
    manifest_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    #: start of the cumulative accounting window of ``consumption_ceiling_usd`` (M8 Stage D): the time of the first
    #: authorization under this ceiling. A later authorization for another manifest keeps it, so the ceiling stays
    #: cumulative; empty = the window starts at ``consumption_authorized_at`` (Stage C records)
    ceiling_window_start: str | None = None
    #: M11 C2 (AC-M11-07a/10): what ``manifest_sha256`` names. ``session`` (default, written by
    #: ``safe ai billing authorize-included``): the approved disclosure manifest of one AI session; every request is
    #: refused unless its session's approved manifest is exactly this one. ``evaluation``: a bounded multi-session
    #: evaluation manifest written by the retired M8 evaluation tooling; it is recorded but cannot be compared per
    #: request (documented limitation).
    manifest_binding: Literal["session", "evaluation"] = "session"

    @property
    def ceiling_window(self) -> str | None:
        return self.ceiling_window_start or self.consumption_authorized_at

    @field_validator("included_credits_expire_at", "verified_at", "consumption_authorized_at", "ceiling_window_start")
    @classmethod
    def _iso(cls, v: str | None) -> str | None:
        if v is not None:
            parse_instant(v)
        return v

    @model_validator(mode="after")
    def _credit_only(self) -> IncludedCredits:
        if self.purchased_credit_balance_usd != 0:
            raise ValueError("included-credit use requires a purchased credit balance of USD 0 (it funds requests)")
        if self.auto_reload_enabled:
            raise ValueError("included-credit use requires auto-reload to be disabled (it purchases credits)")
        if self.invoiced_billing:
            raise ValueError("included-credit use is refused for invoiced billing (usage beyond credits is billed)")
        if self.consumption_ceiling_usd > self.verified_included_balance_usd:
            raise ValueError("the consumption ceiling exceeds the verified included-credit balance")
        if self.consumption_authorized and not (
            self.consumption_authorized_by and self.consumption_authorized_at and self.manifest_sha256
        ):
            raise ValueError("consumption authorization requires who, when and the manifest it covers")
        if (
            self.ceiling_window_start
            and self.consumption_authorized_at
            and parse_instant(self.ceiling_window_start) > parse_instant(self.consumption_authorized_at)
        ):
            raise ValueError("the cumulative ceiling window cannot start after the authorization it covers")
        return self


def parse_instant(v: str) -> datetime:
    """An ISO 8601 date (end of that UTC day) or date-time; naive times are UTC."""
    try:
        if len(v) == 10:
            return datetime.fromisoformat(v).replace(tzinfo=UTC) + timedelta(days=1) - timedelta(microseconds=1)
        dt = datetime.fromisoformat(v)
    except ValueError as exc:
        raise ValueError(f"{v!r} is not an ISO 8601 date or date-time") from exc
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


class ProviderBilling(_Strict):
    """Billing facts and owner authorization for one model provider (D3)."""

    billing_kind: BillingKind = "unknown"
    paid_usage_authorized: bool = False
    spend_limit_usd: Decimal | None = Field(default=None, ge=0)
    usage_limit_turns: int | None = Field(default=None, ge=0)
    limit_enforcement: LimitEnforcement = "none"
    authorized_by: str | None = None
    authorized_at: str | None = None
    # M4: SAFE may *initiate* inference with this provider only when the owner records this
    # authorization (even for subscription billing, which may draw usage credits).
    inference_authorized: bool = False
    #: M8: subscription-included API credits (billing_kind ``included_credits`` only)
    included_credits: IncludedCredits | None = None

    @model_validator(mode="after")
    def _paid_needs_limit(self) -> ProviderBilling:
        if (self.billing_kind == "included_credits") != (self.included_credits is not None):
            raise ValueError("billing_kind included_credits and the included_credits record go together")
        if self.billing_kind == "included_credits" and self.paid_usage_authorized:
            raise ValueError(
                "paid_usage_authorized is refused with included credits: consuming included credits is not "
                "authorization of additional expenditure"
            )
        if self.paid_usage_authorized and self.billing_kind in ("usage_credits", "api_metered", "unknown"):
            if self.spend_limit_usd is None:
                raise ValueError("paid usage authorization requires spend_limit_usd")
            if not self.authorized_by or not self.authorized_at:
                raise ValueError("paid usage authorization requires authorized_by and authorized_at")
        if self.inference_authorized and (not self.authorized_by or not self.authorized_at):
            raise ValueError("inference authorization requires authorized_by and authorized_at")
        return self


Effort = Literal["low", "medium", "high", "xhigh", "max"]
AIRole = Literal["standard_review", "deep_review", "complex_reasoning", "challenge"]
AIProviderId = Literal["fake", "manual", "claude_code", "anthropic_api"]
MODEL_ID_PATTERN = r"^[a-z0-9][a-z0-9._-]{1,63}$"


class ModelRoute(_Strict):
    """Provider, model and reasoning effort for one AI role (D3: preferences, not fixed dependencies)."""

    provider: AIProviderId
    model: str = Field(pattern=MODEL_ID_PATTERN)
    effort: Effort

    @field_validator("model")
    @classmethod
    def _versioned(cls, v: str) -> str:
        """Upgrade control (M8 owner decision): routes name an explicitly versioned model identity. Aliases that
        a provider may move to a newer model ("latest", or an id without any version number) are refused, so a
        model change is always an explicit, recorded configuration change, never a silent substitution."""
        if "latest" in v or not any(c.isdigit() for c in v):
            raise ValueError(f"model {v!r} is not an explicitly versioned identity (aliases are refused)")
        return v


#: Owner preferences (D3; M8 decision 2026-12-04): Claude Fable 5.2 is the preferred model for Standard and Deep
#: reviews at High effort, Extra High for complex reasoning; the challenge model stays independently selectable
#: (a different model family by default, so a challenge is not the reviewer agreeing with itself). Quick
#: assessments have no AI phases (deterministic). Real inference stays disabled: the claude_code and
#: anthropic_api providers are not enabled by default and need recorded authorization; the manual provider only
#: exports material the owner carries to Claude Code themselves. Fable 5.2 is a "covered model" with required
#: 30-day provider retention (zero-data-retention organizations are refused by the provider); per-target
#: retention requirements are enforced before any disclosure.
DEFAULT_ROUTES: dict[AIRole, ModelRoute] = {
    "standard_review": ModelRoute(provider="manual", model="claude-fable-5-2", effort="high"),
    "deep_review": ModelRoute(provider="manual", model="claude-fable-5-2", effort="high"),
    "complex_reasoning": ModelRoute(provider="manual", model="claude-fable-5-2", effort="xhigh"),
    "challenge": ModelRoute(provider="manual", model="claude-opus-5-5", effort="high"),
}


class AIBudget(_Strict):
    """SAFE-side limits. Every USD figure is checked against SAFE's *estimate*; none of them is a
    provider-enforced cap (BILL-08)."""

    # Additional metered spending the owner authorizes for SAFE-initiated inference (D3 default 0).
    metered_authorization_usd: Decimal = Field(default=Decimal("0"), ge=0)
    per_assessment_usd: Decimal = Field(default=Decimal("0"), ge=0)
    monthly_usd: Decimal = Field(default=Decimal("0"), ge=0)
    max_requests_per_session: int = Field(default=60, ge=1, le=10_000)
    max_input_tokens_per_request: int = Field(default=120_000, ge=1_000, le=1_000_000)
    max_output_tokens_per_request: int = Field(default=16_000, ge=256, le=128_000)
    max_retries: int = Field(default=2, ge=0, le=3)
    #: M11 C2: planning keeps this many tokens free below the per-request input limit, on top of the conservative
    #: token bound, so an approved plan is never refused for its size at run time (AC-M11-06a)
    context_safety_margin_tokens: int = Field(default=4_000, ge=0, le=200_000)
    request_timeout_seconds: float = Field(default=600.0, ge=1, le=7200)
    authorized_by: str | None = None
    authorized_at: str | None = None

    @model_validator(mode="after")
    def _authorization_recorded(self) -> AIBudget:
        if self.metered_authorization_usd > 0 and (not self.authorized_by or not self.authorized_at):
            raise ValueError("a metered spending authorization above 0 requires authorized_by and authorized_at")
        return self


class ContextLimits(_Strict):
    max_chunk_tokens: int = Field(default=12_000, ge=500, le=200_000)
    max_file_bytes: int = Field(default=512 * 1024, ge=1024, le=16 * MiB)
    max_total_bytes: int = Field(default=8 * MiB, ge=64 * 1024, le=256 * MiB)
    max_findings_per_challenge: int = Field(default=10, ge=1, le=100)


class ClaudeCodeProviderConfig(_Strict):
    """Optional unmodified local Claude Code adapter (user's own login; SAFE never touches credentials)."""

    executable: str | None = None  # absolute path to the official `claude` binary; never discovered implicitly


class AnthropicApiProviderConfig(_Strict):
    """Optional owner-configured API provider (Stage C). SAFE stores only *where* the key is, never the key.

    Default source: a generic password in the owner's login Keychain, added interactively with
    ``security add-generic-password -s "SAFE Anthropic API" -a safe -U -w`` (the key is typed at the prompt, never
    on a command line, in chat or in a file). ``env`` reads a named environment variable instead (explicit opt-in;
    an inherited ``ANTHROPIC_API_KEY`` is never used unless configured)."""

    api_key_source: Literal["keychain", "env"] = "keychain"
    keychain_service: str = Field(default="SAFE Anthropic API", pattern=r"^[A-Za-z0-9 ._-]{3,64}$")
    keychain_account: str = Field(default="safe", pattern=r"^[A-Za-z0-9._-]{1,64}$")
    api_key_env: str = Field(default="SAFE_ANTHROPIC_API_KEY", pattern=r"^[A-Z][A-Z0-9_]{2,63}$")


class AIConfig(_Strict):
    # Providers SAFE may use. Default: the deterministic offline fake provider and the manual
    # user-operated workflow; neither lets SAFE initiate inference.
    enabled_providers: tuple[str, ...] = ("fake", "manual")
    # These two are invariants, not options; the schema refuses any other value.
    allow_model_substitution: Literal[False] = False
    allow_paid_fallback: Literal[False] = False
    billing: dict[str, ProviderBilling] = Field(default_factory=dict)
    routes: dict[AIRole, ModelRoute] = Field(default_factory=lambda: dict(DEFAULT_ROUTES))
    budget: AIBudget = Field(default_factory=AIBudget)
    context: ContextLimits = Field(default_factory=ContextLimits)
    claude_code: ClaudeCodeProviderConfig = Field(default_factory=ClaudeCodeProviderConfig)
    anthropic_api: AnthropicApiProviderConfig = Field(default_factory=AnthropicApiProviderConfig)

    @field_validator("routes")
    @classmethod
    def _all_roles(cls, v: dict[AIRole, ModelRoute]) -> dict[AIRole, ModelRoute]:
        return {**DEFAULT_ROUTES, **v}

    @model_validator(mode="after")
    def _included_credits_add_no_expenditure(self) -> AIConfig:
        if any(b.billing_kind == "included_credits" for b in self.billing.values()):
            if self.budget.metered_authorization_usd != 0:
                raise ValueError(
                    "included-credit use requires ai.budget.metered_authorization_usd: 0 (additional expenditure is "
                    "a separate authorization)"
                )
            if any(b.paid_usage_authorized for b in self.billing.values()):
                raise ValueError("included-credit use is refused while any provider has paid usage authorized")
        return self


class TargetsConfig(_Strict):
    # Absolute directories below which the *API* may register targets. Empty: API registration is
    # disabled and targets are registered with the CLI (`safe target add`).
    api_registration_roots: tuple[str, ...] = ()


class RuntimeConfig(_Strict):
    """Dynamic testing runtime (M5)."""

    # Hold an idle-sleep assertion (caffeinate -i -w <pid>) while a dynamic session runs; off by default.
    keep_awake: bool = False
    docker_executable: str | None = None  # absolute path; default: the Docker CLI found on PATH


class GovernanceConfig(_Strict):
    """Release governance (M7). Only the owner edits this; models and the console's AI views never can."""

    # Recorded on every risk acceptance; acceptances are refused until it is set.
    owner_identity: str | None = Field(default=None, min_length=2, max_length=120)
    # Absolute path to a private (0600) YAML release policy; default: the built-in safe-default policy.
    release_policy_file: str | None = None

    @field_validator("owner_identity")
    @classmethod
    def _plain(cls, v: str | None) -> str | None:
        if v is not None and (any(ord(c) < 32 for c in v) or "<" in v or ">" in v):
            raise ValueError("owner_identity must be plain text")
        return v


class SafeConfig(_Strict):
    schema_version: Literal[1] = 1
    service: ServiceConfig = Field(default_factory=ServiceConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    concurrency: ConcurrencyConfig = Field(default_factory=ConcurrencyConfig)
    supervision: SupervisionConfig = Field(default_factory=SupervisionConfig)
    simulation: SimulationConfig = Field(default_factory=SimulationConfig)
    ai: AIConfig = Field(default_factory=AIConfig)
    targets: TargetsConfig = Field(default_factory=TargetsConfig)
    runtime: RuntimeConfig = Field(default_factory=RuntimeConfig)
    governance: GovernanceConfig = Field(default_factory=GovernanceConfig)

    def canonical_json(self) -> str:
        return json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))

    def sha256(self) -> str:
        return hashlib.sha256(self.canonical_json().encode()).hexdigest()


MAX_CONFIG_BYTES = 256 * 1024


def _format_validation_error(exc: ValidationError) -> str:
    parts = []
    for err in exc.errors(include_input=False, include_url=False):
        loc = ".".join(str(x) for x in err["loc"]) or "<root>"
        parts.append(f"{loc}: {err['msg']}")
    return "; ".join(parts)


def parse_config(data: Any) -> SafeConfig:
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValidationFailed("configuration must be a mapping")
    try:
        return SafeConfig.model_validate(data)
    except ValidationError as exc:
        raise ValidationFailed(f"invalid configuration: {_format_validation_error(exc)}") from exc


def load_config(path: Path) -> SafeConfig:
    """Load configuration; a missing file yields defaults. The file must be private (0600)."""
    if not path.exists() and not path.is_symlink():
        return SafeConfig()
    check_private_file(path)
    raw = path.read_bytes()
    if len(raw) > MAX_CONFIG_BYTES:
        raise ValidationFailed("configuration file is too large")
    try:
        data = yaml.safe_load(raw.decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise ValidationFailed("configuration file is not valid YAML") from exc
    return parse_config(data)


DEFAULT_CONFIG_TEXT = """\
# SAFE configuration (validated; unknown keys are rejected).
# See docs/configuration.md for every option. This file is private (mode 0600).
schema_version: 1
service:
  host: 127.0.0.1          # loopback only (127.0.0.1 or ::1); other values are refused
  port: 48765
storage:
  assessment_quota_bytes: 10737418240     # 10 GiB per assessment
  preflight_free_multiplier: 2.0          # refuse to start unless free >= 2 x quota
  free_space_reserve_bytes: 5368709120    # pause new work below 5 GiB free
concurrency:
  max_concurrent_assessments: 2
  max_deep_assessments: 1
ai:
  enabled_providers: [fake, manual]   # offline fake + owner-operated manual workflow; SAFE initiates no inference
"""


def write_default_config(path: Path) -> None:
    parse_config(yaml.safe_load(DEFAULT_CONFIG_TEXT))  # self-check
    atomic_write_private(path, DEFAULT_CONFIG_TEXT.encode())
