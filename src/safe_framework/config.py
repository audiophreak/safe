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


BillingKind = Literal["none", "subscription", "usage_credits", "api_metered", "unknown"]
LimitEnforcement = Literal["none", "safe_ledger_estimate", "provider_enforced"]


class ProviderBilling(_Strict):
    """Billing facts and owner authorization for one model provider (D3)."""

    billing_kind: BillingKind = "unknown"
    paid_usage_authorized: bool = False
    spend_limit_usd: Decimal | None = Field(default=None, ge=0)
    usage_limit_turns: int | None = Field(default=None, ge=0)
    limit_enforcement: LimitEnforcement = "none"
    authorized_by: str | None = None
    authorized_at: str | None = None

    @model_validator(mode="after")
    def _paid_needs_limit(self) -> ProviderBilling:
        if self.paid_usage_authorized and self.billing_kind in ("usage_credits", "api_metered", "unknown"):
            if self.spend_limit_usd is None:
                raise ValueError("paid usage authorization requires spend_limit_usd")
            if not self.authorized_by or not self.authorized_at:
                raise ValueError("paid usage authorization requires authorized_by and authorized_at")
        return self


class AIConfig(_Strict):
    # Providers SAFE may use. M1 ships only the deterministic offline fake provider.
    enabled_providers: tuple[str, ...] = ("fake",)
    # These two are invariants, not options; the schema refuses any other value.
    allow_model_substitution: Literal[False] = False
    allow_paid_fallback: Literal[False] = False
    billing: dict[str, ProviderBilling] = Field(default_factory=dict)


class TargetsConfig(_Strict):
    # Absolute directories below which the *API* may register targets. Empty: API registration is
    # disabled and targets are registered with the CLI (`safe target add`).
    api_registration_roots: tuple[str, ...] = ()


class SafeConfig(_Strict):
    schema_version: Literal[1] = 1
    service: ServiceConfig = Field(default_factory=ServiceConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    concurrency: ConcurrencyConfig = Field(default_factory=ConcurrencyConfig)
    supervision: SupervisionConfig = Field(default_factory=SupervisionConfig)
    simulation: SimulationConfig = Field(default_factory=SimulationConfig)
    ai: AIConfig = Field(default_factory=AIConfig)
    targets: TargetsConfig = Field(default_factory=TargetsConfig)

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
  enabled_providers: [fake]    # M1: deterministic offline provider only; no billable calls
"""


def write_default_config(path: Path) -> None:
    parse_config(yaml.safe_load(DEFAULT_CONFIG_TEXT))  # self-check
    atomic_write_private(path, DEFAULT_CONFIG_TEXT.encode())
