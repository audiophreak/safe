"""Typed adapter contracts (ARC-04, TOOL-01, AI-01).

Contracts for the four adapter families SAFE will host:

* :class:`ScannerAdapter` — deterministic tools (M3);
* :class:`ModelAdapter`   — AI model providers (M4);
* :class:`RuntimeAdapter` — dynamic/runtime testing (M5);
* evidence collection through :class:`WorkHost.store_evidence` (all adapters).

Adapters never spawn processes, write evidence or send signals themselves: they ask the runner's
:class:`WorkHost`, which applies supervision, output bounds, quotas, timeouts, cancellation and
redaction. M1 ships only *simulated* adapters (``capability().simulated is True``); they validate
the engine and are never presented as security capabilities.
"""

from __future__ import annotations

import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from safe_framework.config import SimulationConfig


class AdapterKind(StrEnum):
    SCANNER = "scanner"
    MODEL = "model"
    RUNTIME = "runtime"
    EVIDENCE = "evidence"


class AdapterCapability(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    adapter_id: str
    kind: AdapterKind
    version: str
    available: bool
    simulated: bool
    production_ready: bool = False
    description: str
    features: tuple[str, ...] = ()
    unavailable_reason: str | None = None


class AdapterErrorClass(StrEnum):
    TRANSIENT = "transient"  # retry with backoff (timeouts, provider 429/5xx, startup races)
    PERMANENT = "permanent"  # do not retry
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    POLICY_DENIED = "policy_denied"  # never retried
    UNAVAILABLE = "unavailable"  # tool/model/provider missing


class AdapterError(Exception):
    def __init__(self, error_class: AdapterErrorClass, message: str, *, details: dict[str, Any] | None = None):
        super().__init__(message)
        self.error_class = error_class
        self.message = message
        self.details = details or {}

    @property
    def retryable(self) -> bool:
        return self.error_class in (AdapterErrorClass.TRANSIENT, AdapterErrorClass.TIMEOUT)


class CancelToken:
    """Cooperative cancellation shared by the runner and adapters."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self.reason = ""

    def cancel(self, reason: str) -> None:
        self.reason = reason
        self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def wait(self, seconds: float) -> bool:
        return self._event.wait(seconds)

    def raise_if_cancelled(self) -> None:
        if self._event.is_set():
            raise AdapterError(AdapterErrorClass.CANCELLED, self.reason or "cancelled")


@dataclass
class ProcessOutcome:
    exit_code: int | None
    records: list[dict[str, Any]]
    output_bytes: int
    truncated: bool
    termination: Literal["timeout", "cancelled"] | None
    duration_s: float
    worker_id: str


@dataclass(frozen=True)
class EvidenceRef:
    evidence_id: str
    sha256: str
    relpath: str
    size_bytes: int


class WorkHost(Protocol):
    """Services the runner provides to adapters for one work unit."""

    cancel: CancelToken

    def run_process(self, argv: list[str], *, timeout_s: float) -> ProcessOutcome: ...

    def emit(self, type_: str, payload: dict[str, Any], *, level: str = "info") -> None: ...

    def store_evidence(
        self, name: str, data: bytes, *, kind: str, sensitivity: str, simulated: bool
    ) -> EvidenceRef: ...


@dataclass
class WorkContext:
    assessment_id: str
    work_unit_id: str
    phase_key: str
    unit_key: str
    unit_index: int
    attempt: int
    snapshot_sha256: str
    simulation: SimulationConfig
    fault: str | None
    timeout_s: float
    host: WorkHost
    extra: dict[str, Any] = field(default_factory=dict)


class WorkResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    data: dict[str, Any]
    simulated: bool
    limitations: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)


class ScannerAdapter(ABC):
    adapter_id: str

    @abstractmethod
    def capability(self) -> AdapterCapability: ...

    @abstractmethod
    def run(self, ctx: WorkContext) -> WorkResult: ...


class ModelValidation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    requested_model: str
    known: bool
    billing_kind: str
    allowed: bool
    reason: str


class ModelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    model: str
    effort: Literal["low", "medium", "high", "xhigh", "max"] = "medium"
    prompt_ref: str
    output_schema: dict[str, Any] = Field(default_factory=dict)


class ModelResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    requested_model: str
    effective_models: list[str]
    output: dict[str, Any]
    simulated: bool
    usage: dict[str, Any] = Field(default_factory=dict)


class ModelAdapter(ABC):
    adapter_id: str
    provider: str

    @abstractmethod
    def capability(self) -> AdapterCapability: ...

    @abstractmethod
    def validate_model(self, request: ModelRequest) -> ModelValidation: ...

    @abstractmethod
    def run_turn(self, ctx: WorkContext, request: ModelRequest) -> ModelResponse: ...


class RuntimeAction(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    target_name: str
    action: str
    parameters: dict[str, Any] = Field(default_factory=dict)


class RuntimeAdapter(ABC):
    adapter_id: str

    @abstractmethod
    def capability(self) -> AdapterCapability: ...

    @abstractmethod
    def execute(self, ctx: WorkContext, action: RuntimeAction) -> WorkResult: ...
