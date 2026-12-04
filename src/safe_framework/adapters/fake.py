"""Deterministic simulated adapters for M1 engine validation.

These adapters perform **no security analysis**. Their capability records say
``simulated=True, production_ready=False`` and every result, event and outcome they produce is
labelled simulated. They exist to exercise supervision, checkpointing, cancellation, timeouts,
retries and evidence handling with synthetic data.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from typing import Any

from safe_framework.adapters.base import (
    AdapterCapability,
    AdapterError,
    AdapterErrorClass,
    AdapterKind,
    ModelAdapter,
    ModelRequest,
    ModelResponse,
    ModelValidation,
    RuntimeAction,
    RuntimeAdapter,
    ScannerAdapter,
    WorkContext,
    WorkResult,
)
from safe_framework.config import AIConfig
from safe_framework.policy.billing import authorize_model_use, verify_effective_model
from safe_framework.policy.manifest import AuthorizationManifest, ensure_current
from safe_framework.version import __version__

FAKE_MODEL = "fake-deterministic-1"


def _digest(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()


class SimulatedScannerAdapter(ScannerAdapter):
    """Runs the synthetic worker process under full runner supervision."""

    adapter_id = "simulated-scanner"

    def capability(self) -> AdapterCapability:
        return AdapterCapability(
            adapter_id=self.adapter_id,
            kind=AdapterKind.SCANNER,
            version=__version__,
            available=True,
            simulated=True,
            description="Synthetic worker process for engine validation; performs no scanning",
            features=("subprocess", "progress", "cancellation", "timeouts", "fault_injection"),
        )

    def run(self, ctx: WorkContext) -> WorkResult:
        spec = {
            "duration": ctx.simulation.work_unit_seconds,
            "steps": 4,
            "children": ctx.simulation.worker_children,
            "fault": ctx.fault
            if ctx.fault
            in {
                "fail",
                "transient_fail_once",
                "timeout",
                "hang",
                "ignore_signals",
                "escape_descendant",
                "escape_descendant_late",
                "crash_runner_during",  # the worker holds after its first progress record (see synthetic_worker)
            }
            else None,
            "attempt": ctx.attempt,
            "phase": ctx.phase_key,
            "unit": ctx.unit_key,
            "snapshot": ctx.snapshot_sha256,
        }
        argv = [sys.executable, "-m", "safe_framework.adapters.synthetic_worker", json.dumps(spec)]
        out = ctx.host.run_process(argv, timeout_s=ctx.timeout_s)
        if out.termination == "cancelled":
            raise AdapterError(AdapterErrorClass.CANCELLED, "work unit cancelled")
        if out.termination == "timeout":
            raise AdapterError(AdapterErrorClass.TIMEOUT, f"work unit exceeded {ctx.timeout_s:g}s timeout")
        result = next((r for r in out.records if r.get("type") == "result"), None)
        if out.exit_code != 0 or result is None:
            err = next((r for r in out.records if r.get("type") == "error"), {})
            cls = AdapterErrorClass.TRANSIENT if err.get("transient") else AdapterErrorClass.PERMANENT
            # TOOL-02: a failed or truncated run is a failure, never a clean result.
            raise AdapterError(
                cls, f"worker exited with {out.exit_code}" + (" (output truncated)" if out.truncated else "")
            )
        data = {"simulated": True, "adapter": self.adapter_id, **result["data"]}
        ref = ctx.host.store_evidence(
            f"{ctx.phase_key}-{ctx.unit_key}.json",
            json.dumps(data, sort_keys=True).encode(),
            kind="simulated-scanner-output",
            sensitivity="internal",
            simulated=True,
        )
        return WorkResult(
            data=data,
            simulated=True,
            evidence_ids=[ref.evidence_id],
            limitations=["simulated scanner: no security analysis performed"],
        )


class SimulatedModelAdapter(ModelAdapter):
    """Offline deterministic model provider. Never contacts any service; cannot incur charges."""

    adapter_id = "simulated-model"
    provider = "fake"

    def __init__(self, ai: AIConfig):
        self.ai = ai

    def capability(self) -> AdapterCapability:
        return AdapterCapability(
            adapter_id=self.adapter_id,
            kind=AdapterKind.MODEL,
            version=__version__,
            available=True,
            simulated=True,
            description="Deterministic offline fake model; no inference, no network, no billing",
            features=("structured_output", "cancellation", "model_verification"),
        )

    def validate_model(self, request: ModelRequest) -> ModelValidation:
        decision = authorize_model_use(self.ai, self.provider)
        known = request.model == FAKE_MODEL
        return ModelValidation(
            requested_model=request.model,
            known=known,
            billing_kind=decision.billing_kind,
            allowed=decision.allowed and known,
            reason=decision.reason if known else "unknown model for the fake provider",
        )

    def run_turn(self, ctx: WorkContext, request: ModelRequest) -> ModelResponse:
        validation = self.validate_model(request)
        if not validation.allowed:
            raise AdapterError(AdapterErrorClass.POLICY_DENIED, validation.reason)
        ctx.host.cancel.raise_if_cancelled()
        deadline = time.monotonic() + ctx.simulation.work_unit_seconds
        while time.monotonic() < deadline:
            if ctx.host.cancel.wait(min(0.02, max(0.0, deadline - time.monotonic()))):
                ctx.host.cancel.raise_if_cancelled()
        if ctx.fault == "fail" or (ctx.fault == "transient_fail_once" and ctx.attempt == 1):
            raise AdapterError(
                AdapterErrorClass.TRANSIENT if ctx.fault == "transient_fail_once" else AdapterErrorClass.PERMANENT,
                "injected model failure",
            )
        effective = [FAKE_MODEL]
        check = verify_effective_model(request.model, effective)
        if not check.ok:  # pragma: no cover - the fake provider always reports the requested model
            raise AdapterError(AdapterErrorClass.POLICY_DENIED, check.reason)
        digest = _digest(ctx.phase_key, ctx.unit_key, ctx.snapshot_sha256, request.prompt_ref)
        usage: dict[str, Any] = {
            "provider": self.provider,
            "requested_model": request.model,
            "effective_models": effective,
            "billing_kind": "none",
            "simulated": True,
            "input_tokens": 0,
            "output_tokens": 0,
            "cost_usd": "0",
        }
        ctx.host.emit("model_usage", usage)
        return ModelResponse(
            requested_model=request.model,
            effective_models=effective,
            simulated=True,
            output={"synthetic_hypotheses": int(digest[:2], 16) % 4, "digest": digest},
            usage=usage,
        )


class SimulatedModelPhaseAdapter(ScannerAdapter):
    """Wraps the fake model so model-driven phases run through the common work-unit path."""

    adapter_id = "simulated-model-phase"

    def __init__(self, ai: AIConfig):
        self.model = SimulatedModelAdapter(ai)

    def capability(self) -> AdapterCapability:
        cap = self.model.capability()
        return cap.model_copy(update={"adapter_id": self.adapter_id})

    def run(self, ctx: WorkContext) -> WorkResult:
        resp = self.model.run_turn(ctx, ModelRequest(model=FAKE_MODEL, prompt_ref=f"simulated/{ctx.phase_key}.v1"))
        data = {"simulated": True, "adapter": self.adapter_id, **resp.output}
        ref = ctx.host.store_evidence(
            f"{ctx.phase_key}-{ctx.unit_key}.json",
            json.dumps(data, sort_keys=True).encode(),
            kind="simulated-model-output",
            sensitivity="internal",
            simulated=True,
        )
        return WorkResult(
            data=data,
            simulated=True,
            evidence_ids=[ref.evidence_id],
            limitations=["simulated model: no AI analysis performed"],
        )


class SimulatedRuntimeAdapter(RuntimeAdapter):
    """Contract stand-in for dynamic testing. Refuses any action not covered by a current manifest."""

    adapter_id = "simulated-runtime"

    def __init__(self, manifest: AuthorizationManifest | None):
        self.manifest = manifest

    def capability(self) -> AdapterCapability:
        return AdapterCapability(
            adapter_id=self.adapter_id,
            kind=AdapterKind.RUNTIME,
            version=__version__,
            available=True,
            simulated=True,
            description="Contract stand-in; executes nothing; enforces manifest authorization",
            features=("authorization_enforcement",),
        )

    def execute(self, ctx: WorkContext, action: RuntimeAction) -> WorkResult:
        if self.manifest is None or not self.manifest.dynamic_testing:
            raise AdapterError(AdapterErrorClass.POLICY_DENIED, "no authorization manifest permits dynamic testing")
        try:
            ensure_current(self.manifest)
        except Exception as exc:
            raise AdapterError(AdapterErrorClass.POLICY_DENIED, str(exc)) from exc
        if action.target_name not in {t.name for t in self.manifest.targets}:
            raise AdapterError(AdapterErrorClass.POLICY_DENIED, "target is not listed in the authorization manifest")
        ctx.host.cancel.raise_if_cancelled()
        return WorkResult(
            data={"simulated": True, "action": action.action, "executed": False},
            simulated=True,
            limitations=["simulated runtime adapter: no request was sent"],
        )


def adapter_capabilities(ai: AIConfig) -> list[AdapterCapability]:
    return [
        SimulatedScannerAdapter().capability(),
        SimulatedModelAdapter(ai).capability(),
        SimulatedRuntimeAdapter(None).capability(),
    ]
