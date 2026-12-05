"""Authorization manifests, billing fail-closed rules (D3), resource preflight and adapter contracts."""

from __future__ import annotations

import io
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from safe_framework.adapters.base import (
    AdapterError,
    AdapterErrorClass,
    CancelToken,
    EvidenceRef,
    ModelRequest,
    ProcessOutcome,
    RuntimeAction,
    WorkContext,
)
from safe_framework.adapters.fake import (
    FAKE_MODEL,
    SimulatedModelAdapter,
    SimulatedRuntimeAdapter,
    SimulatedScannerAdapter,
    adapter_capabilities,
)
from safe_framework.config import AIConfig, SimulationConfig, StorageConfig, parse_config
from safe_framework.errors import AuthorizationDenied, InsufficientStorage, ValidationFailed
from safe_framework.policy.billing import authorize_model_use, verify_effective_model
from safe_framework.policy.manifest import ensure_current, load_manifest_file, parse_manifest
from safe_framework.policy.resources import QuotaExceeded, QuotaTracker, below_reserve, disk_preflight, require_disk
from safe_framework.supervision.spawn import BoundedReader

NOW = datetime.now(UTC)  # collection time: only for parametrized values that are relative to each other


def now() -> datetime:
    """The current time at the call. Manifests that must be current (or expired) are built from it, not from the
    import-time ``NOW``: the full suite runs for more than an hour, longer than the manifests' validity window."""
    return datetime.now(UTC)


def manifest(**over: Any) -> dict[str, Any]:
    t = now()
    base = {
        "scope": "synthetic fixture",
        "authorized_by": "owner",
        "authorized_at": (t - timedelta(hours=1)),
        "valid_until": t + timedelta(hours=1),
        "dynamic_testing": True,
        "targets": [{"name": "local", "base_url": "http://127.0.0.1:8080"}],
    }
    return {**base, **over}


def test_manifest_valid_and_current() -> None:
    m = parse_manifest(manifest())
    ensure_current(m)


@pytest.mark.parametrize(
    "over",
    [
        {"valid_until": NOW - timedelta(hours=2)},  # before authorized_at
        {"targets": []},  # dynamic testing without targets
        {"targets": [{"name": "prod", "base_url": "https://example.com"}]},  # not an isolated host
        {"targets": [{"name": "x", "base_url": "ftp://127.0.0.1"}]},
        {"egress_allowlist": ["api.example.com"]},
        {"authorized_at": datetime(2026, 1, 1)},  # naive timestamp
        {"extra": True},
    ],
)
def test_manifest_invalid(over: dict[str, Any]) -> None:
    with pytest.raises(ValidationFailed):
        parse_manifest(manifest(**over))


def test_manifest_expiry_enforced() -> None:
    t = now()
    m = parse_manifest(manifest(authorized_at=t - timedelta(hours=3), valid_until=t - timedelta(hours=1)))
    with pytest.raises(AuthorizationDenied, match="expired"):
        ensure_current(m)
    future = parse_manifest(manifest(authorized_at=t + timedelta(hours=1), valid_until=t + timedelta(hours=2)))
    with pytest.raises(AuthorizationDenied, match="not yet"):
        ensure_current(future)


def test_manifest_file_loading(tmp_path: Path) -> None:
    p = tmp_path / "m.yaml"
    p.write_text(
        "scope: x\nauthorized_by: owner\nauthorized_at: 2026-01-01T00:00:00Z\nvalid_until: 2099-01-01T00:00:00Z\n"
    )
    assert load_manifest_file(p).dynamic_testing is False
    p.write_text("x" * 70_000)
    with pytest.raises(ValidationFailed):
        load_manifest_file(p)


def test_billing_fail_closed() -> None:
    ai = AIConfig()
    assert authorize_model_use(ai, "fake").allowed
    assert authorize_model_use(ai, "fake").billing_kind == "none"
    d = authorize_model_use(ai, "claude-code")
    assert not d.allowed and "not enabled" in d.reason
    ai2 = parse_config({"ai": {"enabled_providers": ["fake", "claude-code"]}}).ai
    d = authorize_model_use(ai2, "claude-code")
    assert not d.allowed and "not available" in d.reason  # no real provider in M1
    implemented = frozenset({"fake", "claude-code", "api"})
    assert not authorize_model_use(ai2, "claude-code", implemented=implemented).allowed  # unknown billing
    ai3 = parse_config(
        {"ai": {"enabled_providers": ["fake", "api"], "billing": {"api": {"billing_kind": "api_metered"}}}}
    ).ai
    d = authorize_model_use(ai3, "api", implemented=implemented)
    assert not d.allowed and "not authorized" in d.reason
    ai4 = parse_config(
        {
            "ai": {
                "enabled_providers": ["api"],
                "billing": {
                    "api": {
                        "billing_kind": "api_metered",
                        "paid_usage_authorized": True,
                        "spend_limit_usd": "2",
                        "authorized_by": "owner",
                        "authorized_at": "2026-12-01",
                        "limit_enforcement": "safe_ledger_estimate",
                    }
                },
            }
        }
    ).ai
    d = authorize_model_use(ai4, "api", implemented=implemented)
    assert d.allowed and "estimate" in d.enforcement_note and "does not enforce" in d.enforcement_note
    ai5 = parse_config({"ai": {"enabled_providers": ["sub"], "billing": {"sub": {"billing_kind": "subscription"}}}}).ai
    d = authorize_model_use(ai5, "sub", implemented=frozenset({"sub"}))
    assert d.allowed and d.billing_kind == "subscription"  # distinct from metered charges


def test_no_silent_model_substitution() -> None:
    assert verify_effective_model("m1", ["m1"]).ok
    assert not verify_effective_model("m1", ["m2"]).ok
    assert not verify_effective_model("m1", ["m1", "m2"]).ok
    assert not verify_effective_model("m1", []).ok


def test_disk_preflight_and_reserve(tmp_path: Path) -> None:
    st = StorageConfig(
        assessment_quota_bytes=10 * 1024**3, preflight_free_multiplier=2.0, free_space_reserve_bytes=5 * 1024**3
    )
    assert not disk_preflight(tmp_path, st, free=15 * 1024**3).ok
    assert disk_preflight(tmp_path, st, free=21 * 1024**3).ok
    with pytest.raises(InsufficientStorage, match="never deletes"):
        require_disk(tmp_path, st, free=1)
    assert below_reserve(tmp_path, st, free=4 * 1024**3)
    assert not below_reserve(tmp_path, st, free=6 * 1024**3)


def test_quota_tracker(tmp_path: Path) -> None:
    (tmp_path / "f").write_bytes(b"x" * 100)
    q = QuotaTracker(tmp_path, 150)
    assert q.used == 100
    q.charge(50)
    with pytest.raises(QuotaExceeded):
        q.charge(1)


def test_bounded_reader_limits_output() -> None:
    data = (b'{"type":"progress"}\n' * 10) + b"y" * 100_000 + b"\n"
    r = BoundedReader(io.BufferedReader(io.BytesIO(data)), limit=1000)  # type: ignore[arg-type]
    r.run()
    s = r.stats()
    assert s["kept_bytes"] == 1000 and s["total_bytes"] == len(data) and s["truncated"]
    assert len(r.drain_lines()) == 10


class FakeHost:
    def __init__(self, outcome: ProcessOutcome | None = None):
        self.cancel = CancelToken()
        self.events: list[tuple[str, dict[str, Any]]] = []
        self.outcome = outcome
        self.evidence: list[bytes] = []

    def run_process(self, argv: list[str], *, timeout_s: float) -> ProcessOutcome:
        assert self.outcome is not None
        return self.outcome

    def emit(self, type_: str, payload: dict[str, Any], *, level: str = "info") -> None:
        self.events.append((type_, payload))

    def store_evidence(self, name: str, data: bytes, *, kind: str, sensitivity: str, simulated: bool) -> EvidenceRef:
        self.evidence.append(data)
        return EvidenceRef("evd_1", "0" * 64, "evidence/x", len(data))


def ctx(host: FakeHost, fault: str | None = None, attempt: int = 1) -> WorkContext:
    return WorkContext(
        assessment_id="asm_x",
        work_unit_id="wu_x",
        phase_key="secrets",
        unit_key="u01",
        unit_index=0,
        attempt=attempt,
        snapshot_sha256="s" * 64,
        simulation=SimulationConfig(work_unit_seconds=0.01),
        fault=fault,
        timeout_s=5,
        host=host,
    )


def out(rc: int | None, records: list[dict[str, Any]], term: Any = None, truncated: bool = False) -> ProcessOutcome:
    return ProcessOutcome(rc, records, 10, truncated, term, 0.1, "wrk_x")


def test_capabilities_are_labelled_simulated() -> None:
    caps = adapter_capabilities(AIConfig())
    assert caps and all(c.simulated and not c.production_ready for c in caps)


@pytest.mark.parametrize(
    ("outcome", "cls"),
    [
        (out(3, [{"type": "error", "transient": False}]), AdapterErrorClass.PERMANENT),
        (out(3, [{"type": "error", "transient": True}]), AdapterErrorClass.TRANSIENT),
        (out(0, []), AdapterErrorClass.PERMANENT),  # exit 0 but no result: failure, never "clean"
        (out(0, [], truncated=True), AdapterErrorClass.PERMANENT),
        (out(None, [], "timeout"), AdapterErrorClass.TIMEOUT),
        (out(None, [], "cancelled"), AdapterErrorClass.CANCELLED),
    ],
)
def test_scanner_failure_is_never_clean(outcome: ProcessOutcome, cls: AdapterErrorClass) -> None:
    with pytest.raises(AdapterError) as ei:
        SimulatedScannerAdapter().run(ctx(FakeHost(outcome)))
    assert ei.value.error_class == cls


def test_scanner_success_records_evidence() -> None:
    host = FakeHost(out(0, [{"type": "result", "data": {"digest": "d", "synthetic_observations": 1}}]))
    res = SimulatedScannerAdapter().run(ctx(host))
    assert res.simulated and res.data["simulated"] is True and host.evidence


def test_model_adapter_contract() -> None:
    host = FakeHost()
    m = SimulatedModelAdapter(AIConfig())
    assert not m.validate_model(ModelRequest(model="claude-fable-5-2", prompt_ref="p")).allowed
    with pytest.raises(AdapterError) as ei:
        m.run_turn(ctx(host), ModelRequest(model="other", prompt_ref="p"))
    assert ei.value.error_class == AdapterErrorClass.POLICY_DENIED
    r = m.run_turn(ctx(host), ModelRequest(model=FAKE_MODEL, prompt_ref="p"))
    assert r.effective_models == [FAKE_MODEL] and r.simulated
    assert host.events[0][0] == "model_usage" and host.events[0][1]["billing_kind"] == "none"
    r2 = m.run_turn(ctx(host), ModelRequest(model=FAKE_MODEL, prompt_ref="p"))
    assert r2.output == r.output  # deterministic
    with pytest.raises(AdapterError) as ei:
        m.run_turn(ctx(host, fault="transient_fail_once", attempt=1), ModelRequest(model=FAKE_MODEL, prompt_ref="p"))
    assert ei.value.retryable


def test_model_adapter_cancellation_and_disabled_provider() -> None:
    host = FakeHost()
    host.cancel.cancel("stop")
    with pytest.raises(AdapterError) as ei:
        SimulatedModelAdapter(AIConfig()).run_turn(ctx(host), ModelRequest(model=FAKE_MODEL, prompt_ref="p"))
    assert ei.value.error_class == AdapterErrorClass.CANCELLED
    disabled = parse_config({"ai": {"enabled_providers": []}}).ai
    with pytest.raises(AdapterError):
        SimulatedModelAdapter(disabled).run_turn(ctx(FakeHost()), ModelRequest(model=FAKE_MODEL, prompt_ref="p"))


def test_cancel_during_model_turn() -> None:
    host = FakeHost()
    c = ctx(host)
    c.simulation = SimulationConfig(work_unit_seconds=5)
    threading.Timer(0.1, lambda: host.cancel.cancel("stop")).start()
    with pytest.raises(AdapterError) as ei:
        SimulatedModelAdapter(AIConfig()).run_turn(c, ModelRequest(model=FAKE_MODEL, prompt_ref="p"))
    assert ei.value.error_class == AdapterErrorClass.CANCELLED
    assert not host.events  # no usage recorded for a cancelled turn


def test_runtime_adapter_requires_manifest() -> None:
    action = RuntimeAction(target_name="local", action="GET /")
    with pytest.raises(AdapterError) as ei:
        SimulatedRuntimeAdapter(None).execute(ctx(FakeHost()), action)
    assert ei.value.error_class == AdapterErrorClass.POLICY_DENIED
    m = parse_manifest(manifest())
    with pytest.raises(AdapterError):
        SimulatedRuntimeAdapter(m).execute(ctx(FakeHost()), RuntimeAction(target_name="other", action="GET /"))
    t = now()
    expired = parse_manifest(manifest(authorized_at=t - timedelta(hours=3), valid_until=t - timedelta(hours=1)))
    with pytest.raises(AdapterError):
        SimulatedRuntimeAdapter(expired).execute(ctx(FakeHost()), action)
    res = SimulatedRuntimeAdapter(m).execute(ctx(FakeHost()), action)
    assert res.data["executed"] is False and res.simulated
