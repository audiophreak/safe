"""M11 C2 — AI planning, authorization binding and recovery are critical controls (AC-M11-06…10, 06a, 07a).

Offline only: the deterministic fake provider, the SDK-shaped fake client of the M4 tests and synthetic targets.
Nothing is sent to any provider and no API key is read.
"""

from __future__ import annotations

import json
import math
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from safe_framework.ai import billing
from safe_framework.ai import session as S
from safe_framework.ai.catalog import BOUND_BYTES_PER_TOKEN, BOUND_FIXED_TOKENS, bound_input_tokens, get_model
from safe_framework.ai.context import build_context
from safe_framework.ai.disclosure import get_policy
from safe_framework.config import parse_config
from safe_framework.engine.controller import Engine
from safe_framework.errors import ValidationFailed
from safe_framework.store.db import write_tx
from tests.conftest import ConfigWriter
from tests.m4_fixtures import (
    add_scanner_findings,
    make_target,
    set_policy,
    standard_scanner_findings,
    static_assessment,
)
from tests.test_m4_ai import FakeAnthropic, api_config, approve_and_run, rows

FIXTURE = Path(__file__).parent / "fixtures" / "m8_token_counts.json"


def _dense_files(n: int = 24, kib: int = 9) -> dict[str, str]:
    """Synthetic source shaped like the field failure: many medium files of dense, symbol-heavy code, so the
    rendered request (line numbers, delimiters, scanner lines) is much larger than bytes/3 of the raw text."""
    files: dict[str, str] = {}
    for i in range(n):
        lines = [f"x{i}_{j} = {{'k{j}': [{j}, {j + 1}], 'v': (a{j} >> 2) & 0xff}}  # {j}" for j in range(kib * 16)]
        files[f"src/mod{i:02d}.py"] = "\n".join(lines) + "\n"
    files["README.md"] = "synthetic dense fixture\n"
    return files


@pytest.fixture
def dense_aid(engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    t = make_target(engine, tmp_path, name="dense", files=_dense_files())
    a = static_assessment(engine, t, monkeypatch, tmp_path)
    add_scanner_findings(engine, a, standard_scanner_findings())
    set_policy(engine, t)
    return a


def _small_limit(configure: ConfigWriter, limit: int = 24_000, **budget: Any) -> Engine:
    return api_config(configure, max_input_tokens_per_request=limit, **budget)


def _manifest(engine: Engine, sid: str) -> dict[str, Any]:
    return S.manifest_document(engine, sid)


# ----------------------------------------------------------------------------------------- AC-M11-07 calibration


def test_token_bound_covers_every_recorded_synthetic_request() -> None:
    data = json.loads(FIXTURE.read_text())["requests"]
    assert len(data) == 57
    covered = 0
    for r in data:
        size = r["bytes3_estimate"] * 3  # the estimate was ceil(bytes/3) per part: bytes ≈ 3 × estimate
        bound = math.ceil(Decimal(size) / BOUND_BYTES_PER_TOKEN) + BOUND_FIXED_TOKENS
        covered += bound >= r["provider_input_tokens"]
        # the 1.0.0 estimate under-counted every one of them
        assert r["bytes3_estimate"] < r["provider_input_tokens"]
    assert covered / len(data) >= 0.99


def test_bound_is_monotone_and_counts_every_part() -> None:
    a = bound_input_tokens("x" * 2400)
    assert a == 1000 + BOUND_FIXED_TOKENS
    assert bound_input_tokens("x" * 2400, "y" * 24) == a + 10
    assert bound_input_tokens("é" * 1200) == a  # bytes, not characters


# ----------------------------------------------------------------------------------------- AC-M11-06 / 06a


def _old_groups(ctx: Any, budget: int) -> list[list[str]]:
    """SAFE 1.0.0's partitioning: bytes/3 chunk estimates against limit − 4000, no rendering."""
    groups: list[list[str]] = []
    cur: list[str] = []
    used = 0
    for c in ctx.chunks:
        t = c.est_tokens + 50 * len(ctx.scanner_for({c.path}))
        if cur and used + t > budget:
            groups.append(cur)
            cur, used = [], 0
        cur.append(c.chunk_id)
        used += t
    if cur:
        groups.append(cur)
    return groups


def test_plan_sizes_complete_requests_and_reproduces_the_field_failure_shape(
    engine: Engine, dense_aid: str, configure: ConfigWriter, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _small_limit(configure)
    st = S.start_session(eng, dense_aid, provider="anthropic_api")
    route = st["routes"]["ai_review"]
    lim = S.route_limits(eng.config.ai, route)
    man = _manifest(eng, st["session_id"])
    assert man["format"] == "safe.ai.disclosure-manifest.v2" and "not a provider token count" in str(man)
    for w in man["work_plan"]:
        if w["phase"] != "challenge":
            assert w["input_tokens_bound"] <= lim.plan, w["unit_key"]
            assert w["output_tokens_reserved"] == lim.max_out
    # the 1.0.0 partitioning of the same context yields at least one request whose real bound exceeds the hard limit
    conn = eng.conn()
    try:
        a = conn.execute("SELECT target_id FROM assessments WHERE id=?", (dense_aid,)).fetchone()
        ctx = build_context(
            conn,
            eng.layout.assessment_dir(dense_aid),
            dense_aid,
            get_policy(conn, a["target_id"]),
            eng.config.ai.context,
        )
    finally:
        conn.close()
    old = _old_groups(ctx, eng.config.ai.budget.max_input_tokens_per_request - 4000)
    worst = max(S.request_bound("ai_review", route, S.render_unit_user(ctx, "ai_review", g)) for g in old)
    assert worst > lim.hard
    # and the new plan runs without a single size refusal
    monkeypatch.setenv("SAFE_TEST_API_KEY", "test-key-not-real-0123456789")
    client = FakeAnthropic()
    st = approve_and_run(eng, st, client)
    denied = rows(eng, "SELECT unit_key, reason FROM ai_requests WHERE state='denied'")
    assert denied == [] and st["state"] == "COMPLETED_WITH_LIMITATIONS"
    cov = S.session_coverage(eng, st["session_id"])
    assert cov["files_reviewed"] == cov["files_in_review_plan"] and cov["files_not_fully_reviewed"] == []


def test_plan_refuses_when_one_request_cannot_fit(engine: Engine, dense_aid: str, configure: ConfigWriter) -> None:
    eng = api_config(configure, max_input_tokens_per_request=8_000, context_safety_margin_tokens=0)
    with pytest.raises(ValidationFailed):
        S.start_session(eng, dense_aid, provider="anthropic_api")
    assert rows(eng, "SELECT count(*) AS n FROM ai_work_units")[0]["n"] == 0


# ----------------------------------------------------------------------------------------- AC-M11-07a / 08


def test_changed_limits_after_approval_send_nothing(
    engine: Engine, dense_aid: str, configure: ConfigWriter, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _small_limit(configure)
    st = S.start_session(eng, dense_aid, provider="anthropic_api")
    st = S.approve_session(eng, st["session_id"], st["manifest_sha256"], actor="test")
    # the owner changes the sizing after approval: the plan no longer matches the approved manifest
    eng2 = _small_limit(configure, limit=24_000, context_safety_margin_tokens=6_000)
    monkeypatch.setenv("SAFE_TEST_API_KEY", "test-key-not-real-0123456789")
    client = FakeAnthropic()
    try:
        out = S.run_session(eng2, st["session_id"], client_factory=lambda k, t: client)
        assert out["state"] != "COMPLETED_WITH_LIMITATIONS" or not out["work_units"]
    except Exception:  # noqa: S110 - refusing to run is the expected outcome too
        pass
    assert client.calls == []
    assert rows(eng2, "SELECT count(*) AS n FROM ai_requests WHERE state != 'denied'")[0]["n"] == 0


def test_context_window_and_output_reservation_are_enforced() -> None:
    ai = parse_config({"ai": {"enabled_providers": ["fake"], "budget": {"max_input_tokens_per_request": 1_000_000}}}).ai
    spec = get_model("fake-deterministic-1")
    conn = _ledger_conn()
    auth = billing.authorize_request(
        conn,
        ai,
        session_id="s",
        assessment_id="a",
        provider="fake",
        spec=spec,
        effort="high",
        est_input_tokens=spec.context_tokens - 100,
        max_output_tokens=1000,
    )
    assert not auth.allowed and "context window" in auth.reason


_OPEN: list[Any] = []


@pytest.fixture(autouse=True)
def _close_ledgers() -> Any:
    yield
    while _OPEN:
        _OPEN.pop().close()


def _ledger_conn() -> Any:
    import sqlite3

    c = sqlite3.connect(":memory:")
    _OPEN.append(c)
    c.execute(
        "CREATE TABLE ai_requests(session_id, assessment_id, billing_class, state, charged_estimate_usd, created_at)"
    )
    return c


def test_runtime_bound_denies_oversized_request_and_coverage_lists_its_files(
    engine: Engine, dense_aid: str, configure: ConfigWriter, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _small_limit(configure)
    st = S.start_session(eng, dense_aid, provider="anthropic_api")
    st = S.approve_session(eng, st["session_id"], st["manifest_sha256"], actor="test")
    sid = st["session_id"]
    big = max(
        (w for w in _manifest(eng, sid)["work_plan"] if w["phase"] == "ai_review"),
        key=lambda w: w["input_tokens_bound"],
    )
    # same plan (identical limits and margin), but every request is re-bounded at send time: force one over the limit
    monkeypatch.setattr(S, "send_time_bound", lambda *parts: 10**7)
    monkeypatch.setenv("SAFE_TEST_API_KEY", "test-key-not-real-0123456789")
    client = FakeAnthropic()
    st = S.run_session(eng, sid, client_factory=lambda k, t: client)
    assert client.calls == []  # nothing was sent
    denied = rows(eng, "SELECT unit_key, reason FROM ai_requests WHERE state='denied'")
    assert denied and all("exceeds" in d["reason"] for d in denied)
    cov = S.session_coverage(eng, sid)
    assert cov["files_reviewed"] == 0 and cov["files_not_fully_reviewed"]
    assert any(big["unit_key"] in r for f in cov["files_not_fully_reviewed"] for r in f["reasons"])
    lim = json.loads(rows(eng, "SELECT limitations_json FROM ai_sessions WHERE id=?", sid)[0]["limitations_json"])
    assert any(x.startswith("AI review coverage: 0 of") for x in lim)
    assert any(x.startswith("not AI-reviewed: ") for x in lim)


# ----------------------------------------------------------------------------------------- AC-M11-10 binding


def test_tampered_work_unit_is_refused_before_sending(
    engine: Engine, dense_aid: str, configure: ConfigWriter, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _small_limit(configure)
    st = S.start_session(eng, dense_aid, provider="anthropic_api")
    st = S.approve_session(eng, st["session_id"], st["manifest_sha256"], actor="test")
    sid = st["session_id"]
    plan = {w["unit_key"]: w for w in _manifest(eng, sid)["work_plan"]}
    other = plan["rev-002"]["chunk_ids"][:1]
    conn = eng.conn()
    try:
        with write_tx(conn):  # a unit now asks for a chunk the manifest assigned to another unit
            conn.execute(
                "UPDATE ai_work_units SET input_json=? WHERE session_id=? AND unit_key='rev-001'",
                (json.dumps({"chunk_ids": plan["rev-001"]["chunk_ids"] + other}), sid),
            )
    finally:
        conn.close()
    monkeypatch.setenv("SAFE_TEST_API_KEY", "test-key-not-real-0123456789")
    client = FakeAnthropic()
    S.run_session(eng, sid, client_factory=lambda k, t: client)
    d = rows(eng, "SELECT unit_key, reason FROM ai_requests WHERE unit_key='rev-001'")
    assert d and d[0]["reason"] and "differ from the approved manifest" in d[0]["reason"]


def test_included_credit_authorization_is_bound_to_the_session_manifest() -> None:
    from tests.test_m8_included_credits import _cfg, _ic

    ai = _cfg(_ic(manifest_sha256="d" * 64))
    spec = get_model("claude-fable-5-2")

    def auth(manifest: str | None) -> billing.Authorization:
        return billing.authorize_request(
            _ledger_conn(),
            ai,
            session_id="s",
            assessment_id="a",
            provider="anthropic_api",
            spec=spec,
            effort="high",
            est_input_tokens=10_000,
            max_output_tokens=1_000,
            session_manifest_sha256=manifest,
        )

    assert auth("d" * 64).allowed
    for other in ("e" * 64, None):
        a = auth(other)
        assert not a.allowed and "different disclosure manifest" in a.reason
    legacy = _cfg(_ic(manifest_sha256="d" * 64, manifest_binding="evaluation"))
    assert billing.authorize_request(
        _ledger_conn(),
        legacy,
        session_id="s",
        assessment_id="a",
        provider="anthropic_api",
        spec=spec,
        effort="high",
        est_input_tokens=10_000,
        max_output_tokens=1_000,
    ).allowed


# ----------------------------------------------------------------------------------------- AC-M11-09 recovery


@pytest.mark.parametrize("cause", ["denied", "refused", "truncated"])
def test_owner_replan_recovers_without_silent_retries(
    engine: Engine, dense_aid: str, configure: ConfigWriter, monkeypatch: pytest.MonkeyPatch, cause: str
) -> None:
    eng = _small_limit(configure, max_retries=0)  # as required for included credits: no retries at all
    st = S.start_session(eng, dense_aid, provider="anthropic_api")
    st = S.approve_session(eng, st["session_id"], st["manifest_sha256"], actor="test")
    sid = st["session_id"]
    monkeypatch.setenv("SAFE_TEST_API_KEY", "test-key-not-real-0123456789")
    hit = {"n": 0}

    def behave(kw: dict[str, Any]) -> Any:
        if FakeAnthropic.TITLES[kw["output_config"]["format"]["schema"]["title"]] != "ai_review" or hit["n"]:
            return None
        hit["n"] += 1
        from types import SimpleNamespace

        usage = SimpleNamespace(
            input_tokens=900,
            output_tokens=1000,
            cache_creation_input_tokens=0,
            cache_read_input_tokens=0,
            service_tier="standard",
            inference_geo="global",
            speed="standard",
        )
        if cause == "refused":
            return SimpleNamespace(model=kw["model"], stop_reason="refusal", stop_details=None, content=[], usage=usage)
        return SimpleNamespace(
            model=kw["model"],
            stop_reason="max_tokens",
            stop_details=None,
            content=[SimpleNamespace(type="text", text='{"findings": [')],
            usage=usage,
        )

    client = FakeAnthropic(behave if cause != "denied" else None)
    if cause == "denied":
        real = S.send_time_bound
        calls = {"n": 0}

        def once_too_big(*parts: str) -> int:
            calls["n"] += 1
            return 10**7 if calls["n"] == 2 else real(*parts)  # the 2nd request (first review unit) is refused

        monkeypatch.setattr(S, "send_time_bound", once_too_big)
    st = S.run_session(eng, sid, client_factory=lambda k, t: client)
    monkeypatch.undo()
    monkeypatch.setenv("SAFE_TEST_API_KEY", "test-key-not-real-0123456789")
    assert st["state"] == "COMPLETED_WITH_LIMITATIONS"
    failed = [u for u in st["work_units"] if u["state"] in S.REPLANNABLE and u["phase"] != "challenge"]
    assert failed, st["work_units"]
    key = failed[0]["unit_key"]
    n_before = len(client.calls)
    # no automatic retry happened
    assert len([r for r in rows(eng, "SELECT unit_key FROM ai_requests") if r["unit_key"] == key]) == 1
    old_manifest = st["approved_manifest_sha256"]
    st = S.replan_session(eng, sid, [key])
    assert st["state"] == "AWAITING_APPROVAL" and st["manifest_sha256"] != old_manifest
    with pytest.raises(Exception):  # noqa: B017 - not approved: nothing runs
        S.run_session(eng, sid, client_factory=lambda k, t: client)
    assert len(client.calls) == n_before
    man = _manifest(eng, sid)
    parts = [w for w in man["work_plan"] if w.get("replaces") == key]
    assert parts and man["amendments"][0]["unit_key"] == key
    st = approve_and_run(eng, S.session_status(eng, sid), FakeAnthropic())
    assert st["state"] == "COMPLETED_WITH_LIMITATIONS"
    cov = S.session_coverage(eng, sid)
    assert cov["files_not_fully_reviewed"] == [], cov["files_not_fully_reviewed"]
    with pytest.raises(Exception):  # noqa: B017 - the same unit cannot be re-planned twice
        S.replan_session(eng, sid, [key])


def test_replan_rejects_succeeded_and_challenge_units(engine: Engine, dense_aid: str) -> None:
    st = S.start_session(engine, dense_aid, provider="fake")
    st = S.run_session(engine, st["session_id"])
    keys = {u["unit_key"]: u for u in st["work_units"]}
    with pytest.raises(ValidationFailed):
        S.replan_session(engine, st["session_id"], ["rev-001"])
    chl = next((k for k in keys if k.startswith("chl-")), None)
    if chl is not None:
        conn = engine.conn()
        try:
            with write_tx(conn):
                conn.execute("UPDATE ai_work_units SET state='FAILED' WHERE unit_key=?", (chl,))
        finally:
            conn.close()
        with pytest.raises(ValidationFailed):
            S.replan_session(engine, st["session_id"], [chl])


def test_architecture_result_is_cut_to_the_planned_reservation() -> None:
    block, cut = S.arch_block(json.dumps({"x": "y" * 10_000}), 1_000)
    assert cut and "cut by SAFE" in block and len(block.encode()) < 1_000 * 2.4 + 300
    block, cut = S.arch_block('{"small": true}', 1_000)
    assert not cut and '{"small": true}' in block
