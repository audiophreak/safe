"""Included API credits (M8 owner decision 2026-12-05): consuming subscription-included credits is a bounded,
owner-authorized use kept apart from additional expenditure (USD 0). Offline: no request is ever sent here."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import pytest

from safe_framework.ai import billing
from safe_framework.ai.catalog import charge_usd, get_model, usage_anomalies
from safe_framework.config import parse_config
from safe_framework.errors import ValidationFailed


def _iso(delta: timedelta = timedelta(0)) -> str:
    return (datetime.now(UTC) + delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ic(**kw: Any) -> dict[str, Any]:
    base = {
        "workspace": "SAFE eval",
        "verified_included_balance_usd": "100",
        "included_credits_expire_at": (datetime.now(UTC) + timedelta(days=20)).strftime("%Y-%m-%d"),
        "purchased_credit_balance_usd": "0",
        "auto_reload_enabled": False,
        "invoiced_billing": False,
        "workspace_spend_limit_usd": "45",
        "verified_by": "owner (test)",
        "verified_at": _iso(),
        "consumption_ceiling_usd": "40",
        "consumption_authorized": True,
        "consumption_authorized_by": "owner (test)",
        "consumption_authorized_at": _iso(),
        "manifest_sha256": "a" * 64,
    }
    return {**base, **kw}


def _cfg(ic: dict[str, Any] | None = None, budget: dict[str, Any] | None = None, **rec: Any) -> Any:
    return parse_config(
        {
            "ai": {
                "enabled_providers": ["fake", "manual", "anthropic_api"],
                "billing": {
                    "anthropic_api": {
                        "billing_kind": "included_credits",
                        "inference_authorized": True,
                        "authorized_by": "owner (test)",
                        "authorized_at": _iso(),
                        "included_credits": ic if ic is not None else _ic(),
                        **rec,
                    }
                },
                "budget": {"max_retries": 0, **(budget or {})},
            }
        }
    ).ai


_OPEN: list[sqlite3.Connection] = []


@pytest.fixture(autouse=True)
def _close() -> Any:
    yield
    while _OPEN:
        _OPEN.pop().close()


def _conn(rows: list[tuple[str, str, str, str]] | None = None) -> sqlite3.Connection:
    c = sqlite3.connect(":memory:")
    _OPEN.append(c)
    c.execute(
        "CREATE TABLE ai_requests(session_id, assessment_id, billing_class, state, charged_estimate_usd, created_at)"
    )
    c.executemany("INSERT INTO ai_requests VALUES ('s0', 'a', ?, ?, ?, ?)", rows or [])
    return c


def _auth(ai: Any, conn: sqlite3.Connection | None = None, out: int = 32_000) -> billing.Authorization:
    return billing.authorize_request(
        conn or _conn(),
        ai,
        session_id="s1",
        assessment_id="a",
        provider="anthropic_api",
        spec=get_model("claude-fable-5-2"),
        effort="high",
        est_input_tokens=30_000,
        max_output_tokens=out,
        session_manifest_sha256="a" * 64,  # M11: the session's approved manifest is the authorized one
    )


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ({"purchased_credit_balance_usd": "5"}, "purchased credit balance"),
        ({"auto_reload_enabled": True}, "auto-reload"),
        ({"invoiced_billing": True}, "invoiced"),
        ({"consumption_ceiling_usd": "150"}, "exceeds the verified"),
        ({"consumption_authorized_by": None}, "requires who, when"),
        ({"included_credits_expire_at": "next month"}, "ISO 8601"),
    ],
)
def test_configuration_refuses_any_path_to_additional_charges(change: dict[str, Any], why: str) -> None:
    with pytest.raises(ValidationFailed, match=why):
        _cfg(_ic(**change))


def test_included_credits_never_combine_with_paid_authorization() -> None:
    with pytest.raises(ValidationFailed, match="not authorization of additional expenditure"):
        _cfg(paid_usage_authorized=True, spend_limit_usd="5")
    with pytest.raises(ValidationFailed, match="metered_authorization_usd: 0"):
        _cfg(budget={"metered_authorization_usd": "1", "authorized_by": "o", "authorized_at": "2026-12-05"})
    with pytest.raises(ValidationFailed, match="go together"):
        parse_config({"ai": {"billing": {"anthropic_api": {"billing_kind": "included_credits"}}}})


def test_authorized_request_is_included_credits_not_metered_spend() -> None:
    a = _auth(_cfg())
    assert a.allowed and a.billing_class == "included_credits" and a.metered
    assert "additional expenditure USD 0" in a.reason
    # 30k x 8 + 32k x 40 per million = 0.24 + 1.28
    assert a.est_cost_usd == Decimal("1.520000") and a.remaining_usd == Decimal("40")


@pytest.mark.parametrize(
    ("ic", "budget", "why"),
    [
        (_ic(consumption_authorized=False), None, "not authorized by the owner"),
        (_ic(verified_at=_iso(-timedelta(hours=73))), None, "older than 72 hours"),
        (_ic(consumption_authorized_at=_iso(-timedelta(days=8))), None, "lapsed"),
        (_ic(included_credits_expire_at=_iso(-timedelta(minutes=1))), None, "expired"),
        (_ic(), {"max_retries": 1}, "max_retries: 0"),
    ],
)
def test_requests_fail_closed(ic: dict[str, Any], budget: dict[str, Any] | None, why: str) -> None:
    a = _auth(_cfg(ic, budget))
    assert not a.allowed and why in a.reason


def test_ceiling_reserves_the_upper_bound_and_counts_only_included_usage() -> None:
    ai = _cfg()
    now = _iso()
    # 38.90 of included credits consumed since the authorization; metered rows never count against it
    conn = _conn([("included_credits", "succeeded", "38.90", now), ("api_metered", "succeeded", "99", now)])
    a = _auth(ai, conn)
    assert not a.allowed and "remaining included-credit ceiling" in a.reason  # 1.52 > 1.10
    assert _auth(ai, conn, out=10_000).allowed  # 0.24 + 0.40 fits
    # usage before the authorization is not part of it
    old = _conn([("included_credits", "succeeded", "38.90", _iso(-timedelta(hours=1)))])
    assert _auth(ai, old).allowed


def test_a_later_authorization_keeps_the_ceiling_cumulative() -> None:
    """Stage D: an authorization for a new manifest keeps the window of the first one, so earlier consumption still
    counts against the same ceiling (no reset by re-authorizing)."""
    first = _iso(-timedelta(hours=5))
    conn = _conn([("included_credits", "succeeded", "38.90", _iso(-timedelta(hours=4)))])  # before the new one
    later = _cfg(_ic(consumption_authorized_at=_iso(), ceiling_window_start=first))
    a = _auth(later, conn)
    assert not a.allowed and "remaining included-credit ceiling" in a.reason  # 40 - 38.90 = 1.10 < 1.52
    no_window = _cfg(_ic(consumption_authorized_at=_iso()))  # the Stage C record: window = its authorization
    assert _auth(no_window, conn).allowed
    with pytest.raises(ValidationFailed, match="cannot start after"):
        _cfg(_ic(consumption_authorized_at=first, ceiling_window_start=_iso()))


def test_balance_and_workspace_limit_bound_the_ceiling_too() -> None:
    conn = _conn([("included_credits", "succeeded", "44.00", _iso())])
    ai = _cfg(_ic(consumption_ceiling_usd="100", workspace_spend_limit_usd="45"))
    assert not _auth(ai, conn).allowed  # 45 - 44 = 1 < 1.52


def test_usage_breakdown_prices_every_category_conservatively() -> None:
    spec = get_model("claude-fable-5-2")
    plain = {"input_tokens": 1_000_000, "output_tokens": 0}
    assert charge_usd(spec, plain) == Decimal("8") and usage_anomalies(plain) == []
    cached = {"input_tokens": 0, "output_tokens": 0, "cache_creation_input_tokens": 1_000_000}
    assert charge_usd(spec, cached) == Decimal("16")  # 1-hour write price, the higher one
    assert usage_anomalies(cached) == ["cache_creation_input_tokens"]
    fast = {"input_tokens": 1_000_000, "output_tokens": 0, "speed": "fast", "inference_geo": "us"}
    assert charge_usd(spec, fast) == Decimal("17.6") and usage_anomalies(fast) == ["speed=fast", "inference_geo=us"]
    assert usage_anomalies({"service_tier": "priority"}) == ["service_tier=priority"]
    assert usage_anomalies({"service_tier": "standard", "inference_geo": "global", "speed": "standard"}) == []


def test_manifest_is_bounded_and_hash_bound() -> None:
    from tools.m8_stage_c import LIMITS, PLAN, manifest, manifest_sha256

    m = manifest()
    assert m["routes"]["challenge"]["model"] == "claude-opus-5-5"
    assert {m["routes"][r]["model"] for r in ("standard_review", "deep_review", "complex_reasoning")} == {
        "claude-fable-5-2"
    }
    assert len(m["sessions"]) == len(PLAN) == 5 and m["sessions"][0]["pilot"]
    assert LIMITS["max_retries"] == 0 and LIMITS["max_requests"] == 40 and LIMITS["expected_requests"] == 23
    assert Decimal(LIMITS["worst_case_usd"]) <= Decimal(LIMITS["proposed_ceiling_usd"])
    assert m["prompts"]["ai_review"]["ref"] == "safe.ai_review.v2"
    assert manifest_sha256() == manifest_sha256() and len(manifest_sha256()) == 64


@pytest.mark.usefixtures("stage_c_current_prompts")
def test_stage_c_blockers_without_authorization() -> None:
    from tools.m8_stage_c import blockers, manifest_sha256

    ai = _cfg(_ic(manifest_sha256=manifest_sha256()), budget={"max_output_tokens_per_request": 32_000})
    assert blockers(ai, key_present=True) == []
    assert "no API key in the configured Keychain item" in blockers(ai, key_present=False)
    other = _cfg(_ic(), budget={"max_output_tokens_per_request": 32_000})  # authorized for another manifest
    assert any("different manifest" in b for b in blockers(other, key_present=True))
    plain = parse_config({}).ai
    assert len(blockers(plain, key_present=None)) >= 3


def test_closed_stage_c_refuses_later_prompt_versions() -> None:
    """Stage C stays frozen at the prompts it was authorized with; with challenge v2 current it never runs."""
    from tools.m8_stage_c import STAGE_C_PROMPTS, blockers, manifest, manifest_sha256

    assert STAGE_C_PROMPTS["challenge"] == "safe.challenge.v1"
    assert manifest()["prompts"]["challenge"]["ref"] == "safe.challenge.v1"
    ai = _cfg(_ic(manifest_sha256=manifest_sha256()), budget={"max_output_tokens_per_request": 32_000})
    assert any("differ from the manifest's prompts" in b for b in blockers(ai, key_present=True))


def test_v8_migration_keeps_every_request_and_accepts_the_new_class() -> None:
    from safe_framework.store.migrations import MIGRATIONS, migrate

    conn = sqlite3.connect(":memory:", isolation_level=None)
    _OPEN.append(conn)
    migrate(conn, backups_dir=None, migrations=MIGRATIONS[:7])
    cols = [r[1] for r in conn.execute("PRAGMA table_info(ai_requests)")]
    row = {c: f"v-{c}" for c in cols} | {"attempt": 1, "est_input_tokens": 1, "est_output_tokens": 2}
    row |= {"billing_class": "user_operated", "state": "imported", "verified_billed_usd": None}
    sql = f"INSERT INTO ai_requests({','.join(row)}) VALUES ({','.join('?' * len(row))})"  # noqa: S608 - schema names
    conn.execute(sql, list(row.values()))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE ai_requests SET billing_class='included_credits'")
    migrate(conn, backups_dir=None)
    after = dict(
        zip(
            [r[1] for r in conn.execute("PRAGMA table_info(ai_requests)")],
            conn.execute("SELECT * FROM ai_requests").fetchone(),
            strict=True,
        )
    )
    assert {k: after[k] for k in row} == row and after["usage_json"] is None
    conn.execute("UPDATE ai_requests SET billing_class='included_credits'")  # now accepted
    assert {r[1] for r in conn.execute("PRAGMA index_list(ai_requests)")} >= {
        "ai_requests_session",
        "ai_requests_created",
    }
