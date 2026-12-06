"""M11 C1 — correctness and honesty fixes (AC-M11-01…04). Each test fails on SAFE 1.0.0 behaviour.

* G-22: provider availability is never presented as authorization ("ready" with no billing record);
* G-23: owner-only billing show / authorize-included / revoke, audited, effective before the next request;
* G-24: target AI permission can be changed after registration, owner-only and audited;
* G-26: the tools directory is not mangled by home-path redaction.
Offline only: no request is sent and no API key is read.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from safe_framework.ai import billing
from safe_framework.ai.catalog import get_model
from safe_framework.cli.main import app
from safe_framework.config import load_config, parse_config
from safe_framework.engine.controller import Engine
from safe_framework.redaction import redact
from tests.conftest import BASE_CONFIG, deep_merge, write_config

runner = CliRunner()


def _iso(delta: timedelta = timedelta(0)) -> str:
    return (datetime.now(UTC) + delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def _included(**kw: Any) -> dict[str, Any]:
    ic = {
        "workspace": "SAFE eval",
        "verified_included_balance_usd": "50",
        "included_credits_expire_at": (datetime.now(UTC) + timedelta(days=20)).strftime("%Y-%m-%d"),
        "purchased_credit_balance_usd": "0",
        "auto_reload_enabled": False,
        "invoiced_billing": False,
        "verified_by": "owner (test)",
        "verified_at": _iso(),
        "consumption_ceiling_usd": "10",
        "consumption_authorized": True,
        "consumption_authorized_by": "owner (test)",
        "consumption_authorized_at": _iso(),
        "manifest_sha256": "b" * 64,
        **kw,
    }
    return {
        "billing_kind": "included_credits",
        "inference_authorized": True,
        "authorized_by": "owner (test)",
        "authorized_at": _iso(),
        "included_credits": ic,
    }


def _with_api(engine: Engine, rec: dict[str, Any] | None, enabled: bool = True) -> Engine:
    ai: dict[str, Any] = {"enabled_providers": ["fake", "manual", *(["anthropic_api"] if enabled else [])]}
    ai["budget"] = {"max_retries": 0}
    if rec is not None:
        ai["billing"] = {"anthropic_api": rec}
    write_config(deep_merge(BASE_CONFIG, {"ai": ai}))
    from safe_framework.engine import controller

    return controller.open_engine()


def _jrun(*args: str, input: str | None = None) -> tuple[int, Any]:
    r = runner.invoke(app, [*args, "--json"], input=input, catch_exceptions=False)
    text = r.stdout
    start = 0 if text.startswith("{") else text.find("\n{") + 1  # interactive prompts precede the JSON document
    return r.exit_code, (json.loads(text[start:]) if start or text.startswith("{") else text)


def _status(engine: Engine) -> dict[str, Any]:
    conn = engine.conn()
    try:
        return billing.authorization_status(conn, engine.config.ai, "anthropic_api")
    finally:
        conn.close()


# --------------------------------------------------------------------------------------------- G-26 path display


def test_tools_directory_is_not_mangled_by_home_redaction() -> None:
    home = os.path.expanduser("~")
    inner = "/" + "home" + "/state"  # a component named "home" that is not a home directory (assembled)
    assert redact(f"{home}/assessments{inner}/tools") == f"~/assessments{inner}/tools"
    assert redact(f"/opt/x{inner}") == f"/opt/x{inner}"
    # other users' home directories are still replaced, also inside text and file URLs
    other_mac, other_linux = "/Users/" + "someone", "/home/" + "someone"  # assembled (public-release check)
    assert redact(f"see {other_mac}/x") == "see " + "/Users/" + "<user>/x"
    assert redact(f"file://{other_mac}/x") == "file://" + "/Users/" + "<user>/x"
    assert redact(f'"{other_linux}"') == '"' + "/home/" + '<user>"'


def test_tools_list_json_shows_the_real_tools_directory(engine: Engine) -> None:
    code, data = _jrun("tools", "list")
    assert code == 0
    expected = redact(str(engine.layout.state_dir / "tools"))
    assert data["tools_dir"] == expected and "<user>" not in data["tools_dir"]


# --------------------------------------------------------------------------------------------- G-22 status


def test_provider_status_states(engine: Engine) -> None:
    assert _status(engine)["state"] == "disabled"
    assert _status(_with_api(engine, None))["state"] == "not_authorized"
    st = _status(_with_api(engine, _included()))
    assert st["state"] == "authorized_included" and st["remaining_usd"] == "10"
    stale = _included(verified_at=_iso(-timedelta(hours=80)))
    assert _status(_with_api(engine, stale))["state"] == "not_authorized"
    lapsed = _included(consumption_authorized_at=_iso(-timedelta(days=8)))
    assert "lapsed" in _status(_with_api(engine, lapsed))["detail"]
    conn = engine.conn()
    try:
        assert billing.authorization_status(conn, engine.config.ai, "fake")["state"] == "not_applicable"
    finally:
        conn.close()


def test_providers_command_never_says_ready_without_authorization(engine: Engine, monkeypatch: Any) -> None:
    monkeypatch.setenv("SAFE_ANTHROPIC_API_KEY", "not-a-real-key")  # presence only; never read for a request
    _with_api(engine, None)
    r = runner.invoke(app, ["ai", "providers"], catch_exceptions=False)
    line = next(x for x in r.stdout.splitlines() if x.startswith("anthropic_api"))
    assert "billing_state=not_authorized" in line and " ready" not in line
    code, data = _jrun("ai", "providers")
    api = next(p for p in data["providers"] if p["provider"] == "anthropic_api")
    assert api["billing_state"]["state"] == "not_authorized"


# --------------------------------------------------------------------------------------------- G-23 billing


def test_billing_revoke_is_effective_audited_and_backed_up(engine: Engine) -> None:
    eng = _with_api(engine, _included())
    assert _status(eng)["state"] == "authorized_included"
    code, data = _jrun("ai", "billing", "revoke", "anthropic_api", "--note", "test")
    assert code == 0 and data["disabled"] is True
    cfg = load_config(eng.layout.config_file)
    rec = cfg.ai.billing["anthropic_api"]
    assert not rec.inference_authorized and rec.included_credits is not None
    assert not rec.included_credits.consumption_authorized and "anthropic_api" not in cfg.ai.enabled_providers
    assert list(eng.layout.backups_dir.glob("config-before-billing-revoke-*.yaml"))
    from safe_framework.engine import controller

    eng2 = controller.open_engine()
    conn = eng2.conn()
    try:
        auth = billing.authorize_request(
            conn,
            eng2.config.ai,
            session_id="s",
            assessment_id="a",
            provider="anthropic_api",
            spec=get_model("claude-fable-5-2"),
            effort="high",
            est_input_tokens=1000,
            max_output_tokens=1000,
        )
        assert not auth.allowed
        audit = conn.execute("SELECT actor, action FROM governance_audit ORDER BY seq").fetchall()
        assert ("owner-cli:local", "billing.revoke") in [(a["actor"], a["action"]) for a in audit]
    finally:
        conn.close()
    code, _ = _jrun("ai", "billing", "revoke", "claude_code")
    assert code == 3  # nothing recorded: not found


def test_billing_show_reports_state(engine: Engine) -> None:
    _with_api(engine, _included())
    code, data = _jrun("ai", "billing", "show")
    assert code == 0
    api = next(p for p in data["providers"] if p["provider"] == "anthropic_api")
    assert api["billing_state"]["state"] == "authorized_included" and data["metered_authorization_usd"] == "0"


def _fake_session(monkeypatch: Any, provider: str = "anthropic_api") -> str:
    from safe_framework.ai import session as ai_session

    manifest = "c" * 64

    def status(engine: Any, sid: str, *, reconcile: bool = True) -> dict[str, Any]:
        return {"manifest_sha256": manifest, "routes": {"deep_review": {"provider": provider}}}

    monkeypatch.setattr(ai_session, "session_status", status)
    return manifest


def _authorize_args() -> list[str]:
    exp = (datetime.now(UTC) + timedelta(days=20)).strftime("%Y-%m-%d")
    return ["ai", "billing", "authorize-included", "--session", "ais_test", "--workspace", "SAFE eval"] + [
        "--balance",
        "40.00",
        "--expires",
        exp,
        "--ceiling",
        "5.00",
    ]


def test_authorize_included_requires_a_terminal(engine: Engine, monkeypatch: Any) -> None:
    _fake_session(monkeypatch)
    monkeypatch.delenv("SAFE_TEST_ALLOW_NONINTERACTIVE_OWNER_PROMPTS", raising=False)
    code, data = _jrun(*_authorize_args(), input="y\ny\ny\nx\n")
    assert code != 0 and "interactive terminal" in json.dumps(data)
    assert "billing" not in ((yaml.safe_load(engine.layout.config_file.read_text()) or {}).get("ai") or {})


def test_authorize_included_records_a_bound_authorization(engine: Engine, monkeypatch: Any) -> None:
    manifest = _fake_session(monkeypatch)
    monkeypatch.setenv("SAFE_TEST_ALLOW_NONINTERACTIVE_OWNER_PROMPTS", "1")
    code, _ = _jrun(*_authorize_args(), input="y\ny\ny\nAUTHORIZE wrong USD 5.00\n")
    assert code != 0  # wrong phrase: nothing recorded
    assert load_config(engine.layout.config_file).ai.billing.get("anthropic_api") is None
    code, _ = _jrun(*_authorize_args(), input="y\nn\n")
    assert code != 0  # a Console fact not confirmed
    code, data = _jrun(*_authorize_args(), input=f"y\ny\ny\nAUTHORIZE {manifest[:12]} USD 5.00\n")
    assert code == 0 and data["manifest_sha256"] == manifest
    from safe_framework.engine import controller

    eng = controller.open_engine()
    ic = eng.config.ai.billing["anthropic_api"].included_credits
    assert ic is not None and ic.manifest_sha256 == manifest and str(ic.consumption_ceiling_usd) == "5.00"
    assert eng.config.ai.budget.max_retries == 0 and "anthropic_api" in eng.config.ai.enabled_providers
    assert _status(eng)["state"] == "authorized_included"


def test_authorize_included_refuses_ceiling_above_balance_and_metered_sessions(
    engine: Engine, monkeypatch: Any
) -> None:
    _fake_session(monkeypatch, provider="fake")
    monkeypatch.setenv("SAFE_TEST_ALLOW_NONINTERACTIVE_OWNER_PROMPTS", "1")
    code, _ = _jrun(*_authorize_args(), input="y\ny\ny\nx\n")
    assert code != 0
    _fake_session(monkeypatch)
    args = _authorize_args()
    args[args.index("--ceiling") + 1] = "41.00"
    code, _ = _jrun(*args, input="y\ny\ny\nx\n")
    assert code != 0


def test_billing_commands_cannot_enable_metered_spending() -> None:
    src = (Path(__file__).parents[1] / "src/safe_framework/cli/billing_cmd.py").read_text()
    assert "paid_usage_authorized" not in src.replace('"paid_usage_authorized"', "")
    assert 'metered_authorization_usd"] =' not in src


# --------------------------------------------------------------------------------------------- G-24 AI permission


def test_target_ai_permission_change_is_owner_confirmed_and_audited(engine: Engine, target: str) -> None:
    code, data = _jrun("target", "show", target)
    assert data["ai_allowed"] is False
    code, _ = _jrun("target", "ai-permission", target, "--allow", input="wrong-name\n")
    assert code != 0
    assert _jrun("target", "show", target)[1]["ai_allowed"] is False
    code, data = _jrun("target", "ai-permission", target, "--allow", input=f"{target}\n")
    assert code == 0 and data["ai_allowed"] is True and data["previous"] is False
    code, data = _jrun("target", "ai-permission", target, "--deny")  # withdrawing needs no confirmation
    assert code == 0 and data["ai_allowed"] is False
    conn = engine.conn()
    try:
        acts = [r["action"] for r in conn.execute("SELECT action FROM governance_audit ORDER BY seq")]
        assert acts.count("target.ai_permission") == 2
    finally:
        conn.close()
    code, _ = _jrun("target", "ai-permission", target)
    assert code != 0  # neither --allow nor --deny


def test_config_still_validates_after_revocation_roundtrip(engine: Engine) -> None:
    eng = _with_api(engine, _included())
    assert _jrun("ai", "billing", "revoke", "anthropic_api")[0] == 0
    parse_config(yaml.safe_load(eng.layout.config_file.read_text()))  # whole config remains valid
