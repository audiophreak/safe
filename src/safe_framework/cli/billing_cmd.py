"""``safe ai billing`` — owner-only provider billing authorization (M11 G-23, G-34).

Before M11 an included-credit authorization was a hand-edited ``config.yaml`` block and there was no way to revoke
one except by editing it again. These commands make the three owner actions explicit:

* ``show`` — the recorded billing facts and what SAFE would decide right now (no request, no network);
* ``authorize-included`` — record owner-verified included-credit facts and a consumption ceiling bound to the exact
  disclosure manifest of one AI session. Interactive only: the owner types the confirmation phrase at a terminal;
* ``revoke`` — withdraw an authorization (effective before the next request; nothing is sent).

Every change is validated as a whole configuration, the previous file is kept in ``backups/`` and the change is
appended to the hash-chained governance audit as the CLI owner. Nothing here can be reached from the browser, from
model output or from adapter code (the import boundary test covers ``safe_framework.governance``). SAFE never reads,
stores or prints the API key; additional (metered) spending stays disabled — this command cannot enable it.
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from typing import Annotated, Any

import typer
import yaml

from safe_framework.ai import billing
from safe_framework.cli.common import engine, handle, out
from safe_framework.config import parse_config
from safe_framework.errors import AuthorizationDenied, NotFound, ValidationFailed
from safe_framework.fsutil import atomic_write_private
from safe_framework.governance import store as gov
from safe_framework.store.db import write_tx
from safe_framework.store.repo import append_event

OWNER = gov.OwnerActor("cli")
SAFE_INITIATED = sorted(billing.SAFE_INITIATED)

billing_app = typer.Typer(
    no_args_is_help=True,
    help="Owner-only provider billing authorization: show, authorize included credits, revoke.",
)


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _raw(path: Any) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text("utf-8")) if path.exists() else {}
    return dict(data or {})


def _save(eng: Any, data: dict[str, Any], action: str, provider: str, payload: dict[str, Any]) -> None:
    """Validate the whole configuration, keep the previous file, write atomically, audit the owner action."""
    new = parse_config(data)
    path = eng.layout.config_file
    if path.exists():
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
        atomic_write_private(eng.layout.backups_dir / f"config-before-billing-{action}-{stamp}.yaml", path.read_bytes())
    atomic_write_private(
        path, yaml.safe_dump(new.model_dump(mode="json", exclude_defaults=True), sort_keys=True).encode()
    )
    eng.config = new
    conn = eng.conn()
    try:
        with write_tx(conn):
            append_event(conn, None, "security", {"action": f"billing.{action}", "provider": provider, **payload})
            gov.append_audit(conn, OWNER, f"billing.{action}", provider, payload)
    finally:
        conn.close()


@billing_app.command("show")
@handle
def show(as_json: Annotated[bool, typer.Option("--json")] = False) -> None:
    """Recorded billing facts and the current authorization state per provider (no request is made)."""
    eng = engine()
    ai = eng.config.ai
    conn = eng.conn()
    try:
        rows = []
        for pid in SAFE_INITIATED:
            rec = ai.billing.get(pid)
            rows.append(
                {
                    "provider": pid,
                    "enabled": pid in ai.enabled_providers,
                    "record": None if rec is None else rec.model_dump(mode="json"),
                    "billing_state": billing.authorization_status(conn, ai, pid),
                }
            )
    finally:
        conn.close()
    data = {
        "providers": rows,
        "metered_authorization_usd": str(ai.budget.metered_authorization_usd),
        "enforcement_note": billing.ENFORCEMENT_NOTE,
    }

    def human(d: dict[str, Any]) -> None:
        for r in d["providers"]:
            a = r["billing_state"]
            typer.echo(f"{r['provider']:14} enabled={r['enabled']!s:5} {a['state']}: {a['detail']}")
        typer.echo(f"additional (metered) authorization: USD {d['metered_authorization_usd']}")
        typer.echo(d["enforcement_note"])

    out(data, as_json, human)


@billing_app.command("revoke")
@handle
def revoke(
    provider: Annotated[str, typer.Argument(help="claude_code or anthropic_api.")],
    note: Annotated[str | None, typer.Option("--note", help="Reason, recorded in the audit.")] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Withdraw the provider's inference and consumption authorization and disable it (no confirmation needed:
    revoking only reduces what SAFE may do). The billing facts stay recorded for the history."""
    if provider not in SAFE_INITIATED:
        raise ValidationFailed(f"provider must be one of {SAFE_INITIATED}")
    eng = engine()
    data = _raw(eng.layout.config_file)
    ai = dict(data.get("ai") or {})
    bill = dict(ai.get("billing") or {})
    rec = dict(bill.get(provider) or {})
    was_enabled = provider in (ai.get("enabled_providers") or [])
    if not rec and not was_enabled:
        raise NotFound(f"no billing record or enablement for {provider}; nothing to revoke")
    if rec:
        rec["inference_authorized"] = False
        ic = rec.get("included_credits")
        if isinstance(ic, dict):
            ic = dict(ic)
            ic["consumption_authorized"] = False
            rec["included_credits"] = ic
        bill[provider] = rec
        ai["billing"] = bill
    if was_enabled:
        ai["enabled_providers"] = [p for p in ai.get("enabled_providers") or [] if p != provider]
    data["ai"] = ai
    payload = {"revoked_at": _now(), "disabled": was_enabled, "note": note or ""}
    _save(eng, data, "revoke", provider, payload)
    out(
        {"provider": provider, **payload},
        as_json,
        lambda d: typer.echo(f"{provider}: authorization revoked and provider disabled; nothing further is sent"),
    )


def _decimal(name: str, v: str) -> Decimal:
    try:
        d = Decimal(v)
    except InvalidOperation as exc:
        raise ValidationFailed(f"{name} must be a decimal amount") from exc
    if d < 0 or d != d.quantize(Decimal("0.01")):
        raise ValidationFailed(f"{name} must be a non-negative amount with at most 2 decimals")
    return d


@billing_app.command("authorize-included")
@handle
def authorize_included(
    session: Annotated[str, typer.Option("--session", help="AI session whose disclosure manifest is authorized.")],
    workspace: Annotated[str, typer.Option("--workspace", help="Console workspace of the API key.")],
    balance: Annotated[str, typer.Option("--balance", help="Included-credit balance shown in the Console, USD.")],
    expires: Annotated[str, typer.Option("--expires", help="Included-credit expiry (YYYY-MM-DD).")],
    ceiling: Annotated[str, typer.Option("--ceiling", help="SAFE's consumption ceiling, USD.")],
    spend_limit: Annotated[
        str | None, typer.Option("--spend-limit", help="Workspace monthly spend limit, USD (if set).")
    ] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Record an included-credit authorization for one manifest. Interactive: you confirm, at this terminal, that the
    Console shows a purchased balance of 0, auto-reload off and no invoiced billing, then type the phrase shown."""
    if not sys.stdin.isatty() and not _test_input_allowed():
        raise AuthorizationDenied("authorize-included needs an interactive terminal (the owner types the phrase)")
    eng = engine()
    from safe_framework.ai import session as ai_session

    st = ai_session.session_status(eng, session, reconcile=False)
    manifest = st["manifest_sha256"]
    if "anthropic_api" not in {r["provider"] for r in st["routes"].values()}:
        raise ValidationFailed("included credits apply to sessions with anthropic_api routes only")
    bal, ceil = _decimal("--balance", balance), _decimal("--ceiling", ceiling)
    limit = _decimal("--spend-limit", spend_limit) if spend_limit is not None else None
    if ceil > bal:
        raise ValidationFailed("the ceiling exceeds the verified included-credit balance")
    for question in (
        "Console > Billing shows a purchased credit balance of USD 0",
        "auto-reload is disabled",
        "the organization is not on invoiced billing",
    ):
        if not typer.confirm(f"Confirm: {question}?", default=False):
            raise AuthorizationDenied(f"not confirmed: {question}; nothing was recorded")
    phrase = f"AUTHORIZE {manifest[:12]} USD {ceil}"
    typed = typer.prompt(f"Type exactly  {phrase}  to authorize", default="", show_default=False)
    if typed.strip() != phrase:
        raise AuthorizationDenied("the confirmation phrase did not match; nothing was recorded")
    now = _now()
    data = _raw(eng.layout.config_file)
    ai = dict(data.get("ai") or {})
    if Decimal(str((ai.get("budget") or {}).get("metered_authorization_usd", "0"))) != 0:
        raise AuthorizationDenied("included credits are refused while additional expenditure is authorized")
    budget = dict(ai.get("budget") or {})
    budget["max_retries"] = 0
    ai["budget"] = budget
    who = f"owner ({OWNER})"
    ic: dict[str, Any] = {
        "workspace": workspace,
        "verified_included_balance_usd": str(bal),
        "included_credits_expire_at": expires,
        "purchased_credit_balance_usd": "0",
        "auto_reload_enabled": False,
        "invoiced_billing": False,
        "verified_by": who,
        "verified_at": now,
        "consumption_ceiling_usd": str(ceil),
        "consumption_authorized": True,
        "consumption_authorized_by": who,
        "consumption_authorized_at": now,
        "manifest_sha256": manifest,
    }
    if limit is not None:
        ic["workspace_spend_limit_usd"] = str(limit)
    bill = dict(ai.get("billing") or {})
    bill["anthropic_api"] = {
        "billing_kind": "included_credits",
        "limit_enforcement": "safe_ledger_estimate",
        "inference_authorized": True,
        "authorized_by": who,
        "authorized_at": now,
        "included_credits": ic,
    }
    ai["billing"] = bill
    enabled = list(ai.get("enabled_providers") or ["fake", "manual"])
    if "anthropic_api" not in enabled:
        enabled.append("anthropic_api")
    ai["enabled_providers"] = enabled
    data["ai"] = ai
    payload = {"session_id": session, "manifest_sha256": manifest, "ceiling_usd": str(ceil), "authorized_at": now}
    _save(eng, data, "authorize_included", "anthropic_api", payload)
    out(
        {"provider": "anthropic_api", **payload},
        as_json,
        lambda d: typer.echo(
            f"anthropic_api: included-credit consumption authorized up to USD {ceil} for manifest {manifest[:12]}…; "
            "approve the manifest with `safe ai approve` before running"
        ),
    )


def _test_input_allowed() -> bool:
    """Tests drive the prompts through CliRunner (no TTY); only the test suite sets this variable."""
    import os

    return os.environ.get("SAFE_TEST_ALLOW_NONINTERACTIVE_OWNER_PROMPTS") == "1" and "pytest" in sys.modules
