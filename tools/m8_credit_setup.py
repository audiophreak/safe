#!/usr/bin/env python3
"""M8 owner checkpoint: record the Console billing verification and the included-credit authorization for Stage C.

    uv run python tools/m8_credit_setup.py --home DIR verify      # interactive: what the Console Billing page shows
    uv run python tools/m8_credit_setup.py --home DIR authorize   # interactive: the owner types the authorization
    uv run python tools/m8_credit_setup.py --home DIR authorize --stage d   # the same, for the Stage D manifest
    uv run python tools/m8_credit_setup.py --home DIR authorize --stage e   # the same, for the Stage E manifest
    uv run python tools/m8_credit_setup.py --home DIR revoke      # withdraw the authorization (sends nothing)
    uv run python tools/m8_credit_setup.py --home DIR show        # print the recorded, non-secret configuration

Writes only the non-secret SAFE configuration of DIR (``state/config.yaml``, 0600). It never reads, prints or stores
the API key, sends no request, and changes no Claude Code configuration. Answers come from the owner's terminal
(standard input); the authorization must be typed exactly, so it cannot be produced by accident or by a model.

Provider terms this encodes (reviewed 2026-12-05, docs/m8-stage-c-plan.md):
- included credits are consumed first, then purchased credits; auto-reload buys credits even while included credits
  remain; invoiced organizations are billed beyond the credits. With a purchased balance of USD 0, auto-reload off and
  no invoicing, requests stop when the included credits run out;
- the balance and expiry are visible only on the Console Billing page ("Promotional credits"); there is no API for
  them without an administrative key, which SAFE does not ask for.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import sys
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.m8_stage_a import outcome, result  # noqa: E402
from tools.m8_stage_c import LIMITS, manifest_sha256  # noqa: E402

ACTOR = "owner (interactive terminal, tools/m8_credit_setup.py)"


def _ask(prompt: str, read: Any = input) -> str:
    print(prompt, flush=True)
    return str(read("> ")).strip()


def _money(text: str) -> Decimal:
    try:
        v = Decimal(text.replace("$", "").replace("USD", "").replace(",", "").strip())
    except InvalidOperation as exc:
        raise SystemExit(f"not an amount: {text!r}") from exc
    if v < 0:
        raise SystemExit("amounts cannot be negative")
    return v


def _yes(text: str) -> bool:
    t = text.strip().lower()
    if t in ("y", "yes", "on", "enabled", "true"):
        return True
    if t in ("n", "no", "off", "disabled", "false"):
        return False
    raise SystemExit(f"answer yes or no, not {text!r}")


def _paths(home: Path) -> Path:
    os.environ["SAFE_STATE_DIR"] = str(home / "state")
    os.environ["SAFE_EVIDENCE_DIR"] = str(home / "evidence")
    from safe_framework.engine import controller

    controller.initialize()
    return home / "state" / "config.yaml"


def _load(cfg_path: Path) -> dict[str, Any]:
    import yaml

    return yaml.safe_load(cfg_path.read_text()) or {}


def _save(cfg_path: Path, doc: dict[str, Any]) -> None:
    import yaml

    from safe_framework.config import parse_config
    from safe_framework.fsutil import atomic_write_private

    parse_config(doc)  # refuses any inconsistent record before it is written
    atomic_write_private(cfg_path, yaml.safe_dump(doc, sort_keys=False).encode())


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def verify(home: Path, read: Any = input) -> int:
    print(
        "Open the Claude Console in your browser, signed in to the organization linked to your Max plan.\n"
        "  1. Settings > Billing: read 'Promotional credits' (the included monthly API credits) and their expiry.\n"
        "  2. Same page: the purchased (prepaid) credit balance, and whether auto-reload is on.\n"
        "  3. Confirm the organization is not billed by invoice (no sales contract).\n"
        "  4. Workspaces: the dedicated SAFE workspace and its spend limit.\n"
        "Type what the Console shows. Nothing is sent anywhere; the answers go into SAFE's private configuration."
    )
    workspace = _ask("Dedicated SAFE workspace name (as shown in the Console):", read)
    balance = _money(_ask("Promotional (included) credit balance in USD:", read))
    expires = _ask("Expiry date of those credits (YYYY-MM-DD):", read)
    purchased = _money(_ask("Purchased (prepaid) credit balance in USD (must be 0):", read))
    reload_on = _yes(_ask("Is auto-reload enabled? (yes/no; must be no):", read))
    invoiced = _yes(_ask("Is the organization billed by invoice? (yes/no; must be no):", read))
    limit_text = _ask("Spend limit of the SAFE workspace in USD (empty if none):", read)
    limit = _money(limit_text) if limit_text else None
    problems = []
    if purchased != 0:
        problems.append("purchased credits would keep requests running after the included credits: must be USD 0")
    if reload_on:
        problems.append("auto-reload buys credits even while included credits remain: turn it off")
    if invoiced:
        problems.append("invoiced organizations are billed beyond the credits: not usable at USD 0 additional")
    if problems:
        for p in problems:
            result("billing_verification_refused", p)
        outcome("BLOCKED", "the Console billing settings would allow additional charges; nothing was recorded")
        return 10
    ceiling = min(Decimal(LIMITS["proposed_ceiling_usd"]), balance)
    cfg_path = _paths(home)
    doc = _load(cfg_path)
    prev = ((doc.get("ai", {}).get("billing", {}).get("anthropic_api") or {}).get("included_credits")) or {}
    # a re-verification never restarts the cumulative ceiling (Stage D): the window of the first authorization stays
    window = prev.get("ceiling_window_start") or prev.get("consumption_authorized_at")
    ai = doc.setdefault("ai", {})
    ai["enabled_providers"] = sorted(set(ai.get("enabled_providers", ["fake", "manual"])) | {"anthropic_api"})
    budget = ai.setdefault("budget", {})
    budget.update(
        {
            "metered_authorization_usd": "0",
            "max_retries": 0,
            "max_output_tokens_per_request": LIMITS["max_output_tokens_per_request"],
        }
    )
    ai.setdefault("billing", {})["anthropic_api"] = {
        "billing_kind": "included_credits",
        "paid_usage_authorized": False,
        "limit_enforcement": "safe_ledger_estimate",
        "inference_authorized": False,
        "included_credits": {
            "workspace": workspace,
            "verified_included_balance_usd": str(balance),
            "included_credits_expire_at": expires,
            "purchased_credit_balance_usd": str(purchased),
            "auto_reload_enabled": False,
            "invoiced_billing": False,
            "workspace_spend_limit_usd": None if limit is None else str(limit),
            "verified_by": ACTOR,
            "verified_at": _now(),
            "consumption_ceiling_usd": str(ceiling),
            "consumption_authorized": False,
            "manifest_binding": "evaluation",
            **({"ceiling_window_start": window} if window else {}),
        },
    }
    _save(cfg_path, doc)
    result("billing_verification", f"recorded (included USD {balance}, expires {expires}, purchased 0, reload off)")
    result("proposed_ceiling_usd", ceiling)
    if limit is None or limit > Decimal(LIMITS["proposed_workspace_spend_limit_usd"]):
        result("workspace_spend_limit", f"recommended USD {LIMITS['proposed_workspace_spend_limit_usd']} (backstop)")
    outcome("COMPLETE", "billing verification recorded; consumption is not yet authorized")
    return 0


def _stage(name: str) -> Any:
    """The evaluation stage whose manifest is authorized: Stage C (tools/m8_stage_c.py), Stage D
    (tools/m8_stage_d.py, the bounded ASVS remediation evaluation) or Stage E (tools/m8_stage_e.py, the bounded
    severity remediation evaluation)."""
    import importlib

    return importlib.import_module({"c": "tools.m8_stage_c", "d": "tools.m8_stage_d", "e": "tools.m8_stage_e"}[name])


def _spent_since(home: Path, since: str) -> Decimal:
    from safe_framework.ai.billing import spent_included
    from safe_framework.engine import controller

    conn = controller.open_engine().conn()
    try:
        return spent_included(conn, since=since)
    finally:
        conn.close()


def authorize(home: Path, read: Any = input, stage: str = "c") -> int:
    cfg_path = _paths(home)
    doc = _load(cfg_path)
    rec = doc.get("ai", {}).get("billing", {}).get("anthropic_api", {})
    ic = rec.get("included_credits")
    if not ic:
        outcome("BLOCKED", "run 'verify' first; nothing was authorized")
        return 10
    st = _stage(stage)
    digest = st.manifest_sha256()
    m = st.manifest()
    limits = st.LIMITS
    # cumulative accounting (Stage D): a later authorization under the same ceiling keeps the original window start,
    # so everything consumed since the first authorization still counts against the ceiling
    window = ic.get("ceiling_window_start") or ic.get("consumption_authorized_at")
    used = _spent_since(home, window) if window else Decimal(0)
    ceiling = Decimal(str(ic["consumption_ceiling_usd"]))
    left = ceiling - used
    print(
        "Authorization to CONSUME INCLUDED API CREDITS (not additional expenditure, which stays USD 0):\n"
        f"  manifest {m['version']} sha256 {digest}\n"
        f"  sessions: {len(m['sessions'])} (pilot first); expected {limits['expected_requests']} requests, "
        f"at most {limits['max_requests']}\n"
        f"  expected about USD {limits['expected_usd']}, worst case USD {limits['worst_case_usd']} "
        "of included credits\n"
        f"  SAFE ceiling USD {ceiling}, cumulative"
        + (f" since {window}: USD {used:.2f} already recorded, USD {left:.2f} left" if window else "")
        + "\n  no retries; valid 7 days; never renewed automatically"
    )
    if Decimal(limits["worst_case_usd"]) > left:
        result("included_credit_authorization", f"refused: worst case exceeds the USD {left:.2f} left")
        outcome("BLOCKED", "the manifest's worst case does not fit the remaining cumulative ceiling; nothing changed")
        return 10
    print(f"To authorize, type exactly:  AUTHORIZE {ic['consumption_ceiling_usd']} {digest[:12]}")
    typed = _ask("Authorization:", read)
    if typed != f"AUTHORIZE {ic['consumption_ceiling_usd']} {digest[:12]}":
        outcome("BLOCKED", "the authorization was not typed exactly; nothing was authorized")
        return 10
    now = _now()
    rec.update({"inference_authorized": True, "authorized_by": ACTOR, "authorized_at": now})
    ic.update(
        {
            "consumption_authorized": True,
            "consumption_authorized_by": ACTOR,
            "consumption_authorized_at": now,
            "manifest_sha256": digest,
            "ceiling_window_start": window or now,
            # M11: an M8 evaluation manifest spans several sessions; it is recorded, not compared per request
            "manifest_binding": "evaluation",
        }
    )
    _save(cfg_path, doc)
    result("included_credit_authorization", f"recorded {now}; ceiling USD {ceiling} cumulative since {window or now}")
    result("included_credit_remaining_usd", f"{left:.2f}")
    outcome("COMPLETE", f"included-credit consumption authorized for manifest {m['version']} only")
    return 0


def revoke(home: Path) -> int:
    cfg_path = _paths(home)
    doc = _load(cfg_path)
    rec = doc.get("ai", {}).get("billing", {}).get("anthropic_api")
    if rec and rec.get("included_credits"):
        rec["inference_authorized"] = False
        rec["included_credits"]["consumption_authorized"] = False
        _save(cfg_path, doc)
    outcome("COMPLETE", "included-credit consumption is not authorized")
    return 0


def show(home: Path) -> int:
    cfg_path = _paths(home)
    rec = _load(cfg_path).get("ai", {}).get("billing", {}).get("anthropic_api", {})
    for k, v in (rec.get("included_credits") or {}).items():
        result(k, v)
    result("manifest_sha256_stage_c", manifest_sha256())
    with contextlib.suppress(ImportError):
        result("manifest_sha256_stage_d", _stage("d").manifest_sha256())
        result("manifest_sha256_stage_e", _stage("e").manifest_sha256())
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--home", required=True, type=Path)
    ap.add_argument("action", choices=("verify", "authorize", "revoke", "show"))
    ap.add_argument("--stage", choices=("c", "d", "e"), default="c", help="manifest to authorize (default: Stage C)")
    args = ap.parse_args()
    home = args.home.expanduser().resolve()
    home.mkdir(parents=True, exist_ok=True)
    os.chmod(home, 0o700)
    if args.action == "authorize":
        return authorize(home, stage=args.stage)
    return {"verify": verify, "revoke": revoke, "show": show}[args.action](home)


if __name__ == "__main__":
    sys.exit(main())
