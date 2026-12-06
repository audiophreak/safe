"""``safe backup`` and ``safe assessment purge`` — owner data operations (M11 C6, G-06, DATA-03).

Restore and purge are owner decisions made at the terminal with a typed confirmation; both move existing data to the
quarantine directory (``<state>/quarantine``) instead of deleting it, and both are recorded in the governance audit.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

import typer

from safe_framework.cli.common import CTX, engine, handle, out
from safe_framework.errors import AuthorizationDenied
from safe_framework.paths import Layout, resolve_evidence_dir, resolve_state_dir
from safe_framework.store import backup as B

backup_app = typer.Typer(no_args_is_help=True, help="Back up, verify and restore SAFE's private data.")
assessment_app = typer.Typer(no_args_is_help=True, help="Owner operations on recorded assessments.")
JsonOpt = Annotated[bool, typer.Option("--json")]


def _layout() -> Layout:
    return Layout(resolve_state_dir(CTX.state_dir), resolve_evidence_dir(CTX.evidence_dir))


@backup_app.command("create")
@handle
def create(
    dest: Annotated[str, typer.Argument(help="New directory for the backup.")], as_json: JsonOpt = False
) -> None:
    """Consistent copy of the database (online backup), configuration and evidence, with a SHA-256 manifest."""
    eng = engine()  # validates the installation; the copy itself is read-only on SAFE's data
    res = B.create_backup(eng.layout, Path(dest))
    out(res, as_json, lambda d: typer.echo(f"backup written: {d['backup']} ({d['files']} files, {d['bytes']} bytes)"))


@backup_app.command("verify")
@handle
def verify(path: Annotated[str, typer.Argument(help="Backup directory.")], as_json: JsonOpt = False) -> None:
    """Check every file against the backup manifest and the database's integrity."""
    res = B.verify_backup(Path(path))

    def human(d: dict[str, Any]) -> None:
        typer.echo("VERIFIED" if d["verified"] else "BACKUP DOES NOT VERIFY")
        for p in d["mismatched"]:
            typer.echo(f"  mismatch: {p}")
        for p in d["unlisted"]:
            typer.echo(f"  not in manifest: {p}")

    out(res, as_json, human)
    if not res["verified"]:
        raise typer.Exit(7)


@backup_app.command("restore")
@handle
def restore(path: Annotated[str, typer.Argument(help="Backup directory.")], as_json: JsonOpt = False) -> None:
    """Replace SAFE's data with a verified backup. The current data is moved to the quarantine, never deleted.
    Stop the service first. You type RESTORE to confirm."""
    from safe_framework.engine import controller
    from safe_framework.service.server import service_running

    layout = _layout()
    running = service_running(layout) is not None
    typed = typer.prompt("This replaces SAFE's current data (it is kept in the quarantine). Type RESTORE", default="")
    if typed.strip() != "RESTORE":
        raise AuthorizationDenied("not confirmed; nothing was changed")
    res = B.restore_backup(layout, Path(path), service_running=running)
    eng = controller.open_engine()
    _audit(
        eng, "backup.restore", "data", {"from": res["restored_from"], "quarantine": res["previous_data_quarantined_in"]}
    )
    out(res, as_json, lambda d: typer.echo(f"restored; previous data in {d['previous_data_quarantined_in']}"))


@assessment_app.command("purge")
@handle
def purge(
    assessment_id: Annotated[str, typer.Argument(help="Assessment ID.")],
    as_json: JsonOpt = False,
) -> None:
    """Move a finished assessment's evidence to the quarantine (controlled deletion). The record stays and is
    marked purged. You type the assessment ID to confirm."""
    from safe_framework.governance import store as gov
    from safe_framework.store.db import write_tx

    eng = engine()
    typed = typer.prompt(f"Type {assessment_id} to move its evidence to the quarantine", default="")
    if typed.strip() != assessment_id:
        raise AuthorizationDenied("not confirmed; nothing was changed")
    conn = eng.conn()
    try:
        with write_tx(conn):
            res = B.purge_assessment(eng.layout, conn, assessment_id)
            gov.append_audit(
                conn, gov.OwnerActor("cli"), "assessment.purge", assessment_id, res, assessment_id=assessment_id
            )
    finally:
        conn.close()
    out(res, as_json, lambda d: typer.echo(f"{assessment_id}: evidence moved to {d['quarantine']}"))


def _audit(eng: Any, action: str, subject: str, payload: dict[str, Any]) -> None:
    from safe_framework.governance import store as gov
    from safe_framework.store.db import write_tx

    conn = eng.conn()
    try:
        with write_tx(conn):
            gov.append_audit(conn, gov.OwnerActor("cli"), action, subject, payload)
    finally:
        conn.close()
