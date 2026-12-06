"""``safe findings`` and ``safe scans`` — static scanner results (M3)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

import typer

from safe_framework.cli.common import engine, handle, out
from safe_framework.errors import NotFound, ValidationFailed
from safe_framework.fsutil import atomic_write_private
from safe_framework.scanners.findings import Enrichment, findings_document, persist_scan
from safe_framework.scanners.interop import import_sarif, to_sarif, validate_sarif
from safe_framework.schemas.common import canonical_json
from safe_framework.store import repo
from safe_framework.store.db import write_tx
from safe_framework.timeutil import now_iso

findings_app = typer.Typer(no_args_is_help=True, help="Normalized findings from scanners, AI and dynamic validation.")
scans_app = typer.Typer(no_args_is_help=True, help="Scanner runs of an assessment.")
MAX_IMPORT_BYTES = 64 * 1024 * 1024


def _assessment(conn: Any, aid: str) -> None:
    if conn.execute("SELECT 1 FROM assessments WHERE id=?", (aid,)).fetchone() is None:
        raise NotFound(f"no assessment {aid}", code="assessment_not_found")


@findings_app.command("list")
def findings_list(
    assessment_id: Annotated[str, typer.Argument()], as_json: Annotated[bool, typer.Option("--json")] = False
) -> None:
    """Findings with kind, severity, location, validated CWE, CVE and observation count."""

    @handle
    def run(as_json: bool = False) -> None:
        conn = engine().conn()
        try:
            _assessment(conn, assessment_id)
            doc = findings_document(conn, assessment_id)
        finally:
            conn.close()

        def human(d: dict[str, Any]) -> None:
            for f in d["findings"]:
                loc = f"{f['path']}:{f['start_line']}" if f["start_line"] else str(f["path"])
                typer.echo(f"{f['id']} {f['severity']:8} {f['kind']:23} {loc} {f['title'][:80]}")
            typer.echo(f"{len(d['findings'])} finding(s); security verdict {d['security_verdict']}")

        out(doc, as_json, human)

    run(as_json=as_json)


@findings_app.command("export")
def findings_export(
    assessment_id: Annotated[str, typer.Argument()],
    fmt: Annotated[str, typer.Option("--format", help="json or sarif")] = "json",
    output: Annotated[str | None, typer.Option("--output", help="Write to this new file.")] = None,
) -> None:
    """Deterministic JSON or SARIF 2.1.0 (validated against the official schema)."""

    @handle
    def run() -> None:
        eng = engine()
        conn = eng.conn()
        try:
            _assessment(conn, assessment_id)
            doc = findings_document(conn, assessment_id)
        finally:
            conn.close()
        if fmt == "sarif":
            sarif = to_sarif(doc)
            errors = validate_sarif(eng.layout, sarif)
            if errors:
                raise ValidationFailed(f"generated SARIF failed schema validation: {errors[:3]}")
            data = (canonical_json(sarif) + "\n").encode()
        elif fmt == "json":
            data = (canonical_json(doc) + "\n").encode()
        else:
            raise ValidationFailed("--format is json or sarif")
        if output is None:
            typer.echo(data.decode(), nl=False)
            return
        target = Path(output)
        if target.exists() or target.is_symlink():
            raise ValidationFailed("--output must name a new file; existing files are never overwritten")
        atomic_write_private(target, data)
        typer.echo(f"wrote {target.name} ({len(data)} bytes)")

    run()


@findings_app.command("import-sarif")
def findings_import_sarif(
    assessment_id: Annotated[str, typer.Argument()],
    path: Annotated[str, typer.Argument(help="SARIF 2.1.0 file produced by another tool.")],
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Import external SARIF results as scanner observations (validated; never confirmed findings)."""

    @handle
    def run(as_json: bool = False) -> None:
        p = Path(path)
        if p.is_symlink() or not p.is_file() or p.stat().st_size > MAX_IMPORT_BYTES:
            raise ValidationFailed("SARIF input must be a regular file within the size limit")
        eng = engine()
        raw = import_sarif(eng.layout, p.read_bytes(), source_name=p.name)
        conn = eng.conn()
        try:
            _assessment(conn, assessment_id)
            run_id = repo.new_id("scn")
            epoch = conn.execute("SELECT run_epoch FROM assessments WHERE id=?", (assessment_id,)).fetchone()[0]
            with write_tx(conn):
                conn.execute(
                    "INSERT INTO scanner_runs(id, assessment_id, work_unit_id, run_epoch, adapter_id, tool_id,"
                    " tool_version, tool_sha256, inputs_json, outcome, reason, coverage_json, evidence_ids_json,"
                    " sandbox_profile_sha256, snapshot_sha256, created_at) VALUES (?,?,NULL,?,?,NULL,NULL,NULL,?,?,?,?,"
                    "'[]',NULL,NULL,?)",
                    (
                        run_id,
                        assessment_id,
                        epoch,
                        "sarif-import",
                        json.dumps({"file": p.name}),
                        "succeeded_findings" if raw else "succeeded_clean",
                        f"imported {len(raw)} SARIF result(s)",
                        json.dumps({"results": len(raw)}),
                        now_iso(),
                    ),
                )
                counts = persist_scan(
                    conn,
                    assessment_id=assessment_id,
                    run_id=run_id,
                    findings=raw,
                    checks=[],
                    evidence_id=None,
                    enrichment=Enrichment(None, None, None),
                )
        finally:
            conn.close()
        out({"imported": len(raw), **counts}, as_json, lambda d: typer.echo(f"imported {d['imported']} result(s)"))

    run(as_json=as_json)


@scans_app.command("list")
def scans_list(
    assessment_id: Annotated[str, typer.Argument()], as_json: Annotated[bool, typer.Option("--json")] = False
) -> None:
    """Every scanner run with its tool version, outcome (including unsupported, failed and partial) and coverage."""

    @handle
    def run(as_json: bool = False) -> None:
        conn = engine().conn()
        try:
            _assessment(conn, assessment_id)
            runs = findings_document(conn, assessment_id)["scanner_runs"]
        finally:
            conn.close()

        def human(d: dict[str, Any]) -> None:
            for r in d["scanner_runs"]:
                typer.echo(f"{r['adapter_id']:12} {r['tool_version']!s:10} {r['outcome']:22} {r['reason'][:80]}")

        out({"scanner_runs": runs}, as_json, human)

    run(as_json=as_json)
