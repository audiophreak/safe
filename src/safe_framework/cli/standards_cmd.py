"""``safe standards`` and ``safe schemas`` commands (M2)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

import typer

from safe_framework.cli.common import engine, handle, out
from safe_framework.errors import NotFound, ValidationFailed
from safe_framework.standards import cvss4
from safe_framework.standards.coverage import ApplicabilitySelection, applicable_requirements, coverage_matrix
from safe_framework.standards.descriptors import get_descriptor, load_descriptors
from safe_framework.standards.fetch import fetch_artifact, fetch_components
from safe_framework.standards.models import Exclusion
from safe_framework.standards.store import CatalogStore, file_source_label, load_pinned, pinned_catalogs
from safe_framework.store.db import write_tx
from safe_framework.timeutil import now_iso

standards_app = typer.Typer(no_args_is_help=True, help="Security standards catalogs, coverage and CVSS (M2).")
schemas_app = typer.Typer(no_args_is_help=True, help="Generate and check JSON Schemas of SAFE data contracts.")

MAX_FILE_BYTES = 64 * 1024 * 1024


def _read_file(path: str) -> bytes:
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        raise ValidationFailed("catalog artifact must be a regular file")
    if p.stat().st_size > MAX_FILE_BYTES:
        raise ValidationFailed("catalog artifact exceeds the size limit")
    return p.read_bytes()


@standards_app.command("list")
def standards_list(as_json: Annotated[bool, typer.Option("--json")] = False) -> None:
    """Show committed descriptors (pinned or not) and imported catalog versions."""

    @handle
    def run(as_json: bool = False) -> None:
        eng = engine()
        conn = eng.conn()
        try:
            imported = CatalogStore.list(conn)
        finally:
            conn.close()
        data = {
            "descriptors": [
                {
                    "catalog_id": d.catalog_id,
                    "version": d.version,
                    "status": d.status.value,
                    "pinned": d.pinned,
                    "licence": d.licence,
                    "source_url": d.source_url,
                }
                for d in load_descriptors().values()
            ],
            "imported": imported,
        }

        def human(d: dict[str, Any]) -> None:
            typer.echo("Descriptors:")
            for x in d["descriptors"]:
                pin = "pinned" if x["pinned"] else "UNPINNED (import refused until the official hash is recorded)"
                typer.echo(f"  {x['catalog_id']:24} {x['version']:10} {x['licence']:14} {pin}")
            typer.echo("Imported:")
            for x in d["imported"] or [{"catalog_id": "(none)", "version": "", "item_count": "", "status": ""}]:
                typer.echo(f"  {x['catalog_id']:24} {x['version']:10} {x['status']:6} items={x['item_count']}")

        out(data, as_json, human)

    run(as_json=as_json)


@standards_app.command("import")
def standards_import(
    catalog_id: Annotated[str, typer.Argument(help="Catalog id from `safe standards list`.")],
    from_file: Annotated[str | None, typer.Option("--from-file", help="Official artifact already on disk.")] = None,
    component: Annotated[
        list[str] | None, typer.Option("--component", help="NAME=PATH for multi-file artifacts (repeatable).")
    ] = None,
    fetch: Annotated[bool, typer.Option("--fetch", help="Download the official artifact over HTTPS.")] = False,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Import an official catalog artifact after verifying its pinned SHA-256."""

    @handle
    def run(as_json: bool = False) -> None:
        d = get_descriptor(catalog_id)
        modes = sum(bool(x) for x in (from_file, component, fetch))
        if modes != 1:
            raise ValidationFailed("choose exactly one of --from-file, --component or --fetch")
        eng = engine()
        store = CatalogStore(eng.layout.state_dir)
        conn = eng.conn()
        try:
            if fetch:
                if d.components:
                    got = fetch_components(d)
                    res = store.import_components(
                        conn,
                        d,
                        {k: v.data for k, v in got.items()},
                        retrieval="https",
                        source=d.source_url,
                        http_metadata={f"{k}.{mk}": mv for k, v in got.items() for mk, mv in v.metadata.items()},
                    )
                else:
                    f = fetch_artifact(d)
                    res = store.import_artifact(
                        conn, d, f.data, retrieval="https", source=f.final_url, http_metadata=f.metadata
                    )
            elif component:
                parts: dict[str, bytes] = {}
                for spec in component:
                    name, sep, path = spec.partition("=")
                    if not sep:
                        raise ValidationFailed("--component takes NAME=PATH")
                    parts[name] = _read_file(path)
                res = store.import_components(conn, d, parts, retrieval="file", source="file:components")
            elif from_file is not None:
                res = store.import_artifact(
                    conn, d, _read_file(from_file), retrieval="file", source=file_source_label(Path(from_file))
                )
        finally:
            conn.close()
        out(
            res.__dict__,
            as_json,
            lambda r: typer.echo(f"{r['status']}: {r['catalog_id']} {r['version']} ({r['item_count']} items)"),
        )

    run(as_json=as_json)


@standards_app.command("coverage")
def standards_coverage(
    assessment_id: Annotated[str, typer.Argument()],
    catalog_id: Annotated[str, typer.Option("--catalog", help="A catalog pinned by the assessment.")],
    max_level: Annotated[int | None, typer.Option("--max-level", min=1, max=3)] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Coverage matrix of a pinned catalog. Without verification results every requirement is NOT TESTED."""

    @handle
    def run(as_json: bool = False) -> None:
        eng = engine()
        conn = eng.conn()
        try:
            cats = {c.catalog_id: c for c in load_pinned(CatalogStore(eng.layout.state_dir), conn, assessment_id)}
            if catalog_id not in cats:
                raise NotFound(f"assessment does not pin catalog {catalog_id}", code="catalog_not_pinned")
            cat = cats[catalog_id]
            excl = [
                Exclusion(
                    catalog_id=r["catalog_id"],
                    requirement_id=r["requirement_id"],
                    justification=r["justification"],
                    decided_by=r["decided_by"],
                )
                for r in conn.execute(
                    "SELECT * FROM requirement_exclusions WHERE assessment_id=? AND catalog_id=?",
                    (assessment_id, catalog_id),
                )
            ]
        finally:
            conn.close()
        sel = ApplicabilitySelection(catalog_id=catalog_id, max_level=max_level)
        applicable, na = applicable_requirements(cat, sel, excl)
        # M2 has no verification sources (scanners M3, AI M4, dynamic M5): no results exist yet.
        matrix = coverage_matrix(
            assessment_id, cat, applicable, na, [], not_tested_reason="no verification capability in this build"
        )
        data = {
            "catalog": f"{cat.catalog_id}@{cat.version}",
            "synthetic": cat.synthetic,
            "counts": matrix.counts(),
            "rows": [r.model_dump(mode="json") for r in matrix.rows],
        }
        out(data, as_json, lambda d: typer.echo(f"{d['catalog']}: {d['counts']}"))

    run(as_json=as_json)


@standards_app.command("exclude")
def standards_exclude(
    assessment_id: Annotated[str, typer.Argument()],
    catalog_id: Annotated[str, typer.Argument()],
    requirement_id: Annotated[str, typer.Argument()],
    justification: Annotated[str, typer.Option("--justification", help="Why it does not apply (>= 10 chars).")],
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Record an owner NOT APPLICABLE decision with its justification."""

    @handle
    def run(as_json: bool = False) -> None:
        if len(justification.strip()) < 10:
            raise ValidationFailed("a NOT APPLICABLE decision needs a justification of at least 10 characters")
        eng = engine()
        conn = eng.conn()
        try:
            pins = {p["catalog_id"]: p for p in pinned_catalogs(conn, assessment_id)}
            if catalog_id not in pins:
                raise NotFound(f"assessment does not pin catalog {catalog_id}", code="catalog_not_pinned")
            cat = CatalogStore(eng.layout.state_dir).load(conn, catalog_id, pins[catalog_id]["version"])
            if cat.item(requirement_id) is None:
                raise NotFound(f"{requirement_id} is not in {catalog_id}", code="requirement_not_found")
            with write_tx(conn):
                conn.execute(
                    "INSERT INTO requirement_exclusions(assessment_id, catalog_id, requirement_id, justification,"
                    " decided_by, created_at) VALUES (?,?,?,?,'owner',?)",
                    (assessment_id, catalog_id, requirement_id, justification.strip(), now_iso()),
                )
        finally:
            conn.close()
        out({"excluded": requirement_id}, as_json, lambda d: typer.echo(f"recorded NOT APPLICABLE: {requirement_id}"))

    run(as_json=as_json)


@standards_app.command("cvss")
def standards_cvss(
    vector: Annotated[str, typer.Argument(help="CVSS v4.0 vector, e.g. CVSS:4.0/AV:N/AC:L/…")],
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Score a CVSS v4.0 vector with the imported FIRST reference tables."""

    @handle
    def run(as_json: bool = False) -> None:
        eng = engine()
        conn = eng.conn()
        try:
            row = conn.execute(
                "SELECT version FROM standards_catalogs WHERE catalog_id='first-cvss-v4-tables' AND synthetic=0"
                " ORDER BY imported_at DESC LIMIT 1"
            ).fetchone()
            if row is None:
                raise NotFound(
                    "the FIRST CVSS v4.0 tables are not imported (`safe standards import first-cvss-v4-tables`)",
                    code="catalog_not_found",
                )
            cat = CatalogStore(eng.layout.state_dir).load(conn, "first-cvss-v4-tables", row["version"])
        finally:
            conn.close()
        tables = cvss4.CvssTables.from_catalog_data(cat.data, source=f"{cat.catalog_id}@{cat.version}")
        res = cvss4.score(vector, tables)
        out(res.__dict__, as_json, lambda r: typer.echo(f"{r['score']} {r['severity']} ({r['nomenclature']})"))

    run(as_json=as_json)


@schemas_app.command("export")
def schemas_export(
    directory: Annotated[str, typer.Option("--dir", help="Output directory.")] = "schemas",
    check: Annotated[bool, typer.Option("--check", help="Only report drift; exit 1 if any.")] = False,
) -> None:
    """Write the JSON Schemas (draft 2020-12) generated from the Pydantic models."""
    from safe_framework.schemas.export import check_schemas, write_schemas

    if check:
        problems = check_schemas(Path(directory))
        for p in problems:
            typer.echo(f"drift: {p}")
        raise typer.Exit(1 if problems else 0)
    for name in write_schemas(Path(directory)):
        typer.echo(f"wrote {name}")
