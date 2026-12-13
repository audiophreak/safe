"""``safe standards`` and ``safe schemas`` commands (M2)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

import typer

from safe_framework.cli.common import engine, handle, out
from safe_framework.errors import IntegrityViolation, NotFound, ValidationFailed
from safe_framework.fsutil import atomic_write_private
from safe_framework.standards import cvss4
from safe_framework.standards.assessment import assessment_coverage
from safe_framework.standards.cwe import check_classification
from safe_framework.standards.descriptors import get_descriptor, load_descriptors
from safe_framework.standards.exports import coverage_csv, coverage_document, coverage_json
from safe_framework.standards.fetch import fetch_artifact, fetch_components
from safe_framework.standards.profiles import load_profiles
from safe_framework.standards.store import CatalogStore, file_source_label, pinned_catalogs
from safe_framework.store.db import write_tx
from safe_framework.timeutil import now_iso

standards_app = typer.Typer(no_args_is_help=True, help="Security standards catalogs, coverage and CVSS.")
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
    builtin: Annotated[
        bool, typer.Option("--builtin", help="Import a SAFE-authored catalog shipped with SAFE.")
    ] = False,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Import a catalog artifact after verifying its pinned SHA-256."""

    @handle
    def run(as_json: bool = False) -> None:
        d = get_descriptor(catalog_id)
        modes = sum(bool(x) for x in (from_file, component, fetch, builtin))
        if modes != 1:
            raise ValidationFailed("choose exactly one of --from-file, --component, --fetch or --builtin")
        eng = engine()
        store = CatalogStore(eng.layout.state_dir)
        conn = eng.conn()
        try:
            if builtin:
                res = store.import_packaged(conn, d)
            elif fetch:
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
    max_level: Annotated[
        int | None, typer.Option("--max-level", min=1, max=3, help="Cumulative level (no bound profile only).")
    ] = None,
    fmt: Annotated[str, typer.Option("--format", help="summary, json or csv.")] = "summary",
    output: Annotated[str | None, typer.Option("--output", help="Write the export to this new file.")] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Coverage of a pinned catalog. Without verification results every requirement is NOT TESTED."""

    @handle
    def run(as_json: bool = False) -> None:
        if fmt not in ("summary", "json", "csv"):
            raise ValidationFailed("--format is summary, json or csv")
        eng = engine()
        conn = eng.conn()
        try:
            cov = assessment_coverage(
                CatalogStore(eng.layout.state_dir), conn, assessment_id, catalog_id, max_level=max_level
            )
        finally:
            conn.close()
        if fmt == "summary":
            doc = coverage_document(cov.matrix, cov.binding)
            out(
                {"binding": doc["binding"], "summary": doc["summary"]},
                as_json,
                lambda d: typer.echo(
                    f"{d['summary']['catalog']}: denominator {d['summary']['denominator']} "
                    f"(selected {d['summary']['selected']} of {d['summary']['catalog_requirement_count']}, "
                    f"not applicable {d['summary']['not_applicable']}, uncertain {d['summary']['uncertain']}); "
                    f"{d['summary']['counts']}"
                ),
            )
            return
        data = coverage_json(cov.matrix, cov.binding) if fmt == "json" else coverage_csv(cov.matrix)
        if output is None:
            typer.echo(data.decode("utf-8"), nl=False)
            return
        target = Path(output)
        if target.exists() or target.is_symlink():
            raise ValidationFailed("--output must name a new file; existing files are never overwritten")
        atomic_write_private(target, data)
        summary = {"written": target.name, "format": fmt, "bytes": len(data)}
        out(summary, as_json, lambda d: typer.echo(f"wrote {d['written']}"))

    run(as_json=as_json)


@standards_app.command("uncertain")
def standards_uncertain(
    assessment_id: Annotated[str, typer.Argument()],
    catalog_id: Annotated[str, typer.Argument()],
    requirement_id: Annotated[str, typer.Argument()],
    reason: Annotated[str, typer.Option("--reason", help="Why applicability cannot be decided yet (>= 10 chars).")],
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Record that a requirement's applicability is uncertain (it stays in the denominator)."""

    @handle
    def run(as_json: bool = False) -> None:
        if len(reason.strip()) < 10:
            raise ValidationFailed("an uncertainty record needs a reason of at least 10 characters")
        eng = engine()
        conn = eng.conn()
        try:
            pins = {p["catalog_id"]: p for p in pinned_catalogs(conn, assessment_id)}
            if catalog_id not in pins:
                raise NotFound(f"assessment does not pin catalog {catalog_id}", code="catalog_not_pinned")
            cat = CatalogStore(eng.layout.state_dir).load(conn, catalog_id, pins[catalog_id]["version"])
            item = cat.item(requirement_id)
            if item is None or not item.text:
                raise NotFound(f"{requirement_id} is not a requirement in {catalog_id}", code="requirement_not_found")
            with write_tx(conn):
                conn.execute(
                    "INSERT INTO requirement_uncertainties(assessment_id, catalog_id, requirement_id, reason,"
                    " decided_by, created_at) VALUES (?,?,?,?,'owner',?)",
                    (assessment_id, catalog_id, requirement_id, reason.strip(), now_iso()),
                )
        finally:
            conn.close()
        out({"uncertain": requirement_id}, as_json, lambda d: typer.echo(f"recorded uncertain: {requirement_id}"))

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
            item = cat.item(requirement_id)
            if item is None or not item.text:
                raise NotFound(f"{requirement_id} is not a requirement in {catalog_id}", code="requirement_not_found")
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


@standards_app.command("verify")
def standards_verify(as_json: Annotated[bool, typer.Option("--json")] = False) -> None:
    """Re-hash every installed catalog against the database (exit 1 on any problem)."""

    @handle
    def run(as_json: bool = False) -> None:
        eng = engine()
        conn = eng.conn()
        try:
            problems = CatalogStore(eng.layout.state_dir).verify(conn)
            count = conn.execute("SELECT count(*) FROM standards_catalogs").fetchone()[0]
        finally:
            conn.close()
        out(
            {"catalogs_checked": count, "problems": problems},
            as_json,
            lambda d: typer.echo(
                f"checked {d['catalogs_checked']} catalog version(s): "
                + ("OK" if not d["problems"] else f"{len(d['problems'])} problem(s): {d['problems']}")
            ),
        )
        if problems:
            raise IntegrityViolation("installed catalogs failed verification", code="catalog_tampered")

    run(as_json=as_json)


@standards_app.command("licences")
def standards_licences(as_json: Annotated[bool, typer.Option("--json")] = False) -> None:
    """Licence, attribution and redistribution terms of every catalog SAFE knows."""
    data = {
        "catalogs": [
            {
                "catalog_id": d.catalog_id,
                "version": d.version,
                "authority": d.authority.value,
                "licence": d.licence,
                "redistribution": d.redistribution,
                "vendored": d.vendored,
                "attribution": d.attribution,
                "source_url": d.source_url,
                "source_revision": d.source_revision,
            }
            for d in load_descriptors().values()
        ]
    }

    def human(d: dict[str, Any]) -> None:
        for x in d["catalogs"]:
            vend = "shipped with SAFE" if x["vendored"] else "imported at run time (not redistributed)"
            head = f"{x['catalog_id']} {x['version']} [{x['authority']}] {x['licence']}"
            typer.echo(f"{head}; {x['redistribution']}; {vend}")
            typer.echo(f"    {x['attribution']}")

    out(data, as_json, human)


@standards_app.command("profiles")
def standards_profiles(as_json: Annotated[bool, typer.Option("--json")] = False) -> None:
    """SAFE-authored applicability profiles available for `safe assess --applicability-profile`."""
    data = {
        "profiles": [
            {
                "profile_id": p.profile_id,
                "version": p.version,
                "title": p.title,
                "catalogs": [s.catalog_id for s in p.selections],
            }
            for p in load_profiles().values()
        ]
    }

    def human(d: dict[str, Any]) -> None:
        for x in d["profiles"]:
            typer.echo(f"{x['profile_id']:20} {x['version']:8} {x['title']} ({', '.join(x['catalogs'])})")

    out(data, as_json, human)


@standards_app.command("methods")
def standards_methods(as_json: Annotated[bool, typer.Option("--json")] = False) -> None:
    """SAFE's verification methods for official catalogs: which scanner evidence counts for which requirement.

    Requirements without a method stay NOT TESTED in every assessment; a clean scan is at most PARTIALLY VERIFIED.
    """
    from safe_framework.standards.methods import load_method_sets

    data = {
        "method_sets": [
            {
                **loaded.identity(),
                "catalog": f"{loaded.methods.catalog_id} {loaded.methods.catalog_version}",
                "severity_floor": loaded.methods.severity_floor,
                "methods": [
                    {
                        "requirement": m.requirement,
                        "title": m.title,
                        "scope": m.scope,
                        "finding_adapters": list(m.findings.adapters),
                        "cwe": list(m.findings.cwe),
                        "coverage_adapters": list(m.coverage.adapters),
                        "languages": list(m.coverage.languages),
                        "gap": m.gap,
                    }
                    for m in loaded.methods.methods
                ],
            }
            for loaded in load_method_sets().values()
        ]
    }

    def human(d: dict[str, Any]) -> None:
        for ms in d["method_sets"]:
            typer.echo(
                f"{ms['method_set_id']} {ms['version']} for {ms['catalog']}: {len(ms['methods'])} requirement(s) "
                f"with a method (all partial; every other requirement stays NOT TESTED)"
            )
            for m in ms["methods"]:
                langs = f" [{', '.join(m['languages'])}]" if m["languages"] else ""
                typer.echo(f"  {m['requirement']:8} {m['title']}{langs}")

    out(data, as_json, human)


@standards_app.command("cwe")
def standards_cwe(
    cwe_id: Annotated[str, typer.Argument(help="e.g. CWE-79")],
    version: Annotated[str | None, typer.Option("--version", help="CWE release (default: latest imported).")] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Check whether a CWE id is a valid classification in an imported CWE release."""

    @handle
    def run(as_json: bool = False) -> None:
        eng = engine()
        conn = eng.conn()
        try:
            if version is None:
                row = conn.execute(
                    "SELECT version FROM standards_catalogs WHERE catalog_id='mitre-cwe' ORDER BY imported_at DESC"
                    " LIMIT 1"
                ).fetchone()
                if row is None:
                    raise NotFound("the MITRE CWE catalog is not imported", code="catalog_not_found")
                ver = row["version"]
            else:
                ver = version
            cat = CatalogStore(eng.layout.state_dir).load(conn, "mitre-cwe", ver)
        finally:
            conn.close()
        res = check_classification(cat, cwe_id.upper())
        out(
            {**res.__dict__, "verdict": res.verdict.value, "usable": res.usable},
            as_json,
            lambda d: typer.echo(f"{d['cwe_id']}: {d['verdict']} — {d['reason']}"),
        )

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
