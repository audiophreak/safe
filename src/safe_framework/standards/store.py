"""Catalog store: hash-verified, immutable imports and assessment pinning (AC-M2-01/02/05/06).

Layout (private state directory, never the repository)::

    <state>/standards/<catalog_id>/<version>/
        original.<format>     the official artifact, byte for byte
        catalog.json          normalized catalog (canonical JSON)
        provenance.json       retrieval facts and hashes

An import is refused when the descriptor is unpinned, the artifact's SHA-256 differs from the
descriptor, the parsed item count differs from the source's count, or a different artifact was
already imported under the same version. Every attempt is logged in ``standards_import_log``.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from safe_framework.errors import Conflict, IntegrityViolation, NotFound, PrerequisiteMissing, ValidationFailed
from safe_framework.fsutil import atomic_write_private, ensure_private_dir, read_contained
from safe_framework.schemas.common import canonical_json, sha256_of
from safe_framework.standards.models import (
    CatalogDescriptor,
    CatalogStatus,
    NormalizedCatalog,
    Provenance,
    composite_sha256,
)
from safe_framework.standards.parsers import MAX_ARTIFACT_BYTES, PARSER_VERSION, parse
from safe_framework.store.db import write_tx
from safe_framework.timeutil import now_iso, utcnow

EXT = {"csv": "csv", "json": "json", "xml": "xml", "xml-zip": "zip", "js-bundle": "js", "markdown-bundle": "zip"}


@dataclass(frozen=True)
class ImportResult:
    catalog_id: str
    version: str
    status: str  # "imported" | "unchanged"
    item_count: int
    original_sha256: str
    normalized_sha256: str
    synthetic: bool


def descriptor_sha256(d: CatalogDescriptor) -> str:
    return sha256_of(d.model_dump(mode="json"))


class CatalogStore:
    def __init__(self, state_dir: Path) -> None:
        self.root = state_dir / "standards"

    def _dir(self, catalog_id: str, version: str) -> Path:
        return self.root / catalog_id / version

    # ------------------------------------------------------------------------------ import

    def _log(
        self,
        conn: sqlite3.Connection,
        d: CatalogDescriptor,
        result: str,
        actual: str | None,
        detail: str = "",
    ) -> None:
        with write_tx(conn):
            conn.execute(
                "INSERT INTO standards_import_log(catalog_id, version, result, expected_sha256, actual_sha256, detail,"
                " created_at) VALUES (?,?,?,?,?,?,?)",
                (d.catalog_id, d.version, result, d.expected_sha256, actual, detail[:500], now_iso()),
            )

    def import_components(
        self,
        conn: sqlite3.Connection,
        d: CatalogDescriptor,
        parts: dict[str, bytes],
        *,
        retrieval: str,
        source: str,
        http_metadata: dict[str, str] | None = None,
    ) -> ImportResult:
        """Import a multi-file artifact: every component is verified against its own pinned hash."""
        if not d.components:
            raise ValidationFailed(f"{d.catalog_id} is a single-file artifact")
        if set(parts) != {c.name for c in d.components}:
            raise ValidationFailed("component set differs from the descriptor")
        hashes: list[tuple[str, str]] = []
        for c in d.components:
            actual = hashlib.sha256(parts[c.name]).hexdigest()
            if c.expected_sha256 is not None and actual != c.expected_sha256:
                self._log(conn, d, "hash_mismatch", actual, f"component {c.name}")
                raise IntegrityViolation(
                    f"{d.catalog_id} {d.version}: component {c.name} SHA-256 does not match the descriptor; "
                    "import refused",
                    code="catalog_hash_mismatch",
                )
            hashes.append((c.name, actual))
        bundle = b"".join(
            f"/* SAFE component {c.name} sha256={h} */\n".encode() + parts[c.name] + b"\n"
            for c, (_, h) in zip(d.components, hashes, strict=True)
        )
        return self._import(
            conn, d, bundle, composite_sha256(hashes), retrieval=retrieval, source=source, http_metadata=http_metadata
        )

    def import_artifact(
        self,
        conn: sqlite3.Connection,
        d: CatalogDescriptor,
        data: bytes,
        *,
        retrieval: str,
        source: str,
        http_metadata: dict[str, str] | None = None,
    ) -> ImportResult:
        if d.components:
            raise ValidationFailed(f"{d.catalog_id} is a multi-file artifact; import its components")
        return self._import(
            conn,
            d,
            data,
            hashlib.sha256(data).hexdigest(),
            retrieval=retrieval,
            source=source,
            http_metadata=http_metadata,
        )

    def _import(
        self,
        conn: sqlite3.Connection,
        d: CatalogDescriptor,
        data: bytes,
        actual: str,
        *,
        retrieval: str,
        source: str,
        http_metadata: dict[str, str] | None,
    ) -> ImportResult:
        if not d.pinned:
            self._log(conn, d, "unpinned", actual)
            raise PrerequisiteMissing(
                f"{d.catalog_id} {d.version}: descriptor has no expected SHA-256; the official artifact's hash "
                "must be recorded in a reviewed descriptor before import",
                code="catalog_unpinned",
            )
        if actual != d.expected_sha256:
            self._log(conn, d, "hash_mismatch", actual)
            raise IntegrityViolation(
                f"{d.catalog_id} {d.version}: artifact SHA-256 does not match the descriptor; import refused",
                code="catalog_hash_mismatch",
            )
        if len(data) > MAX_ARTIFACT_BYTES:
            self._log(conn, d, "parse_failed", actual, "too large")
            raise ValidationFailed("catalog artifact exceeds the size limit")
        try:
            catalog = parse(d, data, actual)
        except ValidationFailed as exc:
            result = "count_mismatch" if "expects" in str(exc) else "parse_failed"
            self._log(conn, d, result, actual, str(exc))
            raise
        normalized = canonical_json(catalog.model_dump(mode="json")).encode("utf-8")
        norm_sha = hashlib.sha256(normalized).hexdigest()
        existing = conn.execute(
            "SELECT original_sha256, normalized_sha256 FROM standards_catalogs WHERE catalog_id=? AND version=?",
            (d.catalog_id, d.version),
        ).fetchone()
        if existing is not None:
            if existing["original_sha256"] == actual and existing["normalized_sha256"] == norm_sha:
                self._log(conn, d, "unchanged", actual)
                return ImportResult(
                    d.catalog_id, d.version, "unchanged", len(catalog.items), actual, norm_sha, d.synthetic
                )
            self._log(conn, d, "conflict", actual, "different content already imported for this version")
            raise Conflict(
                f"{d.catalog_id} {d.version} is already imported with different content; versions are immutable",
                code="catalog_version_conflict",
            )
        target = self._dir(d.catalog_id, d.version)
        ensure_private_dir(self.root)
        ensure_private_dir(self.root / d.catalog_id)
        ensure_private_dir(target)
        prov = Provenance(
            catalog_id=d.catalog_id,
            version=d.version,
            retrieved_at=utcnow(),
            retrieval="https" if retrieval == "https" else "file",
            source=source,
            http_metadata=http_metadata or {},
            original_sha256=actual,
            original_size=len(data),
            normalized_sha256=norm_sha,
            parser=d.parser,
            parser_version=PARSER_VERSION,
            descriptor_sha256=descriptor_sha256(d),
        )
        # Files are fsynced before the transaction that references them (CLAUDE.md conventions).
        atomic_write_private(target / f"original.{EXT[d.artifact_format]}", data)
        atomic_write_private(target / "catalog.json", normalized)
        atomic_write_private(target / "provenance.json", canonical_json(prov.model_dump(mode="json")).encode())
        with write_tx(conn):
            conn.execute(
                "INSERT INTO standards_catalogs(catalog_id, version, status, kind, title, synthetic, original_sha256,"
                " normalized_sha256, descriptor_sha256, licence, attribution, parser, parser_version, item_count,"
                " source_url, imported_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    d.catalog_id,
                    d.version,
                    d.status.value,
                    d.kind.value,
                    d.title,
                    int(d.synthetic),
                    actual,
                    norm_sha,
                    descriptor_sha256(d),
                    d.licence,
                    d.attribution,
                    d.parser,
                    PARSER_VERSION,
                    len(catalog.items),
                    d.source_url,
                    now_iso(),
                ),
            )
            conn.execute(
                "INSERT INTO standards_import_log(catalog_id, version, result, expected_sha256, actual_sha256, detail,"
                " created_at) VALUES (?,?,'imported',?,?,'',?)",
                (d.catalog_id, d.version, d.expected_sha256, actual, now_iso()),
            )
        return ImportResult(d.catalog_id, d.version, "imported", len(catalog.items), actual, norm_sha, d.synthetic)

    # ------------------------------------------------------------------------------- read

    def load(self, conn: sqlite3.Connection, catalog_id: str, version: str) -> NormalizedCatalog:
        row = conn.execute(
            "SELECT normalized_sha256 FROM standards_catalogs WHERE catalog_id=? AND version=?", (catalog_id, version)
        ).fetchone()
        if row is None:
            raise NotFound(f"catalog {catalog_id} {version} is not imported", code="catalog_not_found")
        data = read_contained(self.root, f"{catalog_id}/{version}/catalog.json", max_bytes=MAX_ARTIFACT_BYTES * 4)
        if hashlib.sha256(data).hexdigest() != row["normalized_sha256"]:
            raise IntegrityViolation(
                f"stored catalog {catalog_id} {version} does not match its recorded hash", code="catalog_tampered"
            )
        return NormalizedCatalog.model_validate(json.loads(data))

    @staticmethod
    def list(conn: sqlite3.Connection) -> list[dict[str, object]]:
        rows = conn.execute(
            "SELECT catalog_id, version, status, kind, synthetic, item_count, licence, original_sha256,"
            " normalized_sha256, imported_at FROM standards_catalogs ORDER BY catalog_id, imported_at"
        ).fetchall()
        return [dict(r) for r in rows]


# --------------------------------------------------------------------------------- pinning


@dataclass(frozen=True)
class CatalogSelection:
    catalog_id: str
    version: str | None = None


def resolve_selection(
    conn: sqlite3.Connection, sel: CatalogSelection, *, allow_draft: bool, allow_synthetic: bool
) -> sqlite3.Row:
    if sel.version is not None:
        row = conn.execute(
            "SELECT * FROM standards_catalogs WHERE catalog_id=? AND version=?", (sel.catalog_id, sel.version)
        ).fetchone()
    else:
        query = (
            "SELECT * FROM standards_catalogs WHERE catalog_id=? AND status IN ('final','draft')"
            if allow_draft
            else "SELECT * FROM standards_catalogs WHERE catalog_id=? AND status = 'final'"
        )
        row = conn.execute(query + " ORDER BY imported_at DESC, version DESC LIMIT 1", (sel.catalog_id,)).fetchone()
    if row is None:
        raise NotFound(
            f"no {'' if allow_draft else 'final '}imported catalog {sel.catalog_id}"
            + (f" {sel.version}" if sel.version else ""),
            code="catalog_not_found",
        )
    if row["status"] == CatalogStatus.DRAFT.value and not allow_draft:
        raise ValidationFailed(
            f"{row['catalog_id']} {row['version']} is a draft; drafts are used only with an explicit flag",
            code="catalog_draft",
        )
    if row["synthetic"] and not allow_synthetic:
        raise ValidationFailed(
            f"{row['catalog_id']} is a synthetic test catalog; it is used only with an explicit flag",
            code="catalog_synthetic",
        )
    result: sqlite3.Row = row
    return result


def pin_catalogs(conn: sqlite3.Connection, assessment_id: str, rows: list[sqlite3.Row]) -> None:
    """Record pins inside the caller's write transaction (assessment creation)."""
    seen: set[str] = set()
    for row in rows:
        if row["catalog_id"] in seen:
            raise ValidationFailed(f"catalog {row['catalog_id']} selected twice")
        seen.add(row["catalog_id"])
        conn.execute(
            "INSERT INTO assessment_catalog_pins(assessment_id, catalog_id, version, normalized_sha256, pinned_at)"
            " VALUES (?,?,?,?,?)",
            (assessment_id, row["catalog_id"], row["version"], row["normalized_sha256"], now_iso()),
        )


def pinned_catalogs(conn: sqlite3.Connection, assessment_id: str) -> list[dict[str, str]]:
    rows = conn.execute(
        "SELECT p.catalog_id, p.version, p.normalized_sha256, c.status, c.synthetic FROM assessment_catalog_pins p"
        " JOIN standards_catalogs c ON c.catalog_id = p.catalog_id AND c.version = p.version"
        " WHERE p.assessment_id = ? ORDER BY p.catalog_id",
        (assessment_id,),
    ).fetchall()
    return [dict(r) for r in rows]


def load_pinned(store: CatalogStore, conn: sqlite3.Connection, assessment_id: str) -> list[NormalizedCatalog]:
    """Exactly the pinned versions, verified against the pinned hashes (AC-M2-05)."""
    out: list[NormalizedCatalog] = []
    for pin in pinned_catalogs(conn, assessment_id):
        cat = store.load(conn, pin["catalog_id"], pin["version"])
        stored = hashlib.sha256(canonical_json(cat.model_dump(mode="json")).encode()).hexdigest()
        if stored != pin["normalized_sha256"]:
            raise IntegrityViolation(
                f"pinned catalog {pin['catalog_id']} {pin['version']} changed since it was pinned",
                code="catalog_pin_mismatch",
            )
        out.append(cat)
    return out


def file_source_label(path: Path) -> str:
    """Provenance never records local absolute paths (public-safe evidence)."""
    return "file:" + os.path.basename(path)
