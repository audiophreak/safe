"""Coverage exports: canonical JSON and CSV (STD-03; EVD-06).

Both exports are deterministic: the same assessment, pinned catalog version and results always
produce byte-identical files (sorted JSON keys, catalog-ordered rows, fixed CSV dialect).

CSV formula-injection protection (OWASP "CSV Injection"): any cell whose first non-blank
character could start a spreadsheet formula or command (``= + - @``, tab, carriage return, line
feed, and their full-width forms) is prefixed with an apostrophe so spreadsheet applications show
it as text. Every cell is quoted. Requirement text, reasons and gaps can originate in target
content or official catalogs, so all text cells are treated as untrusted.
"""

from __future__ import annotations

import csv
import io
from typing import Any

from safe_framework.schemas.common import canonical_json
from safe_framework.standards.models import CoverageMatrix

EXPORT_FORMAT_VERSION = "1"
_FORMULA_START = frozenset("=+-@\t\r\n＝＋－＠")
CSV_COLUMNS = (
    "assessment_id",
    "catalog_id",
    "catalog_version",
    "versioned_id",
    "requirement_id",
    "applicability",
    "state",
    "reason",
    "evidence_ids",
    "finding_ids",
    "gaps",
)


def neutralize_cell(value: str) -> str:
    """Return ``value`` safe to open in a spreadsheet (apostrophe-prefixed if formula-like)."""
    stripped = value.lstrip("  ")
    if value and (value[0] in _FORMULA_START or (stripped and stripped[0] in _FORMULA_START)):
        return "'" + value
    return value


def coverage_document(matrix: CoverageMatrix, binding: dict[str, Any]) -> dict[str, Any]:
    """The export payload: binding facts (assessment, snapshot, catalog, profile), summary and rows."""
    return {
        "export_format": EXPORT_FORMAT_VERSION,
        "binding": {
            **binding,
            "assessment_id": matrix.assessment_id,
            "catalog_id": matrix.catalog_id,
            "catalog_version": matrix.catalog_version,
            "catalog_normalized_sha256": matrix.catalog_normalized_sha256,
            "catalog_original_sha256": matrix.catalog_original_sha256,
            "catalog_authority": matrix.catalog_authority.value,
            "synthetic_catalog": matrix.synthetic_catalogs,
        },
        "summary": matrix.summary(),
        "rows": [r.model_dump(mode="json") for r in matrix.rows],
    }


def coverage_json(matrix: CoverageMatrix, binding: dict[str, Any]) -> bytes:
    return (canonical_json(coverage_document(matrix, binding)) + "\n").encode("utf-8")


def coverage_csv(matrix: CoverageMatrix) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    w.writerow(CSV_COLUMNS)
    for r in matrix.rows:
        cells = (
            matrix.assessment_id,
            r.catalog_id,
            r.catalog_version,
            r.versioned_id,
            r.requirement_id,
            r.applicability.value,
            r.state.value,
            r.reason,
            ";".join(r.evidence_ids),
            ";".join(r.finding_ids),
            " | ".join(r.gaps),
        )
        w.writerow([neutralize_cell(c) for c in cells])
    return buf.getvalue().encode("utf-8")
