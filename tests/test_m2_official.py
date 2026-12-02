"""AC-M2-01 / AC-M2-03 against the *official* artifacts (never vendored into this repository).

Set ``SAFE_OFFICIAL_ARTIFACTS`` to a private directory holding the owner-retrieved files:

    owasp-asvs-5.0.0.csv
    mitre-cwe-top25-1435.xml.zip
    cvss_lookup.js  max_composed.js  max_severity.js
    first-cvss-v4-examples.html

Without it these tests are SKIPPED with that reason; a skip is reported as not validated, never as a pass.
"""

from __future__ import annotations

import csv
import hashlib
import html
import io
import os
import re
from pathlib import Path

import pytest

from safe_framework.engine.controller import Engine
from safe_framework.standards import cvss4
from safe_framework.standards.descriptors import get_descriptor
from safe_framework.standards.store import CatalogStore

ART = os.environ.get("SAFE_OFFICIAL_ARTIFACTS")
pytestmark = pytest.mark.skipif(
    not ART, reason="official artifacts not provided (SAFE_OFFICIAL_ARTIFACTS unset): AC-M2-01/03 NOT validated"
)


def art(name: str) -> Path:
    p = Path(ART or "") / name
    if not p.is_file():
        pytest.fail(f"official artifact missing: {name}")
    return p


def test_asvs_import_matches_source_hash_and_count(engine: Engine) -> None:  # AC-M2-01
    d = get_descriptor("owasp-asvs")
    data = art("owasp-asvs-5.0.0.csv").read_bytes()
    assert d.pinned, "descriptor must carry the verified official SHA-256"
    assert hashlib.sha256(data).hexdigest() == d.expected_sha256
    # Independent count of the source's requirement rows (non-empty req_id), not via SAFE's parser.
    rows = [r for r in csv.DictReader(io.StringIO(data.decode("utf-8-sig"))) if (r.get("req_id") or "").strip()]
    assert d.expected_item_count == len(rows)
    conn = engine.conn()
    try:
        res = CatalogStore(engine.layout.state_dir).import_artifact(conn, d, data, retrieval="file", source="file:x")
    finally:
        conn.close()
    assert res.status == "imported" and res.item_count == len(rows)


def test_cwe_top25_view_membership(engine: Engine) -> None:
    d = get_descriptor("mitre-cwe-top25")
    data = art("mitre-cwe-top25-1435.xml.zip").read_bytes()
    conn = engine.conn()
    try:
        res = CatalogStore(engine.layout.state_dir).import_artifact(conn, d, data, retrieval="file", source="file:x")
    finally:
        conn.close()
    assert res.item_count == 25


def _tables(engine: Engine) -> cvss4.CvssTables:
    d = get_descriptor("first-cvss-v4-tables")
    parts = {c.name: art(c.name).read_bytes() for c in d.components}
    store = CatalogStore(engine.layout.state_dir)
    conn = engine.conn()
    try:
        store.import_components(conn, d, parts, retrieval="file", source="file:components")
        cat = store.load(conn, d.catalog_id, d.version)
    finally:
        conn.close()
    return cvss4.CvssTables.from_catalog_data(cat.data, source=f"{cat.catalog_id}@{cat.version}")


VECTOR = re.compile(r"CVSS:4\.0(?:/[A-Za-z]{1,3}:[A-Za-z]{1,5})+")


def first_examples() -> list[tuple[str, float]]:
    """(vector, score) pairs from the FIRST examples page: each vector with the next score after it."""
    text = html.unescape(re.sub(r"<[^>]+>", " ", art("first-cvss-v4-examples.html").read_text("utf-8")))
    pairs: list[tuple[str, float]] = []
    for m in VECTOR.finditer(text):
        tail = text[m.end() : m.end() + 200]
        s = re.search(r"\b(10\.0|\d\.\d)\b", tail)
        if s:
            pairs.append((m.group(0), float(s.group(1))))
    return pairs


def test_cvss_matches_first_reference_vectors(engine: Engine) -> None:  # AC-M2-03
    tables = _tables(engine)
    pairs = first_examples()
    assert len(pairs) >= 20, "too few reference vectors extracted from the FIRST examples page"
    mismatches = [(v, s, cvss4.score(v, tables).score) for v, s in pairs if cvss4.score(v, tables).score != s]
    assert mismatches == [], f"{len(mismatches)}/{len(pairs)} mismatches: {mismatches[:5]}"
