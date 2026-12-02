"""AC-M2-01 / AC-M2-03 and catalog completeness against the *official* artifacts (never vendored here).

Set ``SAFE_OFFICIAL_ARTIFACTS`` to the private directory produced by the owner-authorized
acquisition (``python3 -I ~/Claude/safe-m2-fetch-official.py``). Expected files::

    owasp-asvs-5.0.0.csv  owasp-asvs-5.0.0.json  owasp-asvs-5.0.0.flat.json  owasp-asvs-5.0.0.release-asset.csv
    mitre-cwec-v5.0.xml.zip  mitre-cwe-top25-1435.xml.zip
    cvss_lookup.js  max_composed.js  max_severity.js  cvss_score.js
    first-cvss-v4-examples.html  first-cvss-v4-specification.html
    owasp-top10-2025/A01_2025-*.md …  owasp-api-2023/0xa1-*.md …
    owasp-wstg-4.2/checklist.json  owasp-masvs-2.1.0/OWASP_MASVS.yaml

Without it these tests are SKIPPED with that reason; a skip is reported as not validated, never as a pass.
Counts asserted here are derived from the artifacts by independent code in this file (csv, json,
ElementTree), never from SAFE's parsers, and cross-checked between representations.
"""

from __future__ import annotations

import collections
import csv
import hashlib
import io
import json
import os
import re
import zipfile
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

import pytest

from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.errors import IntegrityViolation
from safe_framework.standards import cvss4
from safe_framework.standards.assessment import assessment_coverage
from safe_framework.standards.coverage import ApplicabilitySelection, applicable_requirements
from safe_framework.standards.cwe import CweVerdict, check_classification
from safe_framework.standards.descriptors import get_descriptor
from safe_framework.standards.exports import coverage_json
from safe_framework.standards.models import NormalizedCatalog
from safe_framework.standards.parsers import parse
from safe_framework.standards.store import CatalogSelection, CatalogStore

ART = os.environ.get("SAFE_OFFICIAL_ARTIFACTS")
pytestmark = pytest.mark.skipif(
    not ART, reason="official artifacts not provided (SAFE_OFFICIAL_ARTIFACTS unset): AC-M2-01/03 NOT validated"
)

#: SHA-256 of FIRST's cvss_score.js at the pinned revision that SAFE's cvss4.py was reviewed against
#: line by line (FIRSTdotorg/cvss-v4-calculator@c5b0d409ae9f57c44264c6ce5f27d89298e1d32a).
REVIEWED_CVSS_SCORE_JS_SHA256 = "453ce6767b5c3939b51d1f21315f2649e47b5abeca674be287e94b524472a1bc"


def art(name: str) -> Path:
    p = Path(ART or "") / name
    if not p.is_file():
        pytest.fail(f"official artifact missing: {name}")
    return p


def _import(engine: Engine, catalog_id: str, data: bytes) -> NormalizedCatalog:
    d = get_descriptor(catalog_id)
    store = CatalogStore(engine.layout.state_dir)
    conn = engine.conn()
    try:
        store.import_artifact(conn, d, data, retrieval="file", source="file:official")
        return store.load(conn, d.catalog_id, d.version)
    finally:
        conn.close()


def _import_components(engine: Engine, catalog_id: str, folder: str = "") -> NormalizedCatalog:
    d = get_descriptor(catalog_id)
    parts = {c.name: art(f"{folder}{c.name}").read_bytes() for c in d.components}
    store = CatalogStore(engine.layout.state_dir)
    conn = engine.conn()
    try:
        store.import_components(conn, d, parts, retrieval="file", source="file:components")
        return store.load(conn, d.catalog_id, d.version)
    finally:
        conn.close()


# ----------------------------------------------------------------------------- ASVS (AC-M2-01)


def _asvs_rows() -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(art("owasp-asvs-5.0.0.csv").read_text("utf-8-sig"))))


def test_asvs_source_integrity_and_independent_counts() -> None:  # AC-M2-01
    d = get_descriptor("owasp-asvs")
    data = art("owasp-asvs-5.0.0.csv").read_bytes()
    assert d.pinned and hashlib.sha256(data).hexdigest() == d.expected_sha256
    assert d.source_revision == "OWASP/ASVS@5cf9b032440be53ce345ab3c130fda46ba1ce7a2"
    rows = _asvs_rows()
    ids = [r["req_id"] for r in rows]
    assert len(rows) == d.expected_item_count == 345 and len(set(ids)) == 345
    assert len({r["chapter_id"] for r in rows}) == 17 and len({r["section_id"] for r in rows}) == 80
    assert collections.Counter(r["L"] for r in rows) == {"1": 70, "2": 183, "3": 92}
    assert all(r["req_description"].strip() for r in rows)
    # Cross-check against the nested and flat JSON published at the same commit.
    nested = json.loads(art("owasp-asvs-5.0.0.json").read_text("utf-8"))
    assert (nested["ShortName"], nested["Version"]) == ("ASVS", "5.0.0")
    from_json = {
        r["Shortcode"]: (r["Description"], str(r["L"]), c["Shortcode"], s["Shortcode"])
        for c in nested["Requirements"]
        for s in c["Items"]
        for r in s["Items"]
    }
    flat = {
        r["req_id"]: (r["req_description"], str(r["L"]), r["chapter_id"], r["section_id"])
        for r in json.loads(art("owasp-asvs-5.0.0.flat.json").read_text("utf-8"))["requirements"]
    }
    from_csv = {r["req_id"]: (r["req_description"], r["L"], r["chapter_id"], r["section_id"]) for r in rows}
    assert from_json == from_csv == flat
    # The GitHub release asset differs from the repository file only in line endings.
    asset = art("owasp-asvs-5.0.0.release-asset.csv").read_bytes()
    assert asset != data and asset.replace(b"\r\n", b"\n") == data


def test_asvs_import_normalization_and_reproducibility(engine: Engine) -> None:  # AC-M2-01
    d = get_descriptor("owasp-asvs")
    data = art("owasp-asvs-5.0.0.csv").read_bytes()
    cat = _import(engine, "owasp-asvs", data)
    rows = _asvs_rows()
    assert [i.id for i in cat.items] == [r["req_id"][1:] for r in rows]  # "V1.1.1" -> "1.1.1", source order
    for item, row in zip(cat.items, rows, strict=True):
        assert item.text == row["req_description"].strip()  # official text unchanged
        assert item.levels == (int(row["L"]),)
        assert item.section_path == (row["chapter_id"], row["section_id"])
    assert cat.versioned_id("1.2.5") == "owasp-asvs@5.0.0:1.2.5"
    sha = hashlib.sha256(data).hexdigest()
    assert parse(d, data, sha).sha256() == parse(d, data, sha).sha256() == cat.sha256()  # deterministic
    store = CatalogStore(engine.layout.state_dir)
    conn = engine.conn()
    try:
        again = store.import_artifact(conn, d, data, retrieval="file", source="file:again")
        assert again.status == "unchanged" and again.normalized_sha256 == cat.sha256()
        for bad in (data[:-1], data.replace(b"Verify", b"Verifx", 1), data + b"\n"):
            with pytest.raises(IntegrityViolation, match="does not match"):
                store.import_artifact(conn, d, bad, retrieval="file", source="file:modified")
        logged = conn.execute(
            "SELECT count(*) FROM standards_import_log WHERE catalog_id='owasp-asvs' AND result='hash_mismatch'"
        ).fetchone()[0]
        assert logged == 3
        assert store.verify(conn) == []
    finally:
        conn.close()


def test_asvs_cumulative_levels_and_additional_l3(engine: Engine) -> None:  # AC-M2-01
    cat = _import(engine, "owasp-asvs", art("owasp-asvs-5.0.0.csv").read_bytes())
    count = {
        lv: len(applicable_requirements(cat, ApplicabilitySelection(catalog_id="owasp-asvs", max_level=lv))[0])
        for lv in (1, 2, 3)
    }
    assert count == {1: 70, 2: 253, 3: 345}  # cumulative: L2 includes L1, L3 includes all
    l3 = [r["req_id"][1:] for r in _asvs_rows() if r["L"] == "3"][:3]
    plus = ApplicabilitySelection(
        catalog_id="owasp-asvs",
        max_level=2,
        additional_ids=tuple(l3),
        additional_justification="high-value authentication paths need the L3 controls",
    )
    selected = applicable_requirements(cat, plus)[0]
    assert len(selected) == 256 and set(l3) <= {i.id for i in selected}
    with pytest.raises(ValueError, match="justification"):
        ApplicabilitySelection(catalog_id="owasp-asvs", max_level=2, additional_ids=tuple(l3))


def test_asvs_historical_assessment_binding(engine: Engine, target: str) -> None:  # AC-M2-01 / AC-M2-05
    cat = _import(engine, "owasp-asvs", art("owasp-asvs-5.0.0.csv").read_bytes())
    row, _ = controller.create_assessment(
        engine,
        target,
        "quick",
        simulate=True,
        catalogs=[CatalogSelection("owasp-asvs")],
        applicability_profile="web-asvs-l2",
    )
    store = CatalogStore(engine.layout.state_dir)
    conn = engine.conn()
    try:
        cov = assessment_coverage(store, conn, row["id"], "owasp-asvs")
        first = coverage_json(cov.matrix, cov.binding)
        again = assessment_coverage(store, conn, row["id"], "owasp-asvs")
    finally:
        conn.close()
    s = cov.matrix.summary()
    assert s["catalog_requirement_count"] == 345 and s["denominator"] == 253
    assert s["counts"]["NOT TESTED"] == 253 and s["counts"]["PASS"] == 0
    assert cov.binding["catalog_pin"] == {"version": "5.0.0", "normalized_sha256": cat.sha256()}
    assert cov.matrix.catalog_original_sha256 == get_descriptor("owasp-asvs").expected_sha256
    assert cov.binding["applicability_profile"]["profile_id"] == "web-asvs-l2"
    assert coverage_json(again.matrix, again.binding) == first


# -------------------------------------------------------------------------------------- CWE


def _cwe_root() -> ET.Element:
    with zipfile.ZipFile(art("mitre-cwec-v5.0.xml.zip")) as z:
        (member,) = z.infolist()
        return ET.fromstring(z.read(member))  # noqa: S314 - test-only independent count of a reviewed artifact


def test_cwe_import_completeness_kinds_and_deprecations(engine: Engine) -> None:
    cat = _import(engine, "mitre-cwe", art("mitre-cwec-v5.0.xml.zip").read_bytes())
    root = _cwe_root()
    local = lambda t: t.rsplit("}", 1)[-1]  # noqa: E731
    assert root.attrib["Version"] == "5.0" == cat.version and cat.data["cwe_release"] == "5.0"
    entries = [e for c in root for e in c if local(e.tag) in ("Weakness", "Grouping", "View")]
    by_kind = collections.Counter(local(e.tag) for e in entries)
    deprecated = collections.Counter(local(e.tag) for e in entries if e.attrib.get("Status") == "Deprecated")
    assert by_kind == {"Weakness": 984, "Grouping": 431, "View": 62}
    assert deprecated == {"Weakness": 28, "Grouping": 35, "View": 4}
    assert len(cat.items) == len(entries) == 1477
    tags = collections.Counter(i.tags[0] for i in cat.items)
    assert tags == {"weakness": 984, "grouping": 431, "view": 62}
    assert sum(1 for i in cat.items if i.status == "Deprecated") == 67
    # Hierarchy: every recorded parent (ChildOf, view 1000, primary) is an existing weakness.
    weakness_ids = {i.id for i in cat.items if i.tags[0] == "weakness"}
    parents = {i.parent_id for i in cat.items if i.parent_id}
    assert parents and parents <= weakness_ids
    assert cat.item("CWE-79").parent_id == "CWE-74"  # type: ignore[union-attr]


def test_cwe_classification_rules_on_official_data(engine: Engine) -> None:
    cat = _import(engine, "mitre-cwe", art("mitre-cwec-v5.0.xml.zip").read_bytes())
    assert check_classification(cat, "CWE-79").usable
    dep = check_classification(cat, "CWE-1187")
    assert dep.verdict is CweVerdict.REFUSED and dep.deprecation_references == ("CWE-908",)
    assert check_classification(cat, "CWE-1000").verdict is CweVerdict.REFUSED  # a view
    grouping = next(i.id for i in cat.items if i.tags[0] == "grouping" and i.status != "Deprecated")
    assert check_classification(cat, grouping).verdict is CweVerdict.REFUSED
    for usage, verdict in (
        ("Prohibited", CweVerdict.REFUSED),
        ("Discouraged", CweVerdict.DISCOURAGED),
        ("Allowed-with-Review", CweVerdict.ACCEPTED_WITH_REVIEW),
    ):
        wid = next(
            i.id
            for i in cat.items
            if i.tags[0] == "weakness" and i.status != "Deprecated" and i.refs.get("usage") == (usage,)
        )
        assert check_classification(cat, wid).verdict is verdict, (wid, usage)
    assert check_classification(cat, "CWE-999999").verdict is CweVerdict.REFUSED


def test_cwe_top25_membership_without_ranks(engine: Engine) -> None:
    top = _import(engine, "mitre-cwe-top25", art("mitre-cwe-top25-1435.xml.zip").read_bytes())
    cwe = _import(engine, "mitre-cwe", art("mitre-cwec-v5.0.xml.zip").read_bytes())
    assert len(top.items) == 25 and top.data == {"ranked": False, "cwe_release": "5.0"}
    for i in top.items:
        assert not i.refs and not i.levels  # no rank recorded anywhere
        assert check_classification(cwe, i.id).usable, i.id  # every member is a usable weakness in CWE 5.0


def test_safe_authored_cwe_references_exist_in_official_cwe(engine: Engine) -> None:
    cwe = _import(engine, "mitre-cwe", art("mitre-cwec-v5.0.xml.zip").read_bytes())
    store = CatalogStore(engine.layout.state_dir)
    conn = engine.conn()
    try:
        cats = []
        for cid in ("safe-macos-native-baseline", "safe-shell-launchagent-baseline"):
            d = get_descriptor(cid)
            store.import_packaged(conn, d)
            cats.append(store.load(conn, cid, d.version))
    finally:
        conn.close()
    refs = {r for c in cats for i in c.items for r in i.refs.get("cwe", ())}
    assert refs
    verdicts = {r: check_classification(cwe, r) for r in sorted(refs)}
    bad = {
        r: v.reason
        for r, v in verdicts.items()
        if v.verdict not in (CweVerdict.ACCEPTED, CweVerdict.ACCEPTED_WITH_REVIEW)
    }
    assert bad == {}


# ----------------------------------------------------------------- category catalogs (inventory)


def test_owasp_category_and_requirement_catalogs(engine: Engine) -> None:
    top = _import_components(engine, "owasp-top10", "owasp-top10-2025/")
    assert [i.id for i in top.items] == [f"A{n:02d}:2025" for n in range(1, 11)]
    assert top.item("A03:2025").title == "Software Supply Chain Failures"  # type: ignore[union-attr]
    api = _import_components(engine, "owasp-api-top10", "owasp-api-2023/")
    assert [i.id for i in api.items] == [f"API{n}:2023" for n in range(1, 11)]
    for cat in (top, api):  # awareness categories: never requirement-level coverage
        assert applicable_requirements(cat, ApplicabilitySelection(catalog_id=cat.catalog_id))[0] == []
    checklist = json.loads(art("owasp-wstg-4.2/checklist.json").read_text("utf-8"))["categories"]
    test_ids = [t["id"] for c in checklist.values() for t in c["tests"]]
    assert len(test_ids) == 98 and len(set(test_ids)) == 97
    wstg = _import(engine, "owasp-wstg", art("owasp-wstg-4.2/checklist.json").read_bytes())
    assert [i.id for i in wstg.items if "ambiguous-id" in i.tags] == ["WSTG-INPV-13"]
    assert len([i for i in wstg.items if "test" in i.tags]) == 97
    masvs = _import(engine, "owasp-masvs", art("owasp-masvs-2.1.0/OWASP_MASVS.yaml").read_bytes())
    controls = [i for i in masvs.items if i.text]
    assert len(controls) == 24 and controls[0].id == "MASVS-STORAGE-1"


# ----------------------------------------------------------------------------- CVSS (AC-M2-03)


class _Tables(HTMLParser):
    """Collects every <table> of the FIRST examples page with the id of the heading above it."""

    def __init__(self) -> None:
        super().__init__()
        self.tables: list[tuple[str | None, list[list[str]]]] = []
        self._t: list[list[str]] | None = None
        self._r: list[str] | None = None
        self._c: str | None = None
        self._h: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = dict(attrs)
        if tag in ("h2", "h3", "h4") and a.get("id"):
            self._h = a["id"]
        if tag == "table":
            self._t = []
        elif tag == "tr" and self._t is not None:
            self._r = []
        elif tag in ("td", "th") and self._r is not None:
            self._c = ""

    def handle_endtag(self, tag: str) -> None:
        if tag in ("td", "th") and self._c is not None and self._r is not None:
            self._r.append(" ".join(self._c.split()))
            self._c = None
        elif tag == "tr" and self._r is not None and self._t is not None:
            self._t.append(self._r)
            self._r = None
        elif tag == "table" and self._t is not None:
            self.tables.append((self._h, self._t))
            self._t = None

    def handle_data(self, data: str) -> None:
        if self._c is not None:
            self._c += data


VECTOR = re.compile(r"CVSS:4\.0(?:/[A-Za-z]{1,3}:[A-Za-z]{1,5})+")
SCORE = re.compile(r"^(10\.0|\d\.\d)\b")


def first_examples() -> list[tuple[str | None, str, float]]:
    """(example anchor, vector, published score) from every "v4.0 …" column of the examples tables.

    The page uses two layouts: score row then vector row, or "score vector" in one cell.
    """
    p = _Tables()
    p.feed(art("first-cvss-v4-examples.html").read_text("utf-8"))
    pairs: list[tuple[str | None, str, float]] = []
    for anchor, table in p.tables:
        if not table or not any(c.startswith("v4") for c in table[0]):
            continue
        for col in (i for i, c in enumerate(table[0]) if c.startswith("v4")):
            cells = [r[col] for r in table[1:] if col < len(r)]
            for i, cell in enumerate(cells):
                v = VECTOR.search(cell)
                if not v:
                    continue
                s = SCORE.match(cell) or (
                    SCORE.match(cells[i - 1]) if i > 0 and not VECTOR.search(cells[i - 1]) else None
                )
                if s:
                    pairs.append((anchor, v.group(0), float(s.group(1))))
    return pairs


#: Investigated discrepancies on the FIRST examples page (2026-12-02 retrieval). Each is a page
#: error proven from FIRST's own data, not a SAFE difference; see docs/m2-implementation.md §6.
DOCUMENTED_PAGE_ERRORS = {
    (
        "Apache-log4j-JNDI-Command-Execution-log4shell-Vulnerability-CVE-2021-44228",
        "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        8.2,
    ): 9.2,
}


def _tables(engine: Engine) -> cvss4.CvssTables:
    cat = _import_components(engine, "first-cvss-v4-tables")
    return cvss4.CvssTables.from_catalog_data(cat.data, source=f"{cat.catalog_id}@{cat.version}")


def test_cvss_reference_revision_is_the_reviewed_one() -> None:  # AC-M2-03
    d = get_descriptor("first-cvss-v4-tables")
    assert hashlib.sha256(art("cvss_score.js").read_bytes()).hexdigest() == REVIEWED_CVSS_SCORE_JS_SHA256
    rev = "c5b0d409ae9f57c44264c6ce5f27d89298e1d32a"
    assert d.source_revision == f"FIRSTdotorg/cvss-v4-calculator@{rev}"
    assert all(f"/{rev}/" in c.source_url for c in d.components)  # tables and algorithm: one revision


def test_cvss_matches_first_examples(engine: Engine) -> None:  # AC-M2-03
    tables = _tables(engine)
    pairs = first_examples()
    assert len(pairs) == 64 and len({v for _, v, _ in pairs}) == 59
    mismatches = {(a, v, s): cvss4.score(v, tables).score for a, v, s in pairs if cvss4.score(v, tables).score != s}
    assert mismatches == DOCUMENTED_PAGE_ERRORS, f"{len(mismatches)}/{len(pairs)} mismatches"


def test_cvss_documented_page_error_is_proven_by_first_data(engine: Engine) -> None:  # AC-M2-03
    tables = _tables(engine)
    (anchor, vector, page), safe = next(iter(DOCUMENTED_PAGE_ERRORS.items()))
    base = cvss4.score(vector, tables)
    threat = cvss4.score(vector + "/E:P", tables)
    # The vector is the highest-severity vector of its macrovector, so its score IS the lookup value.
    assert base.macrovector == "010200" and tables.lookup["010200"] == base.score == safe
    # FIRST's page publishes the E:P variant of the same vector (regreSSHion example) as 8.2.
    assert threat.macrovector == "010210" and tables.lookup["010210"] == threat.score == page
    assert any(v == vector + "/E:P" and s == page for _, v, s in first_examples())


def test_cvss_severity_scale_and_nomenclature_match_the_specification(engine: Engine) -> None:  # AC-M2-03
    text = " ".join(re.sub(r"<[^>]+>", " ", art("first-cvss-v4-specification.html").read_text("utf-8")).split())
    m = re.search(
        r"Rating CVSS Score None (\d\.\d) Low (\d\.\d) - (\d\.\d) Medium (\d\.\d) - (\d\.\d) "
        r"High (\d\.\d) - (\d\.\d) Critical (\d\.\d) - (\d+\.\d)",
        text,
    )
    assert m, "qualitative severity table not found in the specification"
    none, lo1, lo2, me1, me2, hi1, hi2, cr1, cr2 = (float(x) for x in m.groups())
    rating = cvss4.severity_rating
    assert rating(none) == "NONE"
    assert {rating(lo1), rating(lo2)} == {"LOW"} and {rating(me1), rating(me2)} == {"MEDIUM"}
    assert {rating(hi1), rating(hi2)} == {"HIGH"} and {rating(cr1), rating(cr2)} == {"CRITICAL"}
    for label in ("CVSS-B", "CVSS-BT", "CVSS-BE", "CVSS-BTE"):
        assert label in text
    base = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    tables = _tables(engine)
    names: dict[str, Any] = {
        base: "CVSS-B",
        base + "/E:A": "CVSS-BT",
        base + "/CR:H": "CVSS-BE",
        base + "/E:P/MAV:L": "CVSS-BTE",
        base + "/S:P/AU:Y": "CVSS-B",  # supplemental metrics never change the nomenclature
    }
    for vector, expected in names.items():
        assert cvss4.score(vector, tables).nomenclature == expected
