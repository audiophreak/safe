"""M2 standards engine with *synthetic* catalogs (AC-M2-02, 04, 05, 06; importer mechanics).

Official artifacts are never vendored into the repository; the official-artifact checks
(AC-M2-01, AC-M2-03) live in tests/test_m2_official.py and run against owner-retrieved files.
"""

from __future__ import annotations

import hashlib
import io
import json
import sqlite3
import zipfile
from pathlib import Path
from typing import Any

import httpx
import pytest

from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.errors import (
    AuthorizationDenied,
    Conflict,
    IntegrityViolation,
    NotFound,
    PrerequisiteMissing,
    SafeError,
    ValidationFailed,
)
from safe_framework.standards import cvss4
from safe_framework.standards.coverage import (
    ApplicabilityProfile,
    ApplicabilitySelection,
    applicable_requirements,
    coverage_matrix,
)
from safe_framework.standards.descriptors import load_descriptors, parse_descriptor
from safe_framework.standards.fetch import fetch_artifact, fetch_components
from safe_framework.standards.mappings import MappingSet, lookup
from safe_framework.standards.models import (
    CatalogDescriptor,
    CoverageState,
    Exclusion,
    RequirementResult,
    composite_sha256,
)
from safe_framework.standards.parsers import js_literal_to_json, parse
from safe_framework.standards.store import CatalogSelection, CatalogStore, load_pinned, pinned_catalogs
from safe_framework.store.migrations import MIGRATIONS, migrate

# ------------------------------------------------------------------------------ helpers


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def synthetic_catalog(version: str = "1.0", n: int = 6) -> bytes:
    items = [
        {
            "id": f"S{i}.1.1",
            "text": f"Synthetic requirement {i}",
            "levels": [1 if i < 3 else 2],
            "section_path": [f"S{i}"],
            "tags": ["web"] if i % 2 else ["api"],
        }
        for i in range(1, n + 1)
    ]
    return json.dumps({"items": items, "version": version}).encode()


def descriptor(data: bytes, **over: Any) -> CatalogDescriptor:
    base: dict[str, Any] = {
        "catalog_id": "synthetic-reqs",
        "title": "Synthetic requirements (tests only)",
        "version": "1.0",
        "status": "final",
        "kind": "requirements",
        "source_url": "https://example.invalid/synthetic.json",
        "homepage": "https://example.invalid/",
        "expected_sha256": sha(data),
        "artifact_format": "json",
        "licence": "CC0-1.0",
        "attribution": "Synthetic test catalog; not a real standard.",
        "redistribution": "permitted_with_attribution",
        "parser": "synthetic_json",
        "synthetic": True,
    }
    base.update(over)
    return CatalogDescriptor.model_validate(base)


def imp(engine: Engine, d: CatalogDescriptor, data: bytes) -> Any:
    conn = engine.conn()
    try:
        return CatalogStore(engine.layout.state_dir).import_artifact(conn, d, data, retrieval="file", source="file:x")
    finally:
        conn.close()


def log_results(engine: Engine) -> list[str]:
    conn = engine.conn()
    try:
        return [r[0] for r in conn.execute("SELECT result FROM standards_import_log ORDER BY id")]
    finally:
        conn.close()


# --------------------------------------------------------------------------- descriptors


def test_committed_descriptors_are_valid_and_licensed() -> None:
    descs = load_descriptors()
    assert set(descs) == {
        "owasp-asvs",
        "mitre-cwe",
        "mitre-cwe-top25",
        "first-cvss-v4-tables",
        "owasp-top10",
        "owasp-api-top10",
        "owasp-wstg",
        "owasp-masvs",
        "safe-macos-native-baseline",
        "safe-shell-launchagent-baseline",
    }
    for d in descs.values():
        assert d.licence and len(d.attribution) >= 10  # AC-M2-06: licence/attribution for every catalog
        assert not d.synthetic and d.source_url.startswith("https://")
        assert d.pinned and d.expected_item_count is not None  # every committed descriptor is verified
        # Official content is never vendored; only SAFE's own Apache-2.0 baselines ship in the package.
        assert d.vendored == (d.authority.value == "safe-authored")
        if d.source_revision is None:
            assert d.notes or d.authority.value == "safe-authored"  # mutable URL: limitation documented
        if d.authority.value == "safe-authored":
            continue  # shipped in the package; never fetched
        for url in [d.source_url, *(c.source_url for c in d.components)]:
            assert "/main/" not in url and "/master/" not in url and "/latest/" not in url  # no mutable refs


def test_vendoring_refused_when_licence_forbids_redistribution() -> None:
    data = synthetic_catalog()
    with pytest.raises(ValueError, match="never be vendored"):
        descriptor(data, vendored=True, redistribution="not_permitted")


def test_synthetic_prefix_rules() -> None:
    data = synthetic_catalog()
    with pytest.raises(ValueError, match="synthetic"):
        descriptor(data, catalog_id="owasp-like")
    with pytest.raises(ValueError, match="reserved"):
        descriptor(data, synthetic=False)


def test_descriptor_yaml_errors() -> None:
    with pytest.raises(ValidationFailed):
        parse_descriptor("catalog_id: [", name="bad.yaml")


# ------------------------------------------------------------------------------- imports


def test_import_verified_catalog(engine: Engine) -> None:
    data = synthetic_catalog()
    res = imp(engine, descriptor(data), data)
    assert res.status == "imported" and res.item_count == 6 and res.synthetic
    adir = engine.layout.state_dir / "standards" / "synthetic-reqs" / "1.0"
    for name in ("original.json", "catalog.json", "provenance.json"):
        assert (adir / name).stat().st_mode & 0o777 == 0o600
    prov = json.loads((adir / "provenance.json").read_text())
    assert prov["original_sha256"] == sha(data) and prov["source"] == "file:x"
    assert imp(engine, descriptor(data), data).status == "unchanged"  # repeatable


def test_hash_mismatch_refuses_import_and_is_logged(engine: Engine) -> None:  # AC-M2-02
    data = synthetic_catalog()
    tampered = data.replace(b"requirement 1", b"requirement X")
    with pytest.raises(IntegrityViolation, match="does not match"):
        imp(engine, descriptor(data), tampered)
    assert log_results(engine) == ["hash_mismatch"]
    conn = engine.conn()
    try:
        assert CatalogStore.list(conn) == []
    finally:
        conn.close()


def test_unpinned_descriptor_refused(engine: Engine) -> None:
    data = synthetic_catalog()
    with pytest.raises(PrerequisiteMissing, match="no expected SHA-256"):
        imp(engine, descriptor(data, expected_sha256=None), data)
    assert log_results(engine) == ["unpinned"]


def test_item_count_must_equal_source(engine: Engine) -> None:
    data = synthetic_catalog(n=6)
    with pytest.raises(ValidationFailed, match="expects 7"):
        imp(engine, descriptor(data, expected_item_count=7), data)
    assert log_results(engine) == ["count_mismatch"]


def test_versions_are_immutable(engine: Engine) -> None:
    data = synthetic_catalog()
    imp(engine, descriptor(data), data)
    other = synthetic_catalog(n=5)
    with pytest.raises(Conflict, match="immutable"):
        imp(engine, descriptor(other), other)
    conn = engine.conn()
    try:
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute("UPDATE standards_catalogs SET item_count = 1")
    finally:
        conn.close()


def test_tampered_store_detected(engine: Engine) -> None:
    data = synthetic_catalog()
    imp(engine, descriptor(data), data)
    path = engine.layout.state_dir / "standards" / "synthetic-reqs" / "1.0" / "catalog.json"
    path.write_bytes(path.read_bytes().replace(b"Synthetic requirement 1", b"Synthetic requirement Z"))
    conn = engine.conn()
    try:
        with pytest.raises(IntegrityViolation, match="recorded hash"):
            CatalogStore(engine.layout.state_dir).load(conn, "synthetic-reqs", "1.0")
    finally:
        conn.close()


def test_multi_file_components(engine: Engine) -> None:
    parts = {"a.json": b'{"items": [{"id": "X.1", "text": "t"}]}', "b.json": b"{}"}
    comps = [
        {"name": n, "source_url": f"https://example.invalid/{n}", "expected_sha256": sha(b)} for n, b in parts.items()
    ]
    composite = composite_sha256([(n, sha(b)) for n, b in parts.items()])
    d = descriptor(b"", components=comps, expected_sha256=composite, parser="synthetic_json")
    conn = engine.conn()
    store = CatalogStore(engine.layout.state_dir)
    try:
        with pytest.raises(IntegrityViolation, match=r"component b\.json"):
            store.import_components(conn, d, {**parts, "b.json": b"{ }"}, retrieval="file", source="file:c")
        with pytest.raises(ValidationFailed, match=r"single-file|multi-file"):
            store.import_artifact(conn, d, b"x", retrieval="file", source="file:c")
    finally:
        conn.close()
    with pytest.raises(ValueError, match="composite"):
        descriptor(b"", components=comps, expected_sha256=sha(b"wrong"))


# ------------------------------------------------------------------------ pinning (AC-M2-05)


def test_assessments_pin_catalog_versions(engine: Engine, target: str) -> None:
    v1 = synthetic_catalog("1.0")
    imp(engine, descriptor(v1), v1)
    sel = [CatalogSelection("synthetic-reqs")]
    with pytest.raises(ValidationFailed, match="synthetic"):
        controller.create_assessment(engine, target, "quick", simulate=True, catalogs=sel)
    row1, _ = controller.create_assessment(
        engine, target, "quick", simulate=True, catalogs=sel, allow_synthetic_catalogs=True, idempotency_key="k1"
    )
    v2 = synthetic_catalog("2.0", n=7)
    imp(engine, descriptor(v2, version="2.0"), v2)
    row2, _ = controller.create_assessment(
        engine, target, "quick", simulate=True, catalogs=sel, allow_synthetic_catalogs=True, idempotency_key="k2"
    )
    conn = engine.conn()
    store = CatalogStore(engine.layout.state_dir)
    try:
        assert [p["version"] for p in pinned_catalogs(conn, row1["id"])] == ["1.0"]
        assert [p["version"] for p in pinned_catalogs(conn, row2["id"])] == ["2.0"]
        # re-running/reading the historical assessment uses its pinned version, not the newest
        (cat,) = load_pinned(store, conn, row1["id"])
        assert (cat.version, len(cat.items)) == ("1.0", 6)
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute("UPDATE assessment_catalog_pins SET version='2.0'")
        with pytest.raises(sqlite3.IntegrityError, match="pinned"):
            conn.execute("DELETE FROM standards_catalogs WHERE version='1.0'")
    finally:
        conn.close()
    st = controller.get_status(engine, row1["id"], reconcile_first=False)
    assert st["catalog_pins"][0]["version"] == "1.0" and st["security_verdict"] == "NOT_ASSESSED"


def test_drafts_require_explicit_flag(engine: Engine, target: str) -> None:  # AC-M2-02 (second half)
    data = synthetic_catalog("2.0-draft")
    imp(engine, descriptor(data, version="2.0-draft", status="draft"), data)
    sel = [CatalogSelection("synthetic-reqs")]
    with pytest.raises(NotFound, match="final"):
        controller.create_assessment(
            engine, target, "quick", simulate=True, catalogs=sel, allow_synthetic_catalogs=True
        )
    with pytest.raises(ValidationFailed, match="draft"):
        controller.create_assessment(
            engine,
            target,
            "quick",
            simulate=True,
            catalogs=[CatalogSelection("synthetic-reqs", "2.0-draft")],
            allow_synthetic_catalogs=True,
        )
    row, _ = controller.create_assessment(
        engine, target, "quick", simulate=True, catalogs=sel, allow_synthetic_catalogs=True, allow_draft_catalogs=True
    )
    conn = engine.conn()
    try:
        assert pinned_catalogs(conn, row["id"])[0]["status"] == "draft"
    finally:
        conn.close()


def test_m1_database_upgrades_to_latest(tmp_path: Path) -> None:
    from safe_framework.store.db import connect

    conn = connect(tmp_path / "s.db", create=True)
    try:
        migrate(conn, backups_dir=None, migrations=MIGRATIONS[:1])
        from safe_framework.store import repo

        repo.append_event(conn, None, "service", {"m1": True})
        assert migrate(conn, backups_dir=tmp_path / "b") == [m.version for m in MIGRATIONS[1:]]
        assert conn.execute("SELECT count(*) FROM events").fetchone()[0] == 1
        assert len(list((tmp_path / "b").glob("state-v1-*.db"))) == 1
    finally:
        conn.close()


# ----------------------------------------------------------------- applicability & coverage


def _cat(engine: Engine) -> Any:
    data = synthetic_catalog()
    imp(engine, descriptor(data), data)
    conn = engine.conn()
    try:
        return CatalogStore(engine.layout.state_dir).load(conn, "synthetic-reqs", "1.0")
    finally:
        conn.close()


def test_coverage_absence_of_findings_is_never_pass(engine: Engine) -> None:  # AC-M2-04
    cat = _cat(engine)
    sel = ApplicabilitySelection(catalog_id="synthetic-reqs")
    app, na = applicable_requirements(cat, sel)
    matrix = coverage_matrix("asm_x", cat, app, na, [])
    assert {r.state for r in matrix.rows} == {CoverageState.NOT_TESTED}
    assert matrix.synthetic_catalogs


def test_coverage_produces_all_five_states(engine: Engine) -> None:  # AC-M2-04
    cat = _cat(engine)
    sel = ApplicabilitySelection(
        catalog_id="synthetic-reqs", exclude_ids=("S6.1.1",), exclusion_justification="no API surface in this profile"
    )
    owner = [
        Exclusion(
            catalog_id="synthetic-reqs",
            requirement_id="S5.1.1",
            justification="feature removed from the product",
            decided_by="owner",
        )
    ]
    app, na = applicable_requirements(cat, sel, owner)
    results = [
        RequirementResult(
            assessment_id="asm_x00000",
            catalog_id="synthetic-reqs",
            requirement_id="S1.1.1",
            outcome="pass",
            evidence_ids=("evd_1",),
            source="test",
        ),
        RequirementResult(
            assessment_id="asm_x00000",
            catalog_id="synthetic-reqs",
            requirement_id="S2.1.1",
            outcome="fail",
            finding_ids=("SAFE-AAAAAAAAAAAAAAAA",),
            source="test",
        ),
        RequirementResult(
            assessment_id="asm_x00000",
            catalog_id="synthetic-reqs",
            requirement_id="S2.1.1",
            outcome="pass",
            evidence_ids=("evd_2",),
            source="test",
        ),
        RequirementResult(
            assessment_id="asm_x00000",
            catalog_id="synthetic-reqs",
            requirement_id="S3.1.1",
            outcome="partial",
            evidence_ids=("evd_3",),
            gaps=("admin paths not covered",),
            source="test",
        ),
    ]
    matrix = coverage_matrix("asm_x00000", cat, app, na, results)
    states = {r.requirement_id: r.state for r in matrix.rows}
    assert states == {
        "S1.1.1": CoverageState.PASS,
        "S2.1.1": CoverageState.FAIL,  # FAIL wins over PASS
        "S3.1.1": CoverageState.PARTIALLY_VERIFIED,
        "S4.1.1": CoverageState.NOT_TESTED,
        "S5.1.1": CoverageState.NOT_APPLICABLE,
        "S6.1.1": CoverageState.NOT_APPLICABLE,
    }
    assert set(matrix.counts()) == {s.value for s in CoverageState}


def test_coverage_result_rules() -> None:
    with pytest.raises(ValueError, match="positive verification evidence"):
        RequirementResult(assessment_id="asm_x00000", catalog_id="c", requirement_id="r", outcome="pass", source="t")
    with pytest.raises(ValueError, match="simulated"):
        RequirementResult(
            assessment_id="asm_x00000",
            catalog_id="c",
            requirement_id="r",
            outcome="pass",
            evidence_ids=("e",),
            simulated=True,
            source="t",
        )
    with pytest.raises(ValueError, match="gaps"):
        RequirementResult(
            assessment_id="asm_x00000",
            catalog_id="c",
            requirement_id="r",
            outcome="partial",
            evidence_ids=("e",),
            source="t",
        )


def test_applicability_levels_sections_and_justified_additions(engine: Engine) -> None:
    cat = _cat(engine)
    l1 = ApplicabilitySelection(catalog_id="synthetic-reqs", max_level=1)
    assert [i.id for i in applicable_requirements(cat, l1)[0]] == ["S1.1.1", "S2.1.1"]
    plus = ApplicabilitySelection(
        catalog_id="synthetic-reqs",
        max_level=1,
        additional_ids=("S4.1.1",),
        additional_justification="deep profile adds token storage",
    )
    assert "S4.1.1" in [i.id for i in applicable_requirements(cat, plus)[0]]
    with pytest.raises(ValueError, match="justification"):
        ApplicabilitySelection(catalog_id="synthetic-reqs", additional_ids=("S4.1.1",))
    sec = ApplicabilitySelection(catalog_id="synthetic-reqs", include_sections=("S3",))
    assert [i.id for i in applicable_requirements(cat, sec)[0]] == ["S3.1.1"]
    tags = ApplicabilitySelection(catalog_id="synthetic-reqs", tags_any=("api",))
    assert [i.id for i in applicable_requirements(cat, tags)[0]] == ["S2.1.1", "S4.1.1", "S6.1.1"]
    ids = ApplicabilitySelection(catalog_id="synthetic-reqs", include_ids=("S2.1.1",))
    assert [i.id for i in applicable_requirements(cat, ids)[0]] == ["S2.1.1"]
    with pytest.raises(ValueError, match="unknown requirements"):
        applicable_requirements(
            cat,
            l1,
            [
                Exclusion(
                    catalog_id="synthetic-reqs",
                    requirement_id="NOPE",
                    justification="does not exist",
                    decided_by="owner",
                )
            ],
        )
    ApplicabilityProfile(profile_id="web-l1", version="1", selections=(l1,))


# -------------------------------------------------------------------------------- mappings


def test_mapping_sets_are_attributed_never_merged(engine: Engine) -> None:
    cat = _cat(engine)
    official = MappingSet(
        mapping_set_id="synthetic-official-map",
        version="1",
        source="official",
        from_catalog="synthetic-reqs",
        from_version="1.0",
        to_catalog="synthetic-reqs",
        to_version="1.0",
        provenance="test",
        mappings=({"from_id": "S1.1.1", "to_id": "S2.1.1"},),
    )
    safe = MappingSet(
        mapping_set_id="synthetic-safe-map",
        version="1",
        source="safe",
        from_catalog="synthetic-reqs",
        from_version="1.0",
        to_catalog="synthetic-reqs",
        to_version="1.0",
        provenance="test",
        mappings=({"from_id": "S1.1.1", "to_id": "S3.1.1", "rationale": "same control family"},),
    )
    official.validate_against(cat, cat)
    res = lookup([safe, official], "synthetic-reqs", "S1.1.1")
    assert [(r.source, r.to_id) for r in res] == [("official", "S2.1.1"), ("safe", "S3.1.1")]
    with pytest.raises(ValueError, match="rationale"):
        MappingSet(
            mapping_set_id="synthetic-x",
            version="1",
            source="safe",
            from_catalog="a-b",
            from_version="1",
            to_catalog="a-b",
            to_version="1",
            provenance="test",
            mappings=({"from_id": "A", "to_id": "B"},),
        )
    bad = MappingSet.model_validate({**official.model_dump(), "mappings": [{"from_id": "S1.1.1", "to_id": "NOPE"}]})
    with pytest.raises(ValueError, match="absent"):
        bad.validate_against(cat, cat)


# --------------------------------------------------------------------------------- parsers


def official_like(parser: str, fmt: str, **over: Any) -> CatalogDescriptor:
    base: dict[str, Any] = {
        "catalog_id": "x-test",
        "title": "parser test",
        "version": "1",
        "status": "final",
        "kind": "requirements",
        "source_url": "https://example.invalid/a",
        "homepage": "https://example.invalid/",
        "expected_sha256": None,
        "artifact_format": fmt,
        "licence": "CC0-1.0",
        "attribution": "Parser test descriptor.",
        "redistribution": "permitted_with_attribution",
        "parser": parser,
    }
    base.update(over)
    return CatalogDescriptor.model_validate(base)


ASVS_CSV = (
    "chapter_id,chapter_name,section_id,section_name,req_id,req_description,L\n"
    "V1,Chapter One,V1.1,Section One,V1.1.1,Verify synthetic thing one.,1\n"
    'V1,Chapter One,V1.1,Section One,V1.1.2,"Verify synthetic thing, two.",2\n'
    "V2,Chapter Two,V2.3,Section Three,V2.3.1,Verify synthetic thing three.,3\n"
)


def test_asvs_csv_parser_official_header() -> None:
    cat = parse(official_like("asvs_csv", "csv"), ASVS_CSV.encode(), "0" * 64)
    assert [(i.id, i.levels, i.section_path) for i in cat.items] == [
        ("1.1.1", (1,), ("V1", "V1.1")),
        ("1.1.2", (2,), ("V1", "V1.1")),
        ("2.3.1", (3,), ("V2", "V2.3")),
    ]
    assert cat.items[1].text == "Verify synthetic thing, two."


@pytest.mark.parametrize(
    ("text", "msg"),
    [
        ("a,b\n1,2\n", "header not recognized"),
        ("req_id,req_description\nV1.1.1,x\n", "level columns"),
        ("req_id,req_description,L\nV1.1.1,x,4\n", "not 1–3"),
        ("req_id,req_description,L\nbad,x,1\n", "unexpected ASVS requirement id"),
        ("req_id,req_description,L\n", "no requirements"),
    ],
)
def test_asvs_csv_parser_is_strict(text: str, msg: str) -> None:
    with pytest.raises(ValidationFailed, match=msg):
        parse(official_like("asvs_csv", "csv"), text.encode(), "0" * 64)


CWE_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7" Name="CWE" Version="9.9">
 <Weaknesses>
  <Weakness ID="1001" Name="Synthetic Parent" Abstraction="Pillar" Status="Stable"><Description>P.</Description>
  </Weakness>
  <Weakness ID="1002" Name="Synthetic Child" Abstraction="Base" Status="Draft"><Description>C.</Description>
   <Related_Weaknesses><Related_Weakness Nature="ChildOf" CWE_ID="1001" View_ID="1000" Ordinal="Primary"/>
   </Related_Weaknesses></Weakness>
 </Weaknesses>
 <Views><View ID="1435" Name="Synthetic view"><Members>
   <Has_Member CWE_ID="1002" View_ID="1435"/><Has_Member CWE_ID="1001" View_ID="1435"/></Members></View></Views>
</Weakness_Catalog>"""


def _zip(name: str, data: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(name, data)
    return buf.getvalue()


def test_cwe_parsers() -> None:
    cat = parse(official_like("cwe_xml", "xml-zip", kind="weaknesses", version="9.9"), _zip("c.xml", CWE_XML), "0" * 64)
    assert [(i.id, i.parent_id, i.tags) for i in cat.items] == [
        ("CWE-1001", None, ("weakness", "pillar")),
        ("CWE-1002", "CWE-1001", ("weakness", "base")),
        ("CWE-1435", None, ("view",)),
    ]
    with pytest.raises(ValidationFailed, match="differs from descriptor"):
        parse(official_like("cwe_xml", "xml", kind="weaknesses", version="1.0"), CWE_XML, "0" * 64)
    view = parse(
        official_like(
            "cwe_view", "xml-zip", kind="categories", parser_options={"view_id": "1435"}, expected_item_count=2
        ),
        _zip("v.xml", CWE_XML),
        "0" * 64,
    )
    assert [i.id for i in view.items] == ["CWE-1002", "CWE-1001"] and view.items[0].title == "Synthetic Child"


def test_xml_with_entities_refused() -> None:
    bomb = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><Weakness_Catalog Version="1">&a;</Weakness_Catalog>'
    with pytest.raises(ValidationFailed, match="DTD"):
        parse(official_like("cwe_xml", "xml", kind="weaknesses"), bomb, "0" * 64)


def test_markdown_category_parser() -> None:
    bundle = (
        b"/* SAFE component A01.md sha256=" + b"0" * 64 + b" */\n# A01:2099 - Synthetic Category One\ntext\n"
        b"/* SAFE component A02.md sha256=" + b"1" * 64 + b" */\n# A02:2099 - Synthetic Category Two\n"
    )
    d = official_like(
        "markdown_categories",
        "markdown-bundle",
        kind="categories",
        parser_options={"heading_pattern": r"^(?P<id>A\d{2}:2099)\s*[-–]\s*(?P<title>.+)$"},
    )
    cat = parse(d, bundle, "0" * 64)
    assert [(i.id, i.title) for i in cat.items] == [
        ("A01:2099", "Synthetic Category One"),
        ("A02:2099", "Synthetic Category Two"),
    ]
    with pytest.raises(ValidationFailed, match="does not match"):
        parse(d, bundle.replace(b"A02:2099", b"Z99"), "0" * 64)


# ------------------------------------------------------------------------------- CVSS v4.0

# Synthetic tables in the reference implementation's JS syntax. They are NOT FIRST data: they only
# exercise parsing and the algorithm's mechanics. FIRST conformance is tested in test_m2_official.py.
SYN_JS = b"""
cvssLookup_global = {
  "000000": 10, "100000": 9.0, "010000": 9.5, "001000": 9.1, "000100": 9.6, "000010": 9.8, "000001": 9.7,
  "002100": 3.0,
}
maxComposed = {
\t// EQ1
\t"eq1": { 0: ["AV:N/PR:N/UI:N/"], 1: ["AV:A/PR:N/UI:N/"], 2: ["AV:P/PR:N/UI:N/"], },
\t"eq2": { 0: ["AC:L/AT:N/"], 1: ["AC:H/AT:N/"] },
\t"eq3": { 0: { "0": ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"], "1": ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/"] },
\t         1: { "0": ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/"], "1": ["VC:L/VI:H/VA:H/CR:M/IR:H/AR:H/"] },
\t         2: { "1": ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"] } },
\t"eq4": { 0: ["SC:H/SI:S/SA:S/"], 1: ["SC:H/SI:H/SA:H/"], 2: ["SC:L/SI:L/SA:L/"] },
\t"eq5": { 0: ["E:A/"], 1: ["E:P/"], 2: ["E:U/"] },
}
maxSeverity = {
\t"eq1": { 0: 1, 1: 4, 2: 5 }, "eq2": { 0: 1, 1: 2 },
\t"eq3eq6": { 0: { 0: 7, 1: 6 }, 1: { 0: 8, 1: 8 }, 2: { 1: 10 } },
\t"eq4": { 0: 6, 1: 5, 2: 4 }, "eq5": { 0: 1, 1: 1, 2: 1 },
}
"""


def syn_tables() -> cvss4.CvssTables:
    d = official_like("cvss4_tables", "js-bundle", kind="scoring_tables", synthetic=True, catalog_id="synthetic-cvss")
    cat = parse(d, SYN_JS, "0" * 64)
    return cvss4.CvssTables.from_catalog_data(cat.data, source="synthetic", synthetic=True)


def test_js_literal_conversion() -> None:
    assert js_literal_to_json('{ 0: ["a", \'b\',], // c\n x: { "1": 2.5 } }') == {"0": ["a", "b"], "x": {"1": 2.5}}


def test_official_tables_require_270_macrovectors() -> None:
    with pytest.raises(ValidationFailed, match="270"):
        cvss4.CvssTables.from_catalog_data(
            {"lookup": {"000000": 10}, "max_composed": {}, "max_severity": {}}, source="x"
        )


@pytest.mark.parametrize(
    ("vector", "msg"),
    [
        ("AV:N/AC:L", "start with"),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N", "missing mandatory"),
        ("CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "order"),
        ("CVSS:4.0/AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "invalid value"),
        ("CVSS:4.0/AV:N/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "duplicate"),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/ZZ:1", "unknown"),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/", "malformed"),
    ],
)
def test_vector_parsing_is_strict(vector: str, msg: str) -> None:
    with pytest.raises(ValidationFailed, match=msg):
        cvss4.parse_vector(vector)


BASE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"


def test_macrovector_equivalence_classes() -> None:
    assert cvss4.macrovector(cvss4.parse_vector(BASE)) == "000100"
    assert cvss4.macrovector(cvss4.parse_vector(BASE + "/E:U")) == "000120"
    assert cvss4.macrovector(cvss4.parse_vector(BASE + "/CR:L/IR:L/AR:L")) == "000101"
    assert cvss4.macrovector(cvss4.parse_vector(BASE + "/MSI:S")) == "000000"
    assert cvss4.macrovector(cvss4.parse_vector(BASE.replace("AV:N", "AV:P"))) == "200100"
    assert cvss4.macrovector(cvss4.parse_vector(BASE.replace("PR:N", "PR:L"))) == "100100"
    low = "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L"
    assert cvss4.macrovector(cvss4.parse_vector(low)) == "012201"


def test_scoring_mechanics_with_synthetic_tables() -> None:
    t = syn_tables()
    top = cvss4.score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/MSI:S/MSA:S", t)
    assert (top.score, top.severity, top.macrovector, top.synthetic_tables) == (10.0, "CRITICAL", "000000", True)
    none = cvss4.score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", t)
    assert (none.score, none.severity) == (0.0, "NONE")
    assert cvss4.score(BASE + "/E:A", t).nomenclature == "CVSS-BT"
    assert cvss4.score(BASE + "/CR:H", t).nomenclature == "CVSS-BE"
    with pytest.raises(ValidationFailed, match="missing from the CVSS lookup"):
        cvss4.score("CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L", t)


def test_js_rounding_semantics() -> None:
    assert cvss4._round1(4.25) == 4.3  # ties toward +infinity, like Math.round
    assert cvss4._round1(4.24) == 4.2
    assert cvss4._round1(0.0) == 0.0
    assert [cvss4.severity_rating(x) for x in (0.0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0)] == [
        "NONE",
        "LOW",
        "LOW",
        "MEDIUM",
        "MEDIUM",
        "HIGH",
        "HIGH",
        "CRITICAL",
        "CRITICAL",
    ]


# ----------------------------------------------------------------------------------- fetch


def _client(handler: Any) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)


def real_like(url: str, **over: Any) -> CatalogDescriptor:
    return official_like("asvs_csv", "csv", source_url=url, catalog_id="owasp-asvs", **over)


def test_fetch_follows_only_allowlisted_https_redirects() -> None:
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(str(req.url))
        assert "SAFE-standards-importer" in req.headers["user-agent"]
        if req.url.host == "github.com":
            return httpx.Response(302, headers={"location": "https://objects.githubusercontent.com/x.csv"})
        return httpx.Response(200, content=b"data", headers={"etag": "abc"})

    got = fetch_artifact(real_like("https://github.com/OWASP/ASVS/x.csv"), _client(handler))
    assert got.data == b"data" and got.final_url.endswith("x.csv") and got.metadata["etag"] == "abc"
    assert len(seen) == 2


@pytest.mark.parametrize(
    ("url", "location", "exc"),
    [
        ("https://evil.example.com/x", None, AuthorizationDenied),
        ("https://github.com/x", "https://evil.example.com/y", AuthorizationDenied),
        ("https://github.com/x", "http://raw.githubusercontent.com/y", AuthorizationDenied),
    ],
)
def test_fetch_refuses_non_official_destinations(url: str, location: str | None, exc: type[Exception]) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if location and req.url.host == "github.com":
            return httpx.Response(302, headers={"location": location})
        return httpx.Response(200, content=b"x")

    with pytest.raises(exc):
        fetch_artifact(real_like(url), _client(handler))


def test_descriptors_must_use_https() -> None:
    with pytest.raises(ValueError, match="https"):
        real_like("http://github.com/x")


def test_fetch_size_limit_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    import safe_framework.standards.fetch as f

    monkeypatch.setattr(f, "MAX_ARTIFACT_BYTES", 10)
    big = _client(lambda req: httpx.Response(200, content=b"x" * 11))
    with pytest.raises(ValidationFailed, match="size limit"):
        fetch_artifact(real_like("https://github.com/x"), big)
    with pytest.raises(SafeError, match="HTTP 404"):
        fetch_artifact(real_like("https://github.com/x"), _client(lambda req: httpx.Response(404)))
    loop = _client(lambda req: httpx.Response(302, headers={"location": "https://github.com/x"}))
    with pytest.raises(SafeError, match="too many redirects"):
        fetch_artifact(real_like("https://github.com/x"), loop)
    with pytest.raises(ValidationFailed, match="never fetched"):
        fetch_artifact(
            official_like(
                "synthetic_json", "json", synthetic=True, catalog_id="synthetic-a", source_url="https://github.com/x"
            ),
            big,
        )
    comps = [{"name": "a.js", "source_url": "https://raw.githubusercontent.com/a.js", "expected_sha256": None}]
    got = fetch_components(
        real_like("https://github.com/x", components=comps), _client(lambda req: httpx.Response(200, content=b"1"))
    )
    assert got["a.js"].data == b"1"
