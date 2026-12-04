"""M2 requirements reconciliation: behaviour added after the official-artifact review (synthetic data only).

Covers coverage denominators and uncertainty, cross-assessment containment, deterministic JSON/CSV
exports with formula-injection protection, CWE classification rules, WSTG/MASVS/SAFE-authored
parsers, applicability-profile binding, crash-safe catalog installation, integrity verification,
transactional migrations and the read-only API.
"""

from __future__ import annotations

import csv
import io
import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.errors import ValidationFailed
from safe_framework.standards import store as store_mod
from safe_framework.standards.assessment import assessment_coverage
from safe_framework.standards.coverage import ApplicabilitySelection, applicable_requirements, coverage_matrix
from safe_framework.standards.cwe import CweVerdict, check_classification
from safe_framework.standards.descriptors import get_descriptor, load_descriptors
from safe_framework.standards.exports import coverage_csv, coverage_json, neutralize_cell
from safe_framework.standards.mappings import Mapping, MappingSet
from safe_framework.standards.models import (
    Applicability,
    CoverageState,
    Exclusion,
    RequirementResult,
    Uncertainty,
    _percent,
)
from safe_framework.standards.parsers import parse
from safe_framework.standards.profiles import load_profiles
from safe_framework.standards.store import CatalogSelection, CatalogStore
from safe_framework.store.migrations import MIGRATIONS, Migration, migrate
from tests.test_cli import jrun
from tests.test_m2_standards import _cat, _zip, official_like

AID = "asm_x00000"


def res(req: str, outcome: str = "pass", aid: str = AID, **kw: Any) -> RequirementResult:
    base: dict[str, Any] = {"evidence_ids": ("evd_1",)} if outcome == "pass" else {}
    if outcome == "partial":
        base = {"evidence_ids": ("evd_1",), "gaps": ("gap",)}
    if outcome == "fail":
        base = {"finding_ids": ("SAFE-AAAAAAAAAAAAAAAA",)}
    base.update(kw)
    return RequirementResult(
        assessment_id=aid, catalog_id="synthetic-reqs", requirement_id=req, outcome=outcome, source="t", **base
    )


# --------------------------------------------------------------------- denominators & uncertainty


def test_percent_is_exact_half_up() -> None:
    assert [_percent(1, 3), _percent(2, 3), _percent(1, 8), _percent(0, 5), _percent(5, 5)] == [
        "33.3",
        "66.7",
        "12.5",
        "0.0",
        "100.0",
    ]
    assert _percent(0, 0) is None
    assert _percent(1, 2000) == "0.1"  # 0.05 rounds half up


def test_summary_states_denominators_and_keeps_uncertain_in_them(engine: Engine) -> None:
    cat = _cat(engine)  # 6 synthetic requirements
    sel = ApplicabilitySelection(
        catalog_id="synthetic-reqs",
        exclude_ids=("S6.1.1",),
        exclusion_justification="no API surface in this profile",
        uncertain_ids=("S5.1.1",),
        uncertainty_reason="depends on a feature flag not yet inspected",
    )
    app, na = applicable_requirements(cat, sel)
    unsure = [Uncertainty(catalog_id="synthetic-reqs", requirement_id="S5.1.1", reason="x" * 12, decided_by="profile")]
    m = coverage_matrix(AID, cat, app, na, [res("S1.1.1"), res("S2.1.1", "fail")], uncertain=unsure)
    s = m.summary()
    assert s["catalog_requirement_count"] == 6 and s["selected"] == 6 and s["not_applicable"] == 1
    assert s["denominator"] == 5 and s["uncertain"] == 1
    assert s["verified"] == {"numerator": 1, "denominator": 5, "percent": "20.0"}
    assert s["assessed"] == {"numerator": 2, "denominator": 5, "percent": "40.0"}
    row = next(r for r in m.rows if r.requirement_id == "S5.1.1")
    assert row.applicability is Applicability.UNCERTAIN and row.state is CoverageState.NOT_TESTED
    assert "uncertain" in row.reason


def test_selection_and_uncertainty_must_name_existing_selected_requirements(engine: Engine) -> None:
    cat = _cat(engine)
    with pytest.raises(ValueError, match="absent"):
        applicable_requirements(cat, ApplicabilitySelection(catalog_id="synthetic-reqs", include_ids=("S99.1.1",)))
    with pytest.raises(ValueError, match="reason"):
        ApplicabilitySelection(catalog_id="synthetic-reqs", uncertain_ids=("S1.1.1",))
    app, na = applicable_requirements(cat, ApplicabilitySelection(catalog_id="synthetic-reqs", max_level=1))
    stray = Uncertainty(catalog_id="synthetic-reqs", requirement_id="S4.1.1", reason="x" * 12, decided_by="owner")
    with pytest.raises(ValueError, match="outside the selection"):
        coverage_matrix(AID, cat, app, na, [], uncertain=[stray])


def test_not_applicable_requirement_with_results_is_refused(engine: Engine) -> None:
    cat = _cat(engine)
    owner = [
        Exclusion(catalog_id="synthetic-reqs", requirement_id="S1.1.1", justification="x" * 12, decided_by="owner")
    ]
    app, na = applicable_requirements(cat, ApplicabilitySelection(catalog_id="synthetic-reqs"), owner)
    with pytest.raises(ValueError, match="NOT APPLICABLE but has verification results"):
        coverage_matrix(AID, cat, app, na, [res("S1.1.1")])


# --------------------------------------------------------------------------------- containment


def test_cross_assessment_results_evidence_and_findings_are_refused(engine: Engine) -> None:
    cat = _cat(engine)
    app, na = applicable_requirements(cat, ApplicabilitySelection(catalog_id="synthetic-reqs"))
    with pytest.raises(ValueError, match="another assessment"):
        coverage_matrix(AID, cat, app, na, [res("S1.1.1", aid="asm_other1")])
    with pytest.raises(ValueError, match="evidence"):
        coverage_matrix(AID, cat, app, na, [res("S1.1.1")], assessment_evidence_ids=frozenset({"evd_2"}))
    with pytest.raises(ValueError, match="findings"):
        coverage_matrix(AID, cat, app, na, [res("S2.1.1", "fail")], assessment_finding_ids=frozenset())
    ok = coverage_matrix(AID, cat, app, na, [res("S1.1.1")], assessment_evidence_ids=frozenset({"evd_1"}))
    assert ok.counts()["PASS"] == 1


# ------------------------------------------------------------------------------------ exports


@pytest.mark.parametrize(
    ("raw", "safe"),
    [
        ("=1+1", "'=1+1"),
        ("+cmd", "'+cmd"),
        ("-2", "'-2"),
        ("@SUM(A1)", "'@SUM(A1)"),
        ("\t=x", "'\t=x"),
        ("\r=x", "'\r=x"),
        ("  =HYPERLINK(1)", "'  =HYPERLINK(1)"),
        ("＝cmd", "'＝cmd"),
        ("plain text", "plain text"),
        ("", ""),
        ("a=b", "a=b"),
    ],
)
def test_csv_cells_are_neutralized(raw: str, safe: str) -> None:
    assert neutralize_cell(raw) == safe


def test_exports_are_deterministic_and_formula_safe(engine: Engine) -> None:
    cat = _cat(engine)
    owner = [
        Exclusion(
            catalog_id="synthetic-reqs",
            requirement_id="S3.1.1",
            justification="=cmd|' /C calc'!A0 not in scope",
            decided_by="owner",
        )
    ]
    app, na = applicable_requirements(cat, ApplicabilitySelection(catalog_id="synthetic-reqs"), owner)
    results = [res("S2.1.1", "partial", gaps=("-1+1 path",)), res("S1.1.1")]
    m1 = coverage_matrix(AID, cat, app, na, results)
    m2 = coverage_matrix(AID, cat, list(reversed(app)), na, list(reversed(results)))
    binding = {"snapshot_sha256": "0" * 64}
    assert coverage_json(m1, binding) == coverage_json(m2, binding)
    assert coverage_csv(m1) == coverage_csv(m2)
    assert [r.requirement_id for r in m1.rows] == [f"S{i}.1.1" for i in range(1, 7)]  # catalog order
    rows = list(csv.reader(io.StringIO(coverage_csv(m1).decode())))
    assert rows[0][0] == "assessment_id" and len(rows) == 7
    for row in rows[1:]:
        for cell in row:
            assert not cell or cell[0] not in "=+-@\t\r", cell
    s3 = next(r for r in rows if r[4] == "S3.1.1")
    assert s3[7].startswith("owner: =cmd")  # the formula is not at the start of the cell
    s2 = next(r for r in rows if r[4] == "S2.1.1")
    assert s2[10] == "'-1+1 path" and s2[3] == "synthetic-reqs@1.0:S2.1.1"
    doc = json.loads(coverage_json(m1, binding))
    assert doc["binding"]["catalog_normalized_sha256"] == cat.sha256() and doc["summary"]["denominator"] == 5


# --------------------------------------------------------------------------------------- CWE

CWE5 = b"""<?xml version="1.0" encoding="UTF-8"?>
<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-8" Name="CWE" Version="9.9" Date="2026-01-01">
 <Weaknesses>
  <Weakness ID="11" Name="Good" Abstraction="Base" Status="Draft"><Description>Ok.</Description>
   <Mapping_Notes><Usage>Allowed</Usage></Mapping_Notes></Weakness>
  <Weakness ID="12" Name="Broad" Abstraction="Class" Status="Draft"><Description>Broad.</Description>
   <Mapping_Notes><Usage>Discouraged</Usage></Mapping_Notes></Weakness>
  <Weakness ID="13" Name="Review" Abstraction="Base" Status="Draft"><Description>R.</Description>
   <Mapping_Notes><Usage>Allowed-with-Review</Usage></Mapping_Notes></Weakness>
  <Weakness ID="14" Name="Pillar" Abstraction="Pillar" Status="Stable"><Description>P.</Description>
   <Mapping_Notes><Usage>Prohibited</Usage></Mapping_Notes></Weakness>
  <Weakness ID="15" Name="DEPRECATED: Old" Abstraction="Base" Status="Deprecated">
   <Description>This entry has been deprecated because it was a duplicate of CWE-11.
    See CWE-11 and CWE-13.</Description>
   <Mapping_Notes><Usage>Prohibited</Usage></Mapping_Notes></Weakness>
 </Weaknesses>
 <Groupings><Grouping ID="20" Name="A grouping" Status="Draft"><Summary>Group.</Summary>
   <Mapping_Notes><Usage>Prohibited</Usage></Mapping_Notes></Grouping></Groupings>
 <Views><View ID="30" Name="A view" Type="Graph" Status="Draft"><Objective>View.</Objective></View></Views>
</Weakness_Catalog>"""


def test_cwe_entries_kinds_usage_and_deprecation_guidance() -> None:
    cat = parse(official_like("cwe_xml", "xml-zip", kind="weaknesses", version="9.9"), _zip("c.xml", CWE5), "0" * 64)
    kinds = {i.id: i.tags[0] for i in cat.items}
    assert kinds == {
        "CWE-11": "weakness",
        "CWE-12": "weakness",
        "CWE-13": "weakness",
        "CWE-14": "weakness",
        "CWE-15": "weakness",
        "CWE-20": "grouping",
        "CWE-30": "view",
    }
    assert cat.item("CWE-15").refs["deprecation_references"] == ("CWE-11", "CWE-13")  # type: ignore[union-attr]
    v = {c: check_classification(cat, c) for c in ("CWE-11", "CWE-12", "CWE-13", "CWE-14", "CWE-15", "CWE-20")}
    assert v["CWE-11"].verdict is CweVerdict.ACCEPTED
    assert v["CWE-12"].verdict is CweVerdict.DISCOURAGED and v["CWE-12"].usable
    assert v["CWE-13"].verdict is CweVerdict.ACCEPTED_WITH_REVIEW
    assert v["CWE-14"].verdict is CweVerdict.REFUSED and "Prohibited" in v["CWE-14"].reason
    assert v["CWE-15"].verdict is CweVerdict.REFUSED and "CWE-11" in v["CWE-15"].reason
    assert v["CWE-15"].deprecation_references == ("CWE-11", "CWE-13")
    assert v["CWE-20"].verdict is CweVerdict.REFUSED and "grouping" in v["CWE-20"].reason
    assert check_classification(cat, "CWE-30").verdict is CweVerdict.REFUSED
    assert check_classification(cat, "CWE-99").verdict is CweVerdict.REFUSED
    assert check_classification(cat, "79").verdict is CweVerdict.REFUSED
    with pytest.raises(ValidationFailed, match="version"):
        parse(
            official_like("cwe_xml", "xml", kind="weaknesses", version="9.9"),
            CWE5.replace(b'Version="9.9" ', b""),
            "0" * 64,
        )


def test_cwe_view_release_must_match() -> None:
    d = official_like("cwe_view", "xml", kind="categories", parser_options={"view_id": "30", "cwe_release": "5.0"})
    with pytest.raises(ValidationFailed, match="release"):
        parse(d, CWE5, "0" * 64)


# ------------------------------------------------------------------------------ WSTG / MASVS

WSTG = {
    "categories": {
        "Input": {
            "id": "WSTG-INPV",
            "tests": [
                {"id": "WSTG-INPV-01", "name": "One", "reference": "https://example.invalid/1", "objectives": ["a"]},
                {"id": "WSTG-INPV-02", "name": "Two", "reference": "https://example.invalid/2", "objectives": []},
                {"id": "WSTG-INPV-02", "name": "Other", "reference": "https://example.invalid/3", "objectives": []},
            ],
        }
    }
}


def test_wstg_duplicate_official_ids_are_kept_ambiguous() -> None:
    cat = parse(official_like("wstg_checklist", "json", kind="test_ids"), json.dumps(WSTG).encode(), "0" * 64)
    assert [i.id for i in cat.items] == ["WSTG-INPV", "WSTG-INPV-01", "WSTG-INPV-02"]
    amb = cat.item("WSTG-INPV-02")
    assert amb is not None and "ambiguous-id" in amb.tags and amb.refs["names"] == ("Two", "Other")
    assert cat.data["ambiguous_ids"] == ["WSTG-INPV-02"]
    ms = MappingSet(
        mapping_set_id="safe-map",
        version="1",
        source="safe",
        from_catalog="x-test",
        from_version="1",
        to_catalog="x-test",
        to_version="1",
        provenance="test mapping",
        mappings=(Mapping(from_id="WSTG-INPV-01", to_id="WSTG-INPV-02", rationale="test"),),
    )
    with pytest.raises(ValueError, match="ambiguous"):
        ms.validate_against(cat, cat)


MASVS = b"""metadata:
  version: v9.1.0
groups:
- id: MASVS-STORAGE
  title: Storage
  controls:
  - id: MASVS-STORAGE-1
    statement: The app securely stores sensitive data.
"""


def test_masvs_parser_and_yaml_alias_refusal() -> None:
    cat = parse(official_like("masvs_yaml", "yaml", version="9.1.0"), MASVS, "0" * 64)
    assert [(i.id, bool(i.text)) for i in cat.items] == [("MASVS-STORAGE", False), ("MASVS-STORAGE-1", True)]
    with pytest.raises(ValidationFailed, match="version"):
        parse(official_like("masvs_yaml", "yaml", version="2.1.0"), MASVS, "0" * 64)
    bomb = b"a: &x [1, 2]\nb: [*x, *x]\n"
    with pytest.raises(ValidationFailed, match="aliases"):
        parse(official_like("masvs_yaml", "yaml", version="9.1.0"), bomb, "0" * 64)


# --------------------------------------------------------------------- SAFE-authored catalogs


def test_safe_authored_rules() -> None:
    with pytest.raises(ValueError, match="'safe-' prefix"):
        official_like("safe_controls_yaml", "yaml", catalog_id="safe-x")  # official authority cannot use safe-
    with pytest.raises(ValueError, match="'safe-' id prefix"):
        official_like("safe_controls_yaml", "yaml", authority="safe-authored")
    with pytest.raises(ValidationFailed, match="SAFE-authored"):
        parse(official_like("safe_controls_yaml", "yaml"), b"catalog_id: x-test\nversion: '1'\n", "0" * 64)


def _import_baselines(engine: Engine) -> None:
    store = CatalogStore(engine.layout.state_dir)
    conn = engine.conn()
    try:
        for cid in ("safe-macos-native-baseline", "safe-shell-launchagent-baseline"):
            assert store.import_packaged(conn, get_descriptor(cid)).status == "imported"
    finally:
        conn.close()


def test_packaged_baselines_import_and_are_labelled(engine: Engine) -> None:
    _import_baselines(engine)
    conn = engine.conn()
    try:
        mac = CatalogStore(engine.layout.state_dir).load(conn, "safe-macos-native-baseline", "1.2.1")
    finally:
        conn.close()
    assert mac.authority.value == "safe-authored" and not mac.synthetic
    controls = [i for i in mac.items if i.text]
    assert len(controls) == 30 and all(
        i.levels and i.tags[0] in ("static", "configuration", "dynamic", "manual") for i in controls
    )
    store = CatalogStore(engine.layout.state_dir)
    conn = engine.conn()
    try:
        for d in load_descriptors().values():
            if d.authority.value == "safe-authored":
                bad = d.model_copy(update={"parser_options": {"package_file": "../x.yaml"}})
                with pytest.raises(ValidationFailed):
                    store.import_packaged(conn, bad)
    finally:
        conn.close()


# ------------------------------------------------------------------------ profiles & binding


def test_packaged_profiles_are_valid() -> None:
    profiles = load_profiles()
    assert {"web-asvs-l1", "web-asvs-l2", "web-asvs-l3", "macos-native-app"} <= set(profiles)
    assert [profiles[f"web-asvs-l{n}"].selections[0].max_level for n in (1, 2, 3)] == [1, 2, 3]


def test_profile_binding_coverage_and_immutability(engine: Engine, target: str) -> None:
    _import_baselines(engine)
    sel = [CatalogSelection("safe-macos-native-baseline"), CatalogSelection("safe-shell-launchagent-baseline")]
    with pytest.raises(ValidationFailed, match="does not pin"):
        controller.create_assessment(
            engine, target, "quick", simulate=True, catalogs=sel[:1], applicability_profile="macos-native-app"
        )
    row, _ = controller.create_assessment(
        engine, target, "quick", simulate=True, catalogs=sel, applicability_profile="macos-native-app"
    )
    aid = row["id"]
    store = CatalogStore(engine.layout.state_dir)
    conn = engine.conn()
    try:
        cov = assessment_coverage(store, conn, aid, "safe-macos-native-baseline")
        s = cov.matrix.summary()
        assert s["selected"] == 30 and s["denominator"] == 30 and s["uncertain"] == 4  # L1+L2 controls (1.2.0: no L3)
        assert s["counts"]["NOT TESTED"] == 30 and s["verified"]["percent"] == "0.0"
        assert cov.binding["applicability_profile"]["profile_id"] == "macos-native-app"
        la = assessment_coverage(store, conn, aid, "safe-shell-launchagent-baseline").matrix.summary()
        assert la["selected"] == 18 and la["uncertain"] == 8  # SH L1+L2 10 (1.2.0 adds SH-10), LA L1+L2 8
        with pytest.raises(ValidationFailed, match="cannot be overridden"):
            assessment_coverage(store, conn, aid, "safe-macos-native-baseline", max_level=1)
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute("UPDATE assessment_profile_bindings SET profile_version='2' WHERE assessment_id=?", (aid,))
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute("DELETE FROM assessment_profile_bindings WHERE assessment_id=?", (aid,))
        first = coverage_json(cov.matrix, cov.binding)
        again = assessment_coverage(store, conn, aid, "safe-macos-native-baseline")
        assert coverage_json(again.matrix, again.binding) == first  # historical reproducibility
    finally:
        conn.close()
    st = controller.get_status(engine, aid)
    assert st["applicability_profile"]["profile_id"] == "macos-native-app"


# ----------------------------------------------------------------- installation & recovery


def test_interrupted_install_is_quarantined_and_recovered(engine: Engine) -> None:
    d = get_descriptor("safe-macos-native-baseline")
    store = CatalogStore(engine.layout.state_dir)
    orphan = store.root / d.catalog_id / d.version
    orphan.mkdir(parents=True)
    (orphan / "catalog.json").write_text("partial")
    conn = engine.conn()
    try:
        assert store.import_packaged(conn, d).status == "imported"
        detail = conn.execute(
            "SELECT detail FROM standards_import_log WHERE result='imported' AND catalog_id=?", (d.catalog_id,)
        ).fetchone()[0]
    finally:
        conn.close()
    assert detail.startswith("recovered:")
    quarantined = list((store.root / ".quarantine").iterdir())
    assert len(quarantined) == 1 and (quarantined[0] / "catalog.json").read_text() == "partial"
    assert not any((store.root / ".staging").iterdir())


def test_failed_commit_leaves_no_installed_files(engine: Engine, monkeypatch: pytest.MonkeyPatch) -> None:
    d = get_descriptor("safe-shell-launchagent-baseline")
    store = CatalogStore(engine.layout.state_dir)

    def boom() -> str:
        raise RuntimeError("simulated crash during commit")

    monkeypatch.setattr(store_mod, "now_iso", boom)
    conn = engine.conn()
    try:
        with pytest.raises(RuntimeError):
            store.import_packaged(conn, d)
        assert conn.execute("SELECT count(*) FROM standards_catalogs").fetchone()[0] == 0
        assert not (store.root / d.catalog_id / d.version).exists()
        monkeypatch.undo()
        assert store.import_packaged(conn, d).status == "imported"
    finally:
        conn.close()


def test_failed_staging_write_is_quarantined(engine: Engine, monkeypatch: pytest.MonkeyPatch) -> None:
    d = get_descriptor("safe-shell-launchagent-baseline")
    store = CatalogStore(engine.layout.state_dir)
    real = store_mod.atomic_write_private
    calls = {"n": 0}

    def flaky(path: Path, data: bytes) -> None:
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("simulated disk full")
        real(path, data)

    monkeypatch.setattr(store_mod, "atomic_write_private", flaky)
    conn = engine.conn()
    try:
        with pytest.raises(OSError):
            store.import_packaged(conn, d)
    finally:
        conn.close()
    assert not any((store.root / ".staging").iterdir())
    assert [q.name.split(".")[-2] for q in (store.root / ".quarantine").iterdir()] == ["incomplete"]
    assert not (store.root / d.catalog_id / d.version).exists()


def test_verify_detects_tampering(engine: Engine) -> None:
    _import_baselines(engine)
    store = CatalogStore(engine.layout.state_dir)
    conn = engine.conn()
    try:
        assert store.verify(conn) == []
        orig = store.root / "safe-macos-native-baseline" / "1.2.1" / "original.yaml"
        orig.write_bytes(orig.read_bytes() + b"# tampered\n")
        problems = store.verify(conn)
    finally:
        conn.close()
    assert problems == [{"catalog": "safe-macos-native-baseline@1.2.1", "problem": "original artifact hash mismatch"}]


def test_verify_handles_multi_file_bundles(engine: Engine) -> None:
    import hashlib

    from safe_framework.standards.models import composite_sha256

    parts = {"a.md": b"# X1:2099 Alpha\n\nbody\n", "b.md": b"# X2:2099 Beta\n"}
    hashes = [(n, hashlib.sha256(b).hexdigest()) for n, b in parts.items()]
    d = official_like(
        "markdown_categories",
        "markdown-bundle",
        kind="categories",
        components=[{"name": n, "source_url": f"https://example.invalid/{n}", "expected_sha256": h} for n, h in hashes],
        expected_sha256=composite_sha256(hashes),
        parser_options={"heading_pattern": r"^(?P<id>X\d:2099)\s+(?P<title>.+)$"},
        expected_item_count=2,
    )
    store = CatalogStore(engine.layout.state_dir)
    conn = engine.conn()
    try:
        store.import_components(conn, d, parts, retrieval="file", source="file:c")
        assert store.verify(conn) == []
    finally:
        conn.close()


def test_migration_failure_rolls_back_completely(tmp_path: Path) -> None:
    from safe_framework.store.db import connect

    bad = Migration(version=2, name="broken", statements=("CREATE TABLE half_done (x)", "CREATE TABLE ("))
    conn = connect(tmp_path / "s.db", create=True)
    try:
        migrate(conn, backups_dir=None, migrations=MIGRATIONS[:1])
        with pytest.raises(sqlite3.OperationalError):
            migrate(conn, backups_dir=None, migrations=(MIGRATIONS[0], bad))
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert "half_done" not in tables
        assert [r[0] for r in conn.execute("SELECT version FROM schema_migrations")] == [1]
    finally:
        conn.close()


# ----------------------------------------------------------------------------------- CLI & API


def test_cli_builtin_import_exports_verify_and_records(engine: Engine, target: str, tmp_path: Path) -> None:
    code, r = jrun("standards", "import", "safe-macos-native-baseline", "--builtin")
    assert code == 0 and r["status"] == "imported"
    code, lic = jrun("standards", "licences")
    assert code == 0 and {x["catalog_id"] for x in lic["catalogs"]} == set(load_descriptors())
    code, prof = jrun("standards", "profiles")
    assert code == 0 and any(p["profile_id"] == "web-asvs-l2" for p in prof["profiles"])
    code, st = jrun("assess", target, "--simulate", "--catalog", "safe-macos-native-baseline")
    aid = st["assessment_id"]
    code, _ = jrun(
        "standards",
        "uncertain",
        aid,
        "safe-macos-native-baseline",
        "SAFE-MAC-NET-3",
        "--reason",
        "listener unknown yet",
    )
    assert code == 0
    code, _ = jrun(
        "standards", "uncertain", aid, "safe-macos-native-baseline", "SAFE-MAC-NET", "--reason", "a section id"
    )
    assert code == 3  # sections are not requirements
    out_csv = tmp_path / "cov.csv"
    code, w = jrun(
        "standards",
        "coverage",
        aid,
        "--catalog",
        "safe-macos-native-baseline",
        "--format",
        "csv",
        "--output",
        str(out_csv),
    )
    assert code == 0 and w["written"] == "cov.csv" and out_csv.stat().st_mode & 0o077 == 0
    code, err = jrun(
        "standards",
        "coverage",
        aid,
        "--catalog",
        "safe-macos-native-baseline",
        "--format",
        "csv",
        "--output",
        str(out_csv),
    )
    assert code == 2 and "never overwritten" in err["error"]["message"]
    code, summ = jrun("standards", "coverage", aid, "--catalog", "safe-macos-native-baseline")
    assert summ["summary"]["uncertain"] == 1 and summ["summary"]["denominator"] == 30
    code, v = jrun("standards", "verify")
    assert code == 0 and v["problems"] == []


def test_api_standards_and_coverage_are_read_only_views(engine: Engine, target: str) -> None:
    from tests.test_api import launch, make_client

    _import_baselines(engine)
    row, _ = controller.create_assessment(
        engine, target, "quick", simulate=True, catalogs=[CatalogSelection("safe-macos-native-baseline")]
    )
    client = make_client(engine)
    launch(engine, client)
    r = client.get("/api/v1/standards")
    assert r.status_code == 200 and {d["catalog_id"] for d in r.json()["descriptors"]} == set(load_descriptors())
    r = client.get(f"/api/v1/assessments/{row['id']}/coverage", params={"catalog": "safe-macos-native-baseline"})
    assert r.status_code == 200 and r.json()["summary"]["denominator"] == 30
    r = client.get(
        f"/api/v1/assessments/{row['id']}/coverage", params={"catalog": "safe-macos-native-baseline", "format": "csv"}
    )
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert r.text.splitlines()[0].startswith('"assessment_id"')
    r = client.get(f"/api/v1/assessments/{row['id']}/coverage", params={"catalog": "../etc"})
    assert r.status_code == 400
    assert client.post("/api/v1/standards").status_code in (403, 405)  # no mutation through the API


def test_archived_catalogs_remain_reproducible() -> None:
    """M8 (AC-M3-11): every superseded version (1.1.0, 1.2.0) ships unchanged; its bytes still match the hash its
    archived descriptor pinned, so assessments pinned to an older version stay re-verifiable."""
    import hashlib
    from importlib import resources

    from safe_framework.standards.descriptors import archived_descriptor, load_descriptors

    for cid, version, count in (
        ("safe-macos-native-baseline", "1.1.0", 35),
        ("safe-shell-launchagent-baseline", "1.1.0", 20),
        ("safe-macos-native-baseline", "1.2.0", 37),
        ("safe-shell-launchagent-baseline", "1.2.0", 21),
    ):
        d = archived_descriptor(cid, version)
        data = (
            resources.files("safe_framework.standards") / "authored" / d.parser_options["package_file"]
        ).read_bytes()
        assert hashlib.sha256(data).hexdigest() == d.expected_sha256, (cid, version)
        assert d.expected_item_count == count
        assert load_descriptors()[cid].version == "1.2.1"  # new assessments get the current version
