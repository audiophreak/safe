"""CLI for the M2 standards engine and schema export."""

from __future__ import annotations

from pathlib import Path

from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.standards.store import CatalogSelection
from tests.test_cli import jrun, run
from tests.test_m2_standards import descriptor, imp, synthetic_catalog

REPO = Path(__file__).resolve().parent.parent


def test_standards_list_shows_unpinned_descriptors(engine: Engine) -> None:
    code, data = jrun("standards", "list")
    assert code == 0
    ids = {d["catalog_id"]: d for d in data["descriptors"]}
    assert "owasp-asvs" in ids and data["imported"] == []
    human = run("standards", "list")
    assert "UNPINNED" in human.stdout or "pinned" in human.stdout


def test_import_refuses_a_file_that_is_not_the_official_artifact(engine: Engine, tmp_path: Path) -> None:
    f = tmp_path / "asvs.csv"
    f.write_text("req_id,req_description,L\nV1.1.1,x,1\n")
    code, data = jrun("standards", "import", "owasp-asvs", "--from-file", str(f))
    assert data["error"]["code"] == "catalog_hash_mismatch" and code == 6  # descriptor is pinned
    code, data = jrun("standards", "import", "owasp-asvs")
    assert code == 2 and "exactly one" in data["error"]["message"]
    code, data = jrun("standards", "import", "no-such-catalog", "--fetch")
    assert code == 3


def test_coverage_and_exclusions_cli(engine: Engine, target: str) -> None:
    data = synthetic_catalog()
    imp(engine, descriptor(data), data)
    row, _ = controller.create_assessment(
        engine,
        target,
        "quick",
        simulate=True,
        catalogs=[CatalogSelection("synthetic-reqs")],
        allow_synthetic_catalogs=True,
    )
    aid = row["id"]
    code, cov = jrun("standards", "coverage", aid, "--catalog", "synthetic-reqs")
    counts = cov["summary"]["counts"]
    assert code == 0 and counts["NOT TESTED"] == 6 and counts["PASS"] == 0 and cov["binding"]["synthetic_catalog"]
    assert cov["summary"]["denominator"] == 6 and cov["summary"]["verified"]["percent"] == "0.0"
    code, _ = jrun("standards", "exclude", aid, "synthetic-reqs", "S1.1.1", "--justification", "not part of product")
    assert code == 0
    code, cov = jrun("standards", "coverage", aid, "--catalog", "synthetic-reqs", "--max-level", "1")
    assert cov["summary"]["counts"] == {
        "PASS": 0,
        "FAIL": 0,
        "PARTIALLY VERIFIED": 0,
        "NOT TESTED": 1,
        "NOT APPLICABLE": 1,
    }
    code, err = jrun("standards", "exclude", aid, "synthetic-reqs", "S2.1.1", "--justification", "short")
    assert code == 2
    code, err = jrun("standards", "coverage", aid, "--catalog", "owasp-asvs")
    assert code == 3 and err["error"]["code"] == "catalog_not_pinned"


def test_assess_catalog_flags(engine: Engine, target: str) -> None:
    data = synthetic_catalog()
    imp(engine, descriptor(data), data)
    code, err = jrun("assess", target, "--simulate", "--catalog", "synthetic-reqs")
    assert code == 2 and err["error"]["code"] == "catalog_synthetic"
    code, st = jrun("assess", target, "--simulate", "--catalog", "synthetic-reqs@1.0", "--allow-synthetic-catalog")
    assert code == 0 and st["catalog_pins"][0]["version"] == "1.0"
    controller.stop_assessment(engine, st["assessment_id"])


def test_cvss_requires_imported_official_tables(engine: Engine) -> None:
    code, err = jrun("standards", "cvss", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    assert code == 3 and "not imported" in err["error"]["message"]


def test_schemas_export_check_clean() -> None:
    r = run("schemas", "export", "--check", "--dir", str(REPO / "schemas"))
    assert r.exit_code == 0, r.stdout


def test_schemas_export_writes_and_detects_drift(tmp_path: Path) -> None:
    r = run("schemas", "export", "--dir", str(tmp_path))
    assert r.exit_code == 0 and "wrote target-identity.schema.json" in r.stdout
    (tmp_path / "target-identity.schema.json").write_text("{}")
    (tmp_path / "stale.schema.json").write_text("{}")
    r = run("schemas", "export", "--check", "--dir", str(tmp_path))
    assert r.exit_code == 1 and "target-identity" in r.stdout and "stale" in r.stdout
