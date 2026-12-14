"""M3 acceptance tests with the real, pinned scanners (sandboxed) on synthetic reference fixtures.

Requires the tools installed by ``safe tools install --all``: ``SAFE_TEST_TOOLS_DIR`` or the default
``~/Library/Application Support/SAFE/tools``. Without them every test here is SKIPPED and reported
as not validated. Only generated synthetic fixtures are scanned.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.paths import Layout
from safe_framework.policy.targets import register_target
from safe_framework.scanners.findings import findings_document
from safe_framework.scanners.interop import to_sarif, validate_cyclonedx, validate_sarif
from safe_framework.scanners.sandbox import sandbox_available
from safe_framework.scanners.toolchain import ENV_TOOLS_DIR, discover, load_manifest
from safe_framework.standards.assessment import assessment_coverage
from safe_framework.standards.descriptors import get_descriptor
from safe_framework.standards.store import CatalogSelection, CatalogStore
from tests.conftest import FINAL, wait_for
from tests.m3_fixtures import Fixture, _synthetic_secrets, build_app, build_oci, build_source, detection_metrics

TOOLS = Path(os.environ.get("SAFE_TEST_TOOLS_DIR", str(Path.home() / "Library/Application Support/SAFE/tools")))


def _tools_reason() -> str | None:
    if sandbox_available() is not None:
        return sandbox_available()
    if not TOOLS.is_dir():
        return f"scanner tools not installed at {TOOLS}"
    os.environ[ENV_TOOLS_DIR] = str(TOOLS)
    try:
        lay = Layout(TOOLS.parent, TOOLS.parent)
        missing = [t.id for t in load_manifest().tools if discover(lay, t)[1] is None]
    finally:
        del os.environ[ENV_TOOLS_DIR]
    return f"scanner tools missing or unverified: {missing}" if missing else None


_why = _tools_reason()
pytestmark = pytest.mark.skipif(_why is not None, reason=f"{_why}: M3 real-scanner tests NOT validated")


@pytest.fixture
def tools(monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv(ENV_TOOLS_DIR, str(TOOLS))
    return TOOLS


def _register(engine: Engine, fx: Fixture, name: str, **kw: Any) -> None:
    conn = engine.conn()
    try:
        register_target(conn, engine.layout, str(fx.root), name, attested=True, **kw)
    finally:
        conn.close()


def run_static(
    engine: Engine, target: str, depth: str = "quick", catalogs: tuple[str, ...] = (), key: str | None = None
) -> str:
    row, _ = controller.create_assessment(
        engine,
        target,
        depth,
        simulate=False,
        static=True,
        catalogs=[CatalogSelection(c) for c in catalogs],
        idempotency_key=key,
    )
    controller.start_assessment(engine, row["id"], foreground=True)
    controller.run_foreground(engine, row["id"])
    st = controller.get_status(engine, row["id"])
    assert st["state"] in FINAL, st["state"]
    return str(row["id"])


def results(engine: Engine, aid: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    conn = engine.conn()
    try:
        doc = findings_document(conn, aid)
        controls = [dict(r) for r in conn.execute("SELECT * FROM control_results WHERE assessment_id=?", (aid,))]
    finally:
        conn.close()
    return doc, controls


def _baselines(engine: Engine) -> tuple[str, ...]:
    store = CatalogStore(engine.layout.state_dir)
    conn = engine.conn()
    try:
        for cid in ("safe-macos-native-baseline", "safe-shell-launchagent-baseline"):
            store.import_packaged(conn, get_descriptor(cid))
    finally:
        conn.close()
    return ("safe-macos-native-baseline", "safe-shell-launchagent-baseline")


# ----------------------------------------------------------------------------------- AC-M3-02


def test_quick_depth_detects_all_deterministic_ground_truth(engine: Engine, tools: Path, tmp_path: Path) -> None:
    fx = build_source(tmp_path, vulnerable=True)
    _register(engine, fx, "m3v")
    aid = run_static(engine, "m3v", "quick")
    doc, controls = results(engine, aid)
    metrics = detection_metrics(fx, doc["findings"], controls)
    assert metrics["missed"] == [], metrics
    st = controller.get_status(engine, aid)
    assert st["state"] == "COMPLETED_WITH_LIMITATIONS" and st["outcome"]["security_verdict"] == "NOT_ASSESSED"
    outcomes = {r["adapter_id"]: r["outcome"] for r in doc["scanner_runs"]}
    assert outcomes == {
        "gitleaks": "succeeded_findings",
        "gitleaks-history": "succeeded_clean",  # M7: single-commit fixture, no historical blobs
        "osv-scanner": "succeeded_findings",
        "semgrep": "succeeded_findings",
        "shellcheck": "succeeded_findings",
        "safe-native": "succeeded_findings",
        "osv-os": "unsupported",  # M8 TOOL-05: no OS package database or image layout in this fixture
        "semgrep-iac": "unsupported",  # M8 TOOL-05: no Dockerfile/Compose/Kubernetes/Terraform file
    }
    # target-controlled configuration was ignored (it would otherwise have hidden these findings)
    gl = next(r for r in doc["scanner_runs"] if r["adapter_id"] == "gitleaks")
    assert gl["coverage"]["target_config_excluded"] == [".gitleaksignore"]


def test_hardened_twin_has_none_of_the_planted_conditions(engine: Engine, tools: Path, tmp_path: Path) -> None:
    vuln = build_source(tmp_path / "v", vulnerable=True) if (tmp_path / "v").mkdir() is None else None
    hard = build_source(tmp_path / "h", vulnerable=False) if (tmp_path / "h").mkdir() is None else None
    assert vuln is not None and hard is not None
    _register(engine, hard, "m3h")
    aid = run_static(engine, "m3h", "standard")
    doc, controls = results(engine, aid)
    planted = Fixture(hard.name, hard.root, truths=vuln.truths)
    m = detection_metrics(planted, doc["findings"], controls)
    # every planted condition is absent on the hardened twin, i.e. all are "missed"
    assert sorted(m["missed"]) == sorted(t.key for t in vuln.truths), m  # type: ignore[arg-type]
    assert not [f for f in doc["findings"] if f["discipline"] == "secrets"]
    # Everything else reported on the hardened twin is a measured false positive (audit-level rules on
    # correct code) or a fixture artifact; the exact set is pinned so any change is visible.
    observed = {
        (str(f["detail"]["tool"]), str(f["detail"]["rule"]).rsplit(".", 1)[-1], f["path"], f["start_line"])
        for f in doc["findings"]
        if f["discipline"] != "sca"
    }
    assert observed == KNOWN_HARDENED_FALSE_POSITIVES, observed
    # SCA findings here are genuine advisories published for the pinned "safe" versions in today's
    # offline database snapshot (not false positives); they never include the planted CVEs (checked above).


#: Measured false positives on the hardened fixture (see docs/m3-implementation.md, fixture results).
KNOWN_HARDENED_FALSE_POSITIVES = {
    ("semgrep", "dangerous-subprocess-use", "app/app.py", 16),  # list-argument subprocess.run (audit rule)
    # 1.2.0 improvement cycle: the style rule use-raise-for-status (best-practice category) is no longer reported, and
    # the B404 import notice is folded into the call-level B603 finding of the same file (native deduplication).
    ("bandit", "B603", "app/app.py", 16),  # subprocess without shell (informational)
    ("shellcheck", "SC1010", "scripts/deploy.sh", 10),  # "done" as an echo argument
    ("safe-native", "strict_mode", "bin/git", None),  # fixture's exec-probe script (true finding)
}


# ----------------------------------------------------------------------------------- AC-M3-03


def test_normalized_output_reproducible_across_three_runs(engine: Engine, tools: Path, tmp_path: Path) -> None:
    fx = build_source(tmp_path, vulnerable=True)
    _register(engine, fx, "m3r")
    projections = []
    for i in range(3):
        aid = run_static(engine, "m3r", "quick", key=f"repro-{i}")
        doc, controls = results(engine, aid)
        projections.append(
            json.dumps(
                {
                    "findings": [
                        {
                            k: f[k]
                            for k in (
                                "id",
                                "fingerprint",
                                "kind",
                                "discipline",
                                "title",
                                "severity",
                                "path",
                                "start_line",
                                "cwe_claimed",
                                "cve",
                            )
                        }
                        | {"obs": len(f["observations"])}
                        for f in doc["findings"]
                    ],
                    "controls": sorted((c["check_id"], c["path"], c["outcome"], c["detail"]) for c in controls),
                    "runs": sorted((r["adapter_id"], r["outcome"], r["reason"]) for r in doc["scanner_runs"]),
                },
                sort_keys=True,
            )
        )
    assert projections[0] == projections[1] == projections[2]


# ----------------------------------------------------------------------------------- AC-M3-04


def test_missing_tools_mean_not_tested_and_limitations(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ENV_TOOLS_DIR, str(tmp_path / "no-tools"))
    fx = build_source(tmp_path, vulnerable=True)
    _register(engine, fx, "m3m")
    aid = run_static(engine, "m3m", "quick", catalogs=_baselines(engine))
    doc, _ = results(engine, aid)
    outcomes = {r["adapter_id"]: r["outcome"] for r in doc["scanner_runs"]}
    assert all(outcomes[a] == "unavailable" for a in ("gitleaks", "osv-scanner", "semgrep", "shellcheck"))
    assert outcomes["safe-native"] == "succeeded_findings"  # needs no external tool
    st = controller.get_status(engine, aid)
    assert st["state"] == "COMPLETED_WITH_LIMITATIONS"
    assert any("gitleaks: unavailable" in lim for lim in st["outcome"]["limitations"])
    conn = engine.conn()
    try:
        cov = assessment_coverage(CatalogStore(engine.layout.state_dir), conn, aid, "safe-macos-native-baseline")
    finally:
        conn.close()
    states = {r.requirement_id: r.state.value for r in cov.matrix.rows}
    assert states["SAFE-MAC-DATA-2"] == "NOT TESTED"  # secrets check unavailable → never PASS


# ----------------------------------------------------------------------------------- AC-M3-06


def test_sbom_validates_against_cyclonedx_1_7(engine: Engine, tools: Path, tmp_path: Path) -> None:
    fx = build_source(tmp_path, vulnerable=True)
    _register(engine, fx, "m3s")
    aid = run_static(engine, "m3s", "standard")
    doc, _ = results(engine, aid)
    syft = next(r for r in doc["scanner_runs"] if r["adapter_id"] == "syft")
    assert syft["outcome"] == "succeeded_clean"
    assert syft["coverage"]["sbom_schema_validation"].startswith("valid"), syft["coverage"]
    lay = Layout(engine.layout.state_dir, engine.layout.evidence_dir)
    assert validate_cyclonedx(lay, {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": "nope"})


# ------------------------------------------------------------------- AC-M3-10/11 with coverage


def test_baseline_coverage_from_checks(engine: Engine, tools: Path, tmp_path: Path) -> None:
    (tmp_path / "v").mkdir()
    (tmp_path / "h").mkdir()
    vuln, hard = build_source(tmp_path / "v", vulnerable=True), build_source(tmp_path / "h", vulnerable=False)
    _register(engine, vuln, "cv")
    _register(engine, hard, "ch")
    cats = _baselines(engine)
    store = CatalogStore(engine.layout.state_dir)
    states: dict[str, dict[str, str]] = {}
    for name in ("cv", "ch"):
        aid = run_static(engine, name, "quick", catalogs=cats)
        conn = engine.conn()
        try:
            for cid in cats:
                m = assessment_coverage(store, conn, aid, cid).matrix
                states[f"{name}:{cid}"] = {r.requirement_id: r.state.value for r in m.rows}
                assert all(r.state.value != "PASS" or r.evidence_ids for r in m.rows)
        finally:
            conn.close()
    mac_v, mac_h = states["cv:safe-macos-native-baseline"], states["ch:safe-macos-native-baseline"]
    # 1.2.0 (AC-M3-11): a global ATS check alone is partial, so a clean result is no longer PASS
    assert mac_v["SAFE-MAC-NET-1"] == "FAIL" and mac_h["SAFE-MAC-NET-1"] == "PARTIALLY VERIFIED"
    assert mac_v["SAFE-MAC-DATA-2"] == "FAIL" and mac_h["SAFE-MAC-DATA-2"] == "PARTIALLY VERIFIED"  # clean ≠ PASS
    assert mac_h["SAFE-MAC-SIGN-3"] == "NOT TESTED"  # needs an artifact; source snapshot cannot verify it
    sh_v, sh_h = states["cv:safe-shell-launchagent-baseline"], states["ch:safe-shell-launchagent-baseline"]
    assert sh_v["SAFE-LA-2"] == "FAIL" and sh_h["SAFE-LA-2"] == "PARTIALLY VERIFIED"
    assert sh_v["SAFE-SH-3"] == "FAIL" and sh_h["SAFE-SH-3"] == "PARTIALLY VERIFIED"
    assert sh_h["SAFE-LA-1"] == "NOT TESTED"


# --------------------------------------------------------------------------- secrets & evidence


def test_secrets_are_redacted_everywhere(engine: Engine, tools: Path, tmp_path: Path) -> None:
    fx = build_source(tmp_path, vulnerable=True)
    _register(engine, fx, "m3x")
    aid = run_static(engine, "m3x", "quick")
    secrets = _synthetic_secrets()
    needles = [secrets["aws"], secrets["github"], secrets["pem"].splitlines()[1][:40]]
    conn = engine.conn()
    try:
        dump = "\n".join(conn.iterdump())
        doc = findings_document(conn, aid)
        evid = conn.execute("SELECT relpath, sha256 FROM evidence WHERE assessment_id=?", (aid,)).fetchall()
    finally:
        conn.close()
    sarif = json.dumps(to_sarif(doc))
    adir = engine.layout.assessment_dir(aid)
    evidence_text = ""
    for e in evid:
        p = adir / "evidence" / e["relpath"] if (adir / "evidence" / e["relpath"]).exists() else adir / e["relpath"]
        data = p.read_bytes()
        import hashlib

        assert hashlib.sha256(data).hexdigest() == e["sha256"]  # evidence integrity
        evidence_text += data.decode("utf-8", "replace")
    for n in needles:
        assert n not in dump and n not in sarif and n not in json.dumps(doc) and n not in evidence_text
    assert validate_sarif(Layout(engine.layout.state_dir, engine.layout.evidence_dir), to_sarif(doc)) == []


# --------------------------------------------------------------------------- artifact & image


def test_macos_app_artifact_checks(engine: Engine, tools: Path, tmp_path: Path) -> None:
    vuln = build_app(tmp_path, vulnerable=True)
    hard = build_app(tmp_path, vulnerable=False)
    if vuln is None or hard is None:
        pytest.skip("clang or codesign unavailable: artifact signing checks NOT validated")
    _register(engine, vuln, "appv", kind="artifact")
    _register(engine, hard, "apph", kind="artifact")
    by: dict[str, dict[tuple[str, str], str]] = {}
    for name in ("appv", "apph"):
        aid = run_static(engine, name, "quick")
        _, controls = results(engine, aid)
        by[name] = {(c["check_id"], c["path"]): c["outcome"] for c in controls}
    exe = "Contents/MacOS/fixture"
    for check in (
        "macos.codesign.hardened_runtime",
        "macos.entitlements.debuggable",
        "macos.entitlements.runtime_exceptions",
        "macos.entitlements.app_sandbox",
    ):
        assert by["appv"][(check, exe)] == "fail" and by["apph"][(check, exe)] == "pass", check
    assert by["appv"][("macos.infoplist.ats", "Contents/Info.plist")] == "fail"
    assert by["apph"][("macos.codesign.verify", ".")] == "pass"
    # ad-hoc signed fixtures cannot be notarized: reported, never assumed
    assert by["apph"][("macos.codesign.stapled_ticket", exe)] == "fail"


def test_container_image_target(engine: Engine, tools: Path, tmp_path: Path) -> None:
    fx = build_oci(tmp_path)
    _register(engine, fx, "img", kind="container_image", image_ref="1.0")
    aid = run_static(engine, "img", "standard")
    doc, _ = results(engine, aid)
    runs = {r["adapter_id"]: r for r in doc["scanner_runs"]}
    assert runs["osv-scanner"]["outcome"] == "unsupported"
    assert runs["syft"]["outcome"] == "succeeded_clean" and runs["syft"]["coverage"]["components"] >= 1
    st = controller.get_status(engine, aid)
    assert st["snapshot_commit"].startswith("container_image:sha256:")


# ------------------------------------------------------------------------------ cancellation


def test_stop_during_a_real_scan_leaves_nothing_running(engine: Engine, tools: Path, tmp_path: Path) -> None:
    fx = build_source(tmp_path, vulnerable=True)
    _register(engine, fx, "m3c")
    row, _ = controller.create_assessment(engine, "m3c", "standard", simulate=False, static=True)
    aid = row["id"]
    controller.start_assessment(engine, aid)

    def scanning() -> bool:
        conn = engine.conn()
        try:
            return (
                conn.execute(
                    "SELECT 1 FROM work_units WHERE assessment_id=? AND state='RUNNING' AND adapter LIKE 'scan:%'",
                    (aid,),
                ).fetchone()
                is not None
            )
        finally:
            conn.close()

    assert wait_for(scanning, 120, 0.05)
    controller.stop_assessment(engine, aid, wait=True, grace=2.0)
    assert wait_for(lambda: controller.get_status(engine, aid)["state"] in FINAL, 120, 0.2)
    st = controller.get_status(engine, aid)
    assert st["state"] in ("STOPPED", "COMPLETED_WITH_LIMITATIONS"), st["state"]
    time.sleep(0.5)
    adir = str(engine.layout.assessment_dir(aid))
    ps = subprocess.run(["/bin/ps", "-axo", "pid=,command="], capture_output=True, text=True, check=True).stdout
    assert not [line for line in ps.splitlines() if adir in line], "assessment-owned processes left running"


# --------------------------------------------------------------------------- R4 (1.2.0): ASVS verification


def _asvs(engine: Engine) -> tuple[str, ...]:
    """The official ASVS 5.0.0 when the owner's artifacts are provided, else an ASVS-5.0.0-shaped synthetic catalog."""
    from safe_framework.standards.descriptors import get_descriptor
    from tests.test_r4_standards_verification import synthetic_asvs

    store = CatalogStore(engine.layout.state_dir)
    root = os.environ.get("SAFE_OFFICIAL_ARTIFACTS")
    conn = engine.conn()
    try:
        if root and (Path(root) / "owasp-asvs-5.0.0.csv").is_file():
            data = (Path(root) / "owasp-asvs-5.0.0.csv").read_bytes()
            store.import_artifact(conn, get_descriptor("owasp-asvs"), data, retrieval="file", source="official")
        else:
            cat = synthetic_asvs()
            lines = ["chapter_id,chapter_name,section_id,section_name,req_id,req_description,L"]
            for i in cat.items:
                ch, sec = i.id.split(".")[0], ".".join(i.id.split(".")[:2])
                lines.append(f"V{ch},C{ch},V{sec},S{sec},V{i.id},{i.text},1")
            from tests.test_m2_standards import official_like

            data = ("\n".join(lines) + "\n").encode()
            d = official_like(
                "asvs_csv",
                "csv",
                catalog_id="owasp-asvs",
                version="5.0.0",
                expected_sha256=hashlib.sha256(data).hexdigest(),
            )
            store.import_artifact(conn, d, data, retrieval="file", source="synthetic")
    finally:
        conn.close()
    return ("owasp-asvs",)


def test_asvs_requirement_verification_on_vulnerable_and_hardened_twins(
    engine: Engine, tools: Path, tmp_path: Path
) -> None:
    """Development fixtures only (never the held-out sets): scanner evidence drives FAIL / PARTIALLY VERIFIED; a clean
    result is never PASS; requirements without a SAFE method stay NOT TESTED."""
    (tmp_path / "v").mkdir()
    (tmp_path / "h").mkdir()
    vuln, hard = build_source(tmp_path / "v", vulnerable=True), build_source(tmp_path / "h", vulnerable=False)
    _register(engine, vuln, "av")
    _register(engine, hard, "ah")
    cats = _asvs(engine)
    store = CatalogStore(engine.layout.state_dir)
    states: dict[str, dict[str, str]] = {}
    for name in ("av", "ah"):
        aid = run_static(engine, name, "quick", catalogs=cats)
        conn = engine.conn()
        try:
            cov = assessment_coverage(store, conn, aid, "owasp-asvs")
        finally:
            conn.close()
        assert cov.binding["verification_methods"]["applied"] is True
        states[name] = {r.requirement_id: r.state.value for r in cov.matrix.rows}
        assert "PASS" not in states[name].values()
    v, h = states["av"], states["ah"]
    for req in ("1.2.4", "1.2.5", "1.3.2", "1.5.2", "12.3.2", "13.3.1", "15.2.1"):
        assert v[req] == "FAIL", (req, v[req])
    for req in ("1.2.4", "1.2.5", "1.3.2", "1.5.2", "12.3.2", "13.3.1"):
        assert h[req] == "PARTIALLY VERIFIED", (req, h[req])
    assert v["6.2.1"] == h["6.2.1"] == "NOT TESTED"  # no SAFE method (authentication)
