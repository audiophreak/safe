"""M7 reports and governance against synthetic seeded assessments (AC-M7-02…09, report security).

Covers: consistency across JSON/SARIF/Markdown/HTML/CSV, schema validation, evidence-class separation, hostile
content inertness, formula injection, secret and identifier redaction (private and shareable), export
permissions and manifest, tamper detection (`safe verify`), audit chain, risk acceptance rules and expiry,
owner-only governance, remediation verification and discipline selection.
"""

from __future__ import annotations

import csv
import io
import json
import os
import sqlite3
import stat
from pathlib import Path

import jsonschema
import pytest
from typer.testing import CliRunner

from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.errors import AuthorizationDenied, Conflict, NotFound, ValidationFailed
from safe_framework.governance import store as gov
from safe_framework.governance.model import DEFAULT_POLICY, evaluate
from safe_framework.reporting.build import build_report
from safe_framework.reporting.collect import collect_controls, collect_findings
from safe_framework.reporting.export import export_reports, verify_assessment
from safe_framework.reporting.render import cell, md, render, to_csv, to_html, to_markdown, to_sarif
from safe_framework.reporting.schema import REPORT_SCHEMA
from safe_framework.standards.store import CatalogStore
from tests.m7_fixtures import FORMULA, HOSTILE, SECRET, seed

OWNER = gov.OwnerActor("cli")


def _conn(engine: Engine) -> sqlite3.Connection:
    return engine.conn()


def _owner(engine: Engine) -> Engine:
    engine.config = engine.config.model_copy(
        update={"governance": engine.config.governance.model_copy(update={"owner_identity": "Release Owner"})}
    )
    return engine


# ------------------------------------------------------------------------------------------ document and formats
def test_evidence_classes_are_separated_and_model_agreement_is_not_verification(engine: Engine, tmp_path: Path) -> None:
    s = seed(engine, tmp_path)
    doc = build_report(engine, s["aid"])
    cls = {f["ref"]: f["confirmation_class"] for f in doc["findings"]}
    r = s["refs"]
    assert cls[r["static_confirmed"]] == "source_confirmed"
    assert cls[r["static_scanner"]] == "suspected"
    assert cls[r["ai_supported"]] == "source_supported"
    assert cls[r["ai_corroborated"]] == "model_corroborated"
    assert cls[r["runtime_confirmed"]] == "runtime_confirmed"
    assert cls[r["runtime_awaiting"]] == "suspected"
    assert cls[r["runtime_refuted"]] == "refuted"
    awaiting = {f["ref"] for f in doc["findings"] if f["awaiting_validation"]}
    assert awaiting == {r["runtime_awaiting"]}
    gate = doc["release"]["gate"]
    # established high findings block; the model-corroborated critical is only "insufficient evidence"
    assert gate["decision"] == "NO-GO"
    codes = {x["code"]: x["refs"] for x in gate["reasons"]}
    assert set(codes["established_blocking_findings"]) == {r["static_confirmed"], r["runtime_confirmed"]}
    assert r["ai_corroborated"] in codes["unverified_critical_findings"]
    assert r["runtime_awaiting"] in codes["awaiting_validation"]
    assert r["runtime_refuted"] not in json.dumps(gate["reasons"])
    # verification coverage figures carry denominators; production applicability reported for runtime findings
    assert all(p["applicability"] for p in doc["production_applicability"])
    jsonschema.validate(doc, REPORT_SCHEMA)


def test_all_formats_are_consistent(engine: Engine, tmp_path: Path) -> None:
    s = seed(engine, tmp_path)
    doc = build_report(engine, s["aid"])
    refs = {f["ref"] for f in doc["findings"]}
    assert len(refs) == 7
    sarif = json.loads(to_sarif(doc))
    sarif_refs = {x["partialFingerprints"]["safeRef/v1"] for x in sarif["runs"][0]["results"]}
    rows = list(csv.DictReader(io.StringIO(to_csv(doc))))
    md_text, html_text = to_markdown(doc), to_html(doc)
    assert sarif_refs == refs == {r["ref"] for r in rows}
    for ref in refs:
        assert md(ref, 120) in md_text
        assert ref in html_text
    decision = doc["executive_summary"]["release_decision"]
    assert sarif["runs"][0]["properties"]["releaseDecision"] == decision
    assert f"Release decision: {decision}" in md_text.replace("\\", "") and decision in html_text
    # per-class counts agree between JSON and CSV
    by_csv: dict[str, int] = {}
    for row in rows:
        by_csv[row["confirmation_class"]] = by_csv.get(row["confirmation_class"], 0) + 1
    assert by_csv == {c: n for c, n in doc["executive_summary"]["findings_by_class"].items() if n}
    # SARIF kinds follow the evidence classes; refuted findings are notApplicable, never failures
    kinds = {x["properties"]["safeRef"]: x["kind"] for x in sarif["runs"][0]["results"]}
    assert kinds[s["refs"]["runtime_confirmed"]] == "fail" and kinds[s["refs"]["ai_corroborated"]] == "review"
    assert kinds[s["refs"]["runtime_refuted"]] == "notApplicable"


TOOLS = Path(os.environ.get("SAFE_TEST_TOOLS_DIR", str(Path.home() / "Library/Application Support/SAFE/tools")))


def _sarif_schema_available() -> str | None:
    from safe_framework.paths import Layout
    from safe_framework.scanners.interop import sarif_validator
    from safe_framework.scanners.toolchain import ENV_TOOLS_DIR

    if not TOOLS.is_dir():
        return "SAFE tools directory with the official SARIF schema not present"
    os.environ[ENV_TOOLS_DIR] = str(TOOLS)
    try:
        sarif_validator(Layout(TOOLS.parent, TOOLS.parent))
    except Exception as exc:
        return f"official SARIF 2.1.0 schema unavailable ({exc.__class__.__name__})"
    finally:
        del os.environ[ENV_TOOLS_DIR]
    return None


_no_sarif = _sarif_schema_available()


@pytest.mark.skipif(_no_sarif is not None, reason=f"{_no_sarif}: SARIF schema validation NOT validated")
def test_sarif_validates_against_the_official_2_1_0_schema(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from safe_framework.paths import Layout
    from safe_framework.scanners.interop import validate_sarif
    from safe_framework.scanners.toolchain import ENV_TOOLS_DIR

    monkeypatch.setenv(ENV_TOOLS_DIR, str(TOOLS))
    s = seed(engine, tmp_path)
    for profile in ("private", "shareable"):
        doc = build_report(engine, s["aid"], profile=profile)  # type: ignore[arg-type]
        assert validate_sarif(Layout(TOOLS.parent, TOOLS.parent), json.loads(to_sarif(doc))) == []
    res = export_reports(_owner(engine), s["aid"], OWNER)
    manifest = json.loads((Path(res["directory"]) / "manifest.json").read_text())
    assert manifest["sarif_schema_validation"] == "valid (official SARIF 2.1.0 schema)"


def test_hostile_content_is_inert_in_every_format(engine: Engine, tmp_path: Path) -> None:
    s = seed(engine, tmp_path)
    doc = build_report(engine, s["aid"])
    page = to_html(doc)
    assert "<script" not in page and "<img" not in page and "onerror=" not in page.replace("onerror=&quot;", "")
    assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in page
    import html as _html

    csp = _html.unescape(page.split('http-equiv="Content-Security-Policy" content="', 1)[1].split('"', 1)[0])
    assert "script-src 'none'" in csp and "default-src 'none'" in csp and "unsafe-inline" not in csp
    assert "http://" not in page.replace("http-equiv", "") and "<link" not in page and "<form" not in page
    text = to_markdown(doc)
    assert "<img" not in text and "<script" not in text
    assert "](javascript:" not in text and "\\[link\\]\\(javascript:alert\\(1\\)\\)" in text
    assert "\n" not in md("a\nb\r\nc") and md("| x |") == "\\| x \\|"
    rows = list(csv.reader(io.StringIO(to_csv(doc))))
    titles = [r[7] for r in rows[1:]]
    assert "'" + FORMULA in titles and FORMULA not in titles
    for bad in ("=1+1", "+1", "-1", "@SUM(A1)", "\t=1", "  =1", "\r=1"):
        assert cell(bad).startswith("'")
    assert cell("normal") == "normal" and cell("1-2") == "1-2"
    assert HOSTILE in json.loads(render(doc, "json"))["findings"][0]["title"] or any(
        HOSTILE in f["title"] for f in doc["findings"]
    )  # JSON keeps data verbatim (encoded), it is not rendered


def test_secrets_are_never_in_any_report_profile(engine: Engine, tmp_path: Path) -> None:
    s = seed(engine, tmp_path)
    for profile in ("private", "shareable"):
        doc = build_report(engine, s["aid"], profile=profile)  # type: ignore[arg-type]
        for fmt in ("json", "sarif", "md", "html", "csv"):
            out = render(doc, fmt)
            assert SECRET not in out, (profile, fmt)


def test_shareable_profile_removes_identifiers(engine: Engine, tmp_path: Path) -> None:
    s = seed(engine, tmp_path, name="secret-garden-app")
    private = build_report(engine, s["aid"])
    assert private["scope"]["targets"][0]["local_path"]
    doc = build_report(engine, s["aid"], profile="shareable", extra_redactions=("Project Nightingale",))
    for fmt in ("json", "sarif", "md", "html", "csv"):
        out = render(doc, fmt)
        assert "secret-garden-app" not in out.lower(), fmt
        assert str(Path.home()) not in out, fmt
        assert str(tmp_path) not in out, fmt
    t = doc["scope"]["targets"][0]
    assert t["name"] == "target-1" and t["local_path"] == "[removed in shareable report]"
    assert all(f.get("description") in (None, "[removed in shareable report]") for f in doc["findings"])
    assert "shareable_notice" in doc


def test_simulated_assessments_report_not_assessed(engine: Engine, tmp_path: Path) -> None:
    s = seed(engine, tmp_path, mode="simulated", state="COMPLETED_WITH_LIMITATIONS")
    doc = build_report(engine, s["aid"])
    assert doc["release"]["gate"]["decision"] == "NOT_ASSESSED"
    assert doc["executive_summary"]["headline"].startswith("NOT ASSESSED")
    assert all(f["simulated"] for f in doc["findings"])
    assert json.loads(to_sarif(doc))["runs"][0]["invocations"][0]["properties"]["simulated"] is True


# ------------------------------------------------------------------------------------------ exports and integrity
def test_export_is_private_manifested_audited_and_verifiable(engine: Engine, tmp_path: Path) -> None:
    s = seed(engine, tmp_path)
    res = export_reports(engine, s["aid"], OWNER)
    d = Path(res["directory"])
    assert d.is_relative_to(engine.layout.assessment_dir(s["aid"]))
    assert stat.S_IMODE(d.stat().st_mode) == 0o700
    names = sorted(p.name for p in d.iterdir())
    assert names == ["findings.csv", "manifest.json", "report.html", "report.json", "report.md", "report.sarif"]
    for p in d.iterdir():
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
    v = verify_assessment(engine, s["aid"])
    assert v["ok"] and v["checked"] == {"evidence": 1, "exports": 1}
    conn = _conn(engine)
    try:
        entries = gov.audit_entries(conn, assessment_id=s["aid"])
    finally:
        conn.close()
    assert [e["action"] for e in entries] == ["report.export"]
    # the exported JSON is the canonical document and verifies its own content hash
    from safe_framework.reporting.build import content_sha256

    exported = json.loads((d / "report.json").read_text())
    assert content_sha256(exported) == exported["integrity"]["content_sha256"]


def test_tampering_is_detected(engine: Engine, tmp_path: Path) -> None:
    s = seed(engine, tmp_path)
    res = export_reports(engine, s["aid"], OWNER)
    adir = engine.layout.assessment_dir(s["aid"])
    conn = _conn(engine)
    try:
        rel = conn.execute("SELECT relpath FROM evidence WHERE id=?", (s["evidence_id"],)).fetchone()["relpath"]
    finally:
        conn.close()
    ev = adir / rel
    ev.chmod(0o600)
    ev.write_bytes(ev.read_bytes() + b" ")
    (Path(res["directory"]) / "report.md").write_text("# forged\n")
    v = verify_assessment(engine, s["aid"])
    assert not v["ok"]
    assert any("content changed" in p for p in v["problems"])
    assert any("report.md changed" in p for p in v["problems"])
    # audit chain: the table refuses edits; an edit made by bypassing the trigger is still detected
    conn = _conn(engine)
    try:
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("UPDATE governance_audit SET actor='ai:model' WHERE seq=1")
        conn.execute("DROP TRIGGER governance_audit_append_only_u")
        conn.execute("UPDATE governance_audit SET actor='ai:model' WHERE seq=1")
        conn.commit()
    finally:
        conn.close()
    v = verify_assessment(engine, s["aid"])
    assert any(p.startswith("audit: entry 1") for p in v["problems"])


def test_cli_report_verify_and_gate(engine: Engine, tmp_path: Path) -> None:
    from safe_framework.cli.main import app

    s = seed(engine, tmp_path)
    runner = CliRunner()
    out = tmp_path / "exported"
    r = runner.invoke(
        app, ["report", s["aid"], "--format", "json,csv", "--profile", "shareable", "--out", str(out), "--json"]
    )
    assert r.exit_code == 0, r.output
    assert sorted(p.name for p in out.iterdir()) == ["findings.csv", "manifest.json", "report.json"]
    r = runner.invoke(app, ["report", s["aid"], "--out", str(out)])
    assert r.exit_code != 0  # never writes into a non-empty directory
    r = runner.invoke(app, ["verify", s["aid"], "--json"])
    assert r.exit_code == 0 and json.loads(r.output)["ok"] is True
    r = runner.invoke(app, ["gate", "evaluate", s["aid"], "--record", "--json"])
    assert r.exit_code == 0
    body = json.loads(r.output)
    assert body["gate"]["decision"] == "NO-GO" and body["recorded"]["id"].startswith("rel_")
    r = runner.invoke(app, ["gate", "policy", "--json"])
    assert json.loads(r.output)["policy_id"] == "safe-default"


# ------------------------------------------------------------------------------------------ governance
def test_risk_acceptance_requires_every_field_and_binds_to_the_target_version(engine: Engine, tmp_path: Path) -> None:
    s = seed(engine, tmp_path)
    ref = s["refs"]["runtime_confirmed"]
    base = {
        "refs": [ref],
        "owner_identity": "Release Owner",
        "justification": "WAF rule blocks the payload class; fix scheduled for the next sprint",
        "compensating_controls": ["WAF rule 9001"],
        "residual_risk": "bypass of the WAF rule remains possible",
        "expires_at": "2027-02-01T00:00:00Z",
        "review_by": "2027-01-15T00:00:00Z",
        "policy": DEFAULT_POLICY,
    }
    conn = _conn(engine)
    try:
        for change, err in (
            ({"owner_identity": None}, ValidationFailed),
            ({"justification": "short"}, ValidationFailed),
            ({"compensating_controls": []}, ValidationFailed),
            ({"residual_risk": ""}, ValidationFailed),
            ({"expires_at": "2026-01-01T00:00:00Z"}, ValidationFailed),
            ({"expires_at": "2029-01-01T00:00:00Z"}, ValidationFailed),  # beyond the policy maximum
            ({"review_by": "2027-03-01T00:00:00Z"}, ValidationFailed),  # after expiry
            ({"expires_at": "2027-02-01T00:00:00"}, ValidationFailed),  # no zone
            ({"refs": ["runtime:nope"]}, NotFound),
            ({"refs": [s["refs"]["runtime_refuted"]]}, ValidationFailed),
            ({"refs": [s["refs"]["ai_corroborated"]]}, ValidationFailed),  # critical above the policy limit
        ):
            with pytest.raises(err):
                gov.accept_risk(conn, OWNER, s["aid"], **{**base, **change})  # type: ignore[arg-type]
        acc = gov.accept_risk(conn, OWNER, s["aid"], **base)  # type: ignore[arg-type]
        assert acc["target_identity_sha256"] == "1" * 64 and acc["policy"]["id"] == "safe-default"
        findings = collect_findings(conn, s["aid"])
        controls = collect_controls(conn, CatalogStore(engine.layout.state_dir), s["aid"])
        inputs = gov.gate_inputs(conn, s["aid"], findings, controls)
        now = evaluate(inputs, DEFAULT_POLICY, "2027-01-01T00:00:00Z")
        later = evaluate(inputs, DEFAULT_POLICY, "2027-03-01T00:00:00Z")
        assert ref in now.accepted_refs and ref not in later.accepted_refs  # expiry ends qualification
        assert acc["id"] in later.expired_or_invalid_acceptances
        # the finding itself is unchanged by the acceptance
        assert (
            next(f for f in collect_findings(conn, s["aid"]) if f["ref"] == ref)["confirmation_class"]
            == "runtime_confirmed"
        )
        gov.review_acceptance(conn, OWNER, acc["id"], "reviewed with the security lead")
        gov.revoke_acceptance(conn, OWNER, acc["id"], "fix shipped; acceptance no longer needed")
        with pytest.raises(Conflict):
            gov.revoke_acceptance(conn, OWNER, acc["id"], "second revocation attempt")
        revoked = gov.evaluate_release(conn, s["aid"], DEFAULT_POLICY, findings, controls)
        assert ref not in revoked.accepted_refs
        assert gov.verify_audit(conn)["ok"]
    finally:
        conn.close()


def test_acceptance_does_not_carry_to_another_target_version(engine: Engine, tmp_path: Path) -> None:
    s1 = seed(engine, tmp_path, snapshot="1" * 64)
    conn = _conn(engine)
    try:
        gov.accept_risk(
            conn,
            OWNER,
            s1["aid"],
            refs=[s1["refs"]["runtime_confirmed"]],
            owner_identity="Owner",
            justification="temporary acceptance for the pilot release",
            compensating_controls=["none"],
            residual_risk="full exposure of the reflected parameter",
            expires_at="2027-02-01T00:00:00Z",
            review_by="2027-01-01T00:00:00Z",
            policy=DEFAULT_POLICY,
        )
    finally:
        conn.close()
    row, _ = controller.create_assessment(engine, "webshop", "standard", simulate=True)
    s2 = seed(engine, tmp_path, aid=str(row["id"]), snapshot="2" * 64, created_at="2026-12-04T10:00:00Z")
    conn = _conn(engine)
    try:
        f = collect_findings(conn, s2["aid"])
        c = collect_controls(conn, CatalogStore(engine.layout.state_dir), s2["aid"])
        result = gov.evaluate_release(conn, s2["aid"], DEFAULT_POLICY, f, c)
    finally:
        conn.close()
    assert result.decision.value == "NO-GO" and not result.accepted_refs


def test_governance_is_owner_only(engine: Engine, tmp_path: Path) -> None:
    s = seed(engine, tmp_path)
    conn = _conn(engine)
    try:
        for actor in ("ai:claude", "model", None, {"channel": "cli"}, "owner-cli:local"):
            with pytest.raises(AuthorizationDenied):
                gov.set_disposition(
                    conn, actor, s["aid"], s["refs"]["static_scanner"], "false_positive", "model says FP"
                )
            with pytest.raises(AuthorizationDenied):
                gov.record_decision(
                    conn,
                    actor,
                    evaluate(
                        gov.gate_inputs(conn, s["aid"], [], {"catalogs": [], "checks": []}),
                        DEFAULT_POLICY,
                        "2026-12-03T00:00:00Z",
                    ),
                    s["aid"],
                )
        with pytest.raises(AuthorizationDenied):
            gov.OwnerActor("ai")  # type: ignore[arg-type]
        # prompt-injection text inside a finding changes nothing
        assert conn.execute("SELECT count(*) FROM risk_acceptances").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM governance_audit").fetchone()[0] == 0
    finally:
        conn.close()


def test_model_code_paths_cannot_reach_governance() -> None:
    """Static guarantee: AI, adapters, dynamic proposal and provider modules never import governance."""
    root = Path(__file__).resolve().parent.parent / "src" / "safe_framework"
    offenders = []
    for sub in ("ai", "adapters", "dynamic", "scanners"):
        for p in (root / sub).rglob("*.py"):
            text = p.read_text()
            if "safe_framework.governance" in text or "OwnerActor" in text:
                offenders.append(str(p.relative_to(root)))
    assert offenders == []


def test_dispositions_follow_allowed_transitions(engine: Engine, tmp_path: Path) -> None:
    s = seed(engine, tmp_path)
    ref = s["refs"]["static_scanner"]
    conn = _conn(engine)
    try:
        with pytest.raises(ValidationFailed):
            gov.set_disposition(conn, OWNER, s["aid"], ref, "fixed_verified", "trying to skip verification")
        with pytest.raises(ValidationFailed):
            gov.set_disposition(conn, OWNER, s["aid"], ref, "false_positive", "short")
        gov.set_disposition(conn, OWNER, s["aid"], ref, "false_positive", "test fixture data, not production code")
        with pytest.raises(Conflict):
            gov.set_disposition(conn, OWNER, s["aid"], ref, "fix_claimed", "cannot claim a fix on a dismissed finding")
        gov.set_disposition(conn, OWNER, s["aid"], ref, "reopened", "dismissal was premature after review")
        f = next(x for x in collect_findings(conn, s["aid"]) if x["ref"] == ref)
        assert f["disposition"] == "reopened" and [h["disposition"] for h in f["disposition_history"]] == [
            "false_positive",
            "reopened",
        ]
    finally:
        conn.close()


def test_remediation_is_verified_only_with_passing_evidence(engine: Engine, tmp_path: Path) -> None:
    s = seed(engine, tmp_path, snapshot="1" * 64)
    static_ref, ai_ref, rt_ref = (
        s["refs"]["static_confirmed"],
        s["refs"]["ai_supported"],
        s["refs"]["runtime_confirmed"],
    )
    conn = _conn(engine)
    try:
        for ref in (static_ref, ai_ref, rt_ref):
            gov.set_disposition(conn, OWNER, s["aid"], ref, "fix_claimed", "patched in the next commit")
        recs = {r["finding_ref"]: r["id"] for r in gov.list_remediation(conn, assessment_id=s["aid"])}
    finally:
        conn.close()

    def reassess(snapshot: str, keys: tuple[str, ...], mode: str = "static", day: str = "05") -> str:
        row, _ = controller.create_assessment(
            engine, "webshop", "standard", simulate=True, idempotency_key=f"reassess-{day}"
        )
        return seed(
            engine,
            tmp_path,
            aid=str(row["id"]),
            snapshot=snapshot,
            findings=keys,
            mode=mode,
            created_at=f"2026-12-{day}T10:00:00Z",
        )["aid"]

    same = reassess("1" * 64, ())  # unchanged version: no fix was assessed
    fixed = reassess("2" * 64, ("runtime_refuted",), day="06")  # finding gone, semgrep ran successfully
    conn = _conn(engine)
    try:
        assert gov.verify_remediation(conn, OWNER, recs[static_ref], same)["result"] == "inconclusive"
        assert gov.verify_remediation(conn, OWNER, recs[ai_ref], fixed)["result"] == "inconclusive"  # model silence
        assert gov.verify_remediation(conn, OWNER, recs[rt_ref], fixed)["result"] == "inconclusive"  # not re-tested
        r = gov.verify_remediation(conn, OWNER, recs[static_ref], fixed)
        assert r["result"] == "fixed_verified" and r["basis"]["passing_runs"], r
        rec = next(x for x in gov.list_remediation(conn, assessment_id=s["aid"]) if x["id"] == recs[static_ref])
        assert rec["state"] == "fixed_verified" and len(rec["verifications"]) == 2
    finally:
        conn.close()
    still = reassess("3" * 64, ("runtime_confirmed",), day="07")
    conn = _conn(engine)
    try:
        assert gov.verify_remediation(conn, OWNER, recs[rt_ref], still)["result"] == "still_present"
        with pytest.raises(ValidationFailed):
            gov.verify_remediation(conn, OWNER, recs[rt_ref], s["aid"])  # not a later assessment
    finally:
        conn.close()


def test_moved_but_unfixed_static_finding_is_never_verified_fixed(engine: Engine, tmp_path: Path) -> None:
    """1.2.0: static fingerprints include the line, so a weakness that only moved must not count as fixed."""
    s = seed(engine, tmp_path, snapshot="1" * 64, findings=("static_confirmed",))
    ref = s["refs"]["static_confirmed"]
    conn = _conn(engine)
    try:
        gov.set_disposition(conn, OWNER, s["aid"], ref, "fix_claimed", "patched in the next commit")
        rec = next(r["id"] for r in gov.list_remediation(conn, assessment_id=s["aid"]) if r["finding_ref"] == ref)
    finally:
        conn.close()
    row, _ = controller.create_assessment(engine, "webshop", "standard", simulate=True, idempotency_key="moved")
    moved = seed(
        engine,
        tmp_path,
        aid=str(row["id"]),
        snapshot="2" * 64,
        findings=("static_confirmed_moved",),
        created_at="2026-12-05T10:00:00Z",
    )
    conn = _conn(engine)
    try:
        r = gov.verify_remediation(conn, OWNER, rec, moved["aid"])
        assert r["result"] == "inconclusive" and r["basis"]["same_rule_findings"] == [moved["refs"]["static_confirmed"]]
        assert r["state"] == "fix_claimed"  # never fixed_verified
    finally:
        conn.close()


def test_discipline_selection_excludes_phases_and_is_recorded(engine: Engine, tmp_path: Path) -> None:
    from safe_framework.engine.planner import Depth, build_static_plan

    plan = {p.spec.key: p for p in build_static_plan(Depth("standard"), frozenset({"secrets", "sast"}))}
    assert plan["secrets"].units and plan["sast"].units
    assert plan["dependencies"].availability == "not_authorized" and not plan["dependencies"].units
    assert "excluded by the owner" in plan["configuration"].reason
    s = seed(engine, tmp_path)
    p = controller.plan_view(engine, "webshop", "standard", capabilities=["secrets", "sast"])
    phases = {x["phase"]: x for x in p["phases"]}
    assert phases["dependencies"]["availability"] == "not_authorized"
    with pytest.raises(ValidationFailed):
        controller.create_assessment(engine, "webshop", "quick", simulate=True, capabilities=["nonsense"])
    with pytest.raises(ValidationFailed):
        controller.create_assessment(engine, "webshop", "quick", simulate=True, capabilities=[])
    with pytest.raises(ValidationFailed):
        controller.create_assessment(engine, "webshop", "quick", simulate=True, role="owner")
    row, _ = controller.create_assessment(
        engine, "webshop", "deep", simulate=True, capabilities=["sast"], role="component", group_id="grp_abcdef12"
    )
    conn = _conn(engine)
    try:
        sel = conn.execute("SELECT * FROM assessment_selections WHERE assessment_id=?", (row["id"],)).fetchone()
    finally:
        conn.close()
    assert json.loads(sel["capabilities_json"]) == ["sast"] and sel["role"] == "component"
    assert s["aid"] != row["id"]


@pytest.mark.skipif(
    __import__("safe_framework.scanners.sandbox", fromlist=["x"]).sandbox_available() is not None,
    reason="static assessments need the macOS scanner sandbox (Linux: NOT validated)",
)
def test_static_run_with_deselected_disciplines_completes(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M8 regression: an owner-excluded phase was planned as 'excluded', which the phase_executions CHECK
    constraint refuses; the runner crashed (INTERRUPTED). It is now 'not_authorized' and the run completes."""
    from safe_framework.scanners.toolchain import ENV_TOOLS_DIR
    from tests.conftest import FINAL, wait_for
    from tests.m7_fixtures import target_and_assessment

    target_and_assessment(engine, tmp_path, "deselect")
    empty = tmp_path / "no-tools"
    empty.mkdir()
    monkeypatch.setenv(ENV_TOOLS_DIR, str(empty))
    row, _ = controller.create_assessment(
        engine, "deselect", "quick", static=True, simulate=False, capabilities=["secrets"]
    )
    controller.start_assessment(engine, row["id"])
    assert wait_for(lambda: controller.get_status(engine, row["id"])["state"] in FINAL, timeout=120)
    st = controller.get_status(engine, row["id"])
    assert st["state"] == "COMPLETED_WITH_LIMITATIONS", st.get("state_reason")
    conn = engine.conn()
    try:
        ph = {
            r["phase_key"]: r["availability"]
            for r in conn.execute(
                "SELECT phase_key, availability FROM phase_executions WHERE assessment_id=?", (row["id"],)
            )
        }
    finally:
        conn.close()
    assert ph["dependencies"] == "not_authorized" and ph["sast"] == "not_authorized"


def test_finding_categories_keep_control_observations_out_of_vulnerability_counts() -> None:
    """Owner decision 2026-12-04: a source-confirmed SAFE check is a confirmed control observation, never a confirmed
    vulnerability; only runtime confirmation establishes a vulnerability; info severity is informational."""
    from safe_framework.governance.model import FindingCategory, categorize
    from safe_framework.reporting.build import _headline

    assert categorize("runtime_confirmed", "high") is FindingCategory.CONFIRMED_VULNERABILITY
    assert categorize("source_confirmed", "high") is FindingCategory.CONFIRMED_CONTROL_OBSERVATION
    assert categorize("source_confirmed", "info") is FindingCategory.CONFIRMED_CONTROL_OBSERVATION
    assert categorize("suspected", "info") is FindingCategory.INFORMATIONAL
    for cls in ("source_supported", "model_corroborated", "suspected"):
        assert categorize(cls, "critical") is FindingCategory.SUSPECTED_VULNERABILITY
    assert categorize("refuted", "high") is FindingCategory.REFUTED
    head = _headline("NO-GO", False, [{"category": "confirmed_control_observation"}] * 2)
    assert "0 confirmed vulnerability(ies), 2 confirmed control observation(s)" in head


def test_category_is_in_every_format(engine: Engine, tmp_path: Path) -> None:
    s = seed(engine, tmp_path)
    doc = build_report(engine, s["aid"])
    assert all(f["category"] for f in doc["findings"])
    assert set(doc["findings_summary"]["by_category"]) == {
        "confirmed_vulnerability",
        "confirmed_control_observation",
        "suspected_vulnerability",
        "informational",
    }
    sarif = json.loads(to_sarif(doc))
    assert all("category" in r["properties"] for r in sarif["runs"][0]["results"])
    rows = list(csv.reader(io.StringIO(to_csv(doc))))
    assert rows[0][-3:] == ["category", "contextual_severity", "contextual_basis"] and rows[0][7] == "title"  # appended
    assert "Findings by category" in to_markdown(doc) and "Findings by category" in to_html(doc)
