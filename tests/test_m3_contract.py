"""M3 always-on tests: adapter contract kit, containment, target identities, plans, findings rules.

No installed scanner is needed: adapters are exercised through their interpretation of synthetic
tool outputs, and containment is proven with SAFE's own probe run as a sandboxed "tool" by the
pinned interpreter. Real-scanner tests live in tests/test_m3_static.py.
"""

from __future__ import annotations

import datetime
import json
import os
import subprocess
import textwrap
import time
from pathlib import Path
from typing import Any

import pytest

from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.engine.planner import STATIC_UNITS, build_static_plan
from safe_framework.engine.states import Depth
from safe_framework.errors import IntegrityViolation, PrerequisiteMissing
from safe_framework.policy.targets import get_target, register_target, verify_identity
from safe_framework.scanners.adapters import (
    ADAPTERS,
    IMPLEMENTED_CHECKS,
    BanditAdapter,
    GitleaksAdapter,
    NativeChecksAdapter,
    OsvAdapter,
    Outcome,
    RawFinding,
    SemgrepAdapter,
    ShellcheckAdapter,
    SyftAdapter,
    TargetFacts,
    common_failure,
)
from safe_framework.scanners.execution import Job, JobRequest, Limits, prepare, run_direct
from safe_framework.scanners.findings import Enrichment, fingerprint, persist_scan, stable_id, validate_cwes
from safe_framework.scanners.orchestrate import native_tool
from safe_framework.scanners.sandbox import SandboxPolicy, sandbox_available
from safe_framework.schemas.policy import IMPLEMENTED_CAPABILITIES, Capability
from safe_framework.standards.descriptors import load_descriptors
from safe_framework.standards.parsers import parse
from tests.m3_fixtures import build_oci, build_source, retag_oci
from tests.test_m2_standards import _zip, official_like

macos_only = pytest.mark.skipif(sandbox_available() is not None, reason="Seatbelt sandbox unavailable: NOT validated")


# ------------------------------------------------------------------------------ contract kit


def _job(tmp_path: Path) -> Job:
    jd = tmp_path / "job"
    (jd / "out").mkdir(parents=True)
    (jd / "scratch" / "view").mkdir(parents=True)
    # A fresh OSV database snapshot (1.2.0 R6 freshness check; staleness is tested separately).
    fresh = datetime.datetime.now(datetime.UTC).isoformat()
    (jd / "scratch" / "osvdb-meta.json").write_text(json.dumps({"db_acquired_at": fresh}))
    return Job(jd, jd / "out", jd / "scratch", jd / "job.json", "0" * 64, ("tool",), Limits())


@pytest.mark.parametrize("age_days", [8, None])
def test_stale_or_unknown_osv_database_is_never_clean(tmp_path: Path, age_days: int | None) -> None:
    """R6: an application-dependency scan against a stale (or undated) database is partial, never clean."""
    adapter = next(a for a in ADAPTERS if a.adapter_id == "osv-scanner")
    job = _job(tmp_path)
    when = (
        (datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=age_days)).isoformat()
        if age_days is not None
        else None
    )
    (job.scratch / "osvdb-meta.json").write_text(json.dumps({"db_acquired_at": when}))
    name, clean = ADAPTER_REPORTS["osv-scanner"]
    (job.out_dir / name).write_text(clean)
    res = adapter.interpret(job, OK_RES, FACTS)
    assert res.outcome is Outcome.PARTIAL
    assert "stale" in res.reason and res.coverage["db_age_days"] == age_days


def test_sast_language_coverage_counts_only_languages_with_rules() -> None:
    from safe_framework.scanners.adapters import sast_languages

    got = sast_languages(["a.py", "b/c.TS", "d.go", "e.sh", "f.swift", "g.m", "README.md"])
    assert got == {"python": 1, "javascript": 1, "bash": 1, "swift": 1, "objective-c": 1}
    assert sast_languages([]) == dict.fromkeys(got, 0)


FACTS = TargetFacts("source_repository", Path("/nonexistent/snap"), ("a.py", "run.sh", "requirements.txt"))
OK_RES = {"exit_code": 0, "signal": None, "limit": None, "escaped": []}


@pytest.mark.parametrize(
    ("res", "timed_out", "cancelled", "outcome"),
    [
        (None, False, False, Outcome.TOOL_ERROR),
        (OK_RES, True, False, Outcome.TIMEOUT),
        (OK_RES, False, True, Outcome.CANCELLED),
        ({**OK_RES, "limit": "output_bytes"}, False, False, Outcome.TOOL_ERROR),
        ({**OK_RES, "limit": "cpu_seconds"}, False, False, Outcome.TOOL_ERROR),
        ({**OK_RES, "signal": 9}, False, False, Outcome.TOOL_ERROR),
        ({**OK_RES, "escaped": [{"pid": 1}]}, False, False, Outcome.TOOL_ERROR),
    ],
)
def test_failures_decided_before_interpretation(res: Any, timed_out: bool, cancelled: bool, outcome: Outcome) -> None:
    r = common_failure(res, timed_out=timed_out, cancelled=cancelled)
    assert r is not None and r.outcome is outcome
    assert common_failure(OK_RES, timed_out=False, cancelled=False) is None


ADAPTER_REPORTS: dict[str, tuple[str, str]] = {
    # adapter id: (report file, a valid clean report)
    "gitleaks": ("report.json", "[]"),
    "osv-scanner": ("report.json", '{"results": []}'),
    "semgrep": ("report.json", '{"results": [], "errors": [], "paths": {"scanned": ["a.py"]}}'),
    "bandit": ("report.json", '{"results": [], "errors": []}'),
    "shellcheck": ("stdout", '{"comments": []}'),
}
MALFORMED = {
    "missing": None,
    "invalid json": "{not json",
    "html payload": "<html><script>alert(1)</script></html>",
    "invalid utf-8": b"\xff\xfe\x00[",
    "wrong shape": '{"unexpected": true}',
    "truncated": '{"results": [{"check_id": "x", "path": "a.py", "start": {"li',
}


@pytest.mark.parametrize("adapter_id", sorted(ADAPTER_REPORTS))
@pytest.mark.parametrize("case", sorted(MALFORMED))
def test_malformed_or_missing_output_is_never_clean(tmp_path: Path, adapter_id: str, case: str) -> None:
    adapter = next(a for a in ADAPTERS if a.adapter_id == adapter_id)
    job = _job(tmp_path)
    name, _ = ADAPTER_REPORTS[adapter_id]
    payload = MALFORMED[case]
    if payload is not None:
        (job.out_dir / name).write_bytes(payload if isinstance(payload, bytes) else payload.encode())
    res = adapter.interpret(job, OK_RES, FACTS)
    assert res.outcome is Outcome.TOOL_ERROR, (adapter_id, case, res.reason)


@pytest.mark.parametrize("adapter_id", sorted(ADAPTER_REPORTS))
def test_unexpected_exit_code_is_never_clean(tmp_path: Path, adapter_id: str) -> None:
    adapter = next(a for a in ADAPTERS if a.adapter_id == adapter_id)
    job = _job(tmp_path)
    name, clean = ADAPTER_REPORTS[adapter_id]
    (job.out_dir / name).write_text(clean)
    assert adapter.interpret(job, {**OK_RES, "exit_code": 0}, FACTS).outcome is Outcome.SUCCEEDED_CLEAN
    for rc in (2, 42, 127):
        assert adapter.interpret(job, {**OK_RES, "exit_code": rc}, FACTS).outcome is Outcome.TOOL_ERROR


def test_clean_exit_with_findings_in_report_is_refused(tmp_path: Path) -> None:
    job = _job(tmp_path)
    (job.out_dir / "report.json").write_text('[{"RuleID": "x", "File": "a", "StartLine": 1}]')
    assert GitleaksAdapter().interpret(job, OK_RES, FACTS).outcome is Outcome.TOOL_ERROR
    (job.out_dir / "stdout").write_text('{"comments": [{"file": "run.sh", "line": 1, "code": 2086, "level": "info"}]}')
    assert ShellcheckAdapter().interpret(job, OK_RES, FACTS).outcome is Outcome.TOOL_ERROR


def test_semgrep_errors_mean_partial_and_no_files_means_error(tmp_path: Path) -> None:
    job = _job(tmp_path)
    (job.out_dir / "report.json").write_text(
        '{"results": [], "errors": [{"message": "x"}], "paths": {"scanned": ["a"]}}'
    )
    assert SemgrepAdapter().interpret(job, OK_RES, FACTS).outcome is Outcome.PARTIAL
    (job.out_dir / "report.json").write_text('{"results": [], "errors": [], "paths": {"scanned": []}}')
    assert SemgrepAdapter().interpret(job, OK_RES, FACTS).outcome is Outcome.TOOL_ERROR


def test_oversized_report_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import safe_framework.scanners.adapters as ad

    monkeypatch.setattr(ad, "MAX_REPORT_BYTES", 10)
    job = _job(tmp_path)
    (job.out_dir / "report.json").write_text("[" + " " * 100 + "]")
    assert GitleaksAdapter().interpret(job, {**OK_RES, "exit_code": 0}, FACTS).outcome is Outcome.TOOL_ERROR


def test_native_checks_require_a_completion_record(tmp_path: Path) -> None:
    job = _job(tmp_path)
    (job.out_dir / "checks.jsonl").write_text(
        '{"check": "macos.infoplist.ats", "path": "x", "outcome": "fail", "detail": "d"}\n'
    )
    assert NativeChecksAdapter().interpret(job, OK_RES, FACTS).outcome is Outcome.TOOL_ERROR


def test_unsupported_targets_are_reported_not_skipped_silently() -> None:
    empty = TargetFacts("source_repository", Path("/x"), ("README.md",))
    assert not ShellcheckAdapter().supports(empty).supported
    assert not BanditAdapter().supports(empty).supported
    assert not OsvAdapter().supports(empty).supported
    image = TargetFacts("container_image", Path("/x"), ("index.json",))
    assert not OsvAdapter().supports(image).supported and SyftAdapter().supports(image).supported


def test_shipped_adapters_never_disclose_to_the_network() -> None:
    assert not any(a.network_disclosure for a in ADAPTERS)  # OSV runs offline (AC-M3-05 consent not needed)


def test_network_disclosing_adapter_needs_consent(engine: Engine, tmp_path: Path) -> None:  # AC-M3-05
    from safe_framework.scanners.orchestrate import run_adapter

    class Disclosing(SyftAdapter):
        adapter_id = "disclosing-test"
        network_disclosure = True

    facts = TargetFacts("source_repository", tmp_path, ("a.py",))
    if sandbox_available() is not None:
        pytest.skip("sandbox unavailable")
    run = run_adapter(Disclosing(), engine.layout, facts, tmp_path / "j", lambda job: ([], False, False))
    assert run.outcome is Outcome.NOT_AUTHORIZED and "consent" in run.result.reason
    run = run_adapter(
        Disclosing(),
        engine.layout,
        facts,
        tmp_path / "j2",
        lambda job: ([], False, False),
        consent=frozenset({"disclosing-test"}),
    )
    assert run.outcome is Outcome.UNAVAILABLE  # passes the consent gate; the tool itself is not installed


# --------------------------------------------------------------------------------- containment

PROBE = textwrap.dedent(
    """
    import os, socket, subprocess, sys, time
    mode, target = sys.argv[1], sys.argv[2]
    def attempt(fn):
        try:
            fn(); print("ALLOWED"); return 0
        except Exception as exc:
            print("DENIED", type(exc).__name__); return 0
    if mode == "write_snapshot":
        attempt(lambda: open(os.path.join(target, "planted.txt"), "w").write("x"))
    elif mode == "read_outside":
        attempt(lambda: open(target).read())
    elif mode == "network":
        attempt(lambda: socket.create_connection(("1.1.1.1", 443), timeout=3))
    elif mode == "dns":
        attempt(lambda: socket.getaddrinfo("example.com", 443))
    elif mode == "exec_shell":
        attempt(lambda: subprocess.run(["/bin/sh", "-c", "true"], check=True))
    elif mode == "exec_target":
        attempt(lambda: subprocess.run([target], check=True))
    elif mode == "big_file":
        with open(os.path.join(os.environ["HOME"], "big.bin"), "wb") as fh:
            fh.write(b"x" * (8 * 1024 * 1024))
        print("WROTE")
    elif mode == "spin":
        while True:
            pass
    elif mode == "sleep":
        time.sleep(600)
    elif mode == "escape":
        pid = os.fork()
        if pid == 0:
            os.setsid()
            if os.fork() == 0:
                time.sleep(600)
            os._exit(0)
        os.waitpid(pid, 0)
        print("FORKED")
    """
)


@pytest.fixture
def probe_env(tmp_path: Path) -> dict[str, Path]:
    snap = tmp_path / "snap"
    snap.mkdir()
    (snap / "target-script.sh").write_text("#!/bin/sh\ntouch /tmp/safe-should-not-exist\n")
    os.chmod(snap / "target-script.sh", 0o700)
    os.chmod(snap, 0o500)
    probe_dir = tmp_path / "probe"
    probe_dir.mkdir()
    (probe_dir / "probe.py").write_text(PROBE)
    secret = tmp_path / "outside-secret.txt"
    secret.write_text("SAFE-OUTSIDE-SECRET")
    return {"snap": snap, "probe": probe_dir / "probe.py", "secret": secret, "root": tmp_path}


def _probe(
    env: dict[str, Path], mode: str, target: str, limits: Limits | None = None
) -> tuple[str, dict[str, Any], Job]:
    tool = native_tool()
    job = prepare(
        JobRequest(
            tool=tool,
            args=(str(env["probe"]), mode, target),
            snapshot=env["snap"],
            job_dir=env["root"] / f"job-{mode}-{time.monotonic_ns()}",
            read_paths=(env["probe"].parent,),
            limits=limits or Limits(cpu_seconds=30, wall_seconds=60),
        )
    )
    r = run_direct(job)
    res = next((x for x in r.records if x.get("type") == "result"), {})
    out = (job.out_dir / "stdout").read_text() + (job.out_dir / "stderr").read_text()
    return out, res, job


@macos_only
@pytest.mark.parametrize(
    ("mode", "which"),
    [
        ("write_snapshot", "snap"),
        ("read_outside", "secret"),
        ("network", "-"),
        ("dns", "-"),
        ("exec_shell", "-"),
        ("exec_target", "script"),
    ],
)
def test_sandbox_denies(probe_env: dict[str, Path], mode: str, which: str) -> None:
    target = {
        "snap": str(probe_env["snap"]),
        "secret": str(probe_env["secret"]),
        "-": "-",
        "script": str(probe_env["snap"] / "target-script.sh"),
    }[which]
    out, res, _ = _probe(probe_env, mode, target)
    assert "DENIED" in out and "ALLOWED" not in out, out
    assert "SAFE-OUTSIDE-SECRET" not in out
    assert not (probe_env["snap"] / "planted.txt").exists()
    assert not Path("/tmp/safe-should-not-exist").exists()


@macos_only
def test_file_size_limit_stops_oversized_output(probe_env: dict[str, Path]) -> None:
    out, res, _ = _probe(probe_env, "big_file", "-", Limits(cpu_seconds=30, file_bytes=1024 * 1024, wall_seconds=60))
    assert res.get("limit") == "file_bytes" and "WROTE" not in out


@macos_only
def test_cpu_limit_stops_runaway_tool(probe_env: dict[str, Path]) -> None:
    _, res, _ = _probe(probe_env, "spin", "-", Limits(cpu_seconds=2, wall_seconds=60))
    assert res.get("limit") == "cpu_seconds"


@macos_only
def test_wall_clock_timeout_kills_the_job(probe_env: dict[str, Path]) -> None:
    tool = native_tool()
    job = prepare(
        JobRequest(
            tool=tool,
            args=(str(probe_env["probe"]), "sleep", "-"),
            snapshot=probe_env["snap"],
            job_dir=probe_env["root"] / "job-timeout",
            read_paths=(probe_env["probe"].parent,),
            limits=Limits(wall_seconds=3),
        )
    )
    t0 = time.monotonic()
    r = run_direct(job)
    assert r.timed_out and time.monotonic() - t0 < 30
    assert not _probe_processes(probe_env["probe"])


def _probe_processes(probe: Path) -> list[int]:
    out = subprocess.run(["/bin/ps", "-axo", "pid=,command="], capture_output=True, text=True, check=True).stdout
    return [int(line.split()[0]) for line in out.splitlines() if str(probe) in line]


@macos_only
def test_escaped_daemon_is_swept_and_reported(probe_env: dict[str, Path]) -> None:
    out, res, _ = _probe(probe_env, "escape", "-")
    assert "FORKED" in out
    assert res.get("escaped"), "a process that left the job was not detected"
    assert all(e["killed"] for e in res["escaped"])
    time.sleep(0.5)
    assert not _probe_processes(probe_env["probe"])
    assert common_failure(res, timed_out=False, cancelled=False).outcome is Outcome.TOOL_ERROR  # type: ignore[union-attr]


def test_profile_shape() -> None:
    p = SandboxPolicy(exec_paths=(Path("/opt/tool"),), read_paths=(Path("/snap"),), write_paths=(Path("/out"),))
    text = p.render()
    assert text.splitlines()[1] == "(deny default)" and "(deny network*)" in text
    assert '(allow file-write* (subpath "/out"))' in text and "/snap" not in text.split("file-write*")[1]
    with pytest.raises(ValueError):
        SandboxPolicy(exec_paths=(Path('/x"y'),), read_paths=(), write_paths=()).render()


# ------------------------------------------------------------------------ static mode gating


def test_mode_must_be_chosen_explicitly(engine: Engine, target: str) -> None:
    with pytest.raises(PrerequisiteMissing, match="--static"):
        controller.create_assessment(engine, target, "quick", simulate=False)
    with pytest.raises(PrerequisiteMissing):
        controller.create_assessment(engine, target, "quick", simulate=True, static=True)


# ------------------------------------------------------------------- target identities (AC-M3-07)


def test_git_revision_identity_and_moved_tag_refused(engine: Engine, tmp_path: Path) -> None:
    fx = build_source(tmp_path, vulnerable=False)
    conn = engine.conn()
    try:
        t = register_target(conn, engine.layout, str(fx.root), "rev", attested=True, kind="git_revision", ref="v1.0")
        assert t.identity is not None and t.identity["ref_kind"] == "tag" and len(t.identity["commit"]) == 40
        assert verify_identity(conn, t, None) == t.identity
        env = {"PATH": "/usr/bin:/bin", "HOME": str(fx.root), "GIT_CONFIG_NOSYSTEM": "1"}
        (fx.root / "new.txt").write_text("moved")
        for args in (
            ["add", "-A"],
            ["-c", "user.name=x", "-c", "user.email=x@example.invalid", "commit", "-qm", "m"],
            ["tag", "-f", "v1.0"],
        ):
            subprocess.run(["git", *args], cwd=fx.root, env=env, check=True, capture_output=True)
        with pytest.raises(IntegrityViolation, match="identity changed"):
            verify_identity(conn, get_target(conn, "rev"), None)
        ev = conn.execute("SELECT result FROM target_identity_events WHERE target_id=? ORDER BY id", (t.id,)).fetchall()
        assert [r["result"] for r in ev] == ["verified", "changed_refused"]
    finally:
        conn.close()


def test_artifact_identity_and_change_refused(engine: Engine, tmp_path: Path) -> None:
    art = tmp_path / "tool.bin"
    art.write_bytes(b"\x00" * 64)
    conn = engine.conn()
    try:
        t = register_target(conn, engine.layout, str(art), "bin", attested=True, kind="artifact")
        assert t.identity is not None and t.identity["single_file_sha256"] and t.identity["files"] == 1
        art.write_bytes(b"\x01" * 64)
        with pytest.raises(IntegrityViolation, match="identity changed"):
            verify_identity(conn, get_target(conn, "bin"), None)
    finally:
        conn.close()


def test_container_image_identity_and_retag_refused(engine: Engine, tmp_path: Path) -> None:
    fx = build_oci(tmp_path)
    conn = engine.conn()
    try:
        t = register_target(
            conn, engine.layout, str(fx.root), "img", attested=True, kind="container_image", image_ref="1.0"
        )
        assert t.identity is not None and t.identity["manifest_digest"].startswith("sha256:")
        retag_oci(fx.root, "1.0")
        with pytest.raises(IntegrityViolation, match="identity changed"):
            verify_identity(conn, get_target(conn, "img"), None)
    finally:
        conn.close()


# ------------------------------------------------------------ capability plan & depth (AC-M3-08/09)


def test_capability_matrix_every_exclusion_has_a_reason(engine: Engine, tmp_path: Path) -> None:  # AC-M3-08
    fx = build_source(tmp_path, vulnerable=False)
    art = tmp_path / "a.bin"
    art.write_bytes(b"x")
    (tmp_path / "i").mkdir()
    img = build_oci(tmp_path / "i")
    conn = engine.conn()
    try:
        register_target(conn, engine.layout, str(fx.root), "src", attested=True)
        register_target(conn, engine.layout, str(art), "art", attested=True, kind="artifact")
        register_target(
            conn, engine.layout, str(img.root), "img", attested=True, kind="container_image", image_ref="1.0"
        )
    finally:
        conn.close()
    for name in ("src", "art", "img"):
        view = controller.plan_view(engine, name, "quick")
        caps = {c["capability"]: c for c in view["capabilities"]}
        assert set(caps) == {c.value for c in Capability}
        for c in caps.values():
            assert c["runs"] or c["reasons"], c  # every capability either runs or has a NOT TESTED reason
            if c["runs"]:
                assert Capability(c["capability"]) in IMPLEMENTED_CAPABILITIES
    sel = controller.plan_view(engine, "src", "quick", capabilities=["sast"])
    assert sel["not_selected"] and [c["capability"] for c in sel["capabilities"]] == ["sast"]


def test_depth_changes_breadth_only(engine: Engine, target: str) -> None:  # AC-M3-09
    views = {d: controller.plan_view(engine, target, d) for d in ("quick", "standard", "deep")}
    caps = {d: v["capabilities"] for d, v in views.items()}
    assert caps["quick"] == caps["standard"] == caps["deep"]  # identical policy, scope and exclusions
    units = {d: {p["phase"]: p["scanners"] for p in v["phases"]} for d, v in views.items()}
    assert set(units["quick"]["sast"]) < set(units["standard"]["sast"]) == set(units["deep"]["sast"])
    for depth in Depth:
        for pp in build_static_plan(depth):
            assert all(u.adapter.startswith(("builtin-", "scan:")) for u in pp.units)
    assert {a for units_ in STATIC_UNITS.values() for a, _ in units_} == {a.adapter_id for a in ADAPTERS}


# ---------------------------------------------------------------------- findings rules (AC-M3-10)

CWE5 = Path(__file__).with_name("test_m2_reconciliation.py").read_text().split('CWE5 = b"""')[1].split('"""')[0]


def _cwe_catalog() -> Any:
    return parse(
        official_like("cwe_xml", "xml-zip", kind="weaknesses", version="9.9"), _zip("c.xml", CWE5.encode()), "0" * 64
    )


def test_cwe_classifications_validated_against_pinned_release() -> None:  # AC-M3-10
    cat = _cwe_catalog()
    accepted, status, notes = validate_cwes(("CWE-11", "CWE-12", "CWE-14", "CWE-15", "CWE-20", "CWE-99"), cat)
    assert accepted == ("CWE-11", "CWE-12") and status == "validated against x-test@9.9"
    verdict = {n["cwe"]: n["verdict"] for n in notes}
    assert verdict == {
        "CWE-11": "accepted",
        "CWE-12": "discouraged",
        "CWE-14": "refused",
        "CWE-15": "refused",
        "CWE-20": "refused",
        "CWE-99": "refused",
    }
    none_ok, status2, _ = validate_cwes(("CWE-11",), None)
    assert none_ok == () and status2.startswith("unvalidated")


def _finding(**over: Any) -> RawFinding:
    base: dict[str, Any] = {
        "tool": "semgrep",
        "rule": "r1",
        "discipline": "sast",
        "kind": "scanner_observation",
        "title": "t",
        "severity": "medium",
        "path": "app.py",
        "start_line": 12,
        "cwe_claimed": ("CWE-11",),
        "raw": {"tool": "semgrep"},
    }
    base.update(over)
    return RawFinding(**base)


def test_dedupe_keeps_every_observation(engine: Engine, target: str) -> None:
    row, _ = controller.create_assessment(engine, target, "quick", simulate=True)
    aid = row["id"]
    conn = engine.conn()
    try:
        with conn:
            for rid in ("scn_a00001", "scn_b00001"):
                conn.execute(
                    "INSERT INTO scanner_runs(id, assessment_id, run_epoch, adapter_id, inputs_json, outcome, reason,"
                    " coverage_json, evidence_ids_json, created_at) VALUES (?,?,0,'t','{}','succeeded_findings','x',"
                    "'{}','[]','now')",
                    (rid, aid),
                )
            enr = Enrichment(_cwe_catalog(), None, None)
            a = persist_scan(
                conn,
                assessment_id=aid,
                run_id="scn_a00001",
                findings=[_finding()],
                checks=[],
                evidence_id=None,
                enrichment=enr,
            )
            b = persist_scan(
                conn,
                assessment_id=aid,
                run_id="scn_b00001",
                findings=[_finding(tool="bandit", rule="B608", severity="high", raw={"tool": "bandit"})],
                checks=[],
                evidence_id=None,
                enrichment=enr,
            )
        assert (a["new"], b["merged"]) == (1, 1)
        f = conn.execute("SELECT id, severity FROM findings WHERE assessment_id=?", (aid,)).fetchall()
        assert len(f) == 1 and f[0]["severity"] == "high"  # highest severity kept
        obs = conn.execute("SELECT tool_rule FROM finding_observations WHERE finding_id=?", (f[0]["id"],)).fetchall()
        assert sorted(o["tool_rule"] for o in obs) == ["bandit:B608", "semgrep:r1"]
    finally:
        conn.close()


def test_fingerprints_are_deterministic_and_class_based() -> None:
    a, b = _finding(), _finding(tool="bandit", rule="B1")
    assert fingerprint(a, ("CWE-89",)) == fingerprint(b, ("CWE-89",))  # same class, same place: one finding
    assert fingerprint(a, ()) != fingerprint(b, ())  # without a validated class, tools are not merged
    assert stable_id(fingerprint(a, ("CWE-89",))).startswith("SAFE-") and len(stable_id("0" * 64)) == 21


# ------------------------------------------------------------------------------ AC-M3-11 mapping


def test_every_baseline_check_is_implemented_and_others_have_reasons() -> None:  # AC-M3-11
    from importlib import resources

    import yaml

    referenced: set[str] = set()
    without: list[str] = []
    for d in load_descriptors().values():
        if d.authority.value != "safe-authored":
            continue
        data = (
            resources.files("safe_framework.standards") / "authored" / d.parser_options["package_file"]
        ).read_bytes()
        doc = yaml.safe_load(data)
        for sec in doc["sections"]:
            for c in sec["controls"]:
                if c.get("check"):
                    referenced.add(c["check"]["id"])
                else:
                    without.append(c["id"])
                    assert c["verification"] in ("manual", "dynamic", "static"), c["id"]
    assert referenced <= IMPLEMENTED_CHECKS, sorted(referenced - IMPLEMENTED_CHECKS)
    assert len(referenced) >= 25 and len(without) == 15  # 1.2.0 adds PROC-5 and SH-10 (review-based)


# ----------------------------------------------------------------------------- SARIF / schemas


def test_sarif_round_trip_shape() -> None:
    from safe_framework.scanners.interop import to_sarif

    doc = {
        "assessment_id": "asm_x00000",
        "snapshot_sha256": "0" * 64,
        "findings": [
            {
                "id": "SAFE-AAAA",
                "fingerprint": "f" * 64,
                "kind": "scanner_observation",
                "discipline": "sast",
                "title": "t",
                "severity": "high",
                "path": "a.py",
                "start_line": 3,
                "end_line": 3,
                "cwe": ["CWE-89"],
                "cve": [],
                "observations": [{}],
                "detail": {"tool": "semgrep", "rule": "r"},
            }
        ],
    }
    s = to_sarif(doc)
    assert (
        s["version"] == "2.1.0" and s["runs"][0]["results"][0]["partialFingerprints"]["safeFingerprint/v1"] == "f" * 64
    )
    assert json.loads(json.dumps(s)) == s


# ------------------------------------------------------------------- authorization regressions


@pytest.mark.skipif(
    __import__("safe_framework.scanners.sandbox", fromlist=["x"]).sandbox_available() is not None,
    reason="static assessments need the macOS scanner sandbox (Linux: NOT validated)",
)
def test_static_mode_keeps_registration_and_authorization_rules(engine: Engine, tmp_path: Path) -> None:
    from safe_framework.errors import NotFound, ValidationFailed

    fx = build_source(tmp_path, vulnerable=False)
    conn = engine.conn()
    try:
        with pytest.raises(ValidationFailed, match="attestation"):
            register_target(conn, engine.layout, str(fx.root), "x", attested=False)
        for kind in ("production_environment", "staging_environment", "isolated_replica", "macos_app_isolated"):
            with pytest.raises(ValidationFailed, match="kind"):
                register_target(conn, engine.layout, str(fx.root), "x", attested=True, kind=kind)
        with pytest.raises(ValidationFailed, match="ref"):
            register_target(conn, engine.layout, str(fx.root), "x", attested=True, kind="git_revision")
        with pytest.raises(ValidationFailed, match="image-ref"):
            register_target(conn, engine.layout, str(fx.root), "x", attested=True, kind="container_image")
    finally:
        conn.close()
    with pytest.raises(NotFound):
        controller.create_assessment(engine, "never-registered", "quick", simulate=False, static=True)


def test_static_runs_only_permitted_capabilities_at_p1() -> None:
    from safe_framework.schemas.common import PolicyLevel, TargetKind
    from safe_framework.schemas.policy import PlanTarget, compute_effective_plan

    prod = PlanTarget(target_identity_id="tid_prod01", kind=TargetKind.PRODUCTION_ENVIRONMENT)
    plan = compute_effective_plan(set(Capability), [prod], PolicyLevel.P1)
    assert not [e for e in plan if e.runs_in_this_build and e.capability.value.startswith("dast")]
    assert all(
        not e.runs_in_this_build
        for e in plan
        if e.capability in (Capability.DAST_ACTIVE, Capability.EXPLOIT_VALIDATION, Capability.FUZZING)
    )


def test_dependency_ecosystems_without_offline_database_are_never_clean(tmp_path: Path) -> None:
    """R6: manifests of ecosystems SAFE has no offline database for are reported, never silently treated as clean."""
    from safe_framework.scanners.adapters import OSV_APP_ECOSYSTEMS, unmatched_manifests
    from safe_framework.scanners.toolchain import load_manifest

    assert set(OSV_APP_ECOSYSTEMS) == set(load_manifest().data_item("osv-db").ecosystems)
    adapter = next(a for a in ADAPTERS if a.adapter_id == "osv-scanner")
    ruby_only = TargetFacts("source_repository", Path("/nonexistent"), ("Gemfile.lock", "app.rb"))
    support = adapter.supports(ruby_only)
    assert not support.supported and "RubyGems (Gemfile.lock)" in support.reason and "NOT TESTED" in support.reason
    mixed = TargetFacts("source_repository", Path("/nonexistent"), ("go.mod", "web/Gemfile.lock", "composer.lock"))
    assert adapter.supports(mixed).supported
    assert unmatched_manifests(mixed.files) == ["Packagist (composer.lock)", "RubyGems (web/Gemfile.lock)"]
    job = _job(tmp_path)
    name, clean = ADAPTER_REPORTS["osv-scanner"]
    (job.out_dir / name).write_text(clean)
    res = adapter.interpret(job, OK_RES, mixed)
    assert res.outcome is Outcome.PARTIAL and "not matched (no offline database)" in res.reason
    (job.out_dir / "stderr").write_text("could not load db for RubyGems ecosystem: no offline version\n")
    aborted = adapter.interpret(job, {**OK_RES, "exit_code": 127}, mixed)
    assert aborted.outcome is Outcome.TOOL_ERROR and "no offline vulnerability database" in aborted.reason
