# ruff: noqa: E501 - fixture text
"""TOOL-05 (M8): OS-package, container-image, runtime-configuration and IaC coverage.

Deterministic unit tests (no tools): package-database parsing, OCI layers with whiteouts, malformed layers,
unsupported ecosystems, SBOM shape and image-config checks. Real-scanner tests (skipped, and reported as NOT
validated, without the pinned tools and databases): vulnerable vs hardened fixtures for OS packages, an OCI
image, Dockerfile/Compose/Kubernetes/Terraform, a stale database and a scanner failure. Synthetic data only.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path
from typing import Any

import pytest

from safe_framework.scanners import ospkg

APK_VULN = "C:Q1aa=\nP:openssl\nV:1.1.1l-r7\nA:aarch64\no:openssl\n\nC:Q1bb=\nP:libssl1.1\nV:1.1.1l-r7\nA:aarch64\no:openssl\n\n"
APK_CLEAN = "C:Q1cc=\nP:alpine-baselayout\nV:3.2.0-r18\nA:aarch64\no:alpine-baselayout\n\n"
OS_ALPINE = 'NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.15.0\n'
DPKG = (
    "Package: libc6\nStatus: install ok installed\nVersion: 2.36-9\nSource: glibc\nArchitecture: arm64\n\n"
    "Package: removed-thing\nStatus: deinstall ok config-files\nVersion: 1.0\n\n"
    "Package: libssl3\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u1\nSource: openssl (3.0.11-1~deb12u1)\n\n"
)


def rootfs(base: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return base


def _tar(entries: list[tuple[str, bytes | None]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data or b"")
            tar.addfile(info, io.BytesIO(data or b""))
    return gzip.compress(buf.getvalue())


def _blob(layout: Path, data: bytes) -> str:
    h = hashlib.sha256(data).hexdigest()
    p = layout / "blobs" / "sha256" / h
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return f"sha256:{h}"


def oci(layout: Path, layers: list[bytes], config: dict[str, Any]) -> Path:
    layout.mkdir(parents=True, exist_ok=True)
    (layout / "oci-layout").write_text('{"imageLayoutVersion": "1.0.0"}')
    digests = [_blob(layout, layer) for layer in layers]
    cfg = json.dumps(
        {"architecture": "arm64", "os": "linux", "config": config, "rootfs": {"type": "layers", "diff_ids": digests}}
    ).encode()
    cd = _blob(layout, cfg)
    man = json.dumps(
        {
            "schemaVersion": 2,
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cd, "size": len(cfg)},
            "layers": [
                {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": d, "size": 1} for d in digests
            ],
        }
    ).encode()
    md = _blob(layout, man)
    (layout / "index.json").write_text(
        json.dumps(
            {
                "schemaVersion": 2,
                "manifests": [
                    {"digest": md, "size": len(man), "annotations": {"org.opencontainers.image.ref.name": "1.0"}}
                ],
            }
        )
    )
    return layout


# ------------------------------------------------------------------------------------------ deterministic
def test_parsers_and_tree_inventory(tmp_path: Path) -> None:
    inv = ospkg.from_tree(rootfs(tmp_path / "a", {"etc/os-release": OS_ALPINE, ospkg.APK_DB: APK_VULN}))
    assert (inv.distro_id, inv.distro_version, inv.supported) == ("alpine", "3.15.0", True)
    assert [(p.name, p.source) for p in inv.packages] == [("openssl", "openssl"), ("libssl1.1", "openssl")]
    deb = ospkg.parse_dpkg(DPKG)
    assert [(p.name, p.source, p.version) for p in deb] == [
        ("libc6", "glibc", "2.36-9"),
        ("libssl3", "openssl", "3.0.11-1~deb12u1"),
    ]
    bom = ospkg.cyclonedx(inv)
    assert [c["purl"] for c in bom["components"]] == [
        "pkg:apk/alpine/openssl@1.1.1l-r7?distro=alpine-3.15.0"
    ]  # deduplicated by source
    assert {p["value"] for p in bom["components"][0]["properties"]} == {"openssl", "libssl1.1"}


def test_unsupported_ecosystems_and_unknown_distributions_are_reported(tmp_path: Path) -> None:
    rpm = ospkg.from_tree(
        rootfs(tmp_path / "r", {"etc/os-release": "ID=rocky\nVERSION_ID=9\n", "var/lib/rpm/rpmdb.sqlite": "x"})
    )
    assert not rpm.supported and any("RPM" in u for u in rpm.unsupported)
    odd = ospkg.from_tree(rootfs(tmp_path / "o", {"etc/os-release": "ID=exoticos\n", ospkg.APK_DB: APK_CLEAN}))
    assert not odd.supported and any("exoticos" in u for u in odd.unsupported)
    assert not ospkg.present(tmp_path / "nothing-here")


def test_oci_layers_apply_in_order_with_whiteouts(tmp_path: Path) -> None:
    base = _tar(
        [
            ("etc/os-release", OS_ALPINE.encode()),
            (ospkg.APK_DB, APK_VULN.encode()),
            ("var/lib/dpkg/status", DPKG.encode()),
        ]
    )
    # layer 2 removes the dpkg database (whiteout) and replaces the APK database (patched)
    upper = _tar([("var/lib/dpkg/.wh.status", None), (ospkg.APK_DB, APK_CLEAN.encode())])
    inv = ospkg.from_oci_layout(oci(tmp_path / "img", [base, upper], {"User": "app", "Env": ["PATH=/bin"]}))
    assert inv.origin == "oci-image" and inv.supported
    assert [p.name for p in inv.packages] == ["alpine-baselayout"]
    opaque = _tar([("var/lib/dpkg/.wh..wh..opq", None)])
    inv2 = ospkg.from_oci_layout(oci(tmp_path / "img2", [base, opaque], {}))
    assert {p.kind for p in inv2.packages} == {"apk"}


def test_malformed_layers_and_layouts_are_reported_not_hidden(tmp_path: Path) -> None:
    good = _tar([("etc/os-release", OS_ALPINE.encode()), (ospkg.APK_DB, APK_VULN.encode())])
    inv = ospkg.from_oci_layout(oci(tmp_path / "img", [good, b"\x1f\x8bnot-gzip"], {}))
    assert inv.packages and any("layer 1 unreadable" in n for n in inv.notes)
    broken = tmp_path / "broken"
    broken.mkdir()
    (broken / "oci-layout").write_text("{}")
    (broken / "index.json").write_text('{"manifests": [{"digest": "md5:abc"}]}')
    bad = ospkg.from_oci_layout(broken)
    assert not bad.supported and bad.notes and bad.notes[0].startswith("OCI layout unreadable")
    traversal = tmp_path / "trav"
    traversal.mkdir()
    (traversal / "oci-layout").write_text("{}")
    (traversal / "index.json").write_text('{"manifests": [{"digest": "sha256:../../../../etc/passwd"}]}')
    assert ospkg.from_oci_layout(traversal).notes  # malformed digest refused, no path traversal


def test_image_runtime_configuration_checks() -> None:
    checks = {
        c["check"]: c
        for c in ospkg.image_checks(
            {"User": "", "Env": ["API_TOKEN=abc123", "PATH=/bin"], "ExposedPorts": {"80/tcp": {}}}
        )
    }
    assert checks["image.non-root-user"]["outcome"] == "fail"
    assert (
        checks["image.no-secrets-in-env"]["severity"] == "high"
        and "abc123" not in checks["image.no-secrets-in-env"]["detail"]
    )
    assert checks["image.unprivileged-ports"]["outcome"] == "observation"
    ok = {
        c["check"]: c["outcome"]
        for c in ospkg.image_checks({"User": "10001", "Env": ["API_TOKEN="], "Healthcheck": {"Test": ["CMD", "true"]}})
    }
    assert ok == {"image.non-root-user": "pass"}


# ------------------------------------------------------------------------------------------ real scanners
from tests.test_m3_static import TOOLS, _why  # noqa: E402


def _db_reason() -> str | None:
    if _why is not None:
        return _why
    if not (TOOLS / "osv-db-os").is_dir() or not (TOOLS / "semgrep-rules-iac").is_dir():
        return "osv-db-os or semgrep-rules-iac not installed"
    return None


_no = _db_reason()
needs_tools = pytest.mark.skipif(_no is not None, reason=f"{_no}: TOOL-05 real-scanner tests NOT validated")


def _assess(
    engine: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, files: dict[str, str]
) -> dict[str, Any]:
    from safe_framework.engine import controller
    from safe_framework.policy.targets import register_target
    from safe_framework.scanners.findings import findings_document
    from safe_framework.scanners.toolchain import ENV_TOOLS_DIR
    from tests.conftest import FINAL, make_repo, wait_for

    monkeypatch.setenv(ENV_TOOLS_DIR, str(TOOLS))
    repo = make_repo(tmp_path / name, files)
    conn = engine.conn()
    try:
        register_target(conn, engine.layout, str(repo), name, attested=True)
    finally:
        conn.close()
    row, _ = controller.create_assessment(
        engine, name, "quick", static=True, simulate=False, capabilities=["sca", "iac_config"]
    )
    aid = str(row["id"])
    controller.start_assessment(engine, aid)
    assert wait_for(lambda: controller.get_status(engine, aid)["state"] in FINAL, timeout=300)
    conn = engine.conn()
    try:
        doc = findings_document(conn, aid)
        doc["_units"] = [
            dict(r)
            for r in conn.execute(
                "SELECT phase_key, unit_key, state, error FROM work_units WHERE assessment_id=?", (aid,)
            )
        ]
        doc["_state"] = controller.get_status(engine, aid)["state"]
        logs = sorted(engine.layout.logs_dir.glob(f"runner-{aid}*.log"))
        doc["_log"] = logs[-1].read_text()[-1500:] if logs else "no runner log"
        for e in conn.execute("SELECT relpath FROM evidence WHERE assessment_id=? AND relpath LIKE '%osv-os%'", (aid,)):
            f = engine.layout.assessment_dir(aid) / e["relpath"]
            if f.exists() and "stderr" in e["relpath"]:
                doc["_log"] += "\nSTDERR:" + f.read_text("utf-8", "replace")[-1200:]
        return doc
    finally:
        conn.close()


@needs_tools
def test_vulnerable_and_hardened_os_packages(engine: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vuln = _assess(
        engine,
        tmp_path,
        monkeypatch,
        "rootfs-vuln",
        {
            "rootfs/etc/os-release": OS_ALPINE,
            "rootfs/" + ospkg.APK_DB: APK_VULN,
            "etc/os-release": OS_ALPINE,
            ospkg.APK_DB: APK_VULN,
        },
    )
    runs = {r["adapter_id"]: r for r in vuln["scanner_runs"]}
    assert "osv-os" in runs, (vuln["_state"], vuln["_log"])
    assert runs["osv-os"]["outcome"] == "succeeded_findings", (runs["osv-os"]["reason"], vuln["_log"])
    ids = {f["detail"].get("package") for f in vuln["findings"] if f["discipline"] == "os_packages"}
    assert ids == {"openssl"}
    assert any("CVE-2022-0778" in f["cve"] for f in vuln["findings"])
    clean = _assess(
        engine, tmp_path, monkeypatch, "rootfs-clean", {"etc/os-release": OS_ALPINE, ospkg.APK_DB: APK_CLEAN}
    )
    assert {r["adapter_id"]: r["outcome"] for r in clean["scanner_runs"]}["osv-os"] == "succeeded_clean"


@needs_tools
def test_iac_and_runtime_configuration(engine: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = {
        "Dockerfile": 'FROM alpine:3.15\nRUN apk add curl\nCMD ["sh"]\n',
        "docker-compose.yml": "services:\n  app:\n    image: app\n    privileged: true\n    network_mode: host\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
        "k8s/pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - name: c\n    image: app\n    securityContext:\n      privileged: true\n      allowPrivilegeEscalation: true\n",
    }
    doc = _assess(engine, tmp_path, monkeypatch, "iac-vuln", files)
    runs = {r["adapter_id"]: r["outcome"] for r in doc["scanner_runs"]}
    assert runs["semgrep-iac"] == "succeeded_findings", runs
    cats = {f["path"].split("/")[0] for f in doc["findings"] if f["discipline"] == "iac_config"}
    assert {"Dockerfile", "docker-compose.yml", "k8s"} <= cats, cats
    hardened = {"Dockerfile": "FROM alpine:3.15@sha256:" + "a" * 64 + '\nUSER 10001\nCMD ["sh"]\n'}
    hd = _assess(engine, tmp_path, monkeypatch, "iac-hard", hardened)
    hard_findings = [f for f in hd["findings"] if f["discipline"] == "iac_config"]
    assert len(hard_findings) < len([f for f in doc["findings"] if f["discipline"] == "iac_config"])
    none = _assess(engine, tmp_path, monkeypatch, "no-iac", {"app.py": "print(1)\n"})
    assert {r["adapter_id"]: r["outcome"] for r in none["scanner_runs"]}["semgrep-iac"] == "unsupported"


def _osv_os_job(tmp_path: Path, acquired: str | None, results: list[Any]) -> tuple[Any, Any]:
    from safe_framework.scanners.adapters import Job, Limits, facts_for

    jd = tmp_path / "job"
    for d in ("out", "scratch"):
        (jd / d).mkdir(parents=True, exist_ok=True)
    meta = {
        "origin": "tree",
        "distro": "alpine",
        "distro_version": "3.15.0",
        "packages": 1,
        "source_packages": 1,
        "supported": True,
        "notes": [],
        "unsupported": [],
        "image_checks": [],
        "db_acquired_at": acquired,
    }
    (jd / "scratch" / "ospkg.json").write_text(json.dumps(meta))
    (jd / "out" / "report.json").write_text(json.dumps({"results": results}))
    job = Job(jd, jd / "out", jd / "scratch", jd / "job.json", "0" * 64, ("tool",), Limits())
    return job, facts_for(tmp_path, "source_repository")


def test_stale_or_unknown_database_age_is_partial_never_clean(tmp_path: Path) -> None:
    from safe_framework.scanners.adapters import OsvOsAdapter

    for acquired in ("2026-01-01T00:00:00Z", None):
        job, facts = _osv_os_job(tmp_path, acquired, [])
        res = OsvOsAdapter().interpret(job, {"exit_code": 0}, facts)
        assert res.outcome.value == "partial" and "stale" in res.reason
    from datetime import UTC, datetime

    job, facts = _osv_os_job(tmp_path, datetime.now(UTC).isoformat(), [])
    assert OsvOsAdapter().interpret(job, {"exit_code": 0}, facts).outcome.value == "succeeded_clean"


def test_scanner_failure_and_malformed_report_are_tool_errors(tmp_path: Path) -> None:
    from safe_framework.scanners.adapters import OsvOsAdapter

    job, facts = _osv_os_job(tmp_path, None, [])
    assert OsvOsAdapter().interpret(job, {"exit_code": 2}, facts).outcome.value == "tool_error"
    (job.out_dir / "report.json").write_text("<html>not json")
    assert OsvOsAdapter().interpret(job, {"exit_code": 0}, facts).outcome.value == "tool_error"


def test_missing_database_makes_the_adapter_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import dataclasses

    from safe_framework.paths import Layout
    from safe_framework.scanners import orchestrate
    from safe_framework.scanners.adapters import OsvOsAdapter, facts_for
    from safe_framework.scanners.toolchain import ENV_TOOLS_DIR

    if _no is not None:
        pytest.skip(f"{_no}: NOT validated")
    monkeypatch.setenv(ENV_TOOLS_DIR, str(TOOLS))
    real = orchestrate.scan_inputs
    monkeypatch.setattr(
        orchestrate, "scan_inputs", lambda layout: (dataclasses.replace(real(layout)[0], osv_db_os=None), {})
    )
    snap = rootfs(tmp_path / "snap", {"etc/os-release": OS_ALPINE, ospkg.APK_DB: APK_VULN})

    def never(job: Any) -> Any:
        raise AssertionError("the tool must not run without its database")

    run = orchestrate.run_adapter(
        OsvOsAdapter(), Layout(TOOLS.parent, TOOLS.parent), facts_for(snap, "source_repository"), tmp_path / "j", never
    )
    assert run.result.outcome.value == "unavailable" and "osv-db-os" in run.result.reason


@needs_tools
def test_container_image_target_end_to_end(engine: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An OCI image: OS-package vulnerabilities from its layers plus runtime-configuration findings from its config."""
    from safe_framework.engine import controller
    from safe_framework.policy.targets import register_target
    from safe_framework.scanners.findings import findings_document
    from safe_framework.scanners.toolchain import ENV_TOOLS_DIR
    from tests.conftest import FINAL, wait_for
    from tests.synthetic_secrets import assemble

    monkeypatch.setenv(ENV_TOOLS_DIR, str(TOOLS))
    layer = _tar([("etc/os-release", OS_ALPINE.encode()), (ospkg.APK_DB, APK_VULN.encode())])
    layout = oci(tmp_path / "image", [layer], {"User": "", "Env": [assemble("API", "_TOKEN=", "synthetic-value")]})
    conn = engine.conn()
    try:
        register_target(
            conn, engine.layout, str(layout), "img8", attested=True, kind="container_image", image_ref="1.0"
        )
    finally:
        conn.close()
    row, _ = controller.create_assessment(engine, "img8", "quick", static=True, simulate=False)
    aid = str(row["id"])
    controller.start_assessment(engine, aid)
    assert wait_for(lambda: controller.get_status(engine, aid)["state"] in FINAL, timeout=300)
    conn = engine.conn()
    try:
        doc = findings_document(conn, aid)
    finally:
        conn.close()
    runs = {r["adapter_id"]: r["outcome"] for r in doc["scanner_runs"]}
    assert runs["osv-os"] == "succeeded_findings", runs
    by = {(f["discipline"]) for f in doc["findings"] if any(o["tool_rule"] for o in f["observations"])}
    assert {"container_image", "container_config"} <= by, by
    assert "synthetic-value" not in json.dumps(doc)
