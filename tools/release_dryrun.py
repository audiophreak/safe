#!/usr/bin/env python3
"""Release dry run (M8, §13): build and validate a release candidate locally. Publishes nothing.

Runs from the repository root (``uv run python tools/release_dryrun.py --out DIR``). DIR must be outside the
repository; everything is written there and nothing is tagged, pushed, uploaded or released.

Steps (each prints ``== title`` and ``::safe-result:: key=value`` lines for tools/runlog.py):

1. source: ``git archive`` of the exact committed tree (``--ref``, default HEAD); refuses a dirty worktree
   unless ``--allow-dirty`` (then the result is marked NOT a release candidate).
2. build: wheel and sdist twice with a fixed SOURCE_DATE_EPOCH; byte-identical rebuilds are required.
3. contents: required files present (console export, notices, licence, catalogs incl. archived versions,
   scanner manifest); forbidden files absent; the public disclosure check over the built artifacts.
4. checksums: SHA256SUMS.
5. clean install into a fresh virtual environment (offline from the local package cache when possible);
   ``safe --version`` and ``safe self-test``.
6. secure defaults in a fresh SAFE home: loopback bind, live AI disabled, USD 0 metered authorization,
   0700/0600 permissions.
7. upgrade from an earlier published commit (``--upgrade-from``) with a populated SAFE home, migration
   backup, evidence verification; rollback: the old build refuses the newer database, and restoring the
   migration backup makes the old build work again.
8. SBOM (Syft, SAFE-managed, offline) of the installed environment, CycloneDX JSON.
9. provenance: local build provenance JSON (source, toolchain, lockfiles, artifact digests). This is a local
   record, not a signed SLSA attestation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REQUIRED_IN_WHEEL = (
    "safe_framework/service/console/index.html",
    "safe_framework/THIRD_PARTY_NOTICES.md",
    "safe_framework/scanners/tools.yaml",
    "safe_framework/scanners/rules_iac/safe-compose.yaml",
    "safe_framework/scanners/rules/safe-macos-shell.yaml",
    "safe_framework/scanners/rules/safe-app.yaml",
    "safe_framework/runtime/macos_vm.py",
    "safe_framework/standards/descriptors/safe-macos-native-baseline-1.2.1.yaml",
    "safe_framework/standards/descriptors/archive/safe-macos-native-baseline-1.2.0.yaml",
    "safe_framework/standards/descriptors/archive/safe-macos-native-baseline-1.1.0.yaml",
    "safe_framework/standards/authored/safe-macos-native-baseline-1.1.0.yaml",
    "safe_framework/standards/authored/safe-macos-native-baseline-1.2.0.yaml",
    "safe_framework/standards/authored/safe-macos-native-baseline-1.2.1.yaml",
    "safe_framework/standards/methods/owasp-asvs-5.0.0.yaml",
)
FORBIDDEN_PARTS = ("tests/", ".env", "node_modules/", "__pycache__/", ".pyc", ".DS_Store", "uv.lock")
FAILURES: list[str] = []


def step(title: str) -> None:
    print(f"\n== {title}", flush=True)


def result(key: str, value: object) -> None:
    print(f"::safe-result:: {key}={value}", flush=True)


def fail(msg: str) -> None:
    FAILURES.append(msg)
    print(f"FAIL: {msg}", flush=True)


def run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
    timeout: int = 1800,
) -> subprocess.CompletedProcess[str]:
    print("$ " + " ".join(cmd[:6]) + (" …" if len(cmd) > 6 else ""), flush=True)
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout, check=False)
    if check and res.returncode != 0:
        print(res.stdout[-2000:], res.stderr[-2000:], sep="\n")
        raise RuntimeError(f"command failed ({res.returncode}): {' '.join(cmd[:4])}")
    return res


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def git(*args: str) -> str:
    return run(["git", *args], cwd=ROOT).stdout.strip()


def export_tree(ref: str, dest: Path) -> None:
    dest.mkdir(parents=True)
    arch = dest.parent / f"{dest.name}.tar"
    run(["git", "archive", "--format=tar", f"--output={arch}", ref], cwd=ROOT)
    with tarfile.open(arch) as t:
        t.extractall(dest, filter="data")
    arch.unlink()


def build(src: Path, out: Path, epoch: str) -> list[Path]:
    env = {**os.environ, "SOURCE_DATE_EPOCH": epoch}
    run(["uv", "build", "--sdist", "--wheel", "--out-dir", str(out), str(src)], env=env)
    return sorted(p for p in out.iterdir() if p.suffix in (".whl", ".gz"))


def venv(path: Path, wheel: Path) -> Path:
    run(["uv", "venv", "--quiet", str(path)])
    py = path / "bin" / "python"
    res = run(["uv", "pip", "install", "--quiet", "--offline", "--python", str(py), str(wheel)], check=False)
    if res.returncode != 0:  # not in the local cache: resolve from the package index (free, no credentials)
        print("offline install not possible; resolving from the package index")
        run(["uv", "pip", "install", "--quiet", "--python", str(py), str(wheel)])
    return path / "bin" / "safe"


def home_env(home: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("SAFE_")}
    env.update(SAFE_STATE_DIR=str(home / "state"), SAFE_EVIDENCE_DIR=str(home / "evidence"))
    return env


def mode(p: Path) -> int:
    return stat.S_IMODE(p.stat().st_mode)


def check_contents(dist: list[Path]) -> None:
    wheel = next(p for p in dist if p.suffix == ".whl")
    names = zipfile.ZipFile(wheel).namelist()
    for req in REQUIRED_IN_WHEEL:
        if req not in names:
            fail(f"wheel lacks {req}")
    lic = [n for n in names if n.endswith(".dist-info/licenses/LICENSE")]
    if not lic:
        fail("wheel lacks the Apache-2.0 LICENSE file")
    bad = [n for n in names if any(f in n for f in FORBIDDEN_PARTS)]
    if bad:
        fail(f"wheel contains forbidden files: {bad[:5]}")
    sdist = next(p for p in dist if p.suffix == ".gz")
    with tarfile.open(sdist) as t:
        snames = t.getnames()
    sbad = [n for n in snames if any(f in n for f in ("/.env", "node_modules/", "__pycache__/", ".DS_Store"))]
    if sbad:
        fail(f"sdist contains forbidden files: {sbad[:5]}")
    result("wheel_files", len(names))
    result("sdist_files", len(snames))


def secure_defaults(safe: Path, home: Path) -> None:
    env = home_env(home)
    init = json.loads(run([str(safe), "init", "--json"], env=env).stdout)
    state, evidence = home / "state", home / "evidence"
    cfg_path = Path(str(init.get("config") or state / "config.yaml"))
    import yaml

    cfg = yaml.safe_load(cfg_path.read_text())
    checks = {
        "loopback_bind": cfg.get("service", {}).get("host") in ("127.0.0.1", "::1"),
        "live_ai_disabled": set(cfg.get("ai", {}).get("enabled_providers", [])) <= {"fake", "manual"},
        "metered_usd_zero": str(cfg.get("ai", {}).get("budget", {}).get("metered_authorization_usd", "0"))
        in ("0", "0.0"),
        "state_dir_0700": mode(state) == 0o700,
        "evidence_dir_0700": mode(evidence) == 0o700,
        "config_0600": mode(cfg_path) == 0o600,
        "database_0600": all(mode(p) == 0o600 for p in state.glob("*.db")),
    }
    for k, ok in checks.items():
        result(f"default_{k}", "PASS" if ok else "FAIL")
        if not ok:
            fail(f"secure default violated: {k}")
    doctor = run([str(safe), "doctor", "--json"], env=env, check=False)
    result("doctor_exit", doctor.returncode)


def synthetic_repo(path: Path) -> None:
    path.mkdir(parents=True)
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "SAFE dry run",
        "GIT_AUTHOR_EMAIL": "dryrun@example.invalid",
        "GIT_COMMITTER_NAME": "SAFE dry run",
        "GIT_COMMITTER_EMAIL": "dryrun@example.invalid",
    }
    run(["git", "init", "-q", str(path)])
    (path / "app.py").write_text("print('synthetic release dry-run fixture')\n")
    run(["git", "-C", str(path), "add", "-A"])
    run(["git", "-C", str(path), "commit", "-qm", "fixture"], env=env)


def wait_final(safe: Path, env: dict[str, str], aid: str, timeout: float = 300) -> str:
    end = time.monotonic() + timeout
    state = ""
    while time.monotonic() < end:
        st = json.loads(run([str(safe), "status", aid, "--json"], env=env).stdout)
        state = str(st.get("state"))
        if state in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS", "FAILED", "STOPPED", "INTERRUPTED"):
            return state
        time.sleep(1)
    return state


def upgrade_and_rollback(old_ref: str, new_safe: Path, work: Path, epoch: str) -> None:
    old_src = work / "old-src"
    export_tree(old_ref, old_src)
    old_dist = build(old_src, work / "old-dist", epoch)
    old_safe = venv(work / "old-venv", next(p for p in old_dist if p.suffix == ".whl"))
    home = work / "upgrade-home"
    env = home_env(home)
    run([str(old_safe), "init", "--json"], env=env)
    roots = home / "targets"
    synthetic_repo(roots / "example-app")
    run([str(old_safe), "target", "add", str(roots / "example-app"), "--name", "example-app", "--attest"], env=env)
    res = json.loads(
        run([str(old_safe), "assess", "example-app", "--depth", "quick", "--simulate", "--json"], env=env).stdout
    )
    aid = str(res.get("assessment_id") or res.get("id"))
    old_state = wait_final(old_safe, env, aid)
    result("upgrade_old_assessment", old_state)
    backups = home / "state" / "backups"
    before = set(backups.glob("*.db")) if backups.is_dir() else set()
    st = run([str(new_safe), "status", aid, "--json"], env=env, check=False)
    result("upgrade_new_status_exit", st.returncode)
    if st.returncode != 0:
        fail(f"new build cannot read the upgraded home: {st.stderr.strip()[:300]}")
        return
    new_state = json.loads(st.stdout).get("state")
    result("upgrade_state_preserved", "PASS" if new_state == old_state else "FAIL")
    if new_state != old_state:
        fail(f"assessment state changed across upgrade: {old_state} -> {new_state}")
    created = sorted(set(backups.glob("*.db")) - before) if backups.is_dir() else []
    result("upgrade_migration_backup", "PASS" if created else "NONE (no schema change)")
    ver = run([str(new_safe), "verify", aid, "--json"], env=env, check=False)
    result("upgrade_verify_exit", ver.returncode)
    if ver.returncode != 0:
        fail("evidence verification failed after upgrade")
    st2 = run([str(new_safe), "self-test", "--json"], env=env, check=False)
    result("upgrade_selftest_exit", st2.returncode)
    # rollback
    old_again = run([str(old_safe), "status", aid, "--json"], env=env, check=False)
    if created:
        refused = old_again.returncode != 0 and "newer" in (old_again.stderr + old_again.stdout)
        result("rollback_old_build_refuses_newer_db", "PASS" if refused else "FAIL")
        if not refused:
            fail("the old build did not refuse the migrated (newer) database")
        db = home / "state" / "state.db"
        for suffix in ("-wal", "-shm"):
            side = db.with_name(db.name + suffix)
            if side.exists():
                side.unlink()
        shutil.copy2(created[0], db)
        os.chmod(db, 0o600)
        restored = run([str(old_safe), "status", aid, "--json"], env=env, check=False)
        ok = restored.returncode == 0 and json.loads(restored.stdout).get("state") == old_state
        result("rollback_restore_backup", "PASS" if ok else "FAIL")
        if not ok:
            fail("restoring the migration backup did not restore the old build")
    else:
        result("rollback_old_build_reads_db", "PASS" if old_again.returncode == 0 else "FAIL")


def sbom(env_dir: Path, out: Path) -> Path | None:
    res = run(["uv", "run", "safe", "tools", "list", "--json"], cwd=ROOT, check=False)
    try:
        tools = json.loads(res.stdout).get("tools", [])
        syft_dir = Path(next(t["path"] for t in tools if t.get("tool_id") == "syft" and t.get("available")))
    except (ValueError, StopIteration, KeyError):
        result("sbom", "NOT RUN (Syft not installed: safe tools install)")
        fail("SBOM not generated: Syft unavailable")
        return None
    exe = next((p for p in syft_dir.expanduser().rglob("syft") if p.is_file() and os.access(p, os.X_OK)), None)
    if exe is None:
        fail("SBOM not generated: Syft executable not found")
        return None
    site = next((env_dir / "lib").glob("python*/site-packages"))
    target = out / "sbom.cdx.json"
    env = {**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"}
    run([str(exe), "scan", f"dir:{site}", "-q", "-o", f"cyclonedx-json={target}"], env=env)
    comps = json.loads(target.read_text()).get("components", [])
    names = {c.get("name") for c in comps if c.get("type") == "library"}
    result("sbom_python_libraries", len(names))
    # console build inputs (the lockfile, including development packages; the bundled subset with licence
    # texts is THIRD_PARTY_NOTICES.md)
    console = out / "src" / "console"
    if console.is_dir():
        ctarget = out / "sbom-console-build.cdx.json"
        run([str(exe), "scan", f"dir:{console}", "-q", "-o", f"cyclonedx-json={ctarget}"], env=env)
        ccomps = [c for c in json.loads(ctarget.read_text()).get("components", []) if c.get("type") == "library"]
        result("sbom_console_build_packages", len(ccomps))
    if "safe-assessment-framework" not in names or "fastapi" not in names:
        fail("SBOM lacks expected components")
    return target


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--ref", default="HEAD")
    ap.add_argument("--upgrade-from", default="bf529ba", help="earlier commit to upgrade from (published M6)")
    ap.add_argument("--allow-dirty", action="store_true")
    args = ap.parse_args()
    out = args.out.expanduser().resolve()
    if out == ROOT or ROOT in out.parents:
        print("--out must be outside the repository", file=sys.stderr)
        return 2
    out.mkdir(parents=True, exist_ok=True)
    os.chmod(out, 0o700)
    work = out / f"dryrun-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
    work.mkdir()

    step("source")
    commit = git("rev-parse", f"{args.ref}^{{commit}}")
    tree = git("rev-parse", f"{args.ref}^{{tree}}")
    dirty = bool(git("status", "--porcelain", "--untracked-files=no"))
    result("commit", commit)
    result("tree", tree)
    result("worktree_dirty", dirty)
    candidate = not dirty or args.ref != "HEAD"
    if dirty and args.ref == "HEAD" and not args.allow_dirty:
        print("worktree has uncommitted changes; commit first or pass --allow-dirty", file=sys.stderr)
        return 2
    epoch = git("log", "-1", "--format=%ct", commit)
    src = work / "src"
    export_tree(commit, src)

    step("build (twice, reproducibility)")
    dist = build(src, work / "dist", epoch)
    again = build(src, work / "dist-rebuild", epoch)
    digests = {p.name: sha256(p) for p in dist}
    same = digests == {p.name: sha256(p) for p in again}
    result("reproducible_build", "PASS" if same else "FAIL")
    if not same:
        fail("rebuild is not byte-identical")
    for name, d in digests.items():
        result(f"artifact {name}", d)

    step("contents and disclosure")
    check_contents(dist)
    disc = run(
        [sys.executable, str(ROOT / "tools" / "public_release_check.py"), "--artifacts", str(work / "dist")],
        cwd=ROOT,
        check=False,
    )
    print(disc.stdout[-1500:])
    result("disclosure_artifacts_exit", disc.returncode)
    if disc.returncode != 0:
        fail("disclosure check of the built artifacts failed")

    step("checksums")
    sums = work / "dist" / "SHA256SUMS"
    sums.write_text("".join(f"{d}  {n}\n" for n, d in sorted(digests.items())))
    result("sha256sums", sha256(sums))

    step("clean install and self-test")
    wheel = next(p for p in dist if p.suffix == ".whl")
    new_safe = venv(work / "venv", wheel)
    v = run([str(new_safe), "--version"], check=False)
    result("installed_version", v.stdout.strip().splitlines()[-1] if v.stdout.strip() else f"exit {v.returncode}")
    st = run([str(new_safe), "self-test", "--json"], env=home_env(work / "selftest-home"), check=False)
    result("selftest_exit", st.returncode)
    if st.returncode != 0:
        fail("self-test failed on the clean install")

    step("secure defaults")
    secure_defaults(new_safe, work / "fresh-home")

    step(f"upgrade from {args.upgrade_from} and rollback")
    try:
        upgrade_and_rollback(args.upgrade_from, new_safe, work, epoch)
    except (RuntimeError, ValueError, StopIteration, subprocess.TimeoutExpired) as exc:
        fail(f"upgrade/rollback rehearsal error: {exc}")

    step("SBOM")
    sb = sbom(work / "venv", work)

    step("provenance")
    prov: dict[str, Any] = {
        "kind": "SAFE local build provenance (unsigned; not an SLSA attestation)",
        "source": {"repository": "audiophreak/safe", "commit": commit, "tree": tree, "dirty": dirty},
        "build": {
            "source_date_epoch": epoch,
            "uv": run(["uv", "--version"]).stdout.strip(),
            "python": platform.python_version(),
            "platform": f"{platform.system()} {platform.machine()}",
            "reproducible": same,
        },
        "inputs": {
            "uv.lock": sha256(src / "uv.lock"),
            "console/package-lock.json": sha256(src / "console" / "package-lock.json"),
            "pyproject.toml": sha256(src / "pyproject.toml"),
        },
        "artifacts": digests,
        "sbom": sha256(sb) if sb else None,
        "release_candidate": candidate and not FAILURES,
        "published": False,
    }
    (work / "provenance.json").write_text(json.dumps(prov, indent=1, sort_keys=True))
    result("provenance", sha256(work / "provenance.json"))

    step("summary")
    result("failures", len(FAILURES))
    for f in FAILURES:
        print(f"- {f}")
    print(f"dry-run directory: {work}")
    result("published", "NO (dry run: no tag, no release, no upload)")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
