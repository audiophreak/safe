#!/usr/bin/env python3
"""M8 native macOS VM (I3) tool: provisioning, verification and the AC-M5-06/17 exercise.

    uv run python tools/m8_vm.py status|provision|verify-golden|exercise|sweep [--out DIR]

* ``status``: host resources, Tart and golden-image state, blockers.
* ``provision``: opens the golden VM **with a window** so the owner can complete macOS Setup Assistant (creating
  the guest account needs the owner's password) and run the guest install script from a read-only provisioning
  folder. Network during provisioning: Tart's default NAT (temporary; provisioning only). This command waits until
  the owner shuts the VM down.
* ``verify-golden``: boots a disposable clone with the null network and proves isolation (the clone never has
  NAT). Records ``golden-verified.json`` only when every check passes.
* ``exercise``: AC-M5-06/17 on a synthetic native app: isolation verification, permission preflight (READY or
  WAITING with reasons), launch, runtime observation, GUI test, reset, crash recovery, resource limits and
  verified cleanup.
* ``sweep``: crash recovery; removes orphaned disposable clones.

Limits:
- one golden image and one disposable clone at a time;
- 8 GiB memory and 4 vCPUs for the guest;
- at least 100 GiB of free host storage;
- never concurrent with Docker-based dynamic assessments.

No ``sudo``, no host security changes, SAFE-owned storage only. Results go to a private directory and contain
no secrets.
"""

from __future__ import annotations

import argparse
import base64
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from safe_framework.runtime import macos_vm as mv  # noqa: E402
from safe_framework.runtime.macos import NativeFacts, native_preflight  # noqa: E402

APP = Path.home() / "Library" / "Application Support" / "SAFE"
TART = APP / "tools" / "tart" / "2.42.0" / "tart.app" / "Contents" / "MacOS" / "tart"
TART_HOME = APP / "vm" / "tart-home"
PROVISION = APP / "vm" / "provision"
STATE = APP / "vm" / "state"
NATIVE = ROOT / "tests" / "fixtures" / "native"
BUNDLE_ID = "org.safe.synthetic-notes"


def result(key: str, value: object) -> None:
    print(f"::safe-result:: {key}={value}", flush=True)


def config() -> mv.VMConfig:
    STATE.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE, 0o700)
    return mv.VMConfig(tart=TART, tart_home=TART_HOME, state_dir=STATE)


def docker_idle() -> bool:
    """No SAFE Docker environment may run while the VM runs (owner limit: avoid concurrent resource use)."""
    if shutil.which("docker") is None:
        return True
    res = subprocess.run(
        ["docker", "ps", "-q", "--filter", "label=safe.owner=safe"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return res.returncode != 0 or not res.stdout.strip()


def status() -> dict[str, Any]:
    cfg = config()
    st = mv.provisioned(cfg)
    st["free_gib"] = round(shutil.disk_usage(TART_HOME if TART_HOME.exists() else Path.home()).free / 1024**3, 1)
    st["docker_idle"] = docker_idle()
    return st


#: provisioning sources kept in the repository; copied into the read-only provisioning folder before each run
PROVISION_SOURCES = ("install-in-guest.sh", "com.safe.tart-guest-agent.plist")


def sync_provision_sources() -> list[str]:
    """Copy the repository's guest install script and launch agent into the provisioning folder if they differ."""
    changed = []
    PROVISION.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in PROVISION_SOURCES:
        src = ROOT / "tools" / "vm-provision" / name
        dst = PROVISION / name
        if not dst.is_file() or dst.read_bytes() != src.read_bytes():
            tmp = dst.with_name(dst.name + ".tmp")
            tmp.write_bytes(src.read_bytes())
            tmp.chmod(0o755 if name.endswith(".sh") else 0o644)
            os.replace(tmp, dst)
            changed.append(name)
    return changed


def provision() -> dict[str, Any]:
    cfg = config()
    if not docker_idle():
        raise SystemExit("SAFE Docker environments are running; stop them before provisioning the VM")
    sync_provision_sources()
    argv = [
        str(TART),
        "run",
        cfg.golden,
        "--no-audio",
        "--no-usb-accessories",
        "--no-clipboard",
        f"--dir=safe-provision:{PROVISION}:ro",
    ]
    print("A window opens with the golden macOS VM. Follow docs/m8-vm-owner-guide.md, then shut the VM down.")
    started = time.time()
    proc = subprocess.run(argv, env=cfg.env(), check=False, timeout=4 * 3600)
    return {
        "exit": proc.returncode,
        "minutes": round((time.time() - started) / 60, 1),
        "network": "Tart default NAT during provisioning only; disposable clones always use the null network",
    }


def _tar(files: dict[str, Path]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for arc, path in files.items():
            info = t.gettarinfo(str(path), arcname=arc)
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            with path.open("rb") as fh:
                t.addfile(info, fh)
    return buf.getvalue()


def build_native(work: Path) -> dict[str, Path]:
    """Compile the synthetic app and the probe on the host (synthetic fixtures; ad-hoc signed)."""
    app = work / "SyntheticNotes.app" / "Contents"
    (app / "MacOS").mkdir(parents=True)
    probe = work / "safe-probe"
    for src, out in (
        (NATIVE / "SafeProbe.swift", probe),
        (NATIVE / "SyntheticNotes.swift", app / "MacOS" / "SyntheticNotes"),
    ):
        res = subprocess.run(
            ["/usr/bin/xcrun", "swiftc", "-O", "-o", str(out), str(src)],
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
        if res.returncode != 0:
            raise SystemExit(f"build failed: {res.stderr[-500:]}")
    (app / "Info.plist").write_text(
        '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>'
        f"<key>CFBundleIdentifier</key><string>{BUNDLE_ID}</string>"
        "<key>CFBundleExecutable</key><string>SyntheticNotes</string>"
        "<key>CFBundleName</key><string>SAFE Synthetic Notes</string>"
        "<key>CFBundlePackageType</key><string>APPL</string></dict></plist>"
    )
    for target in (work / "SyntheticNotes.app", probe):
        subprocess.run(
            ["/usr/bin/codesign", "-s", "-", "--force", "--deep", str(target)],
            capture_output=True,
            timeout=120,
            check=True,
        )
    files = {"safe-probe": probe}
    for p in sorted((work / "SyntheticNotes.app").rglob("*")):
        if p.is_file():
            files[str(p.relative_to(work))] = p
    return files


def verify_golden() -> dict[str, Any]:
    cfg = config()
    if not docker_idle():
        raise SystemExit("SAFE Docker environments are running; stop them first")
    report: dict[str, Any] = {"sweep": mv.sweep(cfg)}
    run = mv.VMRun(cfg)
    try:
        run.create()
        run.boot()
        report["isolation"] = mv.verify_isolation(run)
        sw = run.exec(["/usr/bin/sw_vers"])
        prov = run.exec(["/bin/cat", "/Library/SAFE/provisioned.json"])
        report["guest"] = {
            "sw_vers": sw.stdout.decode(errors="replace"),
            "provisioned": prov.stdout.decode(errors="replace").strip(),
        }
    finally:
        report["cleanup"] = run.destroy()
    if report["isolation"]["verified"] and report["cleanup"]["verified_absent"]:
        (STATE / "macos-vm").mkdir(parents=True, exist_ok=True)
        (STATE / "macos-vm" / "golden-verified.json").write_text(
            json.dumps({"verified_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **report}, indent=1)
        )
    return report


def _crash_child() -> None:  # pragma: no cover - runs in a separate process for the crash-recovery test
    run = mv.VMRun(config())
    run.create()
    run.boot()
    print(run.name, flush=True)
    os._exit(9)  # simulate a SAFE crash: no stop, no delete


def exercise(out_dir: Path | None = None) -> dict[str, Any]:
    cfg = config()
    if not (STATE / "macos-vm" / "golden-verified.json").is_file():
        raise SystemExit("golden image not verified: run provision and verify-golden first")
    if not docker_idle():
        raise SystemExit("SAFE Docker environments are running; stop them first (no concurrent native VM testing)")
    out_dir = out_dir or (
        Path.home()
        / "SecurityAssessments"
        / "planning"
        / "m8-native-vm"
        / time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    report: dict[str, Any] = {"sweep_before": mv.sweep(cfg)}
    with tempfile.TemporaryDirectory(prefix="safe-native-") as tmp:
        files = build_native(Path(tmp))
        run = mv.VMRun(cfg)
        try:
            run.create()
            run.boot()
            report["run_argv"] = run.argv[1:]
            report["isolation"] = mv.verify_isolation(run)
            if not report["isolation"]["verified"]:
                report["stopped"] = "isolation not verified: no target code was run (fail closed)"
                return report
            res = run.exec(["/usr/sbin/sysctl", "-n", "hw.ncpu", "hw.memsize"])
            ncpu, mem = [*res.stdout.decode().split(), "?", "?"][:2]
            report["resource_limits"] = {
                "configured": {"cpu": cfg.cpu, "memory_mb": cfg.memory_mb},
                "guest_reports": {"cpu": ncpu, "memory_bytes": mem},
            }
            run.push_tar(_tar(files), "/tmp/safe-target")
            facts = json.loads(run.exec(["/tmp/safe-target/safe-probe", "facts"]).stdout or b"{}")
            decision = native_preflight(
                NativeFacts(
                    True,
                    facts.get("accessibility"),
                    facts.get("screen_recording"),
                    facts.get("session_locked"),
                    facts.get("on_console"),
                )
            )
            report["preflight"] = {"facts": facts, **decision}
            run.exec(["/usr/bin/open", "/tmp/safe-target/SyntheticNotes.app"])
            time.sleep(4)
            ps = run.exec(["/bin/ps", "-axo", "pid=,command="]).stdout.decode(errors="replace")
            listen = run.exec(["/usr/sbin/lsof", "-nP", "-iTCP:18080", "-sTCP:LISTEN"]).stdout.decode(errors="replace")
            banner = run.exec(["/usr/bin/nc", "-w", "2", "127.0.0.1", "18080"]).stdout.decode(errors="replace")
            report["observation"] = {
                "app_running": "SyntheticNotes.app/Contents/MacOS/SyntheticNotes" in ps,
                "unauthenticated_listener": "127.0.0.1:18080" in listen and "no authentication" in banner,
                "finding_cwe_306": "no authentication" in banner,
            }
            if decision["state"] == "READY":
                press = run.exec(["/tmp/safe-target/safe-probe", "press", BUNDLE_ID, "save-button"])
                label = run.exec(["/tmp/safe-target/safe-probe", "read", BUNDLE_ID, "status-label"])
                mode = run.exec(["/usr/bin/stat", "-f", "%Lp", "/tmp/safe-synthetic-notes.txt"])
                run.exec(["/usr/sbin/screencapture", "-x", "/tmp/safe-shot.png"])
                shot = run.exec(["/usr/bin/base64", "-i", "/tmp/safe-shot.png"])
                if shot.returncode == 0 and shot.stdout:
                    (out_dir / "gui-screenshot.png").write_bytes(base64.b64decode(shot.stdout))
                report["gui_test"] = {
                    "state": "EXECUTED",
                    "pressed": press.returncode == 0,
                    "label_after": label.stdout.decode(errors="replace").strip(),
                    "world_writable_output": mode.stdout.decode().strip() == "666",
                    "finding_cwe_732": mode.stdout.decode().strip() == "666",
                    "screenshot": (out_dir / "gui-screenshot.png").is_file(),
                }
            else:
                report["gui_test"] = {
                    "state": "WAITING",
                    "reasons": decision["reasons"],
                    "note": "SAFE never prompts or edits TCC; the owner grants permissions",
                }
            run.exec(["/usr/bin/touch", "/Users/Shared/safe-reset-marker"])
        finally:
            report["cleanup_run1"] = run.destroy()
    # reset: a new clone from the golden image must not contain the previous run's changes
    run2 = mv.VMRun(cfg)
    try:
        run2.create()
        run2.boot()
        marker = run2.exec(["/bin/test", "-e", "/Users/Shared/safe-reset-marker"]).returncode
        report["reset"] = {"previous_changes_absent": marker != 0}
    finally:
        report["cleanup_run2"] = run2.destroy()
    # crash recovery: a SAFE process dies with a running clone; the sweep removes it (identity-validated)
    child = subprocess.run(
        [
            sys.executable,
            "-c",
            f"import sys; sys.path.insert(0, {str(ROOT)!r}); from tools.m8_vm import _crash_child; _crash_child()",
        ],
        capture_output=True,
        text=True,
        timeout=900,
        check=False,
        cwd=ROOT,
    )
    orphan = child.stdout.strip().splitlines()[-1] if child.stdout.strip() else None
    swept = mv.sweep(cfg)
    report["crash_recovery"] = {
        "child_exit": child.returncode,
        "orphan": orphan,
        "sweep": swept,
        "recovered": bool(orphan) and swept == [{"name": orphan, "action": "removed"}],
    }
    remaining = sorted(n for n in mv.Tart(cfg).names() if n.startswith(mv.PREFIX))
    vm_dirs = sorted(p.name for p in (TART_HOME / "vms").iterdir()) if (TART_HOME / "vms").exists() else []
    report["cleanup"] = {
        "verified_absent": not remaining and vm_dirs == [cfg.golden],
        "remaining_clones": remaining,
        "vm_dirs": vm_dirs,
    }
    (out_dir / "report.json").write_text(json.dumps(report, indent=1, sort_keys=True))
    report["report_path"] = str(out_dir / "report.json")
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("action", choices=["status", "provision", "verify-golden", "exercise", "sweep"])
    args = ap.parse_args()
    if args.action == "status":
        out: Any = status()
    elif args.action == "provision":
        out = provision()
    elif args.action == "verify-golden":
        out = verify_golden()
    elif args.action == "sweep":
        out = mv.sweep(config())
    else:
        out = exercise()
    print(json.dumps(out, indent=1, sort_keys=True, default=str))
    if isinstance(out, dict):
        for k in (
            "available",
            "blockers",
            "isolation",
            "preflight",
            "observation",
            "gui_test",
            "reset",
            "crash_recovery",
            "cleanup",
        ):
            if k in out:
                v = out[k]
                result(
                    k,
                    json.dumps(v.get("verified", v) if k == "isolation" and isinstance(v, dict) else v, default=str)[
                        :300
                    ],
                )
    return 0


if __name__ == "__main__":
    sys.exit(main())
