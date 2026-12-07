#!/usr/bin/env python3
"""M11 C5 real-VM exercise (AC-M11-15…17): the purpose-built synthetic menu-bar app, vulnerable and hardened builds,
each assessed through SAFE's product path in a temporary SAFE home:

    artifact target -> static assessment (no scanners) -> native session (manifest: macos_native, I3, disposable)
    -> fresh clone of the owner-provisioned golden image -> isolation verified in the guest -> typed operations
    -> evidence + findings -> clone destroyed and verified absent

    uv run python tools/m11_native.py [--out DIR]

Needs the owner-provisioned golden image (tools/m8_vm.py status). Synthetic fixtures only; nothing of the owner's
own applications is used. No sudo, no host security changes; the VM has no network route.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from safe_framework.dynamic import native as nat  # noqa: E402
from safe_framework.runtime import macos_vm as mv  # noqa: E402

SOURCE = ROOT / "tests" / "fixtures" / "native" / "SyntheticMenu.swift"
BUNDLE_ID = "org.safe.synthetic-menu"
EXPECTED = sorted(
    [
        "native_crash_on_input",
        "native_launch_agent_world_writable",
        "native_listener_all_interfaces",
        "native_predictable_temp_file",
        "native_symlink_followed",
        "native_world_writable_file",
    ]
)
SPEC = {
    "name": "synthetic-menu",
    "app": "SyntheticMenu.app",
    "executable": "SyntheticMenu",
    "launch_seconds": 8,
    "symlink_probes": ["~/Library/Application Support/SafeSyntheticMenu/latest.log"],
    "inputs": [
        {
            "name": "malformed-settings",
            "path": "~/Library/Application Support/SafeSyntheticMenu/settings.json",
            "content": '{"refresh": "not-a-number"',
        }
    ],
}


def result(key: str, value: object) -> None:
    print(f"::safe-result:: {key}={value}", flush=True)


def build(work: Path, hardened: bool) -> Path:
    app = work / ("hardened" if hardened else "vulnerable") / "SyntheticMenu.app"
    macos = app / "Contents" / "MacOS"
    macos.mkdir(parents=True)
    argv = ["/usr/bin/xcrun", "swiftc", "-O", *(["-DHARDENED"] if hardened else []), "-o", str(macos / "SyntheticMenu")]
    res = subprocess.run([*argv, str(SOURCE)], capture_output=True, text=True, timeout=600, check=False)
    if res.returncode != 0:
        raise SystemExit(f"build failed: {res.stderr[-500:]}")
    (app / "Contents" / "Info.plist").write_text(
        '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>'
        f"<key>CFBundleIdentifier</key><string>{BUNDLE_ID}</string>"
        "<key>CFBundleExecutable</key><string>SyntheticMenu</string>"
        "<key>CFBundleName</key><string>SAFE Synthetic Menu</string>"
        "<key>LSUIElement</key><true/>"
        "<key>CFBundlePackageType</key><string>APPL</string></dict></plist>"
    )
    subprocess.run(
        ["/usr/bin/codesign", "-s", "-", "--force", "--deep", str(app)], capture_output=True, timeout=120, check=True
    )
    return app


def manifest(target: str) -> Any:
    from safe_framework.schemas.manifest_v2 import AuthorizationManifestV2

    now = datetime.now(UTC) - timedelta(minutes=1)
    return AuthorizationManifestV2.model_validate(
        {
            "schema_version": 2,
            "scope": "synthetic M11 native test application only",
            "authorized_by": "owner (M11 synthetic exercise)",
            "authorized_at": now.isoformat(),
            "valid_until": (now + timedelta(hours=2)).isoformat(),
            "targets": [{"name": target, "locator": f"safe-artifact:{target}"}],
            "environments": [
                {
                    "id": "mac-i3",
                    "environment_class": "macos_native",
                    "isolation_level": "I3",
                    "disposable": True,
                    "synthetic_data": True,
                    "policy_ceiling": "P2",
                    "targets": [target],
                }
            ],
            "approval_defaults": {"expiry_seconds": 3600, "max_executions": 1},
        }
    )


def assess(home: Path, app: Path, name: str, vm_cfg: mv.VMConfig) -> dict[str, Any]:
    os.environ["SAFE_STATE_DIR"] = str(home / "state")
    os.environ["SAFE_EVIDENCE_DIR"] = str(home / "evidence")
    empty = home / "no-tools"
    empty.mkdir(parents=True, exist_ok=True)
    from safe_framework.engine import controller
    from safe_framework.policy.targets import register_target
    from safe_framework.scanners.toolchain import ENV_TOOLS_DIR

    os.environ[ENV_TOOLS_DIR] = str(empty)  # no scanners: the static phase is a prerequisite here, not the subject
    controller.initialize()
    eng = controller.open_engine()
    conn = eng.conn()
    try:
        register_target(conn, eng.layout, str(app), name, attested=True, kind="artifact")
    finally:
        conn.close()
    row, _ = controller.create_assessment(eng, name, "standard", simulate=False, static=True)
    controller.start_assessment(eng, row["id"], foreground=True)
    controller.run_foreground(eng, row["id"])
    spec = nat.load_native_spec(SPEC)
    st = nat.start_native_session(eng, row["id"], manifest(name), spec)
    out = nat.run_native_session(eng, st["session_id"], vm_factory=lambda: mv.VMRun(vm_cfg))
    conn = eng.conn()
    try:
        ev = conn.execute("SELECT relpath FROM evidence WHERE id=?", (out["evidence_id"],)).fetchone()
    finally:
        conn.close()
    evidence = json.loads((eng.layout.assessment_dir(row["id"]) / ev["relpath"]).read_text()) if ev else {}
    return {
        "operations": evidence.get("operations"),
        "limitations": out["limitations"],
        "session": st["session_id"],
        "state": out["state"],
        "error": out["error"],
        "confirmed": sorted(f["finding_class"] for f in out["findings"] if f["status"] == "runtime_confirmed"),
        "observed": sorted(f["finding_class"] for f in out["findings"] if f["status"] == "observed"),
        "cleanup": out["cleanup"],
        "evidence_id": out["evidence_id"],
    }


def exercise(out_dir: Path | None = None) -> dict[str, Any]:
    from tools.m8_vm import config, docker_idle

    if not docker_idle():
        raise SystemExit("SAFE Docker environments are running; stop them first (owner limit)")
    cfg = config()
    report: dict[str, Any] = {"sweep_before": mv.sweep(cfg)}
    with tempfile.TemporaryDirectory(prefix="safe-m11-native-") as tmp:
        work = Path(tmp)
        for label, hardened in (("vulnerable", False), ("hardened", True)):
            app = build(work, hardened)
            report[label] = assess(work / f"home-{label}", app, f"synthetic-menu-{label}", cfg)
    report["remaining_clones"] = sorted(n for n in mv.Tart(cfg).names() if n.startswith(mv.PREFIX))
    report["expected_vulnerable"] = EXPECTED
    report["pass"] = (
        report["vulnerable"]["confirmed"] == EXPECTED
        and report["hardened"]["confirmed"] == []
        and report["vulnerable"]["cleanup"].get("verified_absent") is True
        and report["hardened"]["cleanup"].get("verified_absent") is True
        and report["remaining_clones"] == []
    )
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "m11-native.json").write_text(json.dumps(report, indent=1, default=str))
    return report


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    rep = exercise(a.out)
    for k in ("vulnerable", "hardened"):
        result(f"{k}_state", rep[k]["state"])
        result(f"{k}_confirmed", ",".join(rep[k]["confirmed"]) or "none")
        result(f"{k}_cleanup_verified", rep[k]["cleanup"].get("verified_absent"))
        if rep[k]["error"]:
            result(f"{k}_error", rep[k]["error"])
    result("remaining_clones", rep["remaining_clones"])
    result("pass", rep["pass"])
    return 0 if rep["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
