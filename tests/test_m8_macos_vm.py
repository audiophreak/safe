"""AC-M5-06/17 (M8): disposable macOS VM (I3) lifecycle, isolation evaluation and crash recovery.

Unit tests inject a fake Tart command runner and use a real sleeping process in place of ``tart run``, so the
identity-validated kill path and the crash-recovery sweep are exercised without a VM. The real-VM integration test
needs a provisioned golden image. It is skipped with a reason, never counted as passed, until the owner has
completed Setup Assistant.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from safe_framework.runtime import macos_vm as mv


class FakeTart:
    """Simulates the Tart CLI surface SAFE uses; ``leaky`` makes the guest look connected."""

    def __init__(self, home: Path, *, leaky: bool = False, golden: bool = True):
        self.home = home
        self.vms: set[str] = {"safe-golden"} if golden else set()
        self.leaky = leaky
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], **kw: Any) -> subprocess.CompletedProcess[bytes]:
        args = argv[1:]
        self.calls.append(args)
        ok = subprocess.CompletedProcess(argv, 0, b"", b"")
        cmd = args[0]
        if cmd == "list":
            return subprocess.CompletedProcess(
                argv, 0, json.dumps([{"Name": n} for n in sorted(self.vms)]).encode(), b""
            )
        if cmd == "clone":
            self.vms.add(args[2])
            (self.home / "vms" / args[2]).mkdir(parents=True)
            return ok
        if cmd == "delete":
            self.vms.discard(args[1])
            d = self.home / "vms" / args[1]
            if d.exists():
                d.rmdir()
            return ok
        if cmd in ("set", "stop"):
            return ok
        if cmd == "exec":
            inner = [a for a in args[1:] if a != "-i"][1:]
            return self._guest(argv, inner)
        raise AssertionError(args)

    def _guest(self, argv: list[str], inner: list[str]) -> subprocess.CompletedProcess[bytes]:
        def r(rc: int, out: str = "") -> subprocess.CompletedProcess[bytes]:
            return subprocess.CompletedProcess(argv, rc, out.encode(), b"")

        exe = inner[0]
        if exe == "/usr/bin/true":
            return r(0)
        if exe == "/sbin/ifconfig":
            return r(0, "lo0: inet 127.0.0.1 netmask 0xff000000\n" + ("en0: inet 192.168.64.5\n" if self.leaky else ""))
        if exe == "/usr/sbin/netstat":
            return r(0, "Destination Gateway\n" + ("default 192.168.64.1 UGScg en0\n" if self.leaky else ""))
        if exe == "/usr/bin/nc":
            return r(0 if self.leaky else 1)
        if exe == "/usr/bin/dscacheutil":
            return r(0, "name: example.com\nip_address: 93.184.215.14\n" if self.leaky else "")
        if exe == "/bin/ls":
            return r(0 if self.leaky else 1)
        if exe == "/usr/bin/defaults":
            return r(1)
        if exe == "/bin/ps":
            flag = "--run-agent" if self.leaky else "--run-rpc"
            return r(0, f"/usr/local/bin/tart-guest-agent {flag}\n/bin/ps -axo command=\n")
        if exe in ("/bin/mkdir", "/usr/bin/tar"):
            return r(0)
        return r(127)


def _cfg(tmp_path: Path) -> mv.VMConfig:
    tart = tmp_path / "tart"
    tart.write_text("#!/bin/sh\nexit 0\n")
    tart.chmod(0o700)
    return mv.VMConfig(tart=tart, tart_home=tmp_path / "tart-home", state_dir=tmp_path / "state", boot_timeout_s=10)


def _sleeper(argv: list[str], fd: int) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(600)"],
        stderr=subprocess.PIPE,
        start_new_session=True,
        pass_fds=(fd,),
    )


def test_run_arguments_disable_devices_and_use_a_null_network(tmp_path: Path) -> None:
    argv = mv.run_argv(_cfg(tmp_path), "safe-run-0123456789ab", 7)
    for flag in ("--no-graphics", "--no-audio", "--no-clipboard", "--no-usb-accessories", "--net-fd=7"):
        assert flag in argv
    assert not any(a.split("=")[0] in mv.FORBIDDEN_RUN_FLAGS for a in argv)


def test_null_network_drops_every_frame() -> None:
    net = mv.NullNetwork()
    for _ in range(3):
        net.vm_end.send(b"\xff" * 60)  # an Ethernet frame the guest would send
    assert net.drain() == 3
    net.close()


def test_lifecycle_isolation_and_verified_cleanup(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    fake = FakeTart(cfg.tart_home)
    run = mv.VMRun(cfg, mv.Tart(cfg, runner=fake), spawner=_sleeper)
    run.create()
    assert (cfg.state_dir / "macos-vm" / "runs" / f"{run.name}.json").is_file()  # type: ignore[operator]
    with pytest.raises(mv.VMError, match="another disposable clone"):
        mv.VMRun(cfg, mv.Tart(cfg, runner=fake), spawner=_sleeper).create()  # one clone at a time
    run.boot()
    assert run.ident is not None and run.ident.pid == run.proc.pid  # type: ignore[union-attr]
    rep = mv.verify_isolation(run)
    assert rep["verified"] is True and rep["isolation"] == "I3", rep
    with pytest.raises(mv.VMError, match="outside the allowed"):
        run.push_tar(b"", "/tmp/../etc")
    run.push_tar(b"", "/tmp/safe-target")
    out = run.destroy()
    assert out["verified_absent"] is True and run.name not in fake.vms
    assert not (cfg.state_dir / "macos-vm" / "runs" / f"{run.name}.json").exists()  # type: ignore[operator]
    assert run.proc is not None and run.proc.poll() is not None  # the stand-in "tart run" was terminated


def test_leaky_guest_fails_closed(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    fake = FakeTart(cfg.tart_home, leaky=True)
    run = mv.VMRun(cfg, mv.Tart(cfg, runner=fake), spawner=_sleeper)
    run.create()
    run.boot()
    rep = mv.verify_isolation(run)
    assert rep["verified"] is False and rep["isolation"] == "NOT VERIFIED"
    failed = {k for k, v in rep["checks"].items() if not v}
    assert failed == {
        "no_ipv4_address",
        "no_default_route",
        "no_egress_ip",
        "no_egress_gateway",
        "no_dns",
        "no_shared_folders",
        "agent_rpc_only",
    }
    run.destroy()


def test_missing_golden_image_blocks(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    fake = FakeTart(cfg.tart_home, golden=False)
    with pytest.raises(mv.VMError, match="golden image"):
        mv.VMRun(cfg, mv.Tart(cfg, runner=fake), spawner=_sleeper).create()
    st = mv.provisioned(cfg, mv.Tart(cfg, runner=fake))
    assert st["available"] is False and any("golden image missing" in b for b in st["blockers"])


def test_crash_recovery_sweep_removes_orphans_after_identity_validation(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    fake = FakeTart(cfg.tart_home)
    run = mv.VMRun(cfg, mv.Tart(cfg, runner=fake), spawner=_sleeper)
    run.create()
    run.boot()
    # simulate a crashed SAFE runner: the run record names an owner that no longer exists
    from safe_framework.supervision import identity

    dead = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(2)"])
    dead_ident = identity.capture(dead.pid)
    dead.wait()
    rec_path = cfg.state_dir / "macos-vm" / "runs" / f"{run.name}.json"  # type: ignore[operator]
    rec = json.loads(rec_path.read_text())
    rec["owner"] = dead_ident.to_row() if dead_ident else None  # the owner instance is gone
    rec_path.write_text(json.dumps(rec))
    assert run.proc is not None and run.proc.poll() is None
    out = mv.sweep(cfg, mv.Tart(cfg, runner=fake))
    assert out == [{"name": run.name, "action": "removed"}]
    run.proc.wait(timeout=10)  # the orphaned "tart run" stand-in was killed after identity validation
    if run.proc.stderr is not None:
        run.proc.stderr.close()
    assert run.name not in fake.vms and not rec_path.exists()
    if run.net is not None:
        run.net.close()


def test_sweep_keeps_clones_of_a_live_owner(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    fake = FakeTart(cfg.tart_home)
    from safe_framework.supervision import identity

    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    time.sleep(0.3)
    other_ident = identity.capture(other.pid)
    try:
        run = mv.VMRun(cfg, mv.Tart(cfg, runner=fake), spawner=_sleeper)
        run.create()
        rec_path = cfg.state_dir / "macos-vm" / "runs" / f"{run.name}.json"  # type: ignore[operator]
        rec = json.loads(rec_path.read_text())
        rec["owner"] = other_ident.to_row() if other_ident else None
        rec_path.write_text(json.dumps(rec))
        assert mv.sweep(cfg, mv.Tart(cfg, runner=fake)) == [{"name": run.name, "action": "kept (owner alive)"}]
        run.destroy()
    finally:
        other.kill()
        other.wait()


GOLDEN_OK = os.environ.get("SAFE_VM_TESTS") == "1"


@pytest.mark.slow
@pytest.mark.skipif(not GOLDEN_OK, reason="SAFE_VM_TESTS!=1 (needs a provisioned golden image): real VM NOT validated")
def test_real_vm_exercise() -> None:  # pragma: no cover - runs only on a provisioned host
    from tools.m8_vm import exercise

    report = exercise()
    assert report["isolation"]["verified"] is True and report["isolation"]["isolation"] == "I3", report
    assert all(report["isolation"]["checks"].values()), report["isolation"]
    # AC-M5-06: the preflight decision is made from facts measured inside the guest, never assumed
    assert report["preflight"]["state"] in ("READY", "WAITING"), report["preflight"]
    if report["preflight"]["state"] == "WAITING":
        assert report["preflight"]["reasons"], report["preflight"]
    else:
        assert report["gui_test"]["state"] == "EXECUTED" and report["gui_test"]["pressed"] is True
    assert report["observation"]["app_running"] is True and report["observation"]["finding_cwe_306"] is True
    assert report["reset"]["previous_changes_absent"] is True
    assert report["crash_recovery"]["recovered"] is True
    assert report["resource_limits"]["guest_reports"]["cpu"] == str(report["resource_limits"]["configured"]["cpu"])
    assert any(a.startswith("--net-fd=") for a in report["run_argv"]) and "--no-clipboard" in report["run_argv"]
    assert report["cleanup"]["verified_absent"] is True and report["cleanup"]["remaining_clones"] == []


def test_feasibility_requires_a_verified_golden_image(tmp_path: Path) -> None:
    from safe_framework.runtime.macos import TART_VERSION, vm_feasibility

    tools, vm = tmp_path / "tools", tmp_path / "vm"
    tart = tools / "tart" / TART_VERSION / "tart.app" / "Contents" / "MacOS" / "tart"
    tart.parent.mkdir(parents=True)
    tart.write_text("#!/bin/sh\n")
    (vm / "tart-home" / "vms" / "safe-golden").mkdir(parents=True)
    st = vm_feasibility(evidence_dir=str(tmp_path), vm_root=vm, tools_root=tools)
    assert st["available"] is False and st["golden_present"] and not st["golden_verified"]
    marker = vm / "state" / "macos-vm" / "golden-verified.json"
    marker.parent.mkdir(parents=True)
    marker.write_text("{}")
    assert vm_feasibility(evidence_dir=str(tmp_path), vm_root=vm, tools_root=tools)["available"] is True
