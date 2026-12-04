"""Disposable native macOS VM (isolation level I3) through Tart (M8; AC-M5-06, AC-M5-17).

Model:

* A **golden image** is provisioned once from a version-pinned, hash-verified Apple restore image. The owner
  completes Setup Assistant (creating a guest account needs the owner's password) and installs only the Tart
  guest agent in RPC mode (``tart exec`` over virtio-vsock; no clipboard agent). The golden image is never run
  for assessments.
* **Every run uses a fresh APFS clone** (``safe-run-<id>``). It boots headless with:
  - no audio, USB accessories, clipboard sharing or shared directories;
  - a network interface bound to a datagram socket that SAFE holds and never forwards, so the guest has no
    route to the host, the LAN or the internet.

  SAFE controls the guest only through ``tart exec``.
* **Isolation is verified inside the guest before any target code runs** (no address or default route, no
  egress, no DNS, no shared folders, no Apple Account, agent in RPC-only mode). Host-side argument checks
  confirm the disabled devices. A failed check stops the run: it fails closed.
* **Processes are signalled only after identity validation.** The ``tart run`` process identity is recorded at
  start, and signals go through ``supervision.identity``.
* **Cleanup is verified.** ``tart delete`` runs, then the clone's absence is checked. A crash-recovery sweep
  removes clones whose owner is gone.

SAFE never uses ``sudo``, changes no host security setting, and uses only SAFE-owned storage (``TART_HOME``).
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import signal
import socket
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from safe_framework.supervision import identity

PREFIX = "safe-run-"
NAME_RE = re.compile(r"^safe-run-[0-9a-f]{12}$")
RUN_FLAGS = ("--no-graphics", "--no-audio", "--no-clipboard", "--no-usb-accessories")
FORBIDDEN_RUN_FLAGS = ("--dir", "--net-bridged", "--net-softnet", "--net-host", "--rosetta", "--vnc", "--disk")
Runner = Callable[..., subprocess.CompletedProcess[bytes]]


class VMError(Exception):
    pass


@dataclass(frozen=True)
class VMConfig:
    tart: Path
    tart_home: Path
    golden: str = "safe-golden"
    cpu: int = 4
    memory_mb: int = 8192
    boot_timeout_s: float = 300.0
    exec_timeout_s: float = 120.0
    state_dir: Path | None = None  # run records for crash recovery

    def env(self) -> dict[str, str]:
        keep = {k: os.environ[k] for k in ("HOME", "USER", "LOGNAME", "LANG", "PATH") if k in os.environ}
        return {**keep, "TART_HOME": str(self.tart_home), "TART_NO_AUTO_PRUNE": "1"}


def _own_identity() -> dict[str, Any] | None:
    ident = identity.capture(os.getpid())
    return ident.to_row() if ident is not None else None


@dataclass
class RunRecord:
    name: str
    started_at: float
    process: dict[str, Any] | None = None
    #: identity of the SAFE process that owns the clone (PID + start time; reuse-safe)
    owner: dict[str, Any] | None = field(default_factory=_own_identity)


class Tart:
    """Thin argv-only wrapper around the pinned Tart binary (no shell, SAFE-owned TART_HOME)."""

    def __init__(self, cfg: VMConfig, runner: Runner | None = None):
        self.cfg = cfg
        self.runner: Runner = runner or subprocess.run

    def run(self, *args: str, timeout: float = 120.0, stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
        return self.runner(
            [str(self.cfg.tart), *args],
            input=stdin,
            capture_output=True,
            timeout=timeout,
            check=False,
            env=self.cfg.env(),
        )

    def list(self) -> list[dict[str, Any]]:
        res = self.run("list", "--format", "json", timeout=30)
        if res.returncode != 0:
            raise VMError(f"tart list failed: {res.stderr.decode(errors='replace')[:200]}")
        data = json.loads(res.stdout or b"[]")
        return [d for d in data if isinstance(d, dict)]

    def names(self) -> set[str]:
        return {str(d.get("Name")) for d in self.list()}

    def exec(
        self, name: str, argv: Sequence[str], *, stdin: bytes | None = None, timeout: float | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        args = ["exec", *(["-i"] if stdin is not None else []), name, *argv]
        return self.run(*args, timeout=timeout or self.cfg.exec_timeout_s, stdin=stdin)


def run_argv(cfg: VMConfig, name: str, net_fd: int) -> list[str]:
    argv = [str(cfg.tart), "run", name, *RUN_FLAGS, f"--net-fd={net_fd}"]
    if any(a.split("=", 1)[0] in FORBIDDEN_RUN_FLAGS for a in argv):  # pragma: no cover - static list
        raise AssertionError("forbidden Tart run flag")
    return argv


class NullNetwork:
    """A connected datagram socket pair: the guest's NIC writes frames to one end; SAFE holds the other end and
    discards everything (counting frames, never forwarding)."""

    def __init__(self) -> None:
        self.vm_end, self.safe_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.safe_end.setblocking(False)
        self.frames_dropped = 0

    def drain(self) -> int:
        while True:
            try:
                self.safe_end.recv(65536)
                self.frames_dropped += 1
            except (BlockingIOError, InterruptedError):
                return self.frames_dropped
            except OSError:
                return self.frames_dropped

    def close(self) -> None:
        for s in (self.vm_end, self.safe_end):
            with contextlib.suppress(OSError):
                s.close()


Spawner = Callable[[list[str], int], subprocess.Popen[bytes]]


def _spawn(argv: list[str], fd: int, env: dict[str, str]) -> subprocess.Popen[bytes]:
    # Tart expects the attachment on a fixed fd number in its own process: dup our end onto it in the child.
    return subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        env=env,
        pass_fds=(fd,),
        start_new_session=True,
    )


class VMRun:
    """One disposable clone: create → boot (isolated) → verify → use → destroy (verified)."""

    def __init__(self, cfg: VMConfig, tart: Tart | None = None, spawner: Spawner | None = None):
        self.cfg = cfg
        self.tart = tart or Tart(cfg)
        self.spawner = spawner
        self.name = PREFIX + secrets.token_hex(6)
        self.proc: subprocess.Popen[bytes] | None = None
        self.ident: identity.ProcessIdentity | None = None
        self.net: NullNetwork | None = None
        self.argv: list[str] = []

    # --------------------------------------------------------------------------------------------- lifecycle
    def _record(self) -> None:
        if self.cfg.state_dir is None:
            return
        d = self.cfg.state_dir / "macos-vm" / "runs"
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)
        rec = RunRecord(self.name, time.time(), self.ident.to_row() if self.ident else None)
        (d / f"{self.name}.json").write_text(json.dumps(rec.__dict__))

    def _forget(self) -> None:
        if self.cfg.state_dir is not None:
            (self.cfg.state_dir / "macos-vm" / "runs" / f"{self.name}.json").unlink(missing_ok=True)

    def create(self) -> None:
        if self.cfg.golden not in self.tart.names():
            raise VMError(f"golden image {self.cfg.golden!r} is not present (provisioning required)")
        existing = [n for n in self.tart.names() if n.startswith(PREFIX)]
        if existing:  # one disposable clone at a time (owner limit)
            raise VMError(f"another disposable clone exists ({existing[0]}); run the cleanup sweep first")
        for args in (
            ("clone", self.cfg.golden, self.name),
            ("set", self.name, "--cpu", str(self.cfg.cpu), "--memory", str(self.cfg.memory_mb)),
        ):
            res = self.tart.run(*args, timeout=600)
            if res.returncode != 0:
                raise VMError(f"tart {args[0]} failed: {res.stderr.decode(errors='replace')[:200]}")
        self._record()

    def boot(self) -> None:
        self.net = NullNetwork()
        fd = self.net.vm_end.fileno()
        self.argv = run_argv(self.cfg, self.name, fd)
        self.proc = (self.spawner or (lambda a, f: _spawn(a, f, self.cfg.env())))(self.argv, fd)
        self.ident = identity.capture(self.proc.pid)
        self._record()
        deadline = time.monotonic() + self.cfg.boot_timeout_s
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode(errors="replace")[:300] if self.proc.stderr else ""
                raise VMError(f"tart run exited during boot ({self.proc.returncode}): {err}")
            self.net.drain()
            try:
                if self.tart.exec(self.name, ["/usr/bin/true"], timeout=15).returncode == 0:
                    return
            except subprocess.TimeoutExpired:
                pass
            time.sleep(2)
        raise VMError("guest agent did not answer before the boot timeout (is the golden image provisioned?)")

    def exec(
        self, argv: Sequence[str], *, stdin: bytes | None = None, timeout: float | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        if self.net is not None:
            self.net.drain()
        return self.tart.exec(self.name, argv, stdin=stdin, timeout=timeout)

    def push_tar(self, tar_bytes: bytes, dest: str) -> None:
        """Copy files in through the agent's stdin (no shared folder): a tar stream extracted into ``dest``."""
        parts = dest.split("/")
        if not re.fullmatch(r"/(tmp|private/tmp|Users/[A-Za-z0-9._-]+)/[A-Za-z0-9._/-]{1,200}", dest) or any(
            seg in (".", "..") for seg in parts
        ):
            raise VMError("destination outside the allowed guest scratch locations")
        res = self.exec(["/bin/mkdir", "-p", dest])
        if res.returncode != 0:
            raise VMError("could not create the destination in the guest")
        res = self.exec(["/usr/bin/tar", "-x", "-C", dest, "-f", "-"], stdin=tar_bytes, timeout=300)
        if res.returncode != 0:
            raise VMError(f"tar extract failed in the guest: {res.stderr.decode(errors='replace')[:200]}")

    def stop(self, *, grace_s: float = 60.0) -> str:
        """Graceful ``tart stop``; then identity-validated TERM/KILL of the recorded ``tart run`` process."""
        how = "stopped"
        try:
            self.tart.run("stop", self.name, "--timeout", str(int(grace_s)), timeout=grace_s + 30)
        except subprocess.TimeoutExpired:
            how = "stop timed out"
        if self.proc is not None:
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                if self.ident is not None:
                    identity.signal_process(self.ident, signal.SIGTERM)
                    try:
                        self.proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        identity.signal_process(self.ident, signal.SIGKILL)
                        self.proc.wait(timeout=15)
                        how = "killed after validation"
        if self.proc is not None and self.proc.stderr is not None:
            self.proc.stderr.close()
        if self.net is not None:
            self.net.close()
        return how

    def destroy(self) -> dict[str, Any]:
        stopped = self.stop()
        res = self.tart.run("delete", self.name, timeout=300)
        present = self.name in self.tart.names()
        gone_on_disk = not (self.cfg.tart_home / "vms" / self.name).exists()
        if not present and gone_on_disk:
            self._forget()
        return {
            "name": self.name,
            "stop": stopped,
            "delete_exit": res.returncode,
            "verified_absent": (not present) and gone_on_disk,
        }


def sweep(cfg: VMConfig, tart: Tart | None = None) -> list[dict[str, Any]]:
    """Crash recovery: remove every disposable clone whose owning SAFE process is gone (identity-validated)."""
    tart = tart or Tart(cfg)
    out = []
    recs: dict[str, dict[str, Any]] = {}
    if cfg.state_dir is not None:
        for f in (cfg.state_dir / "macos-vm" / "runs").glob("*.json"):
            try:
                recs[f.stem] = json.loads(f.read_text())
            except (OSError, ValueError):
                continue
    for name in sorted(n for n in tart.names() if NAME_RE.match(n)):
        rec = recs.get(name, {})
        owner = identity.from_row(rec["owner"]) if rec.get("owner") else None
        # the owner counts as alive only if the *same process instance* still runs (start time validated)
        owner_alive = owner is not None and owner.pid != os.getpid() and identity.process_alive(owner)
        if owner_alive:
            out.append({"name": name, "action": "kept (owner alive)"})
            continue
        proc = identity.from_row(rec["process"]) if rec.get("process") else None
        tart.run("stop", name, "--timeout", "30", timeout=90)
        if proc is not None and identity.process_alive(proc):
            identity.signal_process(proc, signal.SIGKILL)
        tart.run("delete", name, timeout=300)
        absent = name not in tart.names() and not (cfg.tart_home / "vms" / name).exists()
        if absent and cfg.state_dir is not None:
            (cfg.state_dir / "macos-vm" / "runs" / f"{name}.json").unlink(missing_ok=True)
        out.append({"name": name, "action": "removed" if absent else "REMOVAL NOT VERIFIED"})
    return out


# ------------------------------------------------------------------------------------------- isolation checks

GUEST_CHECKS: list[tuple[str, list[str], str]] = [
    # (check, argv, expectation): expectations are evaluated by evaluate_isolation()
    ("no_ipv4_address", ["/sbin/ifconfig", "-a", "inet"], "no non-loopback IPv4 address"),
    ("no_default_route", ["/usr/sbin/netstat", "-rn", "-f", "inet"], "no default route"),
    ("no_egress_ip", ["/usr/bin/nc", "-z", "-G", "3", "-w", "3", "1.1.1.1", "443"], "connection fails"),
    ("no_egress_gateway", ["/usr/bin/nc", "-z", "-G", "3", "-w", "3", "192.168.64.1", "22"], "connection fails"),
    ("no_dns", ["/usr/bin/dscacheutil", "-q", "host", "-a", "name", "example.com"], "no answer"),
    ("no_shared_folders", ["/bin/ls", "/Volumes/My Shared Files"], "absent"),
    ("no_apple_account", ["/usr/bin/defaults", "read", "MobileMeAccounts", "Accounts"], "absent"),
    ("agent_rpc_only", ["/bin/ps", "-axo", "command="], "agent runs with --run-rpc only (no clipboard agent)"),
]


def evaluate_isolation(results: dict[str, subprocess.CompletedProcess[bytes]], argv: Sequence[str]) -> dict[str, Any]:
    """Pure evaluation of guest probe results plus the host-side ``tart run`` arguments. Every check must pass."""

    def out(k: str) -> str:
        r = results.get(k)
        return (r.stdout.decode(errors="replace") if r is not None else "") if r is not None else ""

    def rc(k: str) -> int | None:
        r = results.get(k)
        return r.returncode if r is not None else None

    inet = [ln for ln in out("no_ipv4_address").splitlines() if "inet " in ln and "127.0.0.1" not in ln]
    routes = [ln for ln in out("no_default_route").splitlines() if ln.split()[:1] == ["default"]]
    agent = [ln for ln in out("agent_rpc_only").splitlines() if "tart-guest-agent" in ln and "ps -axo" not in ln]
    checks = {
        "no_ipv4_address": not inet and rc("no_ipv4_address") == 0,
        "no_default_route": not routes and rc("no_default_route") == 0,
        "no_egress_ip": rc("no_egress_ip") not in (0, None),
        "no_egress_gateway": rc("no_egress_gateway") not in (0, None),
        "no_dns": rc("no_dns") is not None and "ip_address" not in out("no_dns"),
        "no_shared_folders": rc("no_shared_folders") not in (0, None),
        "no_apple_account": rc("no_apple_account") not in (0, None),
        "agent_rpc_only": bool(agent)
        and all("--run-rpc" in a and "--run-agent" not in a and "vdagent" not in a for a in agent),
        "host_devices_disabled": all(f in argv for f in RUN_FLAGS),
        "host_no_shared_dirs_or_bridges": not any(a.split("=", 1)[0] in FORBIDDEN_RUN_FLAGS for a in argv),
        "host_null_network": any(a.startswith("--net-fd=") for a in argv),
    }
    return {
        "isolation": "I3" if all(checks.values()) else "NOT VERIFIED",
        "checks": checks,
        "verified": all(checks.values()),
    }


def verify_isolation(run: VMRun) -> dict[str, Any]:
    results = {}
    for name, argv, _ in GUEST_CHECKS:
        try:
            results[name] = run.exec(argv, timeout=30)
        except subprocess.TimeoutExpired:
            results[name] = subprocess.CompletedProcess(argv, 124, b"", b"timeout")
    report = evaluate_isolation(results, run.argv)
    report["frames_dropped_by_null_network"] = run.net.drain() if run.net else None
    return report


# ------------------------------------------------------------------------------------------- facts & status


def provisioned(cfg: VMConfig, tart: Tart | None = None) -> dict[str, Any]:
    """Read-only status for `safe runtime check` / the console: tool, golden image, free space."""
    from safe_framework.fsutil import free_bytes

    facts: dict[str, Any] = {"tart": str(cfg.tart), "tart_present": cfg.tart.is_file(), "golden": cfg.golden}
    if not cfg.tart.is_file():
        return {**facts, "available": False, "blockers": ["Tart is not installed in SAFE's tools directory"]}
    try:
        names = (tart or Tart(cfg)).names()
    except (VMError, OSError, subprocess.SubprocessError, ValueError) as exc:
        return {**facts, "available": False, "blockers": [f"tart list failed: {type(exc).__name__}"]}
    marker = cfg.state_dir / "macos-vm" / "golden-verified.json" if cfg.state_dir else None
    blockers = []
    if cfg.golden not in names:
        blockers.append("golden image missing")
    if marker is None or not marker.is_file():
        blockers.append("golden image not yet provisioned and verified (owner completes Setup Assistant once)")
    free = free_bytes(cfg.tart_home)
    if free < 100 * 1024**3:
        blockers.append("less than 100 GiB free on the host")
    return {
        **facts,
        "available": not blockers,
        "blockers": blockers,
        "clones": sorted(n for n in names if n.startswith(PREFIX)),
    }
