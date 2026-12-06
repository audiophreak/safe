"""Building and running sandboxed scanner jobs (shared by the runner, the CLI and tests)."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from safe_framework.fsutil import MARKER_NAME, atomic_write_private, create_private_file, ensure_private_dir
from safe_framework.scanners.sandbox import SandboxPolicy, ancestors, python_prefix, python_read_paths
from safe_framework.scanners.toolchain import InstalledTool
from safe_framework.supervision import identity


@dataclass(frozen=True)
class Limits:
    cpu_seconds: int = 900
    file_bytes: int = 256 * 1024 * 1024  # largest single file a tool may write
    output_bytes: int = 512 * 1024 * 1024  # whole output directory
    nofile: int = 1024
    wall_seconds: float = 1200.0
    #: M11 C6 (G-08): resident memory of the tool's process tree, sampled every second (macOS does not enforce
    #: RLIMIT_AS); exceeding it stops the tool and the scan is reported as limited, never as clean
    memory_bytes: int = 4 * 1024 * 1024 * 1024

    def as_dict(self) -> dict[str, Any]:
        return {
            "cpu_seconds": self.cpu_seconds,
            "file_bytes": self.file_bytes,
            "output_bytes": self.output_bytes,
            "nofile": self.nofile,
            "memory_bytes": self.memory_bytes,
        }


@dataclass(frozen=True)
class Job:
    job_dir: Path
    out_dir: Path
    scratch: Path
    job_file: Path
    profile_sha256: str
    argv: tuple[str, ...]
    limits: Limits

    def worker_argv(self) -> list[str]:
        return [sys.executable, "-I", "-m", "safe_framework.scanners.worker", str(self.job_file)]


@dataclass(frozen=True)
class JobRequest:
    tool: InstalledTool
    args: tuple[str, ...]
    snapshot: Path
    job_dir: Path
    read_paths: tuple[Path, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    limits: Limits = field(default_factory=Limits)
    cwd: Path | None = None  # default: the job's scratch directory (never the snapshot)
    extra_rules: tuple[str, ...] = ()
    list_ancestors: bool = False
    #: Additional system executables a tool needs (e.g. semgrep-core runs /usr/bin/uname).
    extra_exec: tuple[Path, ...] = ()


def tool_env(scratch: Path, extra: dict[str, str]) -> dict[str, str]:
    """A minimal environment: no user variables, no proxies, home and caches inside scratch."""
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(scratch),
        "TMPDIR": str(scratch) + "/",
        "XDG_CONFIG_HOME": str(scratch / ".config"),
        "XDG_CACHE_HOME": str(scratch / ".cache"),
        "XDG_DATA_HOME": str(scratch / ".local"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "NO_COLOR": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
    }
    env.update(extra)
    return env


def prepare(req: JobRequest) -> Job:
    ensure_private_dir(req.job_dir)
    out_dir = req.job_dir / "out"
    scratch = req.job_dir / "scratch"
    ensure_private_dir(out_dir)
    ensure_private_dir(scratch)
    for sub in (".config", ".cache", ".local"):
        ensure_private_dir(scratch / sub)
    if not (scratch / MARKER_NAME).exists():
        create_private_file(scratch / MARKER_NAME, b"safe-owned-temporary-directory\n")
    exec_paths: list[Path] = [req.tool.root, *req.extra_exec]
    read_paths: list[Path] = [req.snapshot, *req.read_paths]
    if req.tool.spec.kind == "python":
        exec_paths.append(python_prefix())
        read_paths.extend(python_read_paths())
    policy = SandboxPolicy(
        exec_paths=tuple(exec_paths),
        read_paths=tuple(read_paths),
        write_paths=(out_dir, scratch),
        extra_rules=req.extra_rules,
        list_dirs=ancestors(req.snapshot) if req.list_ancestors else (),
    )
    profile = req.job_dir / "profile.sb"
    atomic_write_private(profile, policy.render().encode())
    argv = (*req.tool.argv(), *req.args)
    job = {
        "argv": list(argv),
        "cwd": str(req.cwd or scratch),
        "env": tool_env(scratch, req.env),
        "profile": str(profile),
        "out_dir": str(out_dir),
        "scratch": str(scratch),
        "tool_root": str(req.tool.root),
        "limits": req.limits.as_dict(),
    }
    job_file = req.job_dir / "job.json"
    atomic_write_private(job_file, json.dumps(job, sort_keys=True, indent=1).encode())
    return Job(req.job_dir, out_dir, scratch, job_file, policy.sha256(), argv, req.limits)


@dataclass(frozen=True)
class DirectResult:
    records: list[dict[str, Any]]
    timed_out: bool
    returncode: int | None


def run_direct(job: Job) -> DirectResult:
    """Run a prepared job outside an assessment (tool self-tests, containment tests).

    The worker gets its own process group; on timeout the whole group is killed.
    """
    proc = subprocess.Popen(
        job.worker_argv(),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH": os.pathsep.join(sys.path)},
    )
    ident = identity.capture(proc.pid)  # validated identity: signals only ever reach this group
    timed_out = False
    try:
        out, _ = proc.communicate(timeout=job.limits.wall_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
        if ident is not None:
            identity.signal_group(ident, signal.SIGKILL)
        out, _ = proc.communicate()
    time.sleep(0)  # yield
    records = []
    for line in out.splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict):
            records.append(rec)
    return DirectResult(records, timed_out, proc.returncode)
