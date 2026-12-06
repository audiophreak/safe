"""Sandboxed scan worker: ``python -m safe_framework.scanners.worker JOB.json``.

Spawned by the runner through M1 supervision (process group, timeout, cancellation, descendant
tracking). It runs exactly one tool invocation under ``sandbox-exec`` with resource limits and
reports JSON-lines records on stdout:

* ``{"type": "progress", ...}`` heartbeats;
* ``{"type": "result", "exit_code", "signal", "stdout": {...}, "stderr": {...}, "limit": ...,
  "escaped": [...]}`` once the tool has ended.

Limits: RLIMIT_CPU (CPU seconds), RLIMIT_FSIZE (largest file the tool may write), RLIMIT_NOFILE, resident memory
of the tool's process tree (sampled each second; M11),
no core dumps, and an output-directory size cap enforced by polling (exceeding it kills the tool).
After the tool exits, any process still running an executable from the tool's installation that
started during the job is terminated and reported (``escaped``) — the runner records that too.
The worker never interprets tool output; adapters do that afterwards from the stored files.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import resource
import secrets
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from safe_framework.scanners.sandbox import SANDBOX_EXEC
from safe_framework.supervision import identity, procinfo

POLL_S = 0.1


def _emit(rec: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(rec, sort_keys=True) + "\n")
    sys.stdout.flush()


def _limits(cpu_s: int, fsize: int, nofile: int) -> None:
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s))
    resource.setrlimit(resource.RLIMIT_FSIZE, (fsize, fsize))
    resource.setrlimit(resource.RLIMIT_NOFILE, (nofile, nofile))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _dir_size(path: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(path, followlinks=False):
        for f in files:
            with contextlib.suppress(OSError):
                total += os.lstat(os.path.join(root, f)).st_size
    return total


def _largest_file(path: Path) -> int:
    largest = 0
    for root, _dirs, files in os.walk(path, followlinks=False):
        for f in files:
            with contextlib.suppress(OSError):
                largest = max(largest, os.lstat(os.path.join(root, f)).st_size)
    return largest


def _file_facts(p: Path) -> dict[str, Any]:
    if not p.is_file():
        return {"bytes": 0, "sha256": None}
    h = hashlib.sha256()
    n = 0
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            n += len(chunk)
            h.update(chunk)
    return {"bytes": n, "sha256": h.hexdigest()}


def _kill_tree(root_pid: int) -> list[int]:
    """Kill the tool and every descendant (validated identities only)."""
    killed: list[int] = []
    table = procinfo.process_table()
    victims = [*procinfo.descendants(root_pid, table)]
    info = table.get(root_pid)
    if info is not None:
        victims.append(info)
    for d in victims:
        ident = identity.capture(d.pid)
        if ident is not None and identity.signal_process(ident, signal.SIGKILL).sent:
            killed.append(d.pid)
    return killed


def _sweep_escaped(token: str, known_parent: int) -> list[dict[str, Any]]:
    """Processes still carrying this job's token after the tool ended (e.g. a daemonized child).

    Every process the tool starts inherits ``SAFE_JOB_TOKEN``; only processes of this user whose
    environment contains this job's random token are terminated, never processes chosen by name or
    executable. A process that clears its own environment is not found (documented limitation).
    """
    found: list[dict[str, Any]] = []
    me = os.getpid()
    needle = f"SAFE_JOB_TOKEN={token}".encode()
    for pid, info in procinfo.process_table().items():
        if pid in (me, known_parent) or info.uid != os.getuid() or info.zombie:
            continue
        if not procinfo.env_contains(pid, needle):
            continue
        ident = identity.capture(pid)
        if ident is None:
            continue
        sent = identity.signal_process(ident, signal.SIGKILL).sent
        exe = procinfo.proc_exe(pid)
        found.append({"pid": pid, "exe": os.path.basename(exe) if exe else None, "killed": sent})
    return found


def run_job(job: dict[str, Any]) -> int:
    out_dir = Path(job["out_dir"])
    stdout_path = out_dir / "stdout"
    stderr_path = out_dir / "stderr"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    so = os.open(stdout_path, flags, 0o600)
    se = os.open(stderr_path, flags, 0o600)
    limits = job["limits"]
    argv = [SANDBOX_EXEC, "-f", job["profile"], *job["argv"]]
    token = secrets.token_hex(16)
    env = {**job["env"], "SAFE_JOB_TOKEN": token}
    started = time.time()
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=so,
        stderr=se,
        cwd=job["cwd"],
        env=env,
        close_fds=True,
        preexec_fn=lambda: _limits(int(limits["cpu_seconds"]), int(limits["file_bytes"]), int(limits["nofile"])),  # noqa: PLW1509
    )
    os.close(so)
    os.close(se)
    limit_hit: str | None = None
    last = 0.0
    while proc.poll() is None:
        time.sleep(POLL_S)
        now = time.monotonic()
        if now - last >= 1.0:
            last = now
            _emit({"type": "progress", "step": "running", "of": None})
            if _dir_size(out_dir) > int(limits["output_bytes"]):
                limit_hit = "output_bytes"
                _kill_tree(proc.pid)
            elif "memory_bytes" in limits and procinfo.tree_rss_bytes(proc.pid) > int(limits["memory_bytes"]):
                limit_hit = "memory_bytes"  # M11 C6: memory limit by sampling (reported, never clean)
                _kill_tree(proc.pid)
    rc = proc.wait()
    escaped = _sweep_escaped(token, proc.pid)
    sig = -rc if rc < 0 else None
    if sig == signal.SIGXCPU:
        limit_hit = limit_hit or "cpu_seconds"
    if sig == signal.SIGXFSZ:
        limit_hit = limit_hit or "file_bytes"
    # Some runtimes (e.g. Python) ignore SIGXFSZ and only see a write error: a file that reached the
    # cap exactly is the reliable sign that RLIMIT_FSIZE truncated the tool's output.
    cap = int(limits["file_bytes"])
    for d in (out_dir, Path(job.get("scratch", out_dir))):
        if limit_hit is None and _largest_file(d) >= cap:
            limit_hit = "file_bytes"
    _emit(
        {
            "type": "result",
            "exit_code": rc if rc >= 0 else None,
            "signal": sig,
            "limit": limit_hit,
            "stdout": _file_facts(stdout_path),
            "stderr": _file_facts(stderr_path),
            "escaped": escaped,
            "duration_s": round(time.time() - started, 3),
        }
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        _emit({"type": "error", "message": "usage: worker JOB.json"})
        return 2
    job = json.loads(Path(args[0]).read_text(encoding="utf-8"))
    return run_job(job)


if __name__ == "__main__":
    sys.exit(main())
