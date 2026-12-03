"""Spawning supervised processes (runner and workers) with explicit ownership.

* Runners start in a **new session and process group** (``start_new_session=True``) so that
  service restarts, terminal hang-ups and Ctrl-C in the CLI never reach them (ADR-0011).
* Workers start in their **own process group** inside the runner's session
  (``process_group=0``) so a whole tool tree can be signalled without touching the runner.
* Argument lists only (never a shell), ``close_fds``, stdin from ``/dev/null`` and an allowlisted
  environment.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import IO, Any

from safe_framework.paths import ENV_EVIDENCE_DIR, ENV_STATE_DIR, Layout

_CHILDREN: list[subprocess.Popen[bytes]] = []
_CHILDREN_LOCK = threading.Lock()


def track_child(proc: subprocess.Popen[bytes]) -> subprocess.Popen[bytes]:
    """Keep a handle on detached children so they are reaped (no zombies) when they exit."""
    with _CHILDREN_LOCK:
        _CHILDREN.append(proc)
    reap_children()
    return proc


def reap_children() -> int:
    """Collect exit statuses of tracked children that have finished; returns how many remain."""
    with _CHILDREN_LOCK:
        _CHILDREN[:] = [p for p in _CHILDREN if p.poll() is None]
        return len(_CHILDREN)


ENV_ALLOWLIST = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TZ")
# Coverage measurement of subprocesses during the test suite (no effect otherwise).
ENV_PASSTHROUGH_PREFIXES = ("COVERAGE_",)
#: SAFE settings a child must share with its parent (the scanner toolchain location override).
ENV_PASSTHROUGH_SAFE = ("SAFE_TOOLS_DIR",)


def minimal_env(layout: Layout, extra: Mapping[str, str] | None = None, tmpdir: Path | None = None) -> dict[str, str]:
    env = {k: os.environ[k] for k in ENV_ALLOWLIST if k in os.environ}
    env.update({k: v for k, v in os.environ.items() if k.startswith(ENV_PASSTHROUGH_PREFIXES)})
    env.update({k: os.environ[k] for k in ENV_PASSTHROUGH_SAFE if k in os.environ})
    env.setdefault("PATH", "/usr/bin:/bin")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    env[ENV_STATE_DIR] = str(layout.state_dir)
    env[ENV_EVIDENCE_DIR] = str(layout.evidence_dir)
    if tmpdir is not None:
        env["TMPDIR"] = str(tmpdir)
    if extra:
        env.update(extra)
    return env


def open_private_log(path: Path) -> int:
    return os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600
    )


def spawn_runner(layout: Layout, assessment_id: str, epoch: int) -> subprocess.Popen[bytes]:
    log_fd = open_private_log(layout.logs_dir / f"runner-{assessment_id}-e{epoch}.log")
    try:
        cwd = layout.assessment_dir(assessment_id)
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "safe_framework.engine.runner",
                "--assessment",
                assessment_id,
                "--epoch",
                str(epoch),
            ],
            stdin=subprocess.DEVNULL,
            stdout=log_fd,
            stderr=log_fd,
            cwd=cwd if cwd.is_dir() else layout.state_dir,
            env=minimal_env(layout),
            start_new_session=True,
            close_fds=True,
        )
    finally:
        os.close(log_fd)
    return track_child(proc)


def spawn_detached_service(layout: Layout, port: int) -> subprocess.Popen[bytes]:
    log_fd = open_private_log(layout.logs_dir / "service.log")
    try:
        proc = subprocess.Popen(
            [sys.executable, "-m", "safe_framework.cli.main", "serve", "--port", str(port)],
            stdin=subprocess.DEVNULL,
            stdout=log_fd,
            stderr=log_fd,
            cwd=layout.state_dir,
            env=minimal_env(layout),
            start_new_session=True,
            close_fds=True,
        )
    finally:
        os.close(log_fd)
    return track_child(proc)


def spawn_worker(argv: list[str], *, cwd: Path, env: dict[str, str]) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        cwd=cwd,
        env=env,
        process_group=0,
        close_fds=True,
    )


class BoundedReader(threading.Thread):
    """Reads a worker's output, keeping at most ``limit`` bytes (the rest is counted, not stored)."""

    MAX_LINE = 64 * 1024

    def __init__(self, stream: IO[bytes], limit: int):
        super().__init__(daemon=True)
        self.stream = stream
        self.limit = limit
        self.total = 0
        self.kept = bytearray()
        self.truncated = False
        self._lines: list[bytes] = []
        self._partial = b""
        self._lock = threading.Lock()

    def run(self) -> None:
        while True:
            chunk = self.stream.read1(65536) if hasattr(self.stream, "read1") else self.stream.read(65536)
            if not chunk:
                break
            with self._lock:
                self.total += len(chunk)
                room = self.limit - len(self.kept)
                if room <= 0:
                    self.truncated = True
                    continue
                if len(chunk) > room:
                    self.truncated = True
                    chunk = chunk[:room]
                self.kept.extend(chunk)
                data = self._partial + chunk
                *complete, self._partial = data.split(b"\n")
                if len(self._partial) > self.MAX_LINE:
                    self._partial = b""
                    self.truncated = True
                self._lines.extend(line for line in complete if len(line) <= self.MAX_LINE)

    def drain_lines(self) -> list[bytes]:
        with self._lock:
            out, self._lines = self._lines, []
            return out

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {"total_bytes": self.total, "kept_bytes": len(self.kept), "truncated": self.truncated}
