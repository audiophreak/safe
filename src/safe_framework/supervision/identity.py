"""Process identity validation and the *only* code paths that send signals (LC-06).

Before any signal, the recorded identity is re-validated against the live process table:

1. boot session unchanged (else the record is LOST — never signal);
2. owner UID is ours;
3. the recorded leader PID exists *with the same kernel start time* (else PID reuse — never signal),
   the same process group and the same session;
   (the executable path is recorded for audit but not compared: ``exec`` keeps the start time);
4. if the leader has exited, the group may still hold descendants of the worker: they are signalled
   only if every member is in the recorded session and started no earlier than the leader did
   ("leaderless group");
5. never process group 0/1, never our own process group, never our own PID.

There is deliberately no API to signal by name; ``pkill``/``killall`` are never used (a test
asserts they are absent from the code base).
"""

from __future__ import annotations

import os
import signal
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from safe_framework.supervision import procinfo
from safe_framework.supervision.procinfo import ProcInfo


@dataclass(frozen=True)
class ProcessIdentity:
    pid: int
    pgid: int
    sid: int | None
    start_time: str
    exe: str | None
    boot_id: str
    uid: int

    def to_row(self) -> dict[str, object]:
        return {
            "pid": self.pid,
            "pgid": self.pgid,
            "sid": self.sid,
            "start_time": self.start_time,
            "exe": self.exe,
            "boot_id": self.boot_id,
            "uid": self.uid,
        }


def capture(pid: int) -> ProcessIdentity | None:
    """Capture the identity of a live process, or ``None`` if it is gone (or a zombie)."""
    info = procinfo.proc_info(pid)
    if info is None or info.zombie:
        return None
    return ProcessIdentity(
        pid=info.pid,
        pgid=info.pgid,
        sid=info.sid,
        start_time=info.start_time,
        exe=procinfo.proc_exe(pid),
        boot_id=procinfo.boot_id(),
        uid=info.uid,
    )


def from_row(row: Mapping[str, Any] | sqlite3.Row) -> ProcessIdentity | None:
    """Build an identity from a DB row (mapping); ``None`` when the row lacks identity facts."""
    get = row.__getitem__
    if get("pid") is None or get("start_time") is None or get("boot_id") is None:
        return None
    return ProcessIdentity(
        pid=int(get("pid")),
        pgid=int(get("pgid")),
        sid=None if get("sid") is None else int(get("sid")),
        start_time=str(get("start_time")),
        exe=get("exe"),
        boot_id=str(get("boot_id")),
        uid=int(get("uid")),
    )


class Verdict(StrEnum):
    VALID = "valid"  # leader alive with matching identity
    VALID_LEADERLESS = "valid_leaderless"  # leader gone; owned descendants remain in the group
    EXITED = "exited"  # nothing left
    LOST = "lost"  # boot session changed
    PID_REUSED = "pid_reused"  # leader PID now belongs to another process
    MISMATCH = "mismatch"  # group/session/uid/executable mismatch
    PROTECTED = "protected"  # would hit a protected group/pid


@dataclass(frozen=True)
class Validation:
    verdict: Verdict
    detail: str = ""
    members: tuple[ProcInfo, ...] = field(default_factory=tuple)

    @property
    def signalable(self) -> bool:
        return self.verdict in (Verdict.VALID, Verdict.VALID_LEADERLESS)


def _protected(ident: ProcessIdentity) -> str | None:
    if ident.pgid <= 1 or ident.pid <= 1:
        return "process group 0/1 or PID 0/1"
    if ident.pgid == os.getpgrp():
        return "caller's own process group"
    if ident.pid == os.getpid():
        return "caller's own process"
    if ident.uid != os.getuid():
        return "process owned by another user"
    return None


def validate_group(ident: ProcessIdentity, table: dict[int, ProcInfo] | None = None) -> Validation:
    """Validate that ``ident``'s process group still consists of processes SAFE started."""
    try:
        current_boot = procinfo.boot_id()
    except OSError:
        return Validation(Verdict.MISMATCH, "boot session cannot be determined")
    if current_boot != ident.boot_id:
        return Validation(Verdict.LOST, "boot session changed")
    reason = _protected(ident)
    if reason:
        return Validation(Verdict.PROTECTED, reason)
    tbl = table if table is not None else procinfo.process_table()
    leader = tbl.get(ident.pid)
    members = tuple(p for p in tbl.values() if p.pgid == ident.pgid and not p.zombie)
    if leader is not None and not leader.zombie:
        if leader.start_time != ident.start_time:
            return Validation(Verdict.PID_REUSED, "start time differs: PID reused")
        if leader.pgid != ident.pgid:
            return Validation(Verdict.MISMATCH, "process group changed")
        if ident.sid is not None and leader.sid is not None and leader.sid != ident.sid:
            return Validation(Verdict.MISMATCH, "session changed")
        if leader.uid != ident.uid:
            return Validation(Verdict.MISMATCH, "owner changed")
        # The executable path is recorded for audit only: a process may legitimately exec() (macOS
        # framework Python re-executes itself into Python.app), and exec never changes the kernel
        # start time, which is what distinguishes a reused PID.
        return Validation(Verdict.VALID, "leader identity verified", members)
    if not members:
        return Validation(Verdict.EXITED, "no processes remain")
    # Leaderless group: POSIX does not reuse a PGID while any member exists, but verify anyway.
    for m in members:
        if m.uid != ident.uid:
            return Validation(Verdict.MISMATCH, "foreign process in group")
        if ident.sid is not None and m.sid is not None and m.sid != ident.sid:
            return Validation(Verdict.MISMATCH, "group member in a different session")
        if float(m.start_time) < float(ident.start_time):
            return Validation(Verdict.MISMATCH, "group member older than the recorded leader")
    return Validation(Verdict.VALID_LEADERLESS, "leader exited; owned members remain", members)


def validate_process(ident: ProcessIdentity, table: dict[int, ProcInfo] | None = None) -> Validation:
    """Validate a single process (used for descendants that left their worker's group)."""
    try:
        if procinfo.boot_id() != ident.boot_id:
            return Validation(Verdict.LOST, "boot session changed")
    except OSError:
        return Validation(Verdict.MISMATCH, "boot session cannot be determined")
    if ident.pid <= 1 or ident.pid == os.getpid() or ident.uid != os.getuid():
        return Validation(Verdict.PROTECTED, "PID 0/1, the caller itself, or another user's process")
    info = table.get(ident.pid) if table is not None else procinfo.proc_info(ident.pid)
    if info is None or info.zombie:
        return Validation(Verdict.EXITED, "process gone")
    if info.start_time != ident.start_time:
        return Validation(Verdict.PID_REUSED, "start time differs: PID reused")
    if info.uid != ident.uid:
        return Validation(Verdict.MISMATCH, "owner changed")
    return Validation(Verdict.VALID, "identity verified", (info,))


@dataclass(frozen=True)
class SignalResult:
    sent: bool
    validation: Validation
    error: str | None = None


def signal_group(ident: ProcessIdentity, sig: signal.Signals) -> SignalResult:
    """Send ``sig`` to the recorded process group after identity validation."""
    v = validate_group(ident)
    if not v.signalable:
        return SignalResult(False, v)
    try:
        os.killpg(ident.pgid, sig)
    except ProcessLookupError:
        return SignalResult(False, Validation(Verdict.EXITED, "group vanished before signal"))
    except PermissionError as exc:
        return SignalResult(False, v, f"permission denied: {exc.strerror}")
    return SignalResult(True, v)


def signal_process(ident: ProcessIdentity, sig: signal.Signals) -> SignalResult:
    """Send ``sig`` to one recorded process after identity validation."""
    v = validate_process(ident)
    if not v.signalable:
        return SignalResult(False, v)
    try:
        os.kill(ident.pid, sig)
    except ProcessLookupError:
        return SignalResult(False, Validation(Verdict.EXITED, "process vanished before signal"))
    except PermissionError as exc:
        return SignalResult(False, v, f"permission denied: {exc.strerror}")
    return SignalResult(True, v)


def is_alive(ident: ProcessIdentity) -> bool:
    """True while the recorded group (or leader) still has owned live processes."""
    return validate_group(ident).signalable


def process_alive(ident: ProcessIdentity) -> bool:
    return validate_process(ident).verdict == Verdict.VALID
