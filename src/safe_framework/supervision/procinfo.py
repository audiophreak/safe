"""Read-only process table access (macOS libproc via ctypes; Linux procfs).

Provides the identity facts used before any signal is sent (LC-06): PID, parent PID, process
group, session, owner UID, kernel start time (exact, as a string), executable path and the boot
session identifier. Nothing here sends signals.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import sys
from dataclasses import dataclass
from functools import cache
from pathlib import Path


@dataclass(frozen=True)
class ProcInfo:
    pid: int
    ppid: int
    pgid: int
    sid: int | None
    uid: int
    start_time: str  # exact kernel start time; compared by equality (PID-reuse detection)
    zombie: bool


# ---------------------------------------------------------------- macOS (Darwin) -----------------

_PROC_PIDTBSDINFO = 3
_MAXCOMLEN = 16
_SZOMB = 5


class _ProcBsdInfo(ctypes.Structure):
    _fields_ = [
        ("pbi_flags", ctypes.c_uint32),
        ("pbi_status", ctypes.c_uint32),
        ("pbi_xstatus", ctypes.c_uint32),
        ("pbi_pid", ctypes.c_uint32),
        ("pbi_ppid", ctypes.c_uint32),
        ("pbi_uid", ctypes.c_uint32),
        ("pbi_gid", ctypes.c_uint32),
        ("pbi_ruid", ctypes.c_uint32),
        ("pbi_rgid", ctypes.c_uint32),
        ("pbi_svuid", ctypes.c_uint32),
        ("pbi_svgid", ctypes.c_uint32),
        ("rfu_1", ctypes.c_uint32),
        ("pbi_comm", ctypes.c_char * _MAXCOMLEN),
        ("pbi_name", ctypes.c_char * (2 * _MAXCOMLEN)),
        ("pbi_nfiles", ctypes.c_uint32),
        ("pbi_pgid", ctypes.c_uint32),
        ("pbi_pjobc", ctypes.c_uint32),
        ("e_tdev", ctypes.c_uint32),
        ("e_tpgid", ctypes.c_uint32),
        ("pbi_nice", ctypes.c_int32),
        ("pbi_start_tvsec", ctypes.c_uint64),
        ("pbi_start_tvusec", ctypes.c_uint64),
    ]


@cache
def _libproc() -> ctypes.CDLL:
    path = ctypes.util.find_library("proc") or "/usr/lib/libproc.dylib"
    lib = ctypes.CDLL(path, use_errno=True)
    lib.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    lib.proc_pidinfo.restype = ctypes.c_int
    lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    lib.proc_pidpath.restype = ctypes.c_int
    lib.proc_listallpids.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.proc_listallpids.restype = ctypes.c_int
    return lib


@cache
def _libc() -> ctypes.CDLL:
    lib = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    lib.sysctlbyname.argtypes = [
        ctypes.c_char_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_void_p,
        ctypes.c_size_t,
    ]
    lib.sysctlbyname.restype = ctypes.c_int
    return lib


def _darwin_info(pid: int) -> ProcInfo | None:
    info = _ProcBsdInfo()
    n = _libproc().proc_pidinfo(pid, _PROC_PIDTBSDINFO, 0, ctypes.byref(info), ctypes.sizeof(info))
    if n != ctypes.sizeof(info):
        return None
    try:
        sid: int | None = os.getsid(pid)
    except OSError:
        sid = None
    return ProcInfo(
        pid=int(info.pbi_pid),
        ppid=int(info.pbi_ppid),
        pgid=int(info.pbi_pgid),
        sid=sid,
        uid=int(info.pbi_uid),
        start_time=f"{info.pbi_start_tvsec}.{info.pbi_start_tvusec:06d}",
        zombie=int(info.pbi_status) == _SZOMB,
    )


_PROC_PIDTASKINFO = 4


class _ProcTaskInfo(ctypes.Structure):
    _fields_ = [
        ("pti_virtual_size", ctypes.c_uint64),
        ("pti_resident_size", ctypes.c_uint64),
        ("pti_total_user", ctypes.c_uint64),
        ("pti_total_system", ctypes.c_uint64),
        ("pti_threads_user", ctypes.c_uint64),
        ("pti_threads_system", ctypes.c_uint64),
        ("pti_policy", ctypes.c_int32),
        ("pti_faults", ctypes.c_int32),
        ("pti_pageins", ctypes.c_int32),
        ("pti_cow_faults", ctypes.c_int32),
        ("pti_messages_sent", ctypes.c_int32),
        ("pti_messages_received", ctypes.c_int32),
        ("pti_syscalls_mach", ctypes.c_int32),
        ("pti_syscalls_unix", ctypes.c_int32),
        ("pti_csw", ctypes.c_int32),
        ("pti_threadnum", ctypes.c_int32),
        ("pti_numrunning", ctypes.c_int32),
        ("pti_priority", ctypes.c_int32),
    ]


def _darwin_rss(pid: int) -> int | None:
    info = _ProcTaskInfo()
    n = _libproc().proc_pidinfo(pid, _PROC_PIDTASKINFO, 0, ctypes.byref(info), ctypes.sizeof(info))
    return int(info.pti_resident_size) if n == ctypes.sizeof(info) else None


def _linux_rss(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/statm") as fh:
            return int(fh.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError):
        return None


def rss_bytes(pid: int) -> int | None:
    """Resident memory of one process (M11 C6 memory limit); None when it cannot be read (gone, not ours)."""
    return _darwin_rss(pid) if sys.platform == "darwin" else _linux_rss(pid)


def tree_rss_bytes(root_pid: int) -> int:
    """Resident memory of a process and all its descendants (best effort, like descendant tracking)."""
    table = process_table()
    pids = [root_pid, *(p.pid for p in descendants(root_pid, table))]
    return sum(r for p in pids if (r := rss_bytes(p)) is not None)


def _darwin_exe(pid: int) -> str | None:
    buf = ctypes.create_string_buffer(4096)
    n = _libproc().proc_pidpath(pid, buf, ctypes.sizeof(buf))
    if n <= 0:
        return None
    return buf.value.decode(errors="replace")


def _darwin_pids() -> list[int]:
    lib = _libproc()
    count = lib.proc_listallpids(None, 0)
    if count <= 0:
        return []
    cap = count + 256
    arr = (ctypes.c_int * cap)()
    n = lib.proc_listallpids(arr, ctypes.sizeof(arr))
    return [int(arr[i]) for i in range(max(0, n)) if arr[i] > 0]


def _darwin_boot_id() -> str:
    size = ctypes.c_size_t(0)
    name = b"kern.bootsessionuuid"
    if _libc().sysctlbyname(name, None, ctypes.byref(size), None, 0) != 0 or size.value == 0:
        raise OSError("kern.bootsessionuuid unavailable")
    buf = ctypes.create_string_buffer(size.value)
    if _libc().sysctlbyname(name, buf, ctypes.byref(size), None, 0) != 0:
        raise OSError("kern.bootsessionuuid unavailable")
    return buf.value.decode()


# ---------------------------------------------------------------- Linux --------------------------


def _linux_info(pid: int) -> ProcInfo | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
        uid = os.stat(f"/proc/{pid}").st_uid
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return None
    rest = raw[raw.rfind(")") + 2 :].split()
    return ProcInfo(
        pid=pid,
        ppid=int(rest[1]),
        pgid=int(rest[2]),
        sid=int(rest[3]),
        uid=uid,
        start_time=rest[19],
        zombie=rest[0] == "Z",
    )


def _linux_exe(pid: int) -> str | None:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return None


def _linux_pids() -> list[int]:
    return [int(p) for p in os.listdir("/proc") if p.isdigit()]


def _linux_boot_id() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


# ---------------------------------------------------------------- public API ---------------------

IS_DARWIN = sys.platform == "darwin"


def proc_info(pid: int) -> ProcInfo | None:
    """Identity facts for ``pid`` or ``None`` if it does not exist (or is not inspectable)."""
    if pid <= 0:
        return None
    return _darwin_info(pid) if IS_DARWIN else _linux_info(pid)


def proc_exe(pid: int) -> str | None:
    return _darwin_exe(pid) if IS_DARWIN else _linux_exe(pid)


def list_pids() -> list[int]:
    return _darwin_pids() if IS_DARWIN else _linux_pids()


@cache
def boot_id() -> str:
    """Identifier of the current boot session (changes on reboot)."""
    return _darwin_boot_id() if IS_DARWIN else _linux_boot_id()


def process_table() -> dict[int, ProcInfo]:
    """Snapshot of every inspectable process (no executable paths, for speed)."""
    table: dict[int, ProcInfo] = {}
    for pid in list_pids():
        info = proc_info(pid)
        if info is not None:
            table[pid] = info
    return table


def descendants(root_pid: int, table: dict[int, ProcInfo] | None = None) -> list[ProcInfo]:
    """All current descendants of ``root_pid`` by parent-PID ancestry (excluding the root)."""
    tbl = table if table is not None else process_table()
    children: dict[int, list[ProcInfo]] = {}
    for info in tbl.values():
        children.setdefault(info.ppid, []).append(info)
    out: list[ProcInfo] = []
    stack = [root_pid]
    seen = {root_pid}
    while stack:
        cur = stack.pop()
        for child in children.get(cur, []):
            if child.pid not in seen:
                seen.add(child.pid)
                out.append(child)
                stack.append(child.pid)
    return out


def group_members(pgid: int, table: dict[int, ProcInfo] | None = None) -> list[ProcInfo]:
    tbl = table if table is not None else process_table()
    return [p for p in tbl.values() if p.pgid == pgid]


def _darwin_env_contains(pid: int, needle: bytes) -> bool:
    """True when the process's environment contains ``needle`` (KERN_PROCARGS2; same-user only)."""
    libc = _libc()
    ctl_kern, kern_argmax, kern_procargs2 = 1, 8, 49
    argmax = ctypes.c_int(0)
    size = ctypes.c_size_t(ctypes.sizeof(argmax))
    mib = (ctypes.c_int * 2)(ctl_kern, kern_argmax)
    if libc.sysctl(mib, 2, ctypes.byref(argmax), ctypes.byref(size), None, 0) != 0:
        return False
    buf = ctypes.create_string_buffer(argmax.value)
    size = ctypes.c_size_t(argmax.value)
    mib3 = (ctypes.c_int * 3)(ctl_kern, kern_procargs2, pid)
    if libc.sysctl(mib3, 3, buf, ctypes.byref(size), None, 0) != 0:
        return False
    return needle in buf.raw[: size.value]


def _linux_env_contains(pid: int, needle: bytes) -> bool:
    try:
        with open(f"/proc/{pid}/environ", "rb") as fh:
            return needle in fh.read(1 << 20)
    except OSError:
        return False


def env_contains(pid: int, needle: bytes) -> bool:
    return _darwin_env_contains(pid, needle) if sys.platform == "darwin" else _linux_env_contains(pid, needle)
