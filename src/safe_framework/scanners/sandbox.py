"""Scanner containment: a deny-by-default macOS Seatbelt profile per tool invocation (ADR-0020).

Process supervision (M1) bounds *time* and *processes*; it is not isolation. Every real scanner
run therefore executes under ``/usr/bin/sandbox-exec`` with a profile generated here:

* ``(deny default)`` plus Apple's ``system.sb`` baseline (dyld, system libraries, basic services);
* **exec** only of the pinned tool's own files (and, for Python tools, the recorded interpreter);
  target-controlled scripts, hooks, build tools, package managers, shells and ``git`` cannot run;
* **read** only the tool installation, the read-only target snapshot, rule/database inputs,
  the interpreter prefix and the job's scratch directory (metadata of other paths stays visible);
* **write** only the job's output and scratch directories; the snapshot is never writable;
* **no network**: every ``network*`` operation is denied, so a scan cannot upload target content,
  secrets or evidence even if a tool tried to.

Enforcement is by the macOS kernel sandbox. Residual limitations (documented in ADR-0020):
``sandbox-exec`` is deprecated by Apple although still supported; file *metadata* outside the
allowlist is readable; CPU and memory are bounded by rlimits and the runner's timeout, not by the
sandbox; a kernel or sandbox escape vulnerability is out of scope.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

SANDBOX_EXEC = "/usr/bin/sandbox-exec"


def _q(p: Path | str) -> str:
    s = str(p)
    if '"' in s or "\\" in s or "\n" in s:
        raise ValueError("path not representable in a sandbox profile")
    return f'"{s}"'


def _real(p: Path | str) -> Path:
    return Path(os.path.realpath(p))


@dataclass(frozen=True)
class SandboxPolicy:
    exec_paths: tuple[Path, ...]  # files or directories whose executables may be run
    read_paths: tuple[Path, ...]
    write_paths: tuple[Path, ...]
    extra_rules: tuple[str, ...] = field(default=())
    #: Directories whose *listing* (not their subtree) tools may read, e.g. the ancestors of the
    #: snapshot for scanners that walk from the filesystem root.
    list_dirs: tuple[Path, ...] = field(default=())

    def render(self) -> str:
        def paths(ps: tuple[Path, ...]) -> list[Path]:
            out: list[Path] = []
            for p in ps:
                for c in (Path(p), _real(p)):
                    if c not in out:
                        out.append(c)
            return out

        lines = [
            "(version 1)",
            "(deny default)",
            '(import "system.sb")',
            "(allow process-fork)",
            "(allow signal (target same-sandbox))",
            "(allow sysctl-read)",
            "(allow file-read-metadata)",
            "(allow ipc-posix-shm-read-data ipc-posix-shm-write-data ipc-posix-shm-write-create)",
            "(deny network*)",
        ]
        ex = paths(self.exec_paths)
        lines.append("(allow process-exec " + " ".join(f"(subpath {_q(p)})" for p in ex) + ")")
        rd = paths(self.read_paths + self.exec_paths + self.write_paths)
        lines.append("(allow file-read* " + " ".join(f"(subpath {_q(p)})" for p in rd) + ")")
        if self.list_dirs:
            ls = paths(self.list_dirs)
            lines.append("(allow file-read* " + " ".join(f"(literal {_q(p)})" for p in ls) + ")")
        if self.write_paths:
            wr = paths(self.write_paths)
            lines.append("(allow file-write* " + " ".join(f"(subpath {_q(p)})" for p in wr) + ")")
        lines.extend(self.extra_rules)
        return "\n".join(lines) + "\n"

    def sha256(self) -> str:
        return hashlib.sha256(self.render().encode()).hexdigest()


def ancestors(path: Path) -> tuple[Path, ...]:
    """Every ancestor directory of ``path`` (resolved), root first."""
    real = _real(path)
    return tuple(reversed([*real.parents]))


def python_prefix() -> Path:
    """Directory tree of the interpreter that runs SAFE's Python-based tools."""
    real = _real(sys.executable)
    # .../Python.framework/Versions/3.14/bin/python3.14 -> .../Versions/3.14
    return real.parent.parent


_PY_DEPS: tuple[Path, ...] | None = None


def python_read_paths() -> tuple[Path, ...]:
    """The interpreter tree plus the non-system libraries its extension modules link against.

    Homebrew's Python loads e.g. OpenSSL from ``/opt/homebrew``; only those library directories
    (resolved) are readable, not the whole package prefix. Falls back to the Homebrew ``opt`` and
    ``Cellar`` trees when ``otool`` is unavailable.
    """
    global _PY_DEPS  # noqa: PLW0603 - process-wide cache
    if _PY_DEPS is not None:
        return _PY_DEPS
    prefix = python_prefix()
    found: set[Path] = {prefix}
    binaries = [_real(sys.executable), *prefix.glob("lib/python*/lib-dynload/*.so")]
    otool = "/usr/bin/otool"
    try:
        res = subprocess.run([otool, "-L", *map(str, binaries)], capture_output=True, text=True, timeout=60, check=True)
        for raw in res.stdout.splitlines():
            line = raw.strip()
            if not line.startswith(("/opt/", "/usr/local/")):
                continue
            lib = Path(line.split(" (", 1)[0])
            found.add(lib.parent)
            found.add(_real(lib).parent)
    except (OSError, subprocess.SubprocessError):
        found.update(p for p in (Path("/opt/homebrew/opt"), Path("/opt/homebrew/Cellar")) if p.exists())
    _PY_DEPS = tuple(sorted(found))
    return _PY_DEPS


_PROBES: dict[str, str | None] = {}
_PROBE_SCRIPT = (
    'echo ok > "$1/allowed"; '
    'echo leaked > "$2/escaped" 2>/dev/null; '
    'if read line < "$2/secret" 2>/dev/null; then echo leaked > "$1/read-leak"; fi; '
    'if /usr/bin/nc -z -G 2 -w 2 127.0.0.1 "$3" 2>/dev/null; then echo leaked > "$1/net-leak"; fi; '
    "exit 0"
)


def enforcement_probe(sandbox_exec: str) -> str | None:
    """Verify the kernel actually enforces a deny-by-default profile (M8, §10): a write outside the writable
    path, a read of a non-allowlisted file and a loopback connection must all fail, while the permitted write
    succeeds. ``None`` when enforced, else the reason. Presence of ``sandbox-exec`` alone is not evidence."""
    import socket
    import tempfile

    with tempfile.TemporaryDirectory(prefix="safe-sbx-probe-") as tmp:
        base = _real(tmp)
        allowed, outside = base / "allowed", base / "outside"
        allowed.mkdir(mode=0o700)
        outside.mkdir(mode=0o700)
        (outside / "secret").write_text("synthetic probe value\n")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            srv.setblocking(False)
            port = srv.getsockname()[1]
            policy = SandboxPolicy(
                # /bin/sh on macOS re-executes the selected shell (/private/var/select/sh -> /bin/bash, …)
                exec_paths=(Path("/bin"), Path("/private/var/select"), Path("/usr/bin/nc")),
                read_paths=(),
                write_paths=(allowed,),
            )
            try:
                res = subprocess.run(
                    [
                        sandbox_exec,
                        "-p",
                        policy.render(),
                        "/bin/sh",
                        "-c",
                        _PROBE_SCRIPT,
                        "probe",
                        str(allowed),
                        str(outside),
                        str(port),
                    ],
                    capture_output=True,
                    timeout=30,
                    check=False,
                    stdin=subprocess.DEVNULL,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                return f"sandbox enforcement probe could not run: {type(exc).__name__}"
            try:
                conn, _ = srv.accept()
                conn.close()
                connected = True
            except BlockingIOError:
                connected = False
        if res.returncode != 0 or not (allowed / "allowed").is_file():
            return f"sandbox enforcement probe failed to run its permitted action (exit {res.returncode})"
        leaks = [
            what
            for what, hit in (
                ("write outside the writable path", (outside / "escaped").exists()),
                ("read of a non-allowlisted file", (allowed / "read-leak").exists()),
                ("network connection", connected or (allowed / "net-leak").exists()),
            )
            if hit
        ]
        if leaks:
            return "the Seatbelt sandbox did not enforce its profile (" + ", ".join(leaks) + "); scanners stay disabled"
    return None


def sandbox_available() -> str | None:
    """None when Seatbelt can be used here **and enforces** a deny-by-default profile, else the reason
    (the capability then stays disabled: fail closed). The enforcement probe runs once per process."""
    platform: str = sys.platform  # runtime value: keeps both branches reachable for type checking on any OS
    if platform != "darwin":
        return "the Seatbelt sandbox is macOS-only; scanners stay disabled on this platform"
    if not os.access(SANDBOX_EXEC, os.X_OK):
        return "/usr/bin/sandbox-exec is not available"
    if SANDBOX_EXEC not in _PROBES:
        _PROBES[SANDBOX_EXEC] = enforcement_probe(SANDBOX_EXEC)
    return _PROBES[SANDBOX_EXEC]
