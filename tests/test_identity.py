"""Process identity validation before signalling (LC-06, AC-M1-04) and non-interference."""

from __future__ import annotations

import ast
import dataclasses
import os
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest

from safe_framework.supervision import identity, procinfo
from safe_framework.supervision.identity import Verdict

SRC = Path(__file__).resolve().parent.parent / "src" / "safe_framework"


@pytest.fixture
def sleeper() -> Iterator[subprocess.Popen[bytes]]:
    """A synthetic process in its own process group (like a SAFE worker)."""
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], process_group=0)
    time.sleep(0.2)
    yield p
    if p.poll() is None:
        p.kill()
    p.wait()


def test_capture_and_validate(sleeper: subprocess.Popen[bytes]) -> None:
    ident = identity.capture(sleeper.pid)
    assert ident is not None
    assert ident.pgid == sleeper.pid and ident.uid == os.getuid()
    assert identity.validate_group(ident).verdict == Verdict.VALID
    assert identity.validate_process(ident).verdict == Verdict.VALID


def test_pid_reuse_never_signalled(sleeper: subprocess.Popen[bytes]) -> None:
    """AC-M1-04: a recorded identity whose start time differs (PID reuse) is never signalled."""
    ident = identity.capture(sleeper.pid)
    assert ident is not None
    reused = dataclasses.replace(ident, start_time=f"{float(ident.start_time) - 1000:.6f}")
    with mock.patch.object(identity.os, "killpg") as killpg, mock.patch.object(identity.os, "kill") as kill:
        res = identity.signal_group(reused, signal.SIGKILL)
        res2 = identity.signal_process(reused, signal.SIGKILL)
    assert not res.sent and res.validation.verdict == Verdict.PID_REUSED
    assert not res2.sent and res2.validation.verdict == Verdict.PID_REUSED
    killpg.assert_not_called()
    kill.assert_not_called()
    assert sleeper.poll() is None  # the "foreign" process is untouched


@pytest.mark.parametrize(
    ("change", "verdict"),
    [
        ({"boot_id": "other-boot"}, Verdict.LOST),
        ({"pgid": 1}, Verdict.PROTECTED),
        ({"uid": os.getuid() + 1}, Verdict.PROTECTED),
    ],
)
def test_mismatches_refused(sleeper: subprocess.Popen[bytes], change: dict[str, object], verdict: Verdict) -> None:
    ident = identity.capture(sleeper.pid)
    assert ident is not None
    bad = dataclasses.replace(ident, **change)  # type: ignore[arg-type]
    with mock.patch.object(identity.os, "killpg") as killpg:
        res = identity.signal_group(bad, signal.SIGTERM)
    assert not res.sent and res.validation.verdict == verdict
    killpg.assert_not_called()


def test_pgid_and_session_mismatch(sleeper: subprocess.Popen[bytes]) -> None:
    ident = identity.capture(sleeper.pid)
    assert ident is not None
    assert identity.validate_group(dataclasses.replace(ident, pgid=ident.pgid + 100000)).verdict == Verdict.MISMATCH
    if ident.sid is not None:
        assert identity.validate_group(dataclasses.replace(ident, sid=ident.sid + 1)).verdict == Verdict.MISMATCH


def test_own_group_and_self_protected() -> None:
    me = identity.capture(os.getpid())
    assert me is not None
    with mock.patch.object(identity.os, "killpg") as killpg, mock.patch.object(identity.os, "kill") as kill:
        assert identity.signal_group(me, signal.SIGTERM).validation.verdict == Verdict.PROTECTED
        assert identity.signal_process(me, signal.SIGTERM).validation.verdict == Verdict.PROTECTED
    killpg.assert_not_called()
    kill.assert_not_called()


def test_exited_process_not_signalled() -> None:
    p = subprocess.Popen([sys.executable, "-c", "pass"], process_group=0)
    ident = identity.capture(p.pid)
    p.wait()
    if ident is None:  # exited before capture: nothing to validate
        return
    with mock.patch.object(identity.os, "killpg") as killpg:
        res = identity.signal_group(ident, signal.SIGKILL)
    assert not res.sent and res.validation.verdict in (Verdict.EXITED, Verdict.PID_REUSED)
    killpg.assert_not_called()


def test_signal_group_terminates_whole_tree() -> None:
    code = (
        "import subprocess, sys, time\n"
        "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "print(c.pid, flush=True); time.sleep(60)\n"
    )
    p = subprocess.Popen([sys.executable, "-c", code], process_group=0, stdout=subprocess.PIPE)
    assert p.stdout is not None
    child = int(p.stdout.readline())
    p.stdout.close()
    ident = identity.capture(p.pid)
    assert ident is not None
    assert identity.signal_group(ident, signal.SIGKILL).sent
    p.wait()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and procinfo.proc_info(child) is not None:
        time.sleep(0.05)
    info = procinfo.proc_info(child)
    assert info is None or info.zombie


def test_leaderless_group_detected_and_signalled() -> None:
    """Leader exits, a child in the same group survives: still owned and signalable."""
    code = (
        "import subprocess, sys\n"
        "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "print(c.pid, flush=True)\n"
    )
    p = subprocess.Popen([sys.executable, "-c", code], process_group=0, stdout=subprocess.PIPE)
    assert p.stdout is not None
    ident = identity.capture(p.pid)
    child = int(p.stdout.readline())
    p.stdout.close()
    p.wait()
    assert ident is not None
    v = identity.validate_group(ident)
    assert v.verdict == Verdict.VALID_LEADERLESS and any(m.pid == child for m in v.members)
    assert identity.signal_group(ident, signal.SIGKILL).sent
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and identity.is_alive(ident):
        time.sleep(0.05)
    assert not identity.is_alive(ident)


def test_descendants_and_boot_id() -> None:
    assert procinfo.boot_id()
    table = procinfo.process_table()
    assert os.getpid() in table
    assert procinfo.proc_info(0) is None
    assert procinfo.proc_info(2**22 + 12345) is None


def _calls(tree: ast.AST) -> list[ast.Call]:
    return [n for n in ast.walk(tree) if isinstance(n, ast.Call)]


def _name(func: ast.expr) -> str:
    if isinstance(func, ast.Attribute):
        return f"{_name(func.value)}.{func.attr}"
    if isinstance(func, ast.Name):
        return func.id
    return "?"


def test_no_signal_by_name_or_shell_in_codebase() -> None:
    """Static policy (AST-based): no shell strings, no signalling by name, killpg/kill only in identity.py."""
    offenders: list[str] = []
    for path in SRC.rglob("*.py"):
        rel = path.relative_to(SRC).as_posix()
        tree = ast.parse(path.read_text())
        for call in _calls(tree):
            name = _name(call.func)
            for kw in call.keywords:
                if kw.arg == "shell" and not (isinstance(kw.value, ast.Constant) and kw.value.value is False):
                    offenders.append(f"{rel}:{call.lineno} shell=")
            if name in {
                "os.system",
                "os.popen",
                "subprocess.getoutput",
                "subprocess.getstatusoutput",
                "eval",
                "exec",
                "os.execvp",
                "os.spawnlp",
            }:
                offenders.append(f"{rel}:{call.lineno} {name}")
            if name == "os.killpg" and rel != "supervision/identity.py":
                offenders.append(f"{rel}:{call.lineno} os.killpg outside identity.py")
            if name == "os.kill" and rel != "supervision/identity.py":
                target = call.args[0] if call.args else None
                if not (isinstance(target, ast.Call) and _name(target.func) == "os.getpid"):
                    offenders.append(f"{rel}:{call.lineno} os.kill of a foreign pid outside identity.py")
            for arg in call.args:
                if (
                    isinstance(arg, ast.List)
                    and arg.elts
                    and isinstance(arg.elts[0], ast.Constant)
                    and arg.elts[0].value in ("pkill", "killall", "kill", "sh", "bash", "zsh")
                ):
                    offenders.append(f"{rel}:{call.lineno} executes {arg.elts[0].value}")
    assert offenders == []
