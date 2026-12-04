"""Synthetic worker process used by the simulated scanner adapter (M1 engine validation only).

It performs no analysis. It sleeps, reports progress as JSON lines, optionally starts child
processes (to exercise process-group supervision) and can inject faults:
``fail``, ``transient_fail_once`` (attempt 1 only), ``timeout``/``hang`` (never finishes),
``ignore_signals`` (requires SIGKILL), ``escape_descendant`` (a child calls ``setsid``).

Invocation: ``python -m safe_framework.adapters.synthetic_worker '<json spec>'``
"""

from __future__ import annotations

import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from typing import Any

_CHILD_SLEEP = (
    "import signal,sys,time\n"
    "ig = sys.argv[1] == '1'\n"
    "if ig:\n"
    "    signal.signal(signal.SIGINT, signal.SIG_IGN); signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
    "else:\n"
    "    signal.signal(signal.SIGINT, lambda *a: sys.exit(130))\n"
    "time.sleep(float(sys.argv[2]))\n"
)
_ESCAPEE = "import os,sys,time\nos.setsid()\nprint(os.getpid(), flush=True)\ntime.sleep(float(sys.argv[1]))\n"
# Late escape: stays in the worker's group long enough to be seen by a descendant scan, then calls setsid.
_LATE_ESCAPEE = (
    "import os,sys,time\nprint(os.getpid(), flush=True)\ntime.sleep(float(sys.argv[2]))\nos.setsid()\n"
    "time.sleep(float(sys.argv[1]))\n"
)


def emit(record: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(record, sort_keys=True) + "\n")
    sys.stdout.flush()


def main(argv: list[str]) -> int:
    spec = json.loads(argv[1])
    duration = float(spec.get("duration", 0.2))
    steps = max(1, int(spec.get("steps", 4)))
    fault = spec.get("fault")
    attempt = int(spec.get("attempt", 1))
    ignore = fault == "ignore_signals"
    cancelled = {"flag": False}

    if ignore:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    else:

        def _on_int(_sig: int, _frm: object) -> None:
            cancelled["flag"] = True

        signal.signal(signal.SIGINT, _on_int)

    long_sleep = 3600.0 if fault in ("timeout", "hang", "ignore_signals") else duration + 5
    children = [
        subprocess.Popen(
            [sys.executable, "-c", _CHILD_SLEEP, "1" if ignore else "0", str(long_sleep)], stdin=subprocess.DEVNULL
        )
        for _ in range(int(spec.get("children", 0)))
    ]
    escapee: subprocess.Popen[bytes] | None = None
    if fault in ("escape_descendant", "escape_descendant_late"):
        argv = [_ESCAPEE, "3600"] if fault == "escape_descendant" else [_LATE_ESCAPEE, "3600", "3"]
        escapee = subprocess.Popen([sys.executable, "-c", *argv], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
        assert escapee.stdout is not None  # noqa: S101
        escapee.stdout.readline()
        escapee.stdout.close()
    emit(
        {
            "type": "started",
            "pid": os.getpid(),
            "children": [c.pid for c in children],
            "escaped": escapee.pid if escapee else None,
        }
    )

    def _cleanup() -> None:
        for c in children:
            if c.poll() is None:
                c.terminate()
        for c in children:
            try:
                c.wait(timeout=5)
            except subprocess.TimeoutExpired:
                c.kill()
        if escapee is not None and escapee.poll() is None:
            escapee.terminate()
            escapee.wait(timeout=5)

    if fault in ("timeout", "hang", "ignore_signals"):
        emit({"type": "progress", "step": 0, "of": steps})
        while not cancelled["flag"]:
            time.sleep(0.05)
        _cleanup()
        emit({"type": "cancelled"})
        return 130
    for step in range(1, steps + 1):
        deadline = time.monotonic() + duration / steps
        while time.monotonic() < deadline:
            if cancelled["flag"]:
                _cleanup()
                emit({"type": "cancelled"})
                return 130
            time.sleep(min(0.02, max(0.0, deadline - time.monotonic())))
        emit({"type": "progress", "step": step, "of": steps})
        if escapee is not None and step == 1:
            # Keep running long enough for supervision to observe the escaped descendant.
            time.sleep(0.6)
        if fault == "crash_runner_during" and step == 1 and attempt == 1:
            # Stay alive after the first progress record so the runner is guaranteed to read it while this worker
            # runs (it SIGKILLs itself on that record). Without the hold, a fast unit on a loaded host could emit
            # and exit between two of the runner's polls and the injected crash would never happen.
            hold = time.monotonic() + 2.0
            while time.monotonic() < hold and not cancelled["flag"]:
                time.sleep(0.02)
    _cleanup()
    if fault == "fail" or (fault == "transient_fail_once" and attempt == 1):
        emit({"type": "error", "transient": fault == "transient_fail_once", "message": "injected failure"})
        return 3
    seed = f"{spec.get('phase')}|{spec.get('unit')}|{spec.get('snapshot')}"
    digest = hashlib.sha256(seed.encode()).hexdigest()
    emit({"type": "result", "data": {"synthetic_observations": int(digest[:2], 16) % 5, "digest": digest}})
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
