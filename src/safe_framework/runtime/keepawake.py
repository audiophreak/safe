"""Assessment-scoped sleep prevention (RES-02), evaluated in M5.

``/usr/bin/caffeinate -i -w <pid>`` holds an *idle-sleep* assertion only while the given SAFE
process lives. The assertion disappears automatically when that process exits, even after a
crash. It changes no system setting, does not affect display sleep, lid-close sleep or other
processes, and does not interfere with other running applications (power assertions are additive).
SAFE stops it through a validated process identity.
"""

from __future__ import annotations

import os
import signal
import subprocess
from dataclasses import dataclass

from safe_framework.supervision import identity

CAFFEINATE = "/usr/bin/caffeinate"


@dataclass
class KeepAwake:
    ident: identity.ProcessIdentity | None
    proc: subprocess.Popen[bytes] | None

    def stop(self) -> bool:
        if self.ident is not None:
            identity.signal_process(self.ident, signal.SIGTERM)
        if self.proc is not None:
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                if self.ident is not None:
                    identity.signal_process(self.ident, signal.SIGKILL)
                self.proc.wait(timeout=5)
            return self.proc.returncode is not None
        return True


def start(pid: int | None = None) -> KeepAwake:
    """Start an idle-sleep assertion tied to ``pid`` (default: this process). No-op where unavailable."""
    if not os.path.exists(CAFFEINATE):
        return KeepAwake(None, None)
    proc = subprocess.Popen(
        [CAFFEINATE, "-i", "-w", str(pid or os.getpid())],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    return KeepAwake(identity.capture(proc.pid), proc)
