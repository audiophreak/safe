"""Detached dynamic-session executor (``python -m safe_framework.dynamic.executor``), started by the console API.

It runs in its own session and process group, so closing or refreshing the console never interrupts it.
``run_session`` records its identity and enforces every rule. SIGTERM/SIGINT stop dispatch at the next
checkpoint, and the environment is then cleaned up.
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import traceback

from safe_framework.adapters.base import CancelToken
from safe_framework.engine.controller import open_engine
from safe_framework.redaction import redact_text

log = logging.getLogger("safe.dynamic.executor")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="safe-dynamic-executor")
    ap.add_argument("--session", required=True)
    ap.add_argument("--rounds", type=int, default=3)
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    from safe_framework.dynamic import session as dyn
    from safe_framework.runtime.docker import optional_docker

    eng = open_engine()
    cancel = CancelToken()
    for s in (signal.SIGINT, signal.SIGTERM):
        signal.signal(s, lambda *_: cancel.cancel("interrupted by signal"))
    try:
        st = dyn.run_session(
            eng,
            args.session,
            docker=optional_docker(eng.config.runtime.docker_executable),
            max_rounds=max(1, min(args.rounds, 10)),
            cancel=cancel,
        )
        log.info("dynamic session %s finished in state %s", args.session, st["state"])
        return 0
    except Exception:  # noqa: BLE001 - recorded; the session module reconciles interrupted executors
        log.error("dynamic executor failed: %s", redact_text(traceback.format_exc()))
        return 1


if __name__ == "__main__":
    sys.exit(main())
