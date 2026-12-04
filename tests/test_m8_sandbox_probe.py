"""§10 (M8): scanner containment fails closed when the sandbox does not actually enforce its profile.

The presence of ``/usr/bin/sandbox-exec`` is not evidence of enforcement. The enforcement probe runs a permitted
write plus three forbidden operations (write outside the writable path, read of a non-allowlisted file, loopback
connection) and the capability is disabled unless all three are denied. A pass-through stand-in for
``sandbox-exec`` (as if a future macOS kept the binary but stopped enforcing) must disable static assessments.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.errors import PrerequisiteMissing
from safe_framework.scanners import sandbox

pytestmark = pytest.mark.skipif(sys.platform != "darwin", reason="Seatbelt is macOS-only: probe NOT validated here")


def _passthrough(tmp_path: Path) -> str:
    fake = tmp_path / "sandbox-exec"
    fake.write_text('#!/bin/sh\n# ignores the profile: sandbox-exec -p PROFILE CMD...\nshift 2\nexec "$@"\n')
    fake.chmod(0o700)
    return str(fake)


def test_real_seatbelt_enforces_the_probe() -> None:
    assert sandbox.enforcement_probe(sandbox.SANDBOX_EXEC) is None


def test_non_enforcing_sandbox_is_detected(tmp_path: Path) -> None:
    reason = sandbox.enforcement_probe(_passthrough(tmp_path))
    assert reason is not None
    for leak in ("write outside the writable path", "read of a non-allowlisted file", "network connection"):
        assert leak in reason, reason


def test_static_assessment_fails_closed_without_enforcement(
    engine: Engine, target: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox, "SANDBOX_EXEC", _passthrough(tmp_path))
    monkeypatch.setattr(sandbox, "_PROBES", {})
    with pytest.raises(PrerequisiteMissing, match="did not enforce"):
        controller.create_assessment(engine, target, "quick", static=True, simulate=False)
