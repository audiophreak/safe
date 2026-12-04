"""AC-M3-11 reconciliation (M8): corrected check semantics behind the 1.2.x SAFE-authored catalogs."""

from __future__ import annotations

import io
import json
import re
import struct
from pathlib import Path
from typing import Any

import pytest
import yaml

from safe_framework.scanners import native_checks as nc


@pytest.fixture
def captured(monkeypatch: pytest.MonkeyPatch) -> io.StringIO:
    buf = io.StringIO()
    monkeypatch.setattr(nc, "_out", buf)
    return buf


def records(buf: io.StringIO, check: str) -> list[dict[str, Any]]:
    return [r for r in (json.loads(x) for x in buf.getvalue().splitlines()) if r["check"] == check]


@pytest.mark.parametrize(
    ("plist", "outcome"),
    [
        ({"Label": "a.b.c", "ProgramArguments": ["/usr/local/bin/tool", "--flag"]}, "pass"),
        (
            {"Label": "a.b.c", "Program": "/usr/local/bin/tool", "ProgramArguments": ["tool", "-c", "x"]},
            "pass",
        ),  # argv only
        ({"Label": "a.b.c", "ProgramArguments": ["/bin/sh", "-c", "echo hi"]}, "fail"),
        ({"Label": "a.b.c", "ProgramArguments": ["/bin/bash", "-l", "-c", "echo hi"]}, "fail"),  # missed in 1.1.0
        ({"Label": "a.b.c", "ProgramArguments": ["/bin/zsh", "-lc", "echo hi"]}, "fail"),  # combined flags
        ({"Label": "a.b.c", "Program": "/bin/sh", "ProgramArguments": ["sh", "-c", "x"]}, "fail"),
        ({"Label": "a.b.c", "ProgramArguments": ["tool"]}, "fail"),  # relative
        ({"Label": "a.b.c", "ProgramArguments": []}, "fail"),  # nothing to run
    ],
)
def test_launchd_program_semantics(captured: io.StringIO, plist: dict[str, Any], outcome: str) -> None:
    nc.check_launchd("job.plist", plist)
    assert records(captured, "safe.launchd.program")[0]["outcome"] == outcome


def _macho(path: Path, filetype: int, *, fat: bool = False) -> Path:
    thin = b"\xcf\xfa\xed\xfe" + struct.pack("<iiI", 0x0100000C, 0, filetype) + b"\0" * 64
    if fat:
        offset = 4096
        head = b"\xca\xfe\xba\xbe" + struct.pack(">I", 1) + struct.pack(">iiIII", 0x0100000C, 0, offset, len(thin), 12)
        data = head + b"\0" * (offset - len(head)) + thin
    else:
        data = thin
    path.write_bytes(data)
    return path


def test_macho_filetype_distinguishes_executables_from_libraries(tmp_path: Path) -> None:
    assert nc.macho_filetype(_macho(tmp_path / "exe", 2)) == nc.MH_EXECUTE
    assert nc.macho_filetype(_macho(tmp_path / "lib", 6)) == 6  # MH_DYLIB
    assert nc.macho_filetype(_macho(tmp_path / "fat", 2, fat=True)) == nc.MH_EXECUTE
    java = tmp_path / "A.class"
    java.write_bytes(
        b"\xca\xfe\xba\xbe" + struct.pack(">HH", 0, 65) + b"\0" * 32
    )  # major version 65 → not a fat header
    assert nc.macho_filetype(java) is None


def _catalog(name: str) -> dict[str, Any]:
    root = Path(__file__).resolve().parent.parent / "src" / "safe_framework" / "standards" / "authored"
    return {c["id"]: c for s in yaml.safe_load((root / name).read_text())["sections"] for c in s["controls"]}


def test_review_corrections_are_present_in_current_version() -> None:
    mac = _catalog("safe-macos-native-baseline-1.2.1.yaml")
    sh = _catalog("safe-shell-launchagent-baseline-1.2.1.yaml")
    assert (
        mac["SAFE-MAC-SIGN-1"]["check"]["scope"] == "partial"
        and "explicitly trusted" in mac["SAFE-MAC-SIGN-1"]["statement"]
    )
    assert mac["SAFE-MAC-NET-1"]["check"]["scope"] == "partial"
    assert {k for k, c in mac.items() if (c.get("check") or {}).get("scope") == "full"} == {
        "SAFE-MAC-SIGN-3",
        "SAFE-MAC-SIGN-4",
    }
    assert "stapl" in mac["SAFE-MAC-SIGN-2"]["statement"] and "Mac App Store" in mac["SAFE-MAC-SIGN-2"]["statement"]
    assert "cs.debugger" in mac["SAFE-MAC-SIGN-4"]["statement"]
    assert "authorize" in mac["SAFE-MAC-IPC-1"]["statement"]
    assert mac["SAFE-MAC-PROC-3"]["level"] == 1
    assert {"SAFE-MAC-PROC-4", "SAFE-MAC-PROC-5"} <= set(mac) and "SAFE-SH-10" in sh
    assert "ProgramArguments[0]" in sh["SAFE-LA-2"]["statement"] and "ThrottleInterval" in sh["SAFE-LA-6"]["statement"]
    for c in list(mac.values()) + list(sh.values()):
        assert not re.search(r"certifi(ed|cation)", c["statement"], re.I)  # never claims certification
    with_docs = [c for c in list(mac.values()) + list(sh.values()) if (c.get("refs") or {}).get("docs")]
    assert len(with_docs) >= 25


def test_semgrep_rule_ids_never_carry_local_paths() -> None:
    """M8 self-assessment defect: Semgrep prefixes community rule ids with the rule directory's dotted path
    (home directory and username). Only the rule's own id is kept."""
    from safe_framework.scanners.adapters import normalize_rule_id

    leaked = (
        "Users.example.Library.ApplicationSupport.SAFE.tools.semgrep-rules.311ca4e9"
        ".content.python.lang.security.audit.eval-detected"
    )
    assert normalize_rule_id(leaked) == "python.lang.security.audit.eval-detected"
    assert (
        normalize_rule_id("x.y.src.safe_framework.scanners.rules_iac.safe.compose.privileged-service")
        == "safe.compose.privileged-service"
    )
    assert normalize_rule_id("safe.macos.pid-based-client-check") == "safe.macos.pid-based-client-check"


def test_update_column_names_are_validated() -> None:
    from safe_framework.store.db import columns

    assert columns({"state": 1, "updated_at": 2}) == ["state", "updated_at"]
    for bad in ("state = 1, x", "a;b", "State", "1x", ""):
        with pytest.raises(ValueError):
            columns([bad])


def test_1_2_1_process_identity_clarifications() -> None:
    """AC-M3-11 final content review (2026-12-04): wording-only corrections. Same controls, levels, verification
    types and check scopes as 1.2.0 (preserved in the archive)."""

    def shape(cat: dict[str, Any]) -> list[tuple[Any, ...]]:
        return [
            (k, c["level"], c["verification"], (c.get("check") or {}).get("id"), (c.get("check") or {}).get("scope"))
            for k, c in sorted(cat.items())
        ]

    for name in ("safe-macos-native-baseline", "safe-shell-launchagent-baseline"):
        assert shape(_catalog(f"{name}-1.2.0.yaml")) == shape(_catalog(f"{name}-1.2.1.yaml")), name
    mac, sh = _catalog("safe-macos-native-baseline-1.2.1.yaml"), _catalog("safe-shell-launchagent-baseline-1.2.1.yaml")
    ipc = mac["SAFE-MAC-IPC-1"]["statement"]
    assert "audit token is an input" in ipc and "does not authenticate the client by itself" in ipc
    proc4 = mac["SAFE-MAC-PROC-4"]["statement"]
    assert "not which instance" in proc4 and "never used alone" in proc4 and "re-validated" in proc4
    proc5 = mac["SAFE-MAC-PROC-5"]["statement"]
    assert "re-validated immediately before every signal" in proc5 and "reused PID is never signalled" in proc5
    sh10 = sh["SAFE-SH-10"]["statement"]
    assert "re-validated immediately before" in sh10 and "may have been reused" in sh10
