"""M11 C5 — native macOS runtime sessions (G-01; AC-M11-15…17).

Offline tests drive the typed operations against a simulated guest that behaves like the purpose-built synthetic menu
app (tests/fixtures/native/SyntheticMenu.swift) in its vulnerable and hardened builds. The real-VM run is
``test_real_native_session`` (skipped unless SAFE_TEST_REAL_VM=1 on a host with a provisioned golden image; a skip is
never a pass).
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import tarfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from safe_framework.dynamic import native as nat
from safe_framework.errors import AuthorizationDenied, ValidationFailed

HOME = "/Users/user"
EXE = "/Users/Shared/safe-target/SyntheticMenu.app/Contents/MacOS/SyntheticMenu"


def _cp(out: str = "", rc: int = 0) -> Any:
    return SimpleNamespace(returncode=rc, stdout=out.encode(), stderr=b"")


class FakeGuest:
    """A tiny guest: files (path -> mode, type, size), processes, listeners, crash reports. ``hardened`` selects the
    twin's behaviour. Only the argv shapes SAFE's typed operations use are understood."""

    def __init__(self, hardened: bool) -> None:
        self.hardened = hardened
        self.files: dict[str, dict[str, Any]] = {f"{HOME}/Library/Application Support/.keep": self._f("644")}
        self.links: dict[str, str] = {}
        self.running = False
        self.launches = 0
        self.reports: set[str] = set()
        self.argv_log: list[list[str]] = []
        self.pushed: list[str] = []

    @staticmethod
    def _f(mode: str, size: int = 1, ftype: str = "Regular File") -> dict[str, Any]:
        return {"mode": mode, "type": ftype, "size": size}

    # --- what the app does on launch
    def _launch(self) -> None:
        self.launches += 1
        sup = f"{HOME}/Library/Application Support/SafeSyntheticMenu"
        settings = self.files.get(f"{sup}/settings.json", {}).get("content")
        self.files[f"{HOME}/Library/LaunchAgents/org.safe.synthetic-menu.helper.plist"] = self._f(
            "644" if self.hardened else "666"
        )
        if self.hardened:
            self.files[f"{sup}/state"] = self._f("600")
        else:
            self.files["/tmp/safe-synthetic-menu.state"] = self._f("666")
        log = f"{sup}/latest.log"
        if log in self.links and not self.hardened:
            target = self.links[log]
            self.files[target] = {**self.files.get(target, self._f("644", 0)), "size": 30}
        elif log not in self.links:
            self.files[log] = self._f("600")
        if settings is not None and b"refreshSeconds" not in settings and not self.hardened:
            self.running = False
            self.reports.add(f"SyntheticMenu-{self.launches}.ips")
            return
        self.running = True

    def push_tar(self, data: bytes, dest: str) -> None:
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            for m in tar.getmembers():
                p = f"{dest}/{m.name}"
                self.pushed.append(p)
                if m.isfile():
                    content = tar.extractfile(m).read() if tar.extractfile(m) else b""  # type: ignore[union-attr]
                    self.files[p] = {**self._f("600", len(content)), "content": content}

    def exec(self, argv: list[str]) -> Any:
        self.argv_log.append(list(argv))
        cmd = argv[0]
        if cmd == "/usr/bin/id":
            return _cp("user\n")
        if cmd == "/usr/bin/find":
            assert argv[1] == "-H"  # a symlinked root such as /tmp must be followed
            root = argv[2]
            lines = [
                f"{v['mode']}\tuser\t{v['type']}\t{v['size']}\t0\t{p}"
                for p, v in sorted(self.files.items())
                if p == root or p.startswith(root.rstrip("/") + "/")
            ]
            lines += [
                f"755\tuser\tSymbolic Link\t1\t0\t{p}" for p in self.links if p.startswith(root.rstrip("/") + "/")
            ]
            return _cp("\n".join(lines))
        if cmd == "/usr/bin/stat":
            v = self.files.get(argv[-1])
            return _cp(f"{v['size']}\n") if v else _cp("", 1)
        if cmd == "/bin/ps":
            return _cp(f"  501     1 user {EXE}\n" if self.running else "")
        if cmd == "/usr/sbin/lsof":
            if not self.running:
                return _cp("")
            addr = "127.0.0.1:18081" if self.hardened else "*:18081"
            return _cp(f"p501\ncSyntheticMenu\nn{addr}\n")
        if cmd == "/usr/bin/plutil":
            return _cp(
                json.dumps(
                    {
                        "Label": "org.safe.synthetic-menu.helper",
                        "ProgramArguments": [EXE, "--helper"],
                        "MachServices": {"org.safe.synthetic-menu.helper.xpc": True},
                    }
                )
            )
        if cmd == "/usr/bin/open":
            self._launch()
            return _cp()
        if cmd == "/bin/kill":
            self.running = False
            return _cp()
        if cmd == "/bin/ls":
            return _cp("\n".join(sorted(self.reports)))
        if cmd == "/usr/bin/touch":
            self.files.setdefault(argv[1], self._f("644", 0))
            return _cp()
        if cmd == "/bin/rm":
            self.files.pop(argv[-1], None)
            self.links.pop(argv[-1], None)
            return _cp()
        if cmd == "/bin/ln":
            self.links[argv[-1]] = argv[-2]
            return _cp()
        if cmd == "/bin/mkdir":
            return _cp()
        if cmd == "/bin/cp":
            src = self.files.get(argv[1])
            if src is not None:
                self.files[argv[2]] = dict(src)
            return _cp()
        return _cp("", 127)


def _isolated(vm: Any) -> dict[str, Any]:
    return {"verified": True, "isolation": "I3", "checks": {"no_route": True}}


SPEC = nat.NativeSpec(
    name="synthetic-menu",
    app="SyntheticMenu.app",
    executable="SyntheticMenu",
    launch_seconds=1,
    symlink_probes=("~/Library/Application Support/SafeSyntheticMenu/latest.log",),
    inputs=(
        nat.NativeInput(
            name="malformed-settings",
            path="~/Library/Application Support/SafeSyntheticMenu/settings.json",
            content='{"refresh": "not-a-number"',
        ),
    ),
)


def _app(tmp_path: Path) -> Path:
    app = tmp_path / "SyntheticMenu.app" / "Contents" / "MacOS"
    app.mkdir(parents=True, exist_ok=True)
    (app / "SyntheticMenu").write_bytes(b"synthetic")
    return tmp_path / "SyntheticMenu.app"


def _classes(res: nat.NativeResult) -> dict[str, str]:
    return {f.finding_class: f.cwe for f in res.findings if f.status == "runtime_confirmed"}


def test_vulnerable_build_yields_every_planted_condition(tmp_path: Path) -> None:
    g = FakeGuest(hardened=False)
    res = nat.run_native(SPEC, _app(tmp_path), g, verify_isolation=_isolated, sleep=lambda s: None)
    assert _classes(res) == {
        "native_launch_agent_world_writable": "CWE-732",
        "native_world_writable_file": "CWE-732",
        "native_symlink_followed": "CWE-59",
        "native_listener_all_interfaces": "CWE-1327",
        "native_predictable_temp_file": "CWE-377",
        "native_crash_on_input": "CWE-248",
    }
    assert any(f.finding_class == "native_launchd_job_installed" and f.status == "observed" for f in res.findings)
    # typed operations only: every guest command is a fixed binary path, never a shell
    assert all(a[0].startswith("/") and a[0] not in ("/bin/sh", "/bin/bash", "/bin/zsh") for a in g.argv_log)


def test_hardened_twin_yields_no_confirmed_finding(tmp_path: Path) -> None:
    g = FakeGuest(hardened=True)
    res = nat.run_native(SPEC, _app(tmp_path), g, verify_isolation=_isolated, sleep=lambda s: None)
    assert _classes(res) == {}


def test_isolation_is_verified_before_anything_is_copied_in(tmp_path: Path) -> None:
    g = FakeGuest(hardened=False)
    with pytest.raises(AuthorizationDenied):
        nat.run_native(SPEC, _app(tmp_path), g, verify_isolation=lambda vm: {"verified": False}, sleep=lambda s: None)
    assert g.pushed == [] and g.argv_log == []
    with pytest.raises(AuthorizationDenied):
        nat.run_native(
            SPEC,
            _app(tmp_path),
            g,
            verify_isolation=lambda vm: {"verified": True, "isolation": "I2"},
            sleep=lambda s: None,
        )
    assert g.pushed == []


def test_spec_refuses_paths_outside_the_guest_allowlist() -> None:
    for bad in ("/etc/passwd", "~/../other", "/Users/Shared/$(x)", "/System/Library"):
        with pytest.raises(ValueError):
            nat.NativeSpec(name="x", app="A.app", executable="A", watch_roots=(bad,))
    with pytest.raises(ValidationFailed):
        nat.load_native_spec({"name": "x", "app": "A.app", "executable": "A", "symlink_probes": ["/etc/hosts"]})


# --------------------------------------------------------------------------------------- session refusal (I3)


def test_sessions_below_i3_or_not_disposable_are_refused() -> None:
    from safe_framework.schemas.common import EnvironmentClass, IsolationLevel

    def env(level: Any, disposable: bool = True, cls: Any = EnvironmentClass.MACOS_NATIVE) -> Any:
        return SimpleNamespace(environment_class=cls, isolation_level=level, disposable=disposable)

    for level in (IsolationLevel.I0, IsolationLevel.I1, IsolationLevel.I2, None):
        with pytest.raises(AuthorizationDenied):
            nat.check_native_environment(env(level))
    with pytest.raises(AuthorizationDenied):
        nat.check_native_environment(env(IsolationLevel.I3, disposable=False))
    with pytest.raises(AuthorizationDenied):
        nat.check_native_environment(env(None, cls=EnvironmentClass.ISOLATED_REPLICA))
    nat.check_native_environment(env(IsolationLevel.I3))  # the one accepted combination


# --------------------------------------------------------------------------------------- real VM (owner host)


@pytest.mark.skipif(os.environ.get("SAFE_TEST_REAL_VM") != "1", reason="real I3 VM run not requested: NOT TESTED")
def test_real_native_session(tmp_path: Path) -> None:  # pragma: no cover - runs only on a provisioned host
    from tools.m11_native import exercise

    report = exercise(tmp_path)
    assert report["vulnerable"]["confirmed"] == sorted(
        [
            "native_crash_on_input",
            "native_launch_agent_world_writable",
            "native_listener_all_interfaces",
            "native_predictable_temp_file",
            "native_symlink_followed",
            "native_world_writable_file",
        ]
    ), report
    assert report["hardened"]["confirmed"] == [], report
    assert report["vulnerable"]["cleanup"]["verified_absent"] and report["hardened"]["cleanup"]["verified_absent"]
    assert report["remaining_clones"] == []
    assert subprocess.run(["/usr/bin/true"], check=False).returncode == 0


def test_bundle_keeps_its_app_name_when_the_artifact_is_the_bundle(tmp_path: Path) -> None:
    snap = tmp_path / "snapshot" / "Contents" / "MacOS"
    snap.mkdir(parents=True)
    (snap / "SyntheticMenu").write_bytes(b"x")
    app_dir, name = nat._app_dir(tmp_path / "snapshot", SPEC)
    assert app_dir == tmp_path / "snapshot" and name == "SyntheticMenu.app"
    with tarfile.open(fileobj=io.BytesIO(nat.app_tar(app_dir, name))) as tar:
        assert {m.name.split("/")[0] for m in tar.getmembers()} == {"SyntheticMenu.app"}
