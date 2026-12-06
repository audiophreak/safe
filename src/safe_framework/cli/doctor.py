"""``safe doctor``: read-only environment and platform capability discovery.

It never installs anything, never changes configuration and never invokes model providers. The
Claude Code CLI is only *located* (not executed): automated Claude Code use is not part of v1.0 (owner decision D5).
"""

from __future__ import annotations

import os
import platform
import shutil
import sqlite3
import stat
import sys
from pathlib import Path
from typing import Any

from safe_framework.ai.billing import billing_class
from safe_framework.ai.providers import build_provider
from safe_framework.config import SafeConfig, load_config
from safe_framework.errors import SafeError
from safe_framework.paths import Layout, resolve_evidence_dir, resolve_state_dir
from safe_framework.policy.resources import disk_preflight
from safe_framework.supervision import procinfo

MIN_PY = (3, 13)


def _check(name: str, status: str, detail: str, **extra: Any) -> dict[str, Any]:
    return {"name": name, "status": status, "detail": detail, **extra}


def _dir_check(name: str, path: Path) -> dict[str, Any]:
    if not path.exists():
        return _check(name, "warn", "missing (run `safe init`)", path=str(path))
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        return _check(name, "fail", "is a symlink (refused)", path=str(path))
    if st.st_uid != os.getuid():
        return _check(name, "fail", "owned by another user", path=str(path))
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o077:
        return _check(
            name, "warn", f"permissions {oct(mode)} are too open (SAFE tightens to 0700 on use)", path=str(path)
        )
    return _check(name, "ok", "private (0700)", path=str(path))


def run_doctor(state_dir: str | None, evidence_dir: str | None) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    py = sys.version_info
    checks.append(
        _check("python", "ok" if py >= MIN_PY else "fail", f"{platform.python_version()} ({platform.machine()})")
    )
    arch = platform.machine()
    native = not (sys.platform == "darwin" and arch != "arm64")
    checks.append(
        _check(
            "platform",
            "ok" if native else "warn",
            f"{sys.platform} {platform.release()} {arch}" + ("" if native else " (not arm64-native)"),
        )
    )
    checks.append(
        _check(
            "sqlite",
            "ok" if sqlite3.sqlite_version_info >= (3, 35) else "fail",
            f"SQLite {sqlite3.sqlite_version} (WAL required)",
        )
    )
    try:
        procinfo.boot_id()
        procinfo.proc_info(os.getpid())
        checks.append(_check("process_inspection", "ok", "PID, start time and process-group identity available"))
    except Exception as exc:  # noqa: BLE001 - doctor reports, never crashes
        checks.append(_check("process_inspection", "fail", f"unavailable: {exc.__class__.__name__}"))
    git = shutil.which("git")
    checks.append(_check("git", "ok" if git else "fail", "found" if git else "required to snapshot targets"))

    state = resolve_state_dir(state_dir)
    cfg = SafeConfig()
    try:
        cfg = load_config(state / "config.yaml") if state.is_dir() else SafeConfig()
        checks.append(_check("configuration", "ok", "valid" if (state / "config.yaml").exists() else "defaults"))
    except SafeError as exc:
        checks.append(_check("configuration", "fail", exc.message))
    layout = Layout(state, resolve_evidence_dir(evidence_dir, cfg.storage.evidence_dir))
    checks.append(_dir_check("state_directory", layout.state_dir))
    checks.append(_dir_check("evidence_directory", layout.evidence_dir))
    if layout.db_file.exists():
        mode = stat.S_IMODE(os.lstat(layout.db_file).st_mode)
        checks.append(_check("state_database", "ok" if not mode & 0o077 else "fail", f"mode {oct(mode)}"))
    disk = disk_preflight(layout.evidence_dir, cfg.storage)
    checks.append(
        _check(
            "disk_space",
            "ok" if disk.ok else "fail",
            disk.message,
            free_bytes=disk.free_bytes,
            required_bytes=disk.required_bytes,
        )
    )
    from safe_framework.service.server import service_running

    running = service_running(layout) if layout.state_dir.exists() else None
    if running:
        checks.append(_check("service", "ok", f"running at {running['url']}"))
    else:
        try:
            from safe_framework.service.server import check_port_available

            check_port_available(cfg.service.host, cfg.service.port)
            checks.append(_check("service_port", "ok", f"{cfg.service.host}:{cfg.service.port} available"))
        except SafeError as exc:
            checks.append(_check("service_port", "warn", exc.message))
    exe = shutil.which("safe")
    ours = Path(sys.argv[0]).resolve() if sys.argv and sys.argv[0] else None
    if exe is None:
        checks.append(_check("safe_on_path", "warn", "`safe` is not on PATH (use `uv run safe`)"))
    elif ours is not None and Path(exe).resolve() != ours and Path(exe).name == "safe":
        checks.append(
            _check("safe_on_path", "warn", "another `safe` executable precedes this installation on PATH", path=exe)
        )
    else:
        checks.append(_check("safe_on_path", "ok", "resolves to this installation"))
    try:
        from safe_framework.scanners.toolchain import inventory

        inv = inventory(layout)
        for t in inv["tools"]:
            checks.append(
                _check(
                    f"scanner:{t['tool_id']}",
                    "info",
                    f"{t['version']} installed and verified in the SAFE tools directory"
                    if t["available"]
                    else f"not available: {t['reason']}",
                )
            )
        for x in inv["data"]:
            checks.append(
                _check(
                    f"scanner_data:{x['data_id']}",
                    "info",
                    "installed" if x["available"] else f"not installed (`safe tools install {x['data_id']}`)",
                )
            )
    except (OSError, SafeError, ValueError) as exc:
        checks.append(_check("scanner_tools", "warn", f"the SAFE tools inventory could not be read: {exc}"))
    checks.append(
        _check(
            "model:claude_code_cli",
            "info",
            ("located on PATH" if shutil.which("claude") else "not found")
            + "; not executed by doctor (automated Claude Code use is not part of v1.0; the manual workflow uses "
            "your own session)",
        )
    )
    for provider in cfg.ai.enabled_providers:
        st = build_provider(provider, cfg.ai, workdir=layout.run_dir).status()
        checks.append(
            _check(
                f"ai_provider:{provider}",
                "ok" if st["available"] else "warn",
                f"{st['reason']}; billing={billing_class(cfg.ai, provider)}",
            )
        )
    paid = [p for p, b in cfg.ai.billing.items() if b.paid_usage_authorized]
    checks.append(
        _check(
            "paid_model_usage",
            "info",
            "authorized for: " + ", ".join(paid) if paid else "not authorized (default; fail closed)",
        )
    )
    overall = (
        "fail"
        if any(c["status"] == "fail" for c in checks)
        else ("warn" if any(c["status"] == "warn" for c in checks) else "ok")
    )
    return {"overall": overall, "checks": checks}
