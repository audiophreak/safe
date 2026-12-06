#!/usr/bin/env python3
"""Fresh-installation and uninstall check of a release candidate, following only the manual (M9: AC-M9-02, AC-M9-05).

    uv run python tools/release_install_check.py --wheel DIST/safe_assessment_framework-X-py3-none-any.whl --work DIR

Everything runs in a new, empty temporary home under DIR (outside the repository). The environment is minimal:
HOME is the temporary home, PATH is only the temporary `~/.local/bin` plus the system directories, and uv's tool,
Python and cache directories live inside the temporary home. Nothing from the developer's SAFE home, tools, Python
or caches is visible to the installation. Steps, in the manual's order (docs/manual/installation.md,
getting-started.md, upgrade-uninstall.md):

1. `uv tool install WHEEL`, `safe --version`.
2. `safe doctor`, `safe init`, `safe self-test`.
3. `safe tools install` of the application scanner set the manual names (network: official sources, hash-verified).
4. `safe standards import first-cvss-v4-tables --fetch` and `safe standards verify`.
5. A synthetic Git repository; `safe target add … --attest`; `safe assess … --static --wait` (quick).
6. `safe findings list`, `safe report`, `safe gate evaluate`, `safe verify`.
7. The local service on a free port (`safe serve --detach --port N`) and `safe console stop`.
8. Uninstall: `safe console stop --stop-assessments`, `safe status`, `uv tool uninstall`, the data directories moved
   to the temporary home's Trash, then checks that no `safe` command, no process started from the temporary home and
   no launch agent remain.

It never touches the developer's own SAFE home, console or Keychain, never runs AI and never uses Docker. The
temporary home is removed at the end unless `--keep` (only that exact, validated directory).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SCANNERS = [
    "gitleaks",
    "osv-scanner",
    "osv-db",
    "syft",
    "shellcheck",
    "semgrep",
    "semgrep-rules",
    "bandit",
    "cyclonedx-schema",
    "sarif-schema",
]
FAILURES: list[str] = []


def step(title: str) -> None:
    print(f"\n== {title}", flush=True)


def result(key: str, value: object) -> None:
    print(f"::safe-result:: {key}={value}", flush=True)


def fail(msg: str) -> None:
    FAILURES.append(msg)
    print(f"FAIL: {msg}", flush=True)


class Box:
    """The clean environment: a temporary home and a minimal process environment."""

    def __init__(self, base: Path, uv: str):
        self.root = Path(tempfile.mkdtemp(prefix="safe-install-check-", dir=base)).resolve()
        self.home = self.root / "home"
        self.home.mkdir(mode=0o700)
        (self.root / "tmp").mkdir(mode=0o700)
        self.uv = uv
        self.env = {
            "HOME": str(self.home),
            "PATH": f"{self.home}/.local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            "TMPDIR": str(self.root / "tmp"),
            "LANG": "en_US.UTF-8",
            "UV_TOOL_DIR": str(self.home / ".local/share/uv/tools"),
            "UV_TOOL_BIN_DIR": str(self.home / ".local/bin"),
            "UV_PYTHON_INSTALL_DIR": str(self.home / ".local/share/uv/python"),
            "UV_CACHE_DIR": str(self.home / ".cache/uv"),
            "UV_NO_CONFIG": "1",
        }

    def run(self, argv: list[str], *, timeout: float = 1800, check: bool = True) -> subprocess.CompletedProcess[str]:
        shown = " ".join(argv).replace(str(self.root), "<clean-home-root>")
        print(f"$ {shown}", flush=True)
        r = subprocess.run(
            argv, cwd=self.home, env=self.env, capture_output=True, text=True, timeout=timeout, check=False
        )
        tail = (r.stdout[-1500:] + ("\n[stderr] " + r.stderr[-1500:] if r.stderr.strip() else "")).strip()
        if tail:
            print(tail.replace(str(self.root), "<clean-home-root>"), flush=True)
        if check and r.returncode != 0:
            fail(f"`{shown}` exited {r.returncode}")
        return r

    def safe(self, *args: str, timeout: float = 1800, check: bool = True) -> subprocess.CompletedProcess[str]:
        return self.run(["safe", *args], timeout=timeout, check=check)

    def safe_json(self, *args: str, timeout: float = 1800) -> dict[str, Any]:
        r = self.safe(*args, "--json", timeout=timeout)
        try:
            data = json.loads(r.stdout)
        except ValueError:
            fail(f"`safe {' '.join(args)} --json` did not print JSON")
            return {}
        return data if isinstance(data, dict) else {"items": data}


def synthetic_repo(path: Path, env: dict[str, str]) -> None:
    path.mkdir(parents=True)
    (path / "app.py").write_text(
        "import sqlite3\n\n\ndef find(conn: sqlite3.Connection, name: str):\n"
        "    return conn.execute(f\"SELECT * FROM users WHERE name = '{name}'\").fetchall()\n"
    )
    (path / "requirements.txt").write_text("requests==2.19.0\n")
    (path / "README.md").write_text("Synthetic example application for the SAFE installation check.\n")
    ident = ["-c", "user.name=SAFE check", "-c", "user.email=check@example.com"]
    for argv in (
        ["git", "-c", "init.defaultBranch=main", "init", "-q"],
        ["git", "add", "-A"],
        ["git", *ident, "commit", "-q", "-m", "init"],
    ):
        subprocess.run(argv, cwd=path, env=env, check=True, capture_output=True)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def processes_under(root: Path) -> list[str]:
    ps = subprocess.run(["/bin/ps", "-axo", "pid=,command="], capture_output=True, text=True, check=False).stdout
    return [line.strip() for line in ps.splitlines() if str(root) in line]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--wheel", type=Path, required=True)
    ap.add_argument(
        "--work", type=Path, required=True, help="parent directory for the temporary home (outside the repo)"
    )
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    wheel = a.wheel.expanduser().resolve()
    work = a.work.expanduser().resolve()
    if work == ROOT or ROOT in work.parents:
        print("--work must be outside the repository", file=sys.stderr)
        return 2
    work.mkdir(parents=True, exist_ok=True)
    uv = shutil.which("uv")
    if uv is None or not wheel.is_file():
        print("uv and an existing --wheel are required", file=sys.stderr)
        return 2
    box = Box(work, uv)
    # uv itself is the one prerequisite the manual asks the user to install; expose only that binary.
    (box.home / ".local/bin").mkdir(parents=True)
    os.symlink(uv, box.home / ".local/bin/uv")
    started = time.monotonic()

    step("environment (clean temporary home; minimal PATH)")
    result("wheel", wheel.name)
    result("uv", box.run(["uv", "--version"]).stdout.strip())
    result("system_python3", box.run(["/usr/bin/python3", "--version"], check=False).stdout.strip() or "absent")

    step("1. install the command (manual: Installation, step 2)")
    # The documented command pins the interpreter (M11 G-25): an older Python stays first on PATH here
    # (/usr/bin/python3), so a check without the pin would not prove the documented behaviour.
    box.run(["uv", "tool", "install", "--python", "3.14", str(wheel)], timeout=900)
    v = box.safe("--version")
    result("installed_version", v.stdout.strip())
    result(
        "safe_resolves_into_clean_home", str(shutil.which("safe", path=box.env["PATH"]) or "").startswith(str(box.root))
    )

    step("2. first-run steps (doctor, init, self-test)")
    doc = box.safe_json("doctor")
    result("doctor_overall", doc.get("overall"))
    for c in doc.get("checks", []):
        if c.get("status") in ("warn", "fail"):
            result(f"doctor_{c.get('status')}[{c.get('name')}]", c.get("detail"))
    if doc.get("overall") == "fail":
        fail("safe doctor reported a failed mandatory check")
    box.safe("init")
    st = box.safe_json("self-test", timeout=900)
    result("self_test", st.get("status") or st.get("result") or ("PASS" if not FAILURES else "see log"))

    step("3. scanners (manual: Getting started, step 3)")
    tt = time.monotonic()
    box.safe("tools", "install", *SCANNERS, timeout=3600)
    inv = box.safe_json("tools", "list")
    ok_tools = sorted(t["tool_id"] for t in inv.get("tools", []) if t.get("available"))
    ok_data = sorted(x["data_id"] for x in inv.get("data", []) if x.get("available"))
    result("tools_verified", ",".join(ok_tools))
    result("data_installed", ",".join(ok_data))
    result("tools_install_seconds", round(time.monotonic() - tt))
    missing = sorted(set(SCANNERS) - set(ok_tools) - set(ok_data))
    if missing:
        fail(f"scanners not installed and verified: {missing}")

    step("4. standards catalog over HTTPS (manual: Installation, standards)")
    box.safe("standards", "import", "first-cvss-v4-tables", "--fetch", timeout=600)
    box.safe("standards", "verify")

    step("5. register a target and run a quick static assessment (manual: Getting started, steps 4-5)")
    repo = box.home / "Projects" / "example-app"
    synthetic_repo(repo, box.env)
    box.safe("target", "add", str(repo), "--name", "example-app", "--attest")
    res = box.safe_json("assess", "example-app", "--static", "--wait", timeout=3600)
    aid = str(res.get("assessment_id") or res.get("id") or "")
    state = res.get("state")
    result("assessment_state", state)
    if state not in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS"):
        fail(f"the quick static assessment ended {state}")

    step("6. results (manual: Getting started, step 6)")
    if aid:
        fl = box.safe_json("findings", "list", aid)
        items = fl.get("findings", fl.get("items", []))
        result("findings", len(items) if isinstance(items, list) else "?")
        scans = box.safe_json("scans", "list", aid)
        runs = scans.get("scanner_runs", [])
        if isinstance(runs, list):
            result(
                "scanner_runs",
                ",".join(sorted(f"{r.get('adapter_id') or r.get('tool_id')}:{r.get('outcome')}" for r in runs)),
            )
        rep = box.safe_json("report", aid)
        result("report_files", len(rep.get("files", [])) if isinstance(rep.get("files"), list) else "written")
        gate = box.safe_json("gate", "evaluate", aid)
        result("gate_decision", (gate.get("gate") or {}).get("decision"))
        ver = box.safe("verify", aid)
        result("verify_exit", ver.returncode)

    step("7. local service on a free port, then stop (manual: Startup and shutdown)")
    port = free_port()
    box.safe("serve", "--detach", "--port", str(port), timeout=120)
    svc = box.safe_json("status", "--service")
    result("service_running", svc.get("running", svc.get("state")))
    box.safe("console", "stop", timeout=120)

    step("8. uninstall (manual: Upgrade and uninstall)")
    box.safe("console", "stop", "--stop-assessments", timeout=120, check=False)
    box.safe("status")
    box.run(["uv", "tool", "uninstall", "safe-assessment-framework"])
    gone = shutil.which("safe", path=box.env["PATH"]) is None
    result("safe_command_removed", gone)
    if not gone:
        fail("`safe` is still on PATH after uv tool uninstall")
    trash = box.home / ".Trash"
    trash.mkdir(exist_ok=True)
    state_dir = box.home / "Library" / "Application Support" / "SAFE"
    evidence_dir = box.home / "SecurityAssessments"
    for d, name in ((state_dir, "SAFE-state"), (evidence_dir, "SecurityAssessments")):
        if d.exists():
            box.run(["mv", str(d), str(trash / name)])
    result("state_dir_removed", not state_dir.exists())
    result("evidence_dir_removed", not evidence_dir.exists())
    time.sleep(2)
    left = processes_under(box.root)
    result("processes_left", len(left))
    if left:
        fail(f"processes started from the clean home are still running: {left}")
    agents = (
        list((box.home / "Library" / "LaunchAgents").glob("*")) if (box.home / "Library/LaunchAgents").exists() else []
    )
    result("launch_agents", len(agents))
    if agents:
        fail("a launch agent was created")

    step("summary")
    result("elapsed_seconds", round(time.monotonic() - started))
    result("failures", len(FAILURES))
    for f in FAILURES:
        print(f"- {f}")
    if a.keep:
        print(f"kept: {box.root}")
    elif box.root.parent == work and box.root.name.startswith("safe-install-check-"):

        def _writable(func: Any, path: str, _exc: Any) -> None:
            os.chmod(path, 0o700)
            func(path)

        # SAFE makes snapshots read-only by design; restore owner write access inside the temporary home only
        for dirpath, _dirs, _files in os.walk(box.root):
            if not os.path.islink(dirpath):
                os.chmod(dirpath, 0o700)
        shutil.rmtree(box.root, onexc=_writable)
        result("clean_home_removed", not box.root.exists())
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
