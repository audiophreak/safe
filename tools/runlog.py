#!/usr/bin/env python3
"""Run an owner-executed script with persistent, timestamped, redacted results (SAFE script-output standard).

    python3 -I tools/runlog.py --name safe-m7-validate --version 1 [--repo DIR] [--logs-dir DIR] -- CMD [ARGS...]

Every execution writes a new private directory ``<logs-dir>/<name>-<UTC timestamp>-<random>/`` (mode 0700,
files 0600) containing:

``full.log``
    Private full diagnostic log: the complete interleaved stdout/stderr of the command, exactly as shown in
    the terminal, followed by the run metadata. Never upload it.
``upload-safe-report.txt``
    Redacted, upload-safe text report: metadata, step results, failure diagnostics and the redacted output.
    Home paths, the local username/hostname/Git identity, private denylist terms, private IP addresses and
    secret-shaped strings are replaced by placeholders. **This is the file the owner uploads for review.**
``summary.json``
    Structured, redacted summary: timing, Git binding, exit status, steps, machine-readable results.

The command's output stays live in the terminal (stdout and stderr share one pipe so their order is exact).
The wrapper exits with the command's exit status (128+N if it died from signal N); logging never masks a
failure. SIGINT/SIGTERM/SIGHUP are recorded; SIGTERM/SIGHUP are forwarded to the command (SIGINT from the
terminal already reaches it through the foreground process group). The results are finalised on every path,
including interruption, and the saved paths are printed prominently at the end. Nothing is ever uploaded.

Protocol lines the command may print (all optional):

* ``== <title>`` starts a step (the last step started is reported as the failing step on failure);
* ``::safe-result:: <key>=<value>`` records a machine-readable result in ``summary.json``;
* ``::safe-fail:: <text>`` records failure diagnostics (the bash shim's ERR trap prints the failing
  command, line and status);
* ``::safe-outcome:: <WORD> <text>`` records what the run achieved, separately from whether the script itself
  ran correctly. ``Script status: PASS`` means only that the script completed without error; the outcome says,
  for example, ``INCOMPLETE waiting for the owner's answers`` or ``COMPLETE``. The last outcome line wins.

Standard library only; run with ``python3 -I``. The command is executed as an argument list (no shell).
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import importlib.util
import ipaddress
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

FORMAT = "safe-runlog/1"
DEFAULT_LOGS_DIR = Path.home() / "SecurityAssessments" / "planning" / "validation-logs"
STEP = re.compile(r"^== (.+?)\s*$")
RESULT = re.compile(r"^::safe-result::\s*([A-Za-z0-9_.:-]+)=(.*)$")
FAIL = re.compile(r"^::safe-fail::\s*(.*)$")
OUTCOME = re.compile(r"^::safe-outcome::\s*([A-Z][A-Z_-]{1,31})\b\s*(.*)$")
# Upload-safe reports keep at most this much redacted output; beyond it the head and tail are kept.
MAX_REPORT_LINES = 20000
FAILURE_CONTEXT_LINES = 120
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
MAC = re.compile(r"\b[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\b")


def _load_release_check() -> Any:
    """Reuse the disclosure checker's secret patterns and private denylist loader (single source of truth)."""
    path = Path(__file__).resolve().parent / "public_release_check.py"
    spec = importlib.util.spec_from_file_location("_safe_public_release_check", path)
    if spec is None or spec.loader is None:  # pragma: no cover - file ships with this tool
        raise RuntimeError("public_release_check.py not found next to runlog.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve their module through sys.modules
    spec.loader.exec_module(module)
    return module


class Redactor:
    """Replace private identifiers and secret-shaped strings with stable placeholders."""

    def __init__(self, extra_terms: list[str] | None = None) -> None:
        rc = _load_release_check()
        self.secret_patterns: list[tuple[str, re.Pattern[str]]] = list(rc.SECRET_PATTERNS)
        # Placeholder-only, so a known value never survives even if its class pattern misses it.
        self.literals: list[tuple[str, str]] = []
        home = str(Path.home())
        if len(home) > 1:
            self.literals.append((home, "~"))
        ids = rc.local_identifiers()
        for label, value in ids.items():
            self.literals.append((value, f"<{label}>"))
        for term in extra_terms or []:
            if len(term) >= 3:
                self.literals.append((term, "<private-term>"))
        self.term_patterns: list[re.Pattern[str]] = []
        with contextlib.suppress(OSError, UnicodeDecodeError, FileNotFoundError):
            pats, _ = rc.load_denylist()
            self.term_patterns = [p for _, p in pats]
        # Longest first so a home path is replaced before the bare username inside it.
        self.literals.sort(key=lambda kv: len(kv[0]), reverse=True)
        self.home_path = rc.HOME_PATH
        self.allowed_home = set(rc.ALLOWED_HOME_NAMES)
        self.email = rc.EMAIL
        self.allowed_email = tuple(rc.ALLOWED_EMAIL_DOMAINS)

    def __call__(self, text: str) -> str:
        for value, placeholder in self.literals:
            flags = re.IGNORECASE if "@" in value or placeholder == "<hostname>" else 0
            text = re.sub(r"(?<![A-Za-z0-9])" + re.escape(value) + r"(?![A-Za-z0-9])", placeholder, text, flags=flags)
        for pat in self.term_patterns:
            text = pat.sub("<private-term>", text)
        for label, pat in self.secret_patterns:
            text = pat.sub(f"<redacted:{label}>", text)
        text = self.home_path.sub(
            lambda m: m.group(0) if m.group(1) in self.allowed_home else m.group(0).replace(m.group(1), "<user>"),
            text,
        )
        text = self.email.sub(
            lambda m: (
                m.group(0)
                if any(m.group(1).lower() == d or m.group(1).lower().endswith("." + d) for d in self.allowed_email)
                else "<email>"
            ),
            text,
        )
        text = IPV4.sub(_redact_ip, text)
        return MAC.sub("<mac-address>", text)


def _redact_ip(m: re.Match[str]) -> str:
    try:
        ip = ipaddress.ip_address(m.group(1))
    except ValueError:
        return m.group(0)
    # Loopback, unspecified and documentation (TEST-NET) addresses carry no information about the owner; public
    # addresses in validation output are fixed probe targets. Private, link-local and CGNAT (VPN/overlay)
    # addresses describe the owner's networks.
    if ip.is_loopback or ip.is_unspecified or any(ip in ipaddress.ip_network(n) for n in DOC_NETS):
        return m.group(0)
    if ip.is_private or ip.is_link_local or ip in ipaddress.ip_network("100.64.0.0/10"):
        return "<private-ip>"
    return m.group(0)


DOC_NETS = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")


def _git(repo: Path, *args: str) -> str | None:
    try:
        res = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=False, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return res.stdout.strip() if res.returncode == 0 else None


def git_binding(repo: Path | None) -> dict[str, Any] | None:
    if repo is None:
        return None
    head = _git(repo, "rev-parse", "HEAD")
    if head is None:
        return {"repository": "not a Git repository or Git unavailable"}
    porcelain = _git(repo, "status", "--porcelain") or ""
    return {
        "commit": head,
        "tree": _git(repo, "rev-parse", "HEAD^{tree}"),
        "branch": _git(repo, "rev-parse", "--abbrev-ref", "HEAD"),
        "dirty_entries": len([line for line in porcelain.splitlines() if line.strip()]),
        "remotes": len((_git(repo, "remote") or "").split()),
    }


def _utc(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def make_run_dir(logs_dir: Path, name: str, started: float) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", name):
        raise SystemExit("runlog: --name must be 1-64 characters [A-Za-z0-9._-]")
    logs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    with contextlib.suppress(OSError):
        os.chmod(logs_dir, 0o700)
    stamp = dt.datetime.fromtimestamp(started, dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    run_dir = logs_dir / f"{name}-{stamp}-{secrets.token_hex(3)}"
    run_dir.mkdir(mode=0o700)  # unique; never reuses or follows an existing path
    return run_dir


class Run:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.started = time.time()
        self.run_dir = make_run_dir(args.logs_dir, args.name, self.started)
        self.full_path = self.run_dir / "full.log"
        self.full = open(self.full_path, "x", encoding="utf-8", errors="replace")  # noqa: SIM115 - long-lived
        self.lines: list[str] = []
        self.steps: list[dict[str, Any]] = []
        self.results: dict[str, str] = {}
        self.fail_lines: list[str] = []
        self.outcome: dict[str, str] | None = None
        self.signals: list[str] = []
        self.proc: subprocess.Popen[bytes] | None = None
        self.warnings: list[str] = []
        self.lock = threading.Lock()
        self.git_start = git_binding(args.repo)

    # -- output capture -------------------------------------------------------------------------------------
    def _consume(self, stream: Any) -> None:
        out = sys.stdout.buffer
        buf = b""
        while True:
            chunk = stream.read1(65536) if hasattr(stream, "read1") else stream.read(65536)
            if not chunk:
                break
            with contextlib.suppress(OSError, ValueError):
                out.write(chunk)
                out.flush()
            buf += chunk
            *complete, buf = buf.split(b"\n")
            for raw in complete:
                self._line(raw.decode("utf-8", errors="replace"))
        if buf:
            self._line(buf.decode("utf-8", errors="replace"))

    def _line(self, line: str) -> None:
        line = line.rstrip("\r")
        with self.lock:
            self.full.write(line + "\n")
            self.lines.append(line)
            now = round(time.time() - self.started, 3)
            if m := STEP.match(line):
                if self.steps and self.steps[-1]["status"] == "running":
                    self.steps[-1]["status"] = "completed"
                    self.steps[-1]["ended_s"] = now
                self.steps.append({"title": m.group(1), "started_s": now, "status": "running", "line": len(self.lines)})
            elif m := RESULT.match(line):
                self.results[m.group(1)] = m.group(2).strip()
            elif m := FAIL.match(line):
                self.fail_lines.append(m.group(1))
            elif m := OUTCOME.match(line):
                self.outcome = {"outcome": m.group(1), "detail": m.group(2).strip()}

    # -- signals --------------------------------------------------------------------------------------------
    def _on_signal(self, signum: int, _frame: Any) -> None:
        self.signals.append(signal.Signals(signum).name)
        proc = self.proc
        if proc is not None and proc.poll() is None and signum != signal.SIGINT:
            # Our own direct child, not yet reaped (its PID cannot have been reused): forward the signal.
            with contextlib.suppress(ProcessLookupError):
                proc.send_signal(signum)

    # -- run ------------------------------------------------------------------------------------------------
    def execute(self) -> int:
        cmd = self.args.command
        env = dict(os.environ)
        env["SAFE_RUNLOG_ACTIVE"] = "1"
        env["SAFE_RUNLOG_DIR"] = str(self.run_dir)
        env.setdefault("PYTHONUNBUFFERED", "1")
        previous = {s: signal.signal(s, self._on_signal) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
        self._banner()
        try:
            try:
                self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
            except OSError as exc:
                self._line(f"runlog: could not start {cmd[0]!r}: {exc.strerror}")
                return self.finish(127)
            reader = threading.Thread(target=self._consume, args=(self.proc.stdout,), daemon=True)
            reader.start()
            while True:
                try:
                    rc = self.proc.wait()
                    break
                except InterruptedError:  # pragma: no cover - PEP 475 retries automatically
                    continue
            reader.join(timeout=self.args.drain_timeout)
            if reader.is_alive():
                self.warnings.append(
                    "a descendant process still held the output pipe open after the command exited; "
                    "output it wrote later is not captured"
                )
            code = 128 - rc if rc < 0 else rc
            if code == 0 and self.signals:
                # The command finished "successfully" after an interruption: never report that as a pass.
                code = 128 + int(signal.Signals[self.signals[0]])
            return self.finish(code)
        finally:
            for s, h in previous.items():
                signal.signal(s, h)

    def _banner(self) -> None:
        meta = f"{self.args.name} v{self.args.version}"
        line = f"runlog: {meta} started {_utc(self.started)}; results directory {self.run_dir}"
        print(line, flush=True)
        self.full.write(line + "\n")

    def finish(self, code: int) -> int:
        ended = time.time()
        interrupted = bool(self.signals) or code in (128 + signal.SIGINT, 128 + signal.SIGTERM, 128 + signal.SIGHUP)
        status = "PASS" if code == 0 and not interrupted else ("INTERRUPTED" if interrupted else "FAIL")
        with self.lock:
            if self.steps and self.steps[-1]["status"] == "running":
                self.steps[-1]["status"] = "completed" if code == 0 else ("interrupted" if interrupted else "failed")
                self.steps[-1]["ended_s"] = round(ended - self.started, 3)
            lines = list(self.lines)
        redact = Redactor()
        meta = {
            "format": FORMAT,
            "script": self.args.name,
            "script_version": self.args.version,
            "command": [redact(c) for c in self.args.command],
            "started_utc": _utc(self.started),
            "ended_utc": _utc(ended),
            "elapsed_seconds": round(ended - self.started, 3),
            "exit_status": code,
            "status": status,
            "signals_received": self.signals,
            "git": self.git_start,
            "git_at_end": (git_end := git_binding(self.args.repo)),
            "git_changed_during_run": git_end != self.git_start,
            "platform": {"system": sys.platform, "python": sys.version.split()[0]},
            "output_lines": len(lines),
            "steps": self.steps,
            "failed_step": next((s["title"] for s in reversed(self.steps) if s["status"] != "completed"), None),
            "failure_diagnostics": [redact(x) for x in self.fail_lines],
            "results": {k: redact(v) for k, v in self.results.items()},
            # What the run achieved (e.g. INCOMPLETE vs COMPLETE), separate from the script's own status.
            "outcome": None if self.outcome is None else {**self.outcome, "detail": redact(self.outcome["detail"])},
            "warnings": self.warnings,
            "files": {
                "upload_safe_report": "upload-safe-report.txt",
                "summary_json": "summary.json",
                "private_full_log": "full.log",
            },
        }
        meta["steps"] = [{**s, "title": redact(s["title"])} for s in self.steps]
        if meta["failed_step"]:
            meta["failed_step"] = redact(meta["failed_step"])
        self.full.write("\n=== runlog metadata (private) ===\n")
        self.full.write(json.dumps({**meta, "command": self.args.command}, indent=1) + "\n")
        self.full.close()
        os.chmod(self.full_path, 0o600)
        self._write(self.run_dir / "summary.json", json.dumps(meta, indent=1, sort_keys=True) + "\n")
        self._write(self.run_dir / "upload-safe-report.txt", self._report(meta, lines, redact))
        latest = self.args.logs_dir / f"LATEST-{self.args.name}.txt"
        with contextlib.suppress(OSError):
            tmp = latest.with_suffix(".tmp")
            tmp.write_text(str(self.run_dir / "upload-safe-report.txt") + "\n")
            os.chmod(tmp, 0o600)
            os.replace(tmp, latest)
        self._print_footer(meta)
        return code

    @staticmethod
    def _write(path: Path, text: str) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())

    def _report(self, meta: dict[str, Any], lines: list[str], redact: Redactor) -> str:
        out: list[str] = []
        git = meta["git"] or {}
        out.append(f"SAFE script results (upload-safe, redacted) — {meta['script']} v{meta['script_version']}")
        out.append("=" * 100)
        out.append(f"Status:        {meta['status']} (exit status {meta['exit_status']}){_status_note(meta)}")
        if meta.get("outcome"):
            out.append(f"Outcome:       {meta['outcome']['outcome']} {meta['outcome']['detail']}".rstrip())
        out.append(
            f"Started (UTC): {meta['started_utc']}   Ended: {meta['ended_utc']}   Elapsed: {meta['elapsed_seconds']} s"
        )
        if git.get("commit"):
            out.append(
                f"Git:           commit {git['commit']} tree {git['tree']} branch {git['branch']} "
                f"dirty entries {git['dirty_entries']} remotes {git['remotes']}"
            )
        elif git:
            out.append(f"Git:           {git.get('repository')}")
        out.append(f"Command:       {' '.join(meta['command'])}")
        if meta["signals_received"]:
            out.append(f"Signals:       {', '.join(meta['signals_received'])}")
        if meta["failed_step"]:
            out.append(f"Failed step:   {meta['failed_step']}")
        if meta["git_changed_during_run"]:
            out.append(
                "WARNING:       the Git state changed during the run; results are bound to the START state above"
            )
        for w in meta["warnings"]:
            out.append(f"WARNING:       {w}")
        out.append("")
        out.append("Steps")
        for s in meta["steps"]:
            out.append(f"  [{s['status']:>11}] {s['title']}")
        if meta["results"]:
            out.append("")
            out.append("Machine-readable results")
            for k, v in sorted(meta["results"].items()):
                out.append(f"  {k} = {v}")
        if meta["status"] != "PASS":
            out.append("")
            out.append(f"Failure diagnostics (last {FAILURE_CONTEXT_LINES} output lines, redacted)")
            out.extend(meta["failure_diagnostics"])
            out.extend("  | " + redact(x) for x in lines[-FAILURE_CONTEXT_LINES:])
        out.append("")
        out.append("Complete output (redacted)")
        out.append("-" * 100)
        if len(lines) > MAX_REPORT_LINES:
            half = MAX_REPORT_LINES // 2
            out.extend(redact(x) for x in lines[:half])
            out.append(f"... {len(lines) - MAX_REPORT_LINES} lines omitted (see the private full log) ...")
            out.extend(redact(x) for x in lines[-half:])
        else:
            out.extend(redact(x) for x in lines)
        out.append("-" * 100)
        out.append(
            f"END OF REPORT — status {meta['status']}, exit status {meta['exit_status']}"
            + (f", outcome {meta['outcome']['outcome']}" if meta.get("outcome") else "")
        )
        return "\n".join(out) + "\n"

    def _print_footer(self, meta: dict[str, Any]) -> None:
        bar = "=" * 100
        report = self.run_dir / "upload-safe-report.txt"
        msg = [
            "",
            bar,
            f"RESULT: {meta['status']} (exit status {meta['exit_status']}, {meta['elapsed_seconds']} s)"
            + _status_note(meta)
            + (f" — failed step: {meta['failed_step']}" if meta["failed_step"] else ""),
            *(
                [f"OUTCOME: {meta['outcome']['outcome']} {meta['outcome']['detail']}".rstrip()]
                if meta.get("outcome")
                else []
            ),
            f"RESULTS SAVED IN:            {self.run_dir}",
            f"UPLOAD THIS FILE TO CHATGPT: {report}",
            f"Structured summary (JSON):   {self.run_dir / 'summary.json'}",
            f"Private full log (keep local, do not upload): {self.full_path}",
            bar,
        ]
        with contextlib.suppress(OSError, ValueError):
            sys.stdout.flush()
            sys.stderr.write("\n".join(msg) + "\n")
            sys.stderr.flush()


def _status_note(meta: dict[str, Any]) -> str:
    """A PASS with a non-COMPLETE outcome means the script ran correctly, not that the work is finished."""
    o = meta.get("outcome")
    if meta["status"] == "PASS" and o and o["outcome"] != "COMPLETE":
        return f" — the script ran correctly; the outcome is {o['outcome']}, not complete"
    return ""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--name", required=True, help="script name (used in the results directory name)")
    ap.add_argument("--version", required=True, help="script version")
    ap.add_argument("--repo", type=Path, help="Git repository to bind the results to (commit, tree, status)")
    ap.add_argument("--logs-dir", type=Path, default=DEFAULT_LOGS_DIR, help=f"default: {DEFAULT_LOGS_DIR}")
    ap.add_argument("--drain-timeout", type=float, default=10.0, help=argparse.SUPPRESS)
    ap.add_argument("command", nargs=argparse.REMAINDER)
    args = ap.parse_args(argv)
    if args.command and args.command[0] == "--":
        args.command = args.command[1:]
    if not args.command:
        ap.error("missing command after --")
    args.logs_dir = args.logs_dir.expanduser()
    old_umask = os.umask(0o077)
    try:
        return Run(args).execute()
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    with contextlib.suppress(BrokenPipeError):
        sys.exit(main())
