"""Persistent script-output standard (tools/runlog.py + tools/runlog.sh): capture, exit status, interruption,
redaction, permissions. Every run writes only into pytest's temporary directory."""

from __future__ import annotations

import json
import os
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests.synthetic_secrets import assemble

ROOT = Path(__file__).resolve().parent.parent
RUNLOG = ROOT / "tools" / "runlog.py"
SHIM = ROOT / "tools" / "runlog.sh"


def _token() -> str:
    return assemble("gh", "p_", "Q7w" * 12)


def run(
    tmp_path: Path, cmd: list[str], *, name: str = "t", extra_env: dict[str, str] | None = None, **kw: object
) -> tuple[subprocess.CompletedProcess[str], Path]:
    logs = tmp_path / "logs"
    env = {**os.environ, **(extra_env or {})}
    env.pop("SAFE_RUNLOG_ACTIVE", None)
    res = subprocess.run(
        [sys.executable, "-I", str(RUNLOG), "--name", name, "--version", "9", "--logs-dir", str(logs), "--", *cmd],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        **kw,  # type: ignore[arg-type]
    )
    dirs = sorted(p for p in logs.iterdir() if p.is_dir())
    assert len(dirs) == 1
    return res, dirs[0]


def summary(d: Path) -> dict:
    return json.loads((d / "summary.json").read_text())


def test_success_captures_both_streams_live_and_persistently(tmp_path: Path) -> None:
    res, d = run(
        tmp_path,
        ["bash", "-c", 'echo "== first"; echo out-line; echo err-line >&2; echo "::safe-result:: tests=3 passed"'],
    )
    assert res.returncode == 0
    # live terminal output preserved (stderr is merged into the same ordered stream)
    assert "out-line" in res.stdout and "err-line" in res.stdout
    full = (d / "full.log").read_text()
    assert full.index("out-line") < full.index("err-line")
    s = summary(d)
    assert s["status"] == "PASS" and s["exit_status"] == 0
    assert s["results"] == {"tests": "3 passed"}
    assert s["steps"][0]["title"] == "first" and s["steps"][0]["status"] == "completed"
    assert s["started_utc"].endswith("Z") and s["elapsed_seconds"] >= 0
    assert s["script"] == "t" and s["script_version"] == "9"
    # prominent completion footer naming the upload file
    assert "UPLOAD THIS FILE TO CHATGPT:" in res.stderr
    assert str(d / "upload-safe-report.txt") in res.stderr
    # private permissions; unique, timestamped directory name
    assert stat.S_IMODE(d.stat().st_mode) == 0o700
    for f in ("full.log", "summary.json", "upload-safe-report.txt"):
        assert stat.S_IMODE((d / f).stat().st_mode) == 0o600
    assert d.name.startswith("t-") and d.name.split("-")[1].endswith("Z")
    assert (tmp_path / "logs" / "LATEST-t.txt").read_text().strip() == str(d / "upload-safe-report.txt")


def test_failure_status_preserved_with_failing_step_and_diagnostics(tmp_path: Path) -> None:
    res, d = run(tmp_path, ["bash", "-c", 'echo "== a"; echo "== b"; echo "boom detail"; exit 7'])
    assert res.returncode == 7
    s = summary(d)
    assert s["status"] == "FAIL" and s["exit_status"] == 7 and s["failed_step"] == "b"
    assert [x["status"] for x in s["steps"]] == ["completed", "failed"]
    report = (d / "upload-safe-report.txt").read_text()
    assert "Failure diagnostics" in report and "boom detail" in report and "Failed step:   b" in report


def test_outcome_is_reported_separately_from_script_status(tmp_path: Path) -> None:
    """A script can run correctly (PASS) while the work it drives is not finished: the report says so."""
    res, d = run(
        tmp_path,
        ["bash", "-c", 'echo "== step"; echo "::safe-outcome:: INCOMPLETE waiting for the owner answers"'],
    )
    assert res.returncode == 0
    s = summary(d)
    assert s["status"] == "PASS"
    assert s["outcome"] == {"outcome": "INCOMPLETE", "detail": "waiting for the owner answers"}
    report = (d / "upload-safe-report.txt").read_text()
    assert "the script ran correctly; the outcome is INCOMPLETE, not complete" in report
    assert "Outcome:       INCOMPLETE waiting for the owner answers" in report
    assert report.rstrip().endswith("outcome INCOMPLETE")
    assert "OUTCOME: INCOMPLETE" in res.stderr
    res2, d2 = run(tmp_path / "b", ["bash", "-c", 'echo "::safe-outcome:: COMPLETE all scored"'])
    s2 = summary(d2)
    assert s2["outcome"]["outcome"] == "COMPLETE"
    assert "not complete" not in (d2 / "upload-safe-report.txt").read_text()
    _, d3 = run(tmp_path / "c", ["bash", "-c", "true"])
    assert summary(d3)["outcome"] is None


def test_shim_strict_mode_records_failing_command_and_does_not_mask_pipelines(tmp_path: Path) -> None:
    script = tmp_path / "s.sh"
    script.write_text(
        f'source "{SHIM}"\n'
        f'safe_runlog shimtest 2 "{ROOT}" "$@"\n'
        'echo "== pipeline"\n'
        "false | cat\n"
        'echo "never reached"\n'
    )
    logs = tmp_path / "logs"
    env = {**os.environ, "SAFE_RUNLOG_LOGS_DIR": str(logs)}
    env.pop("SAFE_RUNLOG_ACTIVE", None)
    res = subprocess.run(
        ["bash", str(script), "arg1"], check=False, capture_output=True, text=True, env=env, timeout=60
    )
    assert res.returncode == 1  # pipefail: the failing producer is not masked by `| cat`
    assert "never reached" not in res.stdout
    (d,) = [p for p in logs.iterdir() if p.is_dir()]
    s = summary(d)
    assert s["status"] == "FAIL" and s["failed_step"] == "pipeline"
    assert s["git"]["commit"] and s["git"]["tree"] and s["git_changed_during_run"] is False
    assert any("line 4" in x and "exited with status 1" in x for x in s["failure_diagnostics"])


def test_early_exit_inside_shim_preserves_status(tmp_path: Path) -> None:
    script = tmp_path / "e.sh"
    script.write_text(f'source "{SHIM}"\nsafe_runlog early 1 "{ROOT}" "$@"\necho "== start"\nexit 5\n')
    logs = tmp_path / "logs"
    env = {**os.environ, "SAFE_RUNLOG_LOGS_DIR": str(logs)}
    env.pop("SAFE_RUNLOG_ACTIVE", None)
    res = subprocess.run(["bash", str(script)], check=False, capture_output=True, text=True, env=env, timeout=60)
    assert res.returncode == 5
    (d,) = [p for p in logs.iterdir() if p.is_dir()]
    assert summary(d)["status"] == "FAIL"


def _start(tmp_path: Path, cmd: list[str], **kw: object) -> tuple[subprocess.Popen[str], Path]:
    logs = tmp_path / "logs"
    proc = subprocess.Popen(
        [
            sys.executable,
            "-I",
            str(RUNLOG),
            "--name",
            "intr",
            "--version",
            "1",
            "--logs-dir",
            str(logs),
            "--drain-timeout",
            "1",
            "--",
            *cmd,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
        **kw,  # type: ignore[arg-type]
    )
    assert proc.stdout is not None
    for _ in range(200):  # wait until the command is running (it prints its marker)
        line = proc.stdout.readline()
        if "ready" in line:
            break
    return proc, logs


@pytest.mark.parametrize(("sig", "via_group"), [(signal.SIGTERM, False), (signal.SIGINT, True)])
def test_interruption_is_recorded_and_results_are_finalised(tmp_path: Path, sig: int, via_group: bool) -> None:
    proc, logs = _start(tmp_path, ["bash", "-c", 'echo "== waiting"; echo ready; exec sleep 30'])
    if via_group:  # a terminal Ctrl-C reaches the whole foreground process group
        os.killpg(proc.pid, sig)
    else:  # SIGTERM to the wrapper alone is forwarded to the command
        proc.send_signal(sig)
    _, err = proc.communicate(timeout=30)
    assert proc.returncode == 128 + sig
    (d,) = [p for p in logs.iterdir() if p.is_dir()]
    s = summary(d)
    assert s["status"] == "INTERRUPTED" and s["exit_status"] == 128 + sig
    assert signal.Signals(sig).name in s["signals_received"]
    assert s["steps"][-1]["status"] == "interrupted"
    assert "UPLOAD THIS FILE TO CHATGPT" in err


def test_redaction_of_upload_safe_outputs(tmp_path: Path) -> None:
    deny = tmp_path / "deny.txt"
    deny.write_text("project: Secret Garden App\n")
    token = _token()
    home = str(Path.home())
    text = (
        f"token {token}\n"
        f"path {home}/Developer/thing\n"
        "lan 192.168.1.20 cgnat 100.101.102.103 loopback 127.0.0.1 doc 192.0.2.5 public 1.1.1.1\n"
        f"mail {assemble('someone', '@', 'private-mail.net')} ok noreply@example.com\n"
        "the secret-garden-app repository\n"
        "mac aa:bb:cc:dd:ee:ff\n"
    )
    src = tmp_path / "out.txt"
    src.write_text(text)
    res, d = run(
        tmp_path,
        ["bash", "-c", f'echo "::safe-result:: leak={token}"; cat "{src}"'],
        extra_env={"SAFE_DISCLOSURE_DENYLIST": str(deny)},
    )
    assert res.returncode == 0
    full = (d / "full.log").read_text()
    assert token in full and home in full  # the private log is complete
    for f in ("upload-safe-report.txt", "summary.json"):
        red = (d / f).read_text()
        assert token not in red
        assert home not in red
        assert "192.168.1.20" not in red and "100.101.102.103" not in red
        assert "private-mail.net" not in red
        assert "secret-garden-app" not in red.lower()
        assert "aa:bb:cc:dd:ee:ff" not in red
    report = (d / "upload-safe-report.txt").read_text()
    assert "<redacted:github-token>" in report and "~/Developer/thing" in report
    assert "127.0.0.1" in report and "192.0.2.5" in report and "1.1.1.1" in report
    assert "noreply@example.com" in report and "<private-term>" in report


def test_signal_death_of_command_maps_to_128_plus_n(tmp_path: Path) -> None:
    res, d = run(tmp_path, ["bash", "-c", "kill -KILL $$"])
    assert res.returncode == 128 + signal.SIGKILL
    assert summary(d)["status"] == "FAIL"


def test_missing_command_is_a_failure_not_a_crash(tmp_path: Path) -> None:
    res, d = run(tmp_path, ["/nonexistent/command-for-runlog-test"])
    assert res.returncode == 127
    assert summary(d)["status"] == "FAIL"


def test_descendant_holding_the_pipe_does_not_hang_the_wrapper(tmp_path: Path) -> None:
    t0 = time.monotonic()
    logs = tmp_path / "logs"
    res = subprocess.run(
        [
            sys.executable,
            "-I",
            str(RUNLOG),
            "--name",
            "bg",
            "--version",
            "1",
            "--logs-dir",
            str(logs),
            "--drain-timeout",
            "0.5",
            "--",
            "bash",
            "-c",
            "(sleep 4 &); echo done",
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert res.returncode == 0 and time.monotonic() - t0 < 4
    (d,) = [p for p in logs.iterdir() if p.is_dir()]
    assert summary(d)["warnings"]


def test_invalid_name_rejected(tmp_path: Path) -> None:
    res = subprocess.run(
        [
            sys.executable,
            "-I",
            str(RUNLOG),
            "--name",
            "../x",
            "--version",
            "1",
            "--logs-dir",
            str(tmp_path),
            "--",
            "true",
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert res.returncode != 0 and not any(tmp_path.iterdir())
