"""M7 Git-history secret scanning: SAFE's hardened history view and the sandboxed ``gitleaks-history`` adapter.

Synthetic repositories only. The hostile-repository test proves that target-controlled configuration (fsmonitor,
hooks, external diff, textconv, clean/smudge filters, attributes) never executes while SAFE reads history.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from safe_framework.engine.snapshot import create_history_view
from safe_framework.policy.resources import QuotaTracker
from tests.synthetic_secrets import assemble

TOKEN = assemble("gh", "p_", "Hq7RtW2zLm9KvX3nB8cY5dP1jQ4sG6uA0eTk")
ENV = {
    "PATH": os.environ["PATH"],
    "HOME": "/nonexistent",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.com",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.com",
}


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=ENV).stdout


def history_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "app.py").write_text("print('hello')\n")
    (repo / "config.py").write_text(f"GITHUB_TOKEN = '{TOKEN}'\n")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "initial")
    (repo / "config.py").write_text("GITHUB_TOKEN = os.environ['GITHUB_TOKEN']\n")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "move the token out of the code")
    return repo


def quota(tmp_path: Path) -> QuotaTracker:
    d = tmp_path / "quota"
    d.mkdir(exist_ok=True)
    return QuotaTracker(d, 10 * 1024 * 1024)


def test_history_view_holds_only_historical_blobs_with_their_paths(tmp_path: Path) -> None:
    repo = history_repo(tmp_path)
    head = git(repo, "rev-parse", "HEAD").strip()
    adir = tmp_path / "asm"
    adir.mkdir()
    view = create_history_view(repo, head, adir, quota(tmp_path), 1024 * 1024)
    assert view.commits == 2 and view.blobs_staged == 1 and not view.truncated
    manifest = json.loads((adir / "history" / "manifest.json").read_text())
    ((blob, names),) = manifest["blobs"].items()
    assert names == ["config.py"]
    assert TOKEN in (adir / "history" / "blobs" / blob).read_text()
    current = {line.split()[2] for line in git(repo, "ls-tree", "-r", "HEAD").splitlines()}
    assert not current & set(manifest["blobs"])  # the current tree is scanned by the normal adapter
    assert oct((adir / "history").stat().st_mode & 0o777) == "0o500"  # read-only view


def test_hostile_repository_configuration_never_executes(tmp_path: Path) -> None:
    repo = history_repo(tmp_path)
    marker = tmp_path / "PWNED"
    evil = tmp_path / "evil.sh"
    evil.write_text(f"#!/bin/sh\ntouch {marker}\ncat\n")
    evil.chmod(0o755)
    (repo / ".gitattributes").write_text("* diff=evil filter=evil\n")
    git(repo, "add", ".gitattributes")
    git(repo, "commit", "-q", "-m", "attrs")
    hooks = repo / ".git" / "hooks"
    for hook in ("post-checkout", "pre-commit", "reference-transaction", "post-index-change"):
        (hooks / hook).write_text(f"#!/bin/sh\ntouch {marker}\n")
        (hooks / hook).chmod(0o755)
    for key, value in (
        ("core.fsmonitor", str(evil)),
        ("diff.external", str(evil)),
        ("diff.evil.textconv", str(evil)),
        ("filter.evil.clean", str(evil)),
        ("filter.evil.smudge", str(evil)),
        ("core.pager", str(evil)),
        ("uploadpack.packObjectsHook", str(evil)),
        ("core.sshCommand", str(evil)),
    ):
        git(repo, "config", key, value)
    assert not marker.exists()  # set-up itself ran nothing
    head = git(repo, "rev-parse", "HEAD").strip()
    adir = tmp_path / "asm"
    adir.mkdir()
    view = create_history_view(repo, head, adir, quota(tmp_path), 1024 * 1024)
    assert view.blobs_staged >= 1
    assert not marker.exists(), "target-controlled configuration executed"


def test_limits_truncate_and_are_reported(tmp_path: Path) -> None:
    repo = history_repo(tmp_path)
    head = git(repo, "rev-parse", "HEAD").strip()
    adir = tmp_path / "asm"
    adir.mkdir()
    view = create_history_view(repo, head, adir, quota(tmp_path), 1024 * 1024, max_total_bytes=4)
    assert view.truncated and view.skipped["budget_exhausted"] == 1 and view.blobs_staged == 0
    adir2 = tmp_path / "asm2"
    adir2.mkdir()
    small = create_history_view(repo, head, adir2, quota(tmp_path), 8)
    assert small.skipped["larger_than_file_limit"] == 1 and not small.truncated


# ------------------------------------------------------------------------------------------ real scanners
from tests.test_m3_static import TOOLS, _why  # noqa: E402

needs_tools = pytest.mark.skipif(_why is not None, reason=f"{_why}: history secret scanning NOT validated")


@needs_tools
def test_static_assessment_finds_a_secret_that_exists_only_in_history(
    engine: object, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from safe_framework.engine import controller
    from safe_framework.policy.targets import register_target
    from safe_framework.scanners.findings import findings_document
    from safe_framework.scanners.toolchain import ENV_TOOLS_DIR
    from tests.conftest import FINAL, wait_for

    monkeypatch.setenv(ENV_TOOLS_DIR, str(TOOLS))
    eng = engine  # type: ignore[assignment]
    repo = history_repo(tmp_path)
    conn = eng.conn()  # type: ignore[attr-defined]
    try:
        register_target(conn, eng.layout, str(repo), "history-app", attested=True)  # type: ignore[attr-defined]
    finally:
        conn.close()
    row, _ = controller.create_assessment(
        eng, "history-app", "quick", static=True, simulate=False, capabilities=["secrets"]
    )  # type: ignore[arg-type]
    aid = str(row["id"])
    controller.start_assessment(eng, aid)  # type: ignore[arg-type]
    wait_for(lambda: controller.get_status(eng, aid)["state"] in FINAL, timeout=300)  # type: ignore[arg-type]
    conn = eng.conn()  # type: ignore[attr-defined]
    try:
        doc = findings_document(conn, aid)
    finally:
        conn.close()
    runs = {r["adapter_id"]: r for r in doc["scanner_runs"]}
    if "gitleaks-history" not in runs:
        c2 = eng.conn()  # type: ignore[attr-defined]
        units = [
            dict(r)
            for r in c2.execute(
                "SELECT phase_key, unit_key, state, error, attempts FROM work_units WHERE assessment_id=?", (aid,)
            )
        ]
        c2.close()
        raise AssertionError((controller.get_status(eng, aid)["state"], units))  # type: ignore[arg-type]
    assert runs["gitleaks-history"]["outcome"] == "succeeded_findings", runs["gitleaks-history"]
    hist = [f for f in doc["findings"] if str(f["path"]).startswith("history:")]
    assert hist and hist[0]["path"].startswith("history:config.py@")
    current = [f for f in doc["findings"] if not str(f["path"]).startswith("history:")]
    assert not any(f["discipline"] == "secrets" for f in current)  # the token is gone from the current tree
    assert TOKEN not in json.dumps(doc)  # redacted in every stored form
