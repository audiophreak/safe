"""Target registration/containment and immutable snapshots (UI-03, DATA-02, abuse case 2)."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

from safe_framework.engine import controller
from safe_framework.engine.snapshot import create_snapshot, verify_snapshot
from safe_framework.errors import Conflict, ContainmentViolation, IntegrityViolation, NotFound, ValidationFailed
from safe_framework.policy.resources import QuotaExceeded, QuotaTracker
from safe_framework.policy.targets import (
    get_target,
    list_targets,
    register_target,
    remove_target,
    resolve_commit,
    verify_target,
)
from tests.conftest import git, make_repo


def _reg(engine: controller.Engine, path: str, name: str = "t1", **kw: object) -> object:
    conn = engine.conn()
    try:
        return register_target(conn, engine.layout, path, name, attested=kw.pop("attested", True), **kw)  # type: ignore[arg-type]
    finally:
        conn.close()


def test_register_requires_attestation_and_git_root(
    engine: controller.Engine, fixture_repo: Path, tmp_path: Path
) -> None:
    with pytest.raises(ValidationFailed, match="attest"):
        _reg(engine, str(fixture_repo), attested=False)
    plain = tmp_path / "plain"
    plain.mkdir()
    with pytest.raises(ValidationFailed):
        _reg(engine, str(plain))
    (fixture_repo / "sub").mkdir()
    with pytest.raises(ValidationFailed, match="root"):
        _reg(engine, str(fixture_repo / "sub"))
    with pytest.raises(NotFound):
        _reg(engine, str(tmp_path / "missing"))
    for bad in ("UPPER", "-x", "a" * 70, "a b"):
        with pytest.raises(ValidationFailed):
            _reg(engine, str(fixture_repo), name=bad)


def test_register_refuses_overlap_with_private_dirs(engine: controller.Engine) -> None:
    inside = make_repo(engine.layout.evidence_dir / "repo-in-evidence")
    with pytest.raises(ContainmentViolation):
        _reg(engine, str(inside))


def test_register_resolves_symlinks_and_rejects_duplicates(
    engine: controller.Engine, fixture_repo: Path, tmp_path: Path
) -> None:
    link = tmp_path / "link-to-repo"
    os.symlink(fixture_repo, link)
    t = _reg(engine, str(link))
    assert t.path == os.path.realpath(fixture_repo)  # type: ignore[attr-defined]
    with pytest.raises(Conflict):
        _reg(engine, str(fixture_repo), name="other")
    with pytest.raises(Conflict):
        _reg(engine, str(make_repo(tmp_path / "r2")), name="t1")
    conn = engine.conn()
    assert [x.name for x in list_targets(conn)] == ["t1"]
    remove_target(conn, "t1")
    with pytest.raises(NotFound):
        get_target(conn, "t1")
    conn.close()


def test_api_registration_roots_containment(engine: controller.Engine, tmp_path: Path) -> None:
    root = tmp_path / "allowed"
    inside = make_repo(root / "app")
    outside = make_repo(tmp_path / "outside")
    os.symlink(outside, root / "sneaky")
    with pytest.raises(ContainmentViolation, match="disabled"):
        _reg(engine, str(inside), allowed_roots=())
    for bad in (str(outside), str(root / "app" / ".." / ".." / "outside"), str(root / "sneaky"), "relative/path"):
        with pytest.raises((ContainmentViolation, ValidationFailed)):
            _reg(engine, bad, name="x", allowed_roots=(str(root),))
    t = _reg(engine, str(inside), name="ok", allowed_roots=(str(root),))
    assert t.name == "ok"  # type: ignore[attr-defined]


def test_target_swap_detected(engine: controller.Engine, fixture_repo: Path, tmp_path: Path) -> None:
    t = _reg(engine, str(fixture_repo))
    verify_target(t)  # type: ignore[arg-type]
    moved = tmp_path / "moved"
    fixture_repo.rename(moved)
    other = make_repo(tmp_path / "other")
    os.symlink(other, fixture_repo)  # registered path is now a symlink to a different repo
    with pytest.raises(IntegrityViolation):
        verify_target(t)  # type: ignore[arg-type]
    os.unlink(fixture_repo)
    shutil.copytree(moved, fixture_repo, symlinks=True)  # same path, different directory (inode)
    with pytest.raises(IntegrityViolation, match="different directory"):
        verify_target(t)  # type: ignore[arg-type]


def test_resolve_commit_validates_refs(engine: controller.Engine, fixture_repo: Path) -> None:
    t = _reg(engine, str(fixture_repo))
    sha = resolve_commit(t)  # type: ignore[arg-type]
    assert len(sha) == 40
    for bad in ("--upload-pack=x", "a b", "-x", "$(id)"):
        with pytest.raises(ValidationFailed):
            resolve_commit(t, bad)  # type: ignore[arg-type]
    with pytest.raises(ValidationFailed):
        resolve_commit(t, "does-not-exist")  # type: ignore[arg-type]


@pytest.fixture
def tricky_repo(tmp_path: Path) -> tuple[Path, str]:
    repo = make_repo(
        tmp_path / "tricky",
        {"src/app.py": "x = 1\n", "run.sh": "#!/bin/sh\necho hi\n", ".claude/settings.json": "{}\n"},
    )
    (repo / "run.sh").chmod(0o755)
    os.symlink("/etc/hosts", repo / "docs-link")
    os.symlink("../../../../outside", repo / "src" / "rel-escape")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "links")
    (repo / "uncommitted.txt").write_text("not in snapshot")
    return repo, git(repo, "rev-parse", "HEAD").strip()


def test_snapshot_content_links_and_modes(tricky_repo: tuple[Path, str], tmp_path: Path) -> None:
    repo, commit = tricky_repo
    adir = tmp_path / "asm"
    adir.mkdir(mode=0o700)
    res = create_snapshot(repo, commit, adir, QuotaTracker(adir, 10**7), 10**6)
    snap = adir / "snapshot"
    assert (snap / "src" / "app.py").read_text() == "x = 1\n"
    assert not os.path.lexists(snap / "docs-link") and not os.path.lexists(snap / "src" / "rel-escape")
    assert not (snap / "uncommitted.txt").exists()  # only committed content
    kinds = {e["path"]: e for e in res.entries}
    assert kinds["docs-link"]["kind"] == "symlink" and kinds["docs-link"]["followed"] is False
    assert (snap / "run.sh").stat().st_mode & 0o777 == 0o500
    assert (snap / "src" / "app.py").stat().st_mode & 0o777 == 0o400
    assert snap.stat().st_mode & 0o777 == 0o500
    verify_snapshot(adir, res.sha256, 10**6)
    # identical commit => identical hash (reproducible)
    adir2 = tmp_path / "asm2"
    adir2.mkdir(mode=0o700)
    assert create_snapshot(repo, commit, adir2, QuotaTracker(adir2, 10**7), 10**6).sha256 == res.sha256


@pytest.mark.parametrize("tamper", ["modify", "extra", "remove", "manifest"])
def test_snapshot_tampering_detected(tricky_repo: tuple[Path, str], tmp_path: Path, tamper: str) -> None:
    repo, commit = tricky_repo
    adir = tmp_path / "asm"
    adir.mkdir(mode=0o700)
    res = create_snapshot(repo, commit, adir, QuotaTracker(adir, 10**7), 10**6)
    snap = adir / "snapshot"
    (snap / "src").chmod(0o700)
    snap.chmod(0o700)
    if tamper == "modify":
        (snap / "src" / "app.py").chmod(0o600)
        (snap / "src" / "app.py").write_text("x = 2\n")
    elif tamper == "extra":
        (snap / "src" / "planted.py").write_text("evil\n")
    elif tamper == "remove":
        (snap / "src" / "app.py").unlink()
    else:
        m = json.loads((adir / "snapshot-manifest.json").read_text())
        m["entries"] = m["entries"][1:]
        (adir / "snapshot-manifest.json").write_text(json.dumps(m))
    with pytest.raises(IntegrityViolation):
        verify_snapshot(adir, res.sha256, 10**6)


def test_snapshot_quota_enforced(tricky_repo: tuple[Path, str], tmp_path: Path) -> None:
    repo, commit = tricky_repo
    adir = tmp_path / "asm"
    adir.mkdir(mode=0o700)
    with pytest.raises(QuotaExceeded):
        create_snapshot(repo, commit, adir, QuotaTracker(adir, 10), 10**6)


def test_snapshot_skips_oversized_files(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "big", {"small.txt": "ok\n", "large.bin": "z" * 5000})
    commit = git(repo, "rev-parse", "HEAD").strip()
    adir = tmp_path / "asm"
    adir.mkdir(mode=0o700)
    res = create_snapshot(repo, commit, adir, QuotaTracker(adir, 10**7), max_file_bytes=1000)
    assert any(s["path"] == "large.bin" for s in res.skipped)
    assert not (adir / "snapshot" / "large.bin").exists()
