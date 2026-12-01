"""Filesystem containment: relative-path validation, symlink and hard-link escapes, private modes."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from safe_framework.errors import ValidationFailed
from safe_framework.fsutil import (
    UnsafePath,
    atomic_write_private,
    create_private_file,
    ensure_private_dir,
    is_within,
    make_owned_tempdir,
    read_contained,
    remove_owned_tree,
    resolve_contained,
    validate_relpath,
    write_contained,
)


@pytest.mark.parametrize(
    "rel",
    ["", "/etc/passwd", "../x", "a/../../x", "a/..", "a\x00b", "a\\b", "x" * 5000, "/", ".", "./.", "a/" + "b" * 300],
)
def test_validate_relpath_rejects(rel: str) -> None:
    with pytest.raises(UnsafePath):
        validate_relpath(rel)


def test_validate_relpath_normalises() -> None:
    assert validate_relpath("./a/./b.txt") == ("a", "b.txt")


def test_write_and_read_contained(tmp_path: Path) -> None:
    write_contained(tmp_path, "a/b/c.txt", b"data")
    assert read_contained(tmp_path, "a/b/c.txt", max_bytes=10) == b"data"
    assert (tmp_path / "a/b/c.txt").stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "a").stat().st_mode & 0o777 == 0o700
    with pytest.raises(FileExistsError):
        write_contained(tmp_path, "a/b/c.txt", b"again")  # O_EXCL: never overwrite


def test_symlinked_intermediate_directory_refused(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("secret")
    root = tmp_path / "root"
    root.mkdir()
    os.symlink(outside, root / "docs")
    with pytest.raises(UnsafePath):
        read_contained(root, "docs/secret.txt", max_bytes=100)
    with pytest.raises(UnsafePath):
        write_contained(root, "docs/new.txt", b"x")
    assert not (outside / "new.txt").exists()


def test_symlinked_final_component_refused(tmp_path: Path) -> None:
    (tmp_path / "secret").write_text("s")
    root = tmp_path / "root"
    root.mkdir()
    os.symlink(tmp_path / "secret", root / "link")
    with pytest.raises(UnsafePath):
        read_contained(root, "link", max_bytes=100)
    with pytest.raises((UnsafePath, FileExistsError)):
        write_contained(root, "link", b"x")
    assert (tmp_path / "secret").read_text() == "s"


def test_symlinked_root_refused(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    (real / "f").write_text("x")
    os.symlink(real, tmp_path / "rootlink")
    with pytest.raises(UnsafePath):
        read_contained(tmp_path / "rootlink", "f", max_bytes=10)


def test_hard_link_refused(tmp_path: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("secret")
    root = tmp_path / "root"
    root.mkdir()
    os.link(outside, root / "evidence.txt")
    with pytest.raises(UnsafePath, match="hard links"):
        read_contained(root, "evidence.txt", max_bytes=100)


def test_read_bounded_and_regular_only(tmp_path: Path) -> None:
    (tmp_path / "big").write_bytes(b"x" * 100)
    with pytest.raises(ValidationFailed):
        read_contained(tmp_path, "big", max_bytes=10)
    (tmp_path / "d").mkdir()
    with pytest.raises((UnsafePath, IsADirectoryError, OSError)):
        read_contained(tmp_path, "d", max_bytes=10)


def test_resolve_contained(tmp_path: Path) -> None:
    root = tmp_path / "root"
    (root / "sub").mkdir(parents=True)
    (tmp_path / "other").mkdir()
    os.symlink(tmp_path / "other", root / "escape")
    assert resolve_contained(root, "sub") == Path(os.path.realpath(root / "sub"))
    for bad in ("../other", str(tmp_path / "other"), "escape", "sub/../../other", "a\x00"):
        with pytest.raises(UnsafePath):
            resolve_contained(root, bad)
    assert is_within(root, root / "sub")
    assert not is_within(root, tmp_path)


def test_ensure_private_dir(tmp_path: Path) -> None:
    d = tmp_path / "state"
    assert ensure_private_dir(d) == []
    assert d.stat().st_mode & 0o777 == 0o700
    d.chmod(0o755)
    warnings = ensure_private_dir(d)
    assert warnings and d.stat().st_mode & 0o777 == 0o700
    os.symlink(d, tmp_path / "link")
    with pytest.raises(UnsafePath):
        ensure_private_dir(tmp_path / "link")
    (tmp_path / "file").write_text("x")
    with pytest.raises(UnsafePath):
        ensure_private_dir(tmp_path / "file")


def test_atomic_write_private_refuses_symlink(tmp_path: Path) -> None:
    target = tmp_path / "victim"
    target.write_text("keep")
    os.symlink(target, tmp_path / "link")
    with pytest.raises(UnsafePath):
        atomic_write_private(tmp_path / "link", b"x")
    assert target.read_text() == "keep"
    atomic_write_private(tmp_path / "ok", b"x")
    assert (tmp_path / "ok").stat().st_mode & 0o777 == 0o600


def test_create_private_file_exclusive_nofollow(tmp_path: Path) -> None:
    os.symlink(tmp_path / "nowhere", tmp_path / "dangling")
    with pytest.raises(FileExistsError):
        create_private_file(tmp_path / "dangling", b"x")
    assert not (tmp_path / "nowhere").exists()


def test_remove_owned_tree_requires_marker_and_containment(tmp_path: Path) -> None:
    parent = tmp_path / "parent"
    owned = make_owned_tempdir(parent, "t-")
    (owned / "ro").mkdir()
    (owned / "ro" / "f").write_text("x")
    (owned / "ro").chmod(0o500)  # read-only snapshot-like directory
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "keep").write_text("keep")
    os.symlink(victim, owned / "link")
    remove_owned_tree(owned, allowed_parent=parent)
    assert not owned.exists()
    assert (victim / "keep").exists()  # symlink unlinked, never followed
    unmarked = parent / "unmarked"
    unmarked.mkdir()
    with pytest.raises(UnsafePath, match="marker"):
        remove_owned_tree(unmarked, allowed_parent=parent)
    with pytest.raises(UnsafePath, match="outside"):
        remove_owned_tree(victim, allowed_parent=parent)
    with pytest.raises(UnsafePath):
        remove_owned_tree(parent, allowed_parent=parent)
