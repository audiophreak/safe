"""Immutable target snapshots built from Git objects.

The snapshot is read straight from the object database (``git ls-tree`` + ``git cat-file
--batch``) instead of ``git archive`` or a checkout, so no repository-configured filters, hooks or
attributes can execute code, and no working-tree state leaks in. Files are written through
fd-relative, ``O_NOFOLLOW``/``O_EXCL`` operations below a fresh private directory and are made
read-only afterwards.

* Symlinks are **recorded, never created** (a symlink to ``~/.ssh`` cannot be followed).
* Submodules are recorded as not snapshotted.
* Unsafe names (absolute, ``..``, ``.git`` components) and case-insensitive collisions are
  recorded as skipped.

The snapshot hash covers a canonical manifest of every entry; resume re-verifies every file.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from safe_framework.errors import IntegrityViolation, ValidationFailed
from safe_framework.fsutil import (
    PRIVATE_DIR_MODE,
    UnsafePath,
    atomic_write_private,
    ensure_private_dir,
    read_contained,
    validate_relpath,
    write_contained,
)
from safe_framework.policy.resources import QuotaTracker
from safe_framework.policy.targets import git_base_args, git_env

MANIFEST_NAME = "snapshot-manifest.json"


@dataclass
class SnapshotResult:
    sha256: str
    files: int
    bytes: int
    entries: list[dict[str, Any]] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        kinds: dict[str, int] = {}
        for e in self.entries:
            kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1
        return {
            "sha256": self.sha256,
            "files": self.files,
            "bytes": self.bytes,
            "entry_kinds": kinds,
            "skipped": len(self.skipped),
        }


def _ls_tree(repo: Path, commit: str) -> list[tuple[str, str, str, int, str]]:
    res = subprocess.run(
        [*git_base_args(repo), "ls-tree", "-r", "-z", "-l", "--full-tree", commit],
        capture_output=True,
        env=git_env(),
        stdin=subprocess.DEVNULL,
        timeout=120,
        check=False,
    )
    if res.returncode != 0:
        raise ValidationFailed("git ls-tree failed for the pinned commit")
    out = []
    for rec in res.stdout.split(b"\0"):
        if not rec:
            continue
        meta, _, path_b = rec.partition(b"\t")
        mode, typ, obj, size = meta.decode().split(None, 3)
        out.append((mode, typ, obj, int(size) if size.strip() != "-" else 0, path_b.decode("utf-8", "surrogateescape")))
    return out


def _entry_line(e: dict[str, Any]) -> str:
    return f"{e['kind']}\t{e['mode']}\t{e.get('sha256') or e.get('target') or e.get('object')}\t{e['path']}\n"


def manifest_hash(entries: list[dict[str, Any]]) -> str:
    h = hashlib.sha256()
    for e in sorted(entries, key=lambda x: x["path"]):
        h.update(_entry_line(e).encode("utf-8", "surrogateescape"))
    return h.hexdigest()


def create_snapshot(
    repo: Path, commit: str, assessment_dir: Path, quota: QuotaTracker, max_file_bytes: int
) -> SnapshotResult:
    snap = assessment_dir / "snapshot"
    if os.path.lexists(snap):
        raise IntegrityViolation("snapshot directory already exists")
    os.mkdir(snap, PRIVATE_DIR_MODE)
    entries: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    tree = _ls_tree(repo, commit)
    blobs = [t for t in tree if t[1] == "blob" and t[0] in ("100644", "100755")]
    quota.charge(sum(min(t[3], max_file_bytes) for t in blobs))
    proc = subprocess.Popen(
        [*git_base_args(repo), "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=git_env(),
    )
    if proc.stdin is None or proc.stdout is None:  # pragma: no cover - guaranteed by PIPE
        raise ValidationFailed("git cat-file pipes unavailable")
    total = 0
    files = 0
    seen_lower: set[str] = set()
    try:
        for mode, typ, obj, size, path in tree:
            if typ == "commit":
                entries.append({"kind": "submodule", "mode": mode, "object": obj, "path": path})
                continue
            try:
                parts = validate_relpath(path)
                if any(p.lower() == ".git" for p in parts):
                    raise UnsafePath(".git path component")
            except UnsafePath as exc:
                skipped.append({"path": path[:200], "reason": f"unsafe path: {exc.message}"})
                continue
            if path.lower() in seen_lower:
                skipped.append({"path": path, "reason": "case-insensitive name collision"})
                continue
            if mode == "120000":
                target = _read_blob(proc, obj, 4096)
                entries.append(
                    {
                        "kind": "symlink",
                        "mode": mode,
                        "target": target.decode("utf-8", "replace"),
                        "path": path,
                        "followed": False,
                    }
                )
                seen_lower.add(path.lower())
                continue
            if typ != "blob" or mode not in ("100644", "100755"):
                skipped.append({"path": path, "reason": f"unsupported entry mode {mode}"})
                continue
            if size > max_file_bytes:
                skipped.append({"path": path, "reason": f"file larger than {max_file_bytes} bytes"})
                continue
            data = _read_blob(proc, obj, max_file_bytes)
            try:
                write_contained(snap, path, data, mode=0o700 if mode == "100755" else 0o600)
            except (FileExistsError, UnsafePath) as exc:
                skipped.append({"path": path, "reason": f"not written: {exc.__class__.__name__}"})
                continue
            seen_lower.add(path.lower())
            entries.append(
                {
                    "kind": "file",
                    "mode": mode,
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "size": len(data),
                    "path": path,
                }
            )
            total += len(data)
            files += 1
    finally:
        proc.stdin.close()
        proc.wait(timeout=30)
        proc.stdout.close()
    digest = manifest_hash(entries)
    manifest = {
        "commit": commit,
        "sha256": digest,
        "entries": sorted(entries, key=lambda e: e["path"]),
        "skipped": skipped,
    }
    atomic_write_private(assessment_dir / MANIFEST_NAME, json.dumps(manifest, sort_keys=True).encode())
    make_read_only(snap)
    return SnapshotResult(digest, files, total, entries, skipped)


def _read_blob(proc: subprocess.Popen[bytes], obj: str, limit: int) -> bytes:
    if proc.stdin is None or proc.stdout is None:  # pragma: no cover - guaranteed by PIPE
        raise ValidationFailed("git cat-file pipes unavailable")
    proc.stdin.write(obj.encode() + b"\n")
    proc.stdin.flush()
    header = proc.stdout.readline().decode().split()
    if len(header) != 3 or header[1] == "missing":
        raise ValidationFailed("git object missing while snapshotting")
    size = int(header[2])
    if size > limit:
        raise ValidationFailed("git object exceeds the size limit")
    data = proc.stdout.read(size)
    proc.stdout.read(1)  # trailing LF
    return data


def make_read_only(root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        for name in filenames:
            p = os.path.join(dirpath, name)
            st = os.lstat(p)
            if stat.S_ISREG(st.st_mode):
                os.chmod(p, 0o500 if st.st_mode & 0o100 else 0o400)
        for name in dirnames:
            p = os.path.join(dirpath, name)
            if not os.path.islink(p):
                os.chmod(p, 0o500)
    os.chmod(root, 0o500)


def verify_snapshot(assessment_dir: Path, expected_sha256: str, max_file_bytes: int) -> None:
    """Re-verify the manifest hash, every file's content and that no extra files exist."""
    snap = assessment_dir / "snapshot"
    try:
        raw = read_contained(assessment_dir, MANIFEST_NAME, max_bytes=64 * 1024 * 1024)
    except (FileNotFoundError, UnsafePath) as exc:
        raise IntegrityViolation("snapshot manifest is missing or unsafe") from exc
    manifest = json.loads(raw)
    entries = manifest.get("entries", [])
    if manifest_hash(entries) != expected_sha256 or manifest.get("sha256") != expected_sha256:
        raise IntegrityViolation("snapshot manifest does not match the recorded snapshot hash")
    expected_files = {e["path"]: e for e in entries if e["kind"] == "file"}
    for path, e in expected_files.items():
        try:
            data = read_contained(snap, path, max_bytes=max_file_bytes)
        except (FileNotFoundError, UnsafePath) as exc:
            raise IntegrityViolation(f"snapshot file missing or replaced: {path}") from exc
        if hashlib.sha256(data).hexdigest() != e["sha256"]:
            raise IntegrityViolation(f"snapshot file content changed: {path}")
    for dirpath, dirnames, filenames in os.walk(snap, followlinks=False):
        for name in dirnames:
            if os.path.islink(os.path.join(dirpath, name)):
                raise IntegrityViolation("unexpected symlink in snapshot")
        for name in filenames:
            rel = os.path.relpath(os.path.join(dirpath, name), snap)
            if rel not in expected_files:
                raise IntegrityViolation(f"unexpected file in snapshot: {rel}")


def ensure_assessment_dirs(assessment_dir: Path) -> None:
    ensure_private_dir(assessment_dir)
    for sub in ("evidence", "tmp", "quarantine"):
        ensure_private_dir(assessment_dir / sub)
