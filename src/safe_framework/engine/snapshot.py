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


# ----------------------------------------------------------------- artifact / image snapshots (M3)


def tree_entries(src: Path, max_file_bytes: int) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Manifest entries for a file or directory tree (same format as Git snapshots).

    Symbolic links are recorded (target text), never followed or materialized; special files are
    skipped. Used both for target identity (hash only) and for creating the snapshot copy.
    """
    entries: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    st = os.lstat(src)
    if stat.S_ISREG(st.st_mode):
        items = [(src, src.name)]
    else:
        items = []
        for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
            dirnames.sort()
            for name in sorted(filenames) + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]:
                full = Path(dirpath) / name
                items.append((full, os.path.relpath(full, src)))
    for full, rel in items:
        lst = os.lstat(full)
        if stat.S_ISLNK(lst.st_mode):
            entries.append(
                {"kind": "symlink", "mode": "120000", "target": os.readlink(full), "path": rel, "followed": False}
            )
            continue
        if not stat.S_ISREG(lst.st_mode):
            skipped.append({"path": rel[:200], "reason": "not a regular file"})
            continue
        if lst.st_size > max_file_bytes:
            skipped.append({"path": rel, "reason": f"file larger than {max_file_bytes} bytes"})
            continue
        h = hashlib.sha256()
        with open(full, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        entries.append(
            {
                "kind": "file",
                "mode": "100755" if lst.st_mode & 0o100 else "100644",
                "sha256": h.hexdigest(),
                "size": lst.st_size,
                "path": rel,
            }
        )
    return entries, skipped


def create_tree_snapshot(
    src: Path, assessment_dir: Path, quota: QuotaTracker, max_file_bytes: int, *, label: dict[str, Any]
) -> SnapshotResult:
    """Read-only copy of an artifact or image layout, verified file by file against its manifest."""
    snap = assessment_dir / "snapshot"
    if os.path.lexists(snap):
        raise IntegrityViolation("snapshot directory already exists")
    os.mkdir(snap, PRIVATE_DIR_MODE)
    entries, skipped = tree_entries(src, max_file_bytes)
    quota.charge(sum(int(e.get("size", 0)) for e in entries))
    base = src if src.is_dir() else src.parent
    total = files = 0
    for e in entries:
        if e["kind"] != "file":
            continue
        with open(base / e["path"], "rb") as fh:
            data = fh.read(max_file_bytes + 1)
        if hashlib.sha256(data).hexdigest() != e["sha256"]:
            raise IntegrityViolation(f"artifact changed while it was being copied: {e['path']}")
        write_contained(snap, e["path"], data, mode=0o700 if e["mode"] == "100755" else 0o600)
        total += len(data)
        files += 1
    digest = manifest_hash(entries)
    manifest = {**label, "sha256": digest, "entries": sorted(entries, key=lambda x: x["path"]), "skipped": skipped}
    atomic_write_private(assessment_dir / MANIFEST_NAME, json.dumps(manifest, sort_keys=True).encode())
    make_read_only(snap)
    return SnapshotResult(digest, files, total, entries, skipped)


# ------------------------------------------------------------------------------ Git history view (M7)
HISTORY_DIR = "history"
HISTORY_MAX_BYTES = 256 * 1024 * 1024
HISTORY_MAX_BLOBS = 200_000


@dataclass
class HistoryView:
    commits: int
    blobs_total: int
    blobs_staged: int
    bytes_staged: int
    skipped: dict[str, int]
    truncated: bool

    def summary(self) -> dict[str, Any]:
        return {
            "commits": self.commits,
            "historical_blobs": self.blobs_total,
            "staged": self.blobs_staged,
            "bytes_staged": self.bytes_staged,
            "skipped": self.skipped,
            "truncated": self.truncated,
        }


def create_history_view(
    repo: Path,
    commit: str,
    assessment_dir: Path,
    quota: QuotaTracker,
    max_file_bytes: int,
    *,
    max_total_bytes: int = HISTORY_MAX_BYTES,
) -> HistoryView:
    """Stage every blob reachable from ``commit`` that is **not** in the snapshot, for secret scanning.

    Read only through hardened Git plumbing on the object database (``rev-list --objects`` and
    ``cat-file --batch`` with system/global configuration, hooks, fsmonitor, protocols and replace objects
    disabled): no checkout, no diff/textconv/filters, no repository-configured program runs. Blobs are
    written as ``blobs/<id>`` with a manifest mapping each blob to the historical paths that named it. The
    view is limited (bytes, blob count, per-file size) and made read-only; truncation is recorded, never
    hidden.
    """
    hist = assessment_dir / HISTORY_DIR
    if os.path.lexists(hist):
        raise IntegrityViolation("history directory already exists")
    os.mkdir(hist, PRIVATE_DIR_MODE)
    os.mkdir(hist / "blobs", PRIVATE_DIR_MODE)
    current = {t[2] for t in _ls_tree(repo, commit) if t[1] == "blob"}
    res = subprocess.run(
        [*git_base_args(repo), "rev-list", "--objects", "--no-object-names", commit],
        capture_output=True,
        env=git_env(),
        stdin=subprocess.DEVNULL,
        timeout=600,
        check=False,
    )
    named = subprocess.run(
        [*git_base_args(repo), "rev-list", "--objects", commit],
        capture_output=True,
        env=git_env(),
        stdin=subprocess.DEVNULL,
        timeout=600,
        check=False,
    )
    commits = subprocess.run(
        [*git_base_args(repo), "rev-list", "--count", commit],
        capture_output=True,
        env=git_env(),
        stdin=subprocess.DEVNULL,
        timeout=600,
        check=False,
    )
    if res.returncode != 0 or named.returncode != 0 or commits.returncode != 0:
        raise ValidationFailed("git rev-list failed for the pinned commit")
    paths: dict[str, set[str]] = {}
    for line in named.stdout.decode("utf-8", "surrogateescape").splitlines():
        obj, _, name = line.partition(" ")
        if name:
            paths.setdefault(obj, set()).add(name[:500])
    candidates = [o for o in res.stdout.decode().split() if o not in current]
    proc = subprocess.Popen(
        [*git_base_args(repo), "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=git_env(),
    )
    out, _ = proc.communicate("\n".join(candidates).encode() + b"\n", timeout=600)
    blobs = []
    for line in out.decode().splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] == "blob":
            blobs.append((parts[0], int(parts[2])))
    skipped = {"larger_than_file_limit": 0, "budget_exhausted": 0, "count_limit": 0}
    staged = 0
    total = 0
    truncated = False
    manifest: dict[str, list[str]] = {}
    reader = subprocess.Popen(
        [*git_base_args(repo), "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=git_env(),
    )
    try:
        for obj, size in sorted(blobs):
            if size > max_file_bytes:
                skipped["larger_than_file_limit"] += 1
                continue
            if staged >= HISTORY_MAX_BLOBS:
                skipped["count_limit"] += 1
                truncated = True
                continue
            if total + size > max_total_bytes:
                skipped["budget_exhausted"] += 1
                truncated = True
                continue
            quota.charge(size)
            data = _read_blob(reader, obj, max_file_bytes)
            write_contained(hist / "blobs", obj, data, mode=0o600)
            manifest[obj] = sorted(paths.get(obj, set()))
            staged += 1
            total += len(data)
    finally:
        if reader.stdin is not None:
            reader.stdin.close()
        reader.wait(timeout=30)
        if reader.stdout is not None:
            reader.stdout.close()
    view = HistoryView(int(commits.stdout.strip() or 0), len(blobs), staged, total, skipped, truncated)
    atomic_write_private(
        hist / "manifest.json",
        json.dumps({"commit": commit, "summary": view.summary(), "blobs": manifest}, sort_keys=True).encode(),
    )
    make_read_only(hist)
    return view
