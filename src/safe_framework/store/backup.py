"""Backup, verification, restore and controlled deletion of SAFE's private data (M11 C6, G-06, DATA-03).

* **Backup** (``safe backup create DEST``): a consistent copy of the state database through SQLite's online backup API
  (safe while the service runs), the configuration, the imported standards catalogs and every assessment's evidence
  directory, with a manifest of
  SHA-256 hashes. The destination is a new private directory (0700/0600) outside SAFE's own directories. Secrets are
  not added: the database holds no credentials (DATA-05) and the CLI token / run directory are not copied.
* **Verify** (``safe backup verify DIR``): every file against the manifest and ``PRAGMA integrity_check``.
* **Restore** (``safe backup restore DIR``): refused while the service or any assessment runs. The current database,
  configuration and evidence are **moved to a quarantine directory** (never deleted), then the verified backup is
  copied in. ``safe verify`` checks every restored assessment afterwards.
* **Purge** (``safe assessment purge ID``): owner-only. A finished assessment's evidence directory is moved to the
  quarantine; the database keeps the record and marks it purged (reports and ``safe verify`` say so). Nothing is
  removed with a recursive delete; emptying the quarantine is the owner's own, explicit action.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from safe_framework.errors import Conflict, IntegrityViolation, NotFound, ValidationFailed
from safe_framework.fsutil import atomic_write_private, ensure_private_dir

FORMAT = "safe-backup/1"
MANIFEST = "backup-manifest.json"
ACTIVE_STATES = (
    "QUEUED",
    "PREPARING",
    "RUNNING",
    "WAITING_FOR_APPROVAL",
    "WAITING_FOR_DEPENDENCY",
    "STOP_REQUESTED",
    "STOPPING",
)


def _stamp() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _inside(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
    except ValueError:
        return False
    return True


def _copy_tree(src: Path, dst: Path, files: list[dict[str, Any]], rel_base: Path) -> None:
    """Copy regular files and directories only (symlinks are refused: evidence never contains them)."""
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        d = Path(dirpath)
        target = dst / d.relative_to(src)
        target.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(target, 0o700)
        for name in dirnames:
            if (d / name).is_symlink():
                raise IntegrityViolation(f"symlink in SAFE data: {d / name}")
        for name in filenames:
            p = d / name
            st = os.lstat(p)
            if not stat.S_ISREG(st.st_mode):
                raise IntegrityViolation(f"not a regular file in SAFE data: {p}")
            out = target / name
            shutil.copyfile(p, out, follow_symlinks=False)
            os.chmod(out, 0o600)
            files.append(
                {
                    "path": str(out.relative_to(rel_base)),
                    "sha256": _sha256(out),
                    "size": st.st_size,
                    "mode": st.st_mode & 0o777,
                }
            )


def create_backup(layout: Any, dest: Path) -> dict[str, Any]:
    dest = Path(dest).expanduser()
    if dest.exists():
        raise Conflict(f"{dest} exists; a backup goes into a new directory")
    for own in (layout.state_dir, layout.evidence_dir):
        if _inside(dest, own) or _inside(own, dest):
            raise ValidationFailed("the backup destination must be outside SAFE's state and evidence directories")
    dest.mkdir(mode=0o700, parents=True)
    os.chmod(dest, 0o700)
    files: list[dict[str, Any]] = []
    src = sqlite3.connect(f"file:{layout.db_file}?mode=ro", uri=True)
    out = sqlite3.connect(dest / "state.db")
    try:
        src.backup(out)  # consistent snapshot even while the service writes (SQLite online backup)
    finally:
        out.close()
        src.close()
    os.chmod(dest / "state.db", 0o600)
    files.append({"path": "state.db", "sha256": _sha256(dest / "state.db"), "size": (dest / "state.db").stat().st_size})
    if layout.config_file.exists():
        shutil.copyfile(layout.config_file, dest / "config.yaml", follow_symlinks=False)
        os.chmod(dest / "config.yaml", 0o600)
        files.append(
            {"path": "config.yaml", "sha256": _sha256(dest / "config.yaml"), "size": layout.config_file.stat().st_size}
        )
    ev = Path(layout.evidence_dir)
    if ev.is_dir():
        _copy_tree(ev, dest / "evidence", files, dest)
    std = Path(layout.state_dir) / "standards"  # imported official catalogs pinned by assessments
    if std.is_dir():
        _copy_tree(std, dest / "standards", files, dest)
    manifest = {"format": FORMAT, "created_at": _stamp(), "files": sorted(files, key=lambda f: f["path"])}
    atomic_write_private(dest / MANIFEST, json.dumps(manifest, indent=1, sort_keys=True).encode())
    return {"backup": str(dest), "files": len(files), "bytes": sum(int(f["size"]) for f in files)}


def verify_backup(path: Path) -> dict[str, Any]:
    path = Path(path).expanduser()
    try:
        manifest = json.loads((path / MANIFEST).read_text())
    except FileNotFoundError as exc:
        raise NotFound(f"no {MANIFEST} in {path}") from exc
    if manifest.get("format") != FORMAT:
        raise ValidationFailed(f"unsupported backup format {manifest.get('format')!r}")
    bad = []
    for f in manifest["files"]:
        p = path / f["path"]
        if p.is_symlink() or not p.is_file() or _sha256(p) != f["sha256"]:
            bad.append(f["path"])
    listed = {f["path"] for f in manifest["files"]} | {MANIFEST}
    extra = sorted(
        str(p.relative_to(path)) for p in path.rglob("*") if p.is_file() and str(p.relative_to(path)) not in listed
    )
    try:
        conn = sqlite3.connect(f"file:{path / 'state.db'}?mode=ro", uri=True)
        try:
            integrity = str(conn.execute("PRAGMA integrity_check").fetchone()[0])
        finally:
            conn.close()
    except sqlite3.DatabaseError as exc:
        integrity = f"not a valid database ({exc})"
    ok = not bad and not extra and integrity == "ok"
    return {
        "backup": str(path),
        "verified": ok,
        "files": len(manifest["files"]),
        "mismatched": bad,
        "unlisted": extra,
        "sqlite_integrity": integrity,
    }


def _quarantine(layout: Any, label: str) -> Path:
    q = Path(layout.state_dir) / "quarantine" / f"{label}-{_stamp()}"
    ensure_private_dir(q)
    return q


def _move(src: Path, dst: Path) -> None:
    """Rename within the filesystem; read-only directories (snapshots) are made owner-writable only at their top."""
    try:
        os.rename(src, dst)
    except PermissionError:
        mode = os.lstat(src).st_mode
        os.chmod(src, stat.S_IMODE(mode) | stat.S_IWUSR)
        os.rename(src, dst)
        os.chmod(dst, stat.S_IMODE(mode))


def restore_backup(layout: Any, path: Path, *, service_running: bool) -> dict[str, Any]:
    path = Path(path).expanduser()
    if service_running:
        raise Conflict("stop the SAFE service before restoring (`safe shutdown`)")
    check = verify_backup(path)
    if not check["verified"]:
        raise IntegrityViolation("the backup does not verify; nothing was changed")
    if Path(layout.db_file).exists():
        conn = sqlite3.connect(f"file:{layout.db_file}?mode=ro", uri=True)
        try:
            marks = ",".join("?" * len(ACTIVE_STATES))
            active = conn.execute(
                f"SELECT count(*) FROM assessments WHERE state IN ({marks})",  # noqa: S608 - fixed placeholders
                ACTIVE_STATES,
            ).fetchone()[0]
        finally:
            conn.close()
        if active:
            raise Conflict("an assessment is active; stop it before restoring")
    q = _quarantine(layout, "before-restore")
    moved = []
    for name in ("state.db", "state.db-wal", "state.db-shm", "config.yaml"):
        p = Path(layout.state_dir) / name
        if p.exists():
            _move(p, q / name)
            moved.append(name)
    ev = Path(layout.evidence_dir)
    if ev.exists():
        _move(ev, q / "evidence")
        moved.append("evidence")
    std = Path(layout.state_dir) / "standards"
    if std.exists() and (path / "standards").is_dir():
        _move(std, q / "standards")
        moved.append("standards")
    shutil.copyfile(path / "state.db", layout.db_file, follow_symlinks=False)
    os.chmod(layout.db_file, 0o600)
    if (path / "config.yaml").is_file():
        shutil.copyfile(path / "config.yaml", layout.config_file, follow_symlinks=False)
        os.chmod(layout.config_file, 0o600)
    ensure_private_dir(ev)
    if (path / "evidence").is_dir():
        files: list[dict[str, Any]] = []
        _copy_tree(path / "evidence", ev, files, ev)
        _restore_modes(path, ev)
    if (path / "standards").is_dir():
        _copy_tree(path / "standards", std, [], std)
    return {"restored_from": str(path), "previous_data_quarantined_in": str(q), "moved": moved}


def _restore_modes(backup: Path, ev: Path) -> None:
    """Snapshots were read-only before the backup; make them read-only again (their manifests record modes)."""
    manifest = json.loads((backup / MANIFEST).read_text())
    for f in manifest["files"]:
        if f["path"].startswith("evidence/") and "mode" in f:
            p = ev / f["path"][len("evidence/") :]
            if p.is_file() and f["mode"] in (0o400, 0o500):
                os.chmod(p, f["mode"])


def purge_assessment(layout: Any, conn: sqlite3.Connection, assessment_id: str) -> dict[str, Any]:
    """Move one finished assessment's evidence to the quarantine (caller holds the write transaction and audits)."""
    row = conn.execute("SELECT state FROM assessments WHERE id=?", (assessment_id,)).fetchone()
    if row is None:
        raise NotFound(f"no assessment {assessment_id}")
    if row["state"] in ACTIVE_STATES:
        raise Conflict("the assessment is active; stop it first")
    for table in ("ai_sessions", "dynamic_sessions"):
        busy = conn.execute(
            f"SELECT count(*) FROM {table} WHERE assessment_id=? AND state IN ('RUNNING','PREPARING')",  # noqa: S608
            (assessment_id,),
        ).fetchone()[0]
        if busy:
            raise Conflict(f"a {table[:-1].replace('_', ' ')} of this assessment is running")
    if conn.execute("SELECT 1 FROM purged_assessments WHERE assessment_id=?", (assessment_id,)).fetchone():
        raise Conflict("the assessment was already purged")
    src = Path(layout.assessment_dir(assessment_id))
    q = _quarantine(layout, f"purged-{assessment_id}")
    if src.exists():
        _move(src, q / assessment_id)
    conn.execute(
        "INSERT INTO purged_assessments(assessment_id, quarantine_path, purged_at) VALUES (?,?,?)",
        (assessment_id, str(q), _stamp()),
    )
    return {"assessment_id": assessment_id, "quarantine": str(q), "evidence_moved": src.exists() is False}
