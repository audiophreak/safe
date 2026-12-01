"""Target registry: explicit registration of authorized repositories (UI-03, DATA-02).

A target is a Git repository root registered by the owner with an attestation. It is stored as
its resolved real path together with its device/inode identity; every later use re-verifies both
so that a directory swapped for a symlink (or a different directory) after registration is
refused. Assessments never read the live tree: they read an immutable snapshot built from Git
objects (see :mod:`safe_framework.engine.snapshot`).
"""

from __future__ import annotations

import os
import re
import shutil
import sqlite3
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

from safe_framework.errors import (
    Conflict,
    ContainmentViolation,
    IntegrityViolation,
    NotFound,
    PrerequisiteMissing,
    ValidationFailed,
)
from safe_framework.fsutil import is_within
from safe_framework.paths import Layout
from safe_framework.store.repo import append_event, new_id, tx
from safe_framework.timeutil import now_iso

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
ATTESTATION = (
    "The owner attests that they are authorized to assess this repository and that SAFE may create "
    "a private snapshot of its committed content."
)
GIT_TIMEOUT = 60


def git_executable() -> str:
    exe = shutil.which("git")
    if not exe:
        raise PrerequisiteMissing("git is required but was not found on PATH")
    return exe


def git_env() -> dict[str, str]:
    """Hardened environment: no system/global config, no prompts, no optional locks."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/nonexistent"),
        "LANG": "C",
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_ATTR_NOSYSTEM": "1",
    }
    return env


def git_base_args(repo: Path) -> list[str]:
    # Neutralize repository-local settings that could execute programs.
    return [
        git_executable(),
        "-C",
        str(repo),
        "-c",
        "core.fsmonitor=false",
        "-c",
        f"core.hooksPath={os.devnull}",
        "-c",
        "protocol.allow=never",
        "-c",
        "core.untrackedCache=false",
    ]


def run_git(repo: Path, args: list[str], *, max_output: int = 1024 * 1024) -> str:
    try:
        res = subprocess.run(
            [*git_base_args(repo), *args],
            capture_output=True,
            timeout=GIT_TIMEOUT,
            env=git_env(),
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ValidationFailed("git command timed out") from exc
    if res.returncode != 0:
        raise ValidationFailed(f"git {args[0]} failed: {res.stderr.decode(errors='replace').strip()[:200]}")
    if len(res.stdout) > max_output:
        raise ValidationFailed("git output exceeded the safety limit")
    return res.stdout.decode(errors="replace")


@dataclass(frozen=True)
class Target:
    id: str
    name: str
    path: str
    st_dev: int
    st_ino: int
    ai_allowed: bool
    registered_at: str

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> Target:
        return cls(
            id=row["id"],
            name=row["name"],
            path=row["path"],
            st_dev=int(row["st_dev"]),
            st_ino=int(row["st_ino"]),
            ai_allowed=bool(row["ai_allowed"]),
            registered_at=row["registered_at"],
        )

    def public_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "name": self.name,
            "path": self.path,
            "ai_allowed": self.ai_allowed,
            "registered_at": self.registered_at,
        }


def _validate_repo_root(path: Path, layout: Layout) -> os.stat_result:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValidationFailed("target must be a real directory (not a symlink)")
    if st.st_uid != os.getuid():
        raise ContainmentViolation("target directory is owned by another user")
    home = Path(os.path.realpath(Path.home()))
    if path in (Path("/"), home):
        raise ValidationFailed("refusing to register the filesystem root or the home directory itself")
    for private in (layout.state_dir, layout.evidence_dir):
        if is_within(private, path) or is_within(path, private):
            raise ContainmentViolation("target must not overlap SAFE's private state or evidence directories")
    toplevel = run_git(path, ["rev-parse", "--show-toplevel"]).strip()
    if os.path.realpath(toplevel) != str(path):
        raise ValidationFailed("target must be the root of a Git repository")
    return st


def register_target(
    conn: sqlite3.Connection,
    layout: Layout,
    raw_path: str,
    name: str,
    *,
    attested: bool,
    ai_allowed: bool = False,
    allowed_roots: tuple[str, ...] | None = None,
    actor: str = "cli",
) -> Target:
    """Register a repository. ``allowed_roots`` (API registrations) confines the path."""
    if not attested:
        raise ValidationFailed("registration requires the owner attestation (--attest)")
    if not NAME_RE.match(name):
        raise ValidationFailed("target name must match ^[a-z0-9][a-z0-9._-]{0,62}$")
    if "\x00" in raw_path or not raw_path.strip():
        raise ValidationFailed("invalid path")
    candidate = Path(raw_path).expanduser()
    if allowed_roots is not None:
        if not allowed_roots:
            raise ContainmentViolation(
                "target registration through the API is disabled; use `safe target add` or configure "
                "targets.api_registration_roots"
            )
        if not candidate.is_absolute():
            raise ValidationFailed("API registrations require an absolute path")
        resolved = Path(os.path.realpath(candidate))
        if not any(is_within(Path(os.path.realpath(r)), resolved) for r in allowed_roots):
            raise ContainmentViolation("path resolves outside the configured registration roots")
    if not candidate.is_absolute():
        candidate = Path.cwd() / candidate
    path = Path(os.path.realpath(candidate))
    if not path.exists():
        raise NotFound("target path does not exist")
    st = _validate_repo_root(path, layout)
    tid = new_id("tgt")
    with tx(conn):
        clash = conn.execute(
            "SELECT name, path FROM targets WHERE status = 'active' AND (name = ? OR path = ?)", (name, str(path))
        ).fetchone()
        if clash is not None:
            raise Conflict("a target with this name or path is already registered")
        conn.execute(
            "INSERT INTO targets(id, name, path, st_dev, st_ino, status, ai_allowed, attestation, registered_at)"
            " VALUES (?,?,?,?,?,'active',?,?,?)",
            (tid, name, str(path), st.st_dev, st.st_ino, int(ai_allowed), ATTESTATION, now_iso()),
        )
        append_event(
            conn, None, "service", {"action": "target_registered", "target_id": tid, "name": name, "actor": actor}
        )
    return get_target(conn, tid)


def get_target(conn: sqlite3.Connection, ref: str) -> Target:
    row = conn.execute("SELECT * FROM targets WHERE status = 'active' AND (id = ? OR name = ?)", (ref, ref)).fetchone()
    if row is None:
        raise NotFound(f"no registered target {ref!r}")
    return Target.from_row(row)


def list_targets(conn: sqlite3.Connection) -> list[Target]:
    return [Target.from_row(r) for r in conn.execute("SELECT * FROM targets WHERE status='active' ORDER BY name")]


def remove_target(conn: sqlite3.Connection, ref: str) -> Target:
    """Soft-remove: the record is kept for history; the repository itself is never touched."""
    t = get_target(conn, ref)
    with tx(conn):
        active = conn.execute(
            "SELECT count(*) FROM assessments WHERE target_id = ? AND state IN ('QUEUED','PREPARING','RUNNING',"
            "'WAITING_FOR_APPROVAL','WAITING_FOR_DEPENDENCY','STOP_REQUESTED','STOPPING')",
            (t.id,),
        ).fetchone()[0]
        if active:
            raise Conflict("target has an active assessment; stop it first")
        conn.execute("UPDATE targets SET status='removed', removed_at=? WHERE id=?", (now_iso(), t.id))
        append_event(conn, None, "service", {"action": "target_removed", "target_id": t.id})
    return t


def verify_target(target: Target) -> Path:
    """Re-verify the registered path still denotes the same real directory (no swap/symlink)."""
    path = Path(target.path)
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        raise IntegrityViolation("registered target path no longer exists") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise IntegrityViolation("registered target path was replaced (symlink or non-directory)")
    if (st.st_dev, st.st_ino) != (target.st_dev, target.st_ino):
        raise IntegrityViolation("registered target path now refers to a different directory; re-register it")
    if os.path.realpath(path) != str(path):
        raise IntegrityViolation("registered target path now traverses a symlink")
    return path


def resolve_commit(target: Target, ref: str = "HEAD") -> str:
    if not re.match(r"^[A-Za-z0-9._/@{}^~-]{1,200}$", ref) or ref.startswith("-"):
        raise ValidationFailed("invalid Git ref")
    path = verify_target(target)
    out = run_git(path, ["rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"]).strip()
    if not re.fullmatch(r"[0-9a-f]{40}([0-9a-f]{24})?", out):
        raise ValidationFailed("could not resolve the Git ref to a commit")
    return out
