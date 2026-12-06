"""Target registry: explicit registration of authorized repositories (UI-03, DATA-02).

A target is a Git repository root registered by the owner with an attestation. It is stored as
its resolved real path together with its device/inode identity; every later use re-verifies both
so that a directory swapped for a symlink (or a different directory) after registration is
refused. Assessments never read the live tree: they read an immutable snapshot built from Git
objects (see :mod:`safe_framework.engine.snapshot`).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safe_framework.errors import (
    Conflict,
    ContainmentViolation,
    IntegrityViolation,
    NotFound,
    PrerequisiteMissing,
    SafeError,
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
    kind: str = "source_repository"
    identity: dict[str, Any] | None = None
    identity_sha256: str | None = None

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> Target:
        keys = row.keys()
        ident = row["identity_json"] if "identity_json" in keys else None
        return cls(
            id=row["id"],
            name=row["name"],
            path=row["path"],
            st_dev=int(row["st_dev"]),
            st_ino=int(row["st_ino"]),
            ai_allowed=bool(row["ai_allowed"]),
            registered_at=row["registered_at"],
            kind=row["kind"] if "kind" in keys else "source_repository",
            identity=json.loads(ident) if ident else None,
            identity_sha256=row["identity_sha256"] if "identity_sha256" in keys else None,
        )

    def public_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "name": self.name,
            "kind": self.kind,
            "path": self.path,
            "ai_allowed": self.ai_allowed,
            "registered_at": self.registered_at,
            "identity": self.identity,
            "identity_sha256": self.identity_sha256,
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
    kind: str = "source_repository",
    ref: str | None = None,
    image_ref: str | None = None,
) -> Target:
    """Register a target. ``allowed_roots`` (API registrations) confines the path.

    Kinds (AC-M3-07): ``source_repository`` (working repository, any ref per assessment),
    ``git_revision`` (a ref pinned to its commit at registration), ``artifact`` (file or bundle,
    content-tree SHA-256) and ``container_image`` (OCI image layout, manifest digest of a tag).
    """
    if kind not in TARGET_KINDS:
        raise ValidationFailed(f"target kind must be one of {', '.join(TARGET_KINDS)}")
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
    identity: dict[str, Any] | None = None
    if kind in ("source_repository", "git_revision"):
        st = _validate_repo_root(path, layout)
        if kind == "git_revision":
            if not ref:
                raise ValidationFailed("a git_revision target needs --ref (tag, branch or commit)")
            identity = git_revision_identity(path, ref)
    else:
        st = _validate_plain_target(path, layout, allow_file=kind == "artifact")
        identity = artifact_identity(path) if kind == "artifact" else container_identity(path, image_ref)
    ident_json = json.dumps(identity, sort_keys=True) if identity is not None else None
    ident_sha = hashlib.sha256(ident_json.encode()).hexdigest() if ident_json else None
    tid = new_id("tgt")
    with tx(conn):
        clash = conn.execute(
            "SELECT name, path FROM targets WHERE status = 'active' AND (name = ? OR path = ?)", (name, str(path))
        ).fetchone()
        if clash is not None:
            raise Conflict("a target with this name or path is already registered")
        conn.execute(
            "INSERT INTO targets(id, name, path, st_dev, st_ino, status, ai_allowed, attestation, registered_at,"
            " kind, identity_json, identity_sha256) VALUES (?,?,?,?,?,'active',?,?,?,?,?,?)",
            (
                tid,
                name,
                str(path),
                st.st_dev,
                st.st_ino,
                int(ai_allowed),
                ATTESTATION,
                now_iso(),
                kind,
                ident_json,
                ident_sha,
            ),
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


def set_deployment_context(conn: sqlite3.Connection, ref: str, ctx: Any) -> tuple[Target, dict[str, Any] | None]:
    """Record the owner-declared deployment context (M11 C3); the caller holds the transaction and audits."""
    t = get_target(conn, ref)
    prev = conn.execute("SELECT deployment_context_json FROM targets WHERE id=?", (t.id,)).fetchone()[0]
    conn.execute("UPDATE targets SET deployment_context_json=? WHERE id=?", (ctx.model_dump_json(), t.id))
    return t, (json.loads(prev) if prev else None)


def set_ai_permission(conn: sqlite3.Connection, ref: str, allowed: bool) -> tuple[Target, bool]:
    """Change whether AI providers other than the offline fake may see the target (M11 G-24). The caller holds the
    write transaction and records the owner audit entry; returns the target and the previous value. Withdrawing the
    permission takes effect before the next AI request (checked per request), never retroactively."""
    t = get_target(conn, ref)
    conn.execute("UPDATE targets SET ai_allowed=? WHERE id=?", (1 if allowed else 0, t.id))
    return t, bool(t.ai_allowed)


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
    is_file_artifact = target.kind == "artifact" and stat.S_ISREG(st.st_mode)
    if stat.S_ISLNK(st.st_mode) or not (stat.S_ISDIR(st.st_mode) or is_file_artifact):
        raise IntegrityViolation("registered target path was replaced (symlink or non-directory)")
    if (st.st_dev, st.st_ino) != (target.st_dev, target.st_ino):
        raise IntegrityViolation("registered target path now refers to a different directory; re-register it")
    if os.path.realpath(path) != str(path):
        raise IntegrityViolation("registered target path now traverses a symlink")
    return path


TARGET_KINDS = ("source_repository", "git_revision", "artifact", "container_image")
MAX_IDENTITY_FILE_BYTES = 512 * 1024 * 1024
OCI_REF = "org.opencontainers.image.ref.name"


def _validate_plain_target(path: Path, layout: Layout, *, allow_file: bool) -> os.stat_result:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not (stat.S_ISDIR(st.st_mode) or (allow_file and stat.S_ISREG(st.st_mode))):
        raise ValidationFailed("target must be a real directory" + (" or regular file" if allow_file else ""))
    if st.st_uid != os.getuid():
        raise ContainmentViolation("target is owned by another user")
    home = Path(os.path.realpath(Path.home()))
    if path in (Path("/"), home):
        raise ValidationFailed("refusing to register the filesystem root or the home directory itself")
    for private in (layout.state_dir, layout.evidence_dir):
        if is_within(private, path) or is_within(path, private):
            raise ContainmentViolation("target must not overlap SAFE's private state or evidence directories")
    return st


def git_revision_identity(repo: Path, ref: str) -> dict[str, Any]:
    if not re.match(r"^[A-Za-z0-9._/@-]{1,200}$", ref) or ref.startswith("-"):
        raise ValidationFailed("invalid Git ref")
    commit = run_git(repo, ["rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"]).strip()
    kind = "commit" if re.fullmatch(r"[0-9a-f]{40}([0-9a-f]{24})?", ref) else "ref"
    for prefix, label in (("refs/tags/", "tag"), ("refs/heads/", "branch")):
        try:
            run_git(repo, ["show-ref", "--verify", "--quiet", f"{prefix}{ref}"])
            kind = label
            break
        except SafeError:
            continue
    return {"kind": "git_revision", "ref": ref, "ref_kind": kind, "commit": commit}


def artifact_identity(path: Path) -> dict[str, Any]:
    from safe_framework.engine.snapshot import manifest_hash, tree_entries  # local: avoids an import cycle

    entries, skipped = tree_entries(path, MAX_IDENTITY_FILE_BYTES)
    if skipped:
        raise ValidationFailed(f"artifact contains entries SAFE cannot hash ({len(skipped)}), e.g. {skipped[0]}")
    files = [e for e in entries if e["kind"] == "file"]
    return {
        "kind": "artifact",
        "sha256": manifest_hash(entries),
        "files": len(files),
        "bytes": sum(int(e["size"]) for e in files),
        "symlinks": sum(1 for e in entries if e["kind"] == "symlink"),
        "single_file_sha256": files[0]["sha256"] if path.is_file() else None,
        "bundle": path.suffix == ".app",
    }


def _read_json_limited(p: Path, limit: int = 4 * 1024 * 1024) -> Any:
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > limit:
        raise ValidationFailed(f"{p.name} is not a regular file within the size limit")
    return json.loads(p.read_bytes())


def container_identity(layout_dir: Path, image_ref: str | None) -> dict[str, Any]:
    """Identity of a tagged image in an OCI image layout: the manifest digest (verified blob)."""
    if not image_ref or not re.match(r"^[A-Za-z0-9._/:@-]{1,200}$", image_ref):
        raise ValidationFailed("a container_image target needs --image-ref (the tag in the OCI layout)")
    if not (layout_dir / "oci-layout").is_file():
        raise ValidationFailed("container images are registered from an OCI image layout directory")
    index = _read_json_limited(layout_dir / "index.json")
    matches = [m for m in index.get("manifests", []) if (m.get("annotations") or {}).get(OCI_REF) == image_ref]
    if len(matches) != 1:
        raise ValidationFailed(f"the OCI layout has {len(matches)} manifests tagged {image_ref!r}; exactly one needed")
    digest = str(matches[0].get("digest", ""))
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValidationFailed("manifest digest is not a SHA-256 digest")
    blob = layout_dir / "blobs" / "sha256" / digest.split(":", 1)[1]
    data = blob.read_bytes() if blob.is_file() and not blob.is_symlink() else b""
    if hashlib.sha256(data).hexdigest() != digest.split(":", 1)[1]:
        raise IntegrityViolation("image manifest blob does not match its digest")
    manifest = json.loads(data)
    return {
        "kind": "container_image",
        "ref": image_ref,
        "manifest_digest": digest,
        "config_digest": str((manifest.get("config") or {}).get("digest", "")),
        "layers": len(manifest.get("layers") or []),
    }


def current_identity(target: Target) -> dict[str, Any] | None:
    path = verify_target(target)
    if target.kind == "git_revision" and target.identity:
        return git_revision_identity(path, str(target.identity["ref"]))
    if target.kind == "artifact":
        return artifact_identity(path)
    if target.kind == "container_image" and target.identity:
        return container_identity(path, str(target.identity["ref"]))
    return None


def verify_identity(conn: sqlite3.Connection, target: Target, assessment_id: str | None) -> dict[str, Any] | None:
    """Recompute the target identity; refuse (and record) any change since registration (TGT-09)."""
    if target.kind == "source_repository":
        return None
    observed = current_identity(target)
    obs_sha = hashlib.sha256(json.dumps(observed, sort_keys=True).encode()).hexdigest()
    ok = obs_sha == target.identity_sha256
    with tx(conn):
        conn.execute(
            "INSERT INTO target_identity_events(target_id, assessment_id, expected_sha256, observed_sha256, result,"
            " detail, created_at) VALUES (?,?,?,?,?,?,?)",
            (
                target.id,
                assessment_id,
                target.identity_sha256,
                obs_sha,
                "verified" if ok else "changed_refused",
                _identity_change(target.identity, observed),
                now_iso(),
            ),
        )
    if not ok:
        raise IntegrityViolation(
            f"target {target.name} identity changed since registration ({_identity_change(target.identity, observed)});"
            " refused as an identity change — register the new revision, artifact or image explicitly",
            code="target_identity_changed",
        )
    return observed


def _identity_change(before: dict[str, Any] | None, after: dict[str, Any] | None) -> str:
    if before is None or after is None:
        return "identity unavailable"
    diff = [k for k in sorted(set(before) | set(after)) if before.get(k) != after.get(k)]
    return "unchanged" if not diff else "changed: " + ", ".join(diff)


def resolve_commit(target: Target, ref: str = "HEAD") -> str:
    if target.kind in ("artifact", "container_image"):
        raise ValidationFailed(f"{target.kind} targets have no Git ref")
    if target.kind == "git_revision" and target.identity:
        return str(target.identity["commit"])  # identity verified separately (moved tags are refused)
    if not re.match(r"^[A-Za-z0-9._/@{}^~-]{1,200}$", ref) or ref.startswith("-"):
        raise ValidationFailed("invalid Git ref")
    path = verify_target(target)
    out = run_git(path, ["rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"]).strip()
    if not re.fullmatch(r"[0-9a-f]{40}([0-9a-f]{24})?", out):
        raise ValidationFailed("could not resolve the Git ref to a commit")
    return out
