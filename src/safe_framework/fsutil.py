"""Secure filesystem primitives.

Rules implemented here (DATA-02):

* Private directories are 0700 and private files 0600, created with ``O_EXCL | O_NOFOLLOW``.
* Paths supplied by users, the browser, targets or models are validated as *relative* paths and
  opened component by component relative to a directory file descriptor with ``O_NOFOLLOW``, so a
  symlink swapped in after a check cannot redirect the access (a one-time ``realpath`` check is
  not relied upon for reads and writes).
* Regular files read through :func:`read_contained` must have exactly one hard link when
  ``require_single_link`` is set (hard-link smuggling defence).

Limitations (documented in docs/m1-implementation.md): these controls stop accidental and
target-controlled escapes. They do not defend against malicious software already running as the
same macOS user, which can modify SAFE's files directly.
"""

from __future__ import annotations

import errno
import os
import shutil
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path, PurePosixPath

from safe_framework.errors import ContainmentViolation, SafeError, ValidationFailed

PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
MAX_RELPATH_LEN = 4096
MAX_COMPONENT_LEN = 255


class UnsafePath(ContainmentViolation):
    code = "unsafe_path"


def set_private_umask() -> int:
    """Make every file this process creates private by default. Returns the previous umask."""
    return os.umask(0o077)


def ensure_private_dir(path: Path, *, create: bool = True) -> list[str]:
    """Ensure ``path`` is a real (non-symlink) directory owned by us with mode 0700.

    Missing parents are created with 0700. Returns a list of warnings (e.g. permissions tightened).
    Raises :class:`UnsafePath` for symlinks, non-directories or directories owned by another user.
    """
    warnings: list[str] = []
    if create and not os.path.lexists(path):
        os.makedirs(path, mode=PRIVATE_DIR_MODE, exist_ok=True)
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        raise SafeError(f"directory does not exist: {path.name}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise UnsafePath(f"refusing symlinked directory: {path.name}")
    if not stat.S_ISDIR(st.st_mode):
        raise UnsafePath(f"not a directory: {path.name}")
    if st.st_uid != os.getuid():
        raise UnsafePath(f"directory is owned by another user: {path.name}")
    if stat.S_IMODE(st.st_mode) & 0o077:
        # Verified above not to be a symlink; chmod on the directory itself.
        os.chmod(path, PRIVATE_DIR_MODE)
        warnings.append(f"tightened permissions of {path.name} to 0700")
    return warnings


def check_private_file(path: Path) -> None:
    """Refuse symlinks, non-regular files, foreign owners and group/world-accessible files."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise UnsafePath(f"not a regular file: {path.name}")
    if st.st_uid != os.getuid():
        raise UnsafePath(f"file is owned by another user: {path.name}")
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise UnsafePath(f"file is accessible by group/other users: {path.name}")


def create_private_file(path: Path, data: bytes = b"", *, fsync: bool = True) -> None:
    """Create a new 0600 file exclusively (fails if anything already exists at ``path``)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC, PRIVATE_FILE_MODE)
    try:
        _write_all(fd, data)
        if fsync:
            os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write_private(path: Path, data: bytes) -> None:
    """Atomically replace ``path`` with ``data`` (0600, fsynced, never follows a symlink)."""
    parent = path.parent
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=parent)
    try:
        os.fchmod(fd, PRIVATE_FILE_MODE)
        _write_all(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    if os.path.islink(path):
        os.unlink(tmp)
        raise UnsafePath(f"refusing to replace a symlink: {path.name}")
    os.replace(tmp, path)
    fsync_dir(parent)


def fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
    try:
        os.fsync(fd)
    except OSError:  # some filesystems do not support directory fsync
        pass
    finally:
        os.close(fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        view = view[n:]


def validate_relpath(rel: str) -> tuple[str, ...]:
    """Validate an untrusted relative path and return its components.

    Rejects absolute paths, ``..`` components, empty paths, NUL bytes, backslashes and overly long
    names. ``.`` components are dropped.
    """
    if not isinstance(rel, str) or not rel:
        raise UnsafePath("empty path")
    if "\x00" in rel or "\\" in rel:
        raise UnsafePath("path contains forbidden characters")
    if len(rel) > MAX_RELPATH_LEN:
        raise UnsafePath("path too long")
    p = PurePosixPath(rel)
    if p.is_absolute():
        raise UnsafePath("absolute paths are not allowed")
    parts = tuple(part for part in p.parts if part not in ("", "."))
    if not parts:
        raise UnsafePath("empty path")
    for part in parts:
        if part == "..":
            raise UnsafePath("parent-directory components are not allowed")
        if len(part.encode()) > MAX_COMPONENT_LEN:
            raise UnsafePath("path component too long")
    return parts


def open_root_dir(root: Path) -> int:
    """Open ``root`` as a directory fd, refusing a symlink at the final component."""
    try:
        return os.open(root, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise UnsafePath(f"root is not a real directory: {root.name}") from exc
        raise


def _walk_dirs(root_fd: int, parts: tuple[str, ...], *, create: bool) -> int:
    """Return an fd for the directory ``parts`` below ``root_fd`` (never following symlinks)."""
    fd = os.dup(root_fd)
    try:
        for part in parts:
            if create:
                with suppress(FileExistsError):
                    os.mkdir(part, PRIVATE_DIR_MODE, dir_fd=fd)
            try:
                nfd = os.open(part, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise UnsafePath("path traverses a symlink or non-directory") from exc
                raise
            os.close(fd)
            fd = nfd
        return fd
    except BaseException:
        os.close(fd)
        raise


def write_contained(root: Path, rel: str, data: bytes, *, mode: int = PRIVATE_FILE_MODE) -> Path:
    """Create a *new* file at ``root/rel`` without following symlinks anywhere below ``root``."""
    parts = validate_relpath(rel)
    root_fd = open_root_dir(root)
    try:
        dfd = _walk_dirs(root_fd, parts[:-1], create=True)
        try:
            fd = os.open(
                parts[-1],
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
                mode,
                dir_fd=dfd,
            )
            try:
                _write_all(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            os.close(dfd)
    finally:
        os.close(root_fd)
    return root.joinpath(*parts)


def read_contained(root: Path, rel: str, *, max_bytes: int, require_single_link: bool = True) -> bytes:
    """Read a regular file below ``root`` without following symlinks; bounded by ``max_bytes``."""
    parts = validate_relpath(rel)
    root_fd = open_root_dir(root)
    try:
        dfd = _walk_dirs(root_fd, parts[:-1], create=False)
        try:
            try:
                fd = os.open(parts[-1], os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=dfd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise UnsafePath("refusing to follow a symlink") from exc
                raise
        finally:
            os.close(dfd)
    finally:
        os.close(root_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise UnsafePath("not a regular file")
        if require_single_link and st.st_nlink != 1:
            raise UnsafePath("refusing a file with multiple hard links")
        if st.st_size > max_bytes:
            raise ValidationFailed(f"file exceeds the {max_bytes}-byte limit")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > max_bytes:
            raise ValidationFailed(f"file exceeds the {max_bytes}-byte limit")
        return data
    finally:
        os.close(fd)


def is_within(root: Path, candidate: Path) -> bool:
    """True if the *resolved* ``candidate`` lies inside the *resolved* ``root``.

    Informational check only (time-of-check); use the fd-based helpers for actual access.
    """
    r = os.path.realpath(root)
    c = os.path.realpath(candidate)
    try:
        return os.path.commonpath([r, c]) == r
    except ValueError:
        return False


def resolve_contained(root: Path, user_path: str) -> Path:
    """Resolve an untrusted *absolute or relative* path and require it to lie inside ``root``."""
    if "\x00" in user_path:
        raise UnsafePath("path contains forbidden characters")
    candidate = Path(user_path).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
    resolved = Path(os.path.realpath(candidate))
    if not is_within(root, resolved):
        raise UnsafePath("path resolves outside the permitted root")
    return resolved


def free_bytes(path: Path) -> int:
    """Free bytes available to this user on the filesystem holding ``path`` (or its nearest parent)."""
    p = path
    while not p.exists() and p != p.parent:
        p = p.parent
    return shutil.disk_usage(p).free


def tree_size_bytes(path: Path) -> int:
    """Apparent size of regular files below ``path`` (symlinks are not followed)."""
    total = 0
    if not path.exists():
        return 0
    for dirpath, _dirnames, filenames in os.walk(path, followlinks=False):
        for name in filenames:
            try:
                st = os.lstat(os.path.join(dirpath, name))
            except FileNotFoundError:
                continue
            if stat.S_ISREG(st.st_mode):
                total += st.st_size
    return total


MARKER_NAME = ".safe-owned"


def make_owned_tempdir(parent: Path, prefix: str) -> Path:
    """Create a private temporary directory below ``parent`` carrying a SAFE ownership marker."""
    ensure_private_dir(parent)
    path = Path(tempfile.mkdtemp(prefix=prefix, dir=parent))
    os.chmod(path, PRIVATE_DIR_MODE)
    create_private_file(path / MARKER_NAME, b"safe-owned-temporary-directory\n")
    return path


def remove_owned_tree(path: Path, *, allowed_parent: Path) -> None:
    """Remove a SAFE-owned directory tree.

    Only removes ``path`` if it is a real directory directly or indirectly inside
    ``allowed_parent``, owned by this user and carrying the SAFE ownership marker. Symlinks inside
    the tree are unlinked, never followed.
    """
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise UnsafePath("refusing to remove: not a real directory")
    if st.st_uid != os.getuid():
        raise UnsafePath("refusing to remove: owned by another user")
    if not is_within(allowed_parent, path) or os.path.realpath(path) == os.path.realpath(allowed_parent):
        raise UnsafePath("refusing to remove: outside the permitted parent")
    marker = path / MARKER_NAME
    if not marker.is_file() or marker.is_symlink():
        raise UnsafePath("refusing to remove: SAFE ownership marker missing")
    # Read-only snapshot directories must become writable before their entries can be unlinked.
    for dirpath, dirnames, _files in os.walk(path, followlinks=False):
        for d in dirnames:
            full = os.path.join(dirpath, d)
            if not os.path.islink(full):
                os.chmod(full, PRIVATE_DIR_MODE)
    if not shutil.rmtree.avoids_symlink_attacks:  # pragma: no cover - platform dependent
        raise SafeError("platform rmtree is not symlink-attack resistant; refusing to delete")
    shutil.rmtree(path)


@contextmanager
def private_umask() -> Iterator[None]:
    old = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(old)
