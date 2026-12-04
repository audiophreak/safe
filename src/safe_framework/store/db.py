"""SQLite connection management (ADR-0005).

* WAL journal, ``synchronous=FULL``, foreign keys on, ``trusted_schema=OFF``.
* Autocommit connections; every multi-statement change runs inside :func:`write_tx`
  (``BEGIN IMMEDIATE``), so the write lock is taken up front and related state changes commit
  atomically or not at all.
* ``busy_timeout`` plus a bounded retry loop handles concurrent writers (runner, service, CLI).
* The database file is created 0600 with ``O_EXCL | O_NOFOLLOW`` before SQLite opens it; SQLite
  creates its ``-wal``/``-shm`` files with the database file's permissions.
"""

from __future__ import annotations

import os
import random
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

from safe_framework.errors import SafeError, StateCorruption
from safe_framework.fsutil import check_private_file, create_private_file

BUSY_TIMEOUT_MS = 10_000
MAX_BUSY_RETRIES = 8


class DatabaseBusy(SafeError):
    code = "database_busy"


def create_database_file(path: Path) -> None:
    if not path.exists() and not path.is_symlink():
        with suppress(FileExistsError):
            create_private_file(path, b"", fsync=True)


def connect(path: Path, *, create: bool = False, readonly: bool = False) -> sqlite3.Connection:
    if create:
        create_database_file(path)
    if not path.exists():
        raise SafeError("SAFE state database not found; run `safe init` first", code="not_initialized")
    check_private_file(path)
    for suffix in ("-wal", "-shm"):
        side = Path(str(path) + suffix)
        # another connection may checkpoint and delete a side file between the existence test and the check
        # (seen under concurrent console polling); a vanished side file is harmless, anything present is checked
        with suppress(FileNotFoundError):
            check_private_file(side)
    if readonly:
        uri = f"file:{path}?mode=ro"
        conn = sqlite3.connect(
            uri, uri=True, timeout=BUSY_TIMEOUT_MS / 1000, isolation_level=None, check_same_thread=False
        )
    else:
        conn = sqlite3.connect(path, timeout=BUSY_TIMEOUT_MS / 1000, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
        if not readonly:
            mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()[0]
            if str(mode).lower() != "wal":
                raise StateCorruption("could not enable WAL journal mode")
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA trusted_schema = OFF")
    except sqlite3.DatabaseError as exc:
        conn.close()
        raise StateCorruption(f"state database cannot be opened: {exc.__class__.__name__}") from exc
    return conn


def _is_busy(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


@contextmanager
def write_tx(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Run a write transaction with ``BEGIN IMMEDIATE`` (retrying on lock contention)."""
    for attempt in range(MAX_BUSY_RETRIES):
        try:
            conn.execute("BEGIN IMMEDIATE")
            break
        except sqlite3.OperationalError as exc:
            if not _is_busy(exc) or attempt == MAX_BUSY_RETRIES - 1:
                if _is_busy(exc):
                    raise DatabaseBusy("state database is busy; retry the operation") from exc
                raise
            time.sleep(min(0.05 * (2**attempt), 1.0) * (0.5 + random.random()))  # noqa: S311 - jitter
    try:
        yield conn
    except BaseException:
        if conn.in_transaction:
            conn.rollback()
        raise
    else:
        conn.commit()


def integrity_check(conn: sqlite3.Connection) -> str:
    return str(conn.execute("PRAGMA quick_check").fetchone()[0])


def file_mode(path: Path) -> int:
    return os.stat(path).st_mode & 0o777


_COLUMN = __import__("re").compile(r"^[a-z][a-z0-9_]{0,62}$")


def columns(names: object) -> list[str]:
    """Validate column names used to build an UPDATE (defence in depth: names come from SAFE's own code, values
    are always bound parameters)."""
    out = [str(n) for n in names]  # type: ignore[attr-defined]
    for n in out:
        if not _COLUMN.fullmatch(n):
            raise ValueError(f"invalid column name {n[:40]!r}")
    return out
