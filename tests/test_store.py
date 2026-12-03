"""Database initialisation, migrations, permissions, transactions, concurrency and recovery."""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from safe_framework.engine import controller
from safe_framework.errors import PrerequisiteMissing, StateCorruption
from safe_framework.fsutil import UnsafePath
from safe_framework.store import repo
from safe_framework.store.db import connect, write_tx
from safe_framework.store.migrations import LATEST_VERSION, MIGRATIONS, Migration, current_version, migrate
from tests.synthetic_secrets import assemble


def test_init_creates_private_layout(safe_env: dict[str, Path]) -> None:
    eng, report = controller.initialize()
    assert report["migrations_applied"] == [m.version for m in MIGRATIONS]
    for d in (eng.layout.state_dir, eng.layout.run_dir, eng.layout.logs_dir, eng.layout.evidence_dir):
        assert d.stat().st_mode & 0o777 == 0o700
    for f in (eng.layout.db_file, eng.layout.config_file):
        assert f.stat().st_mode & 0o777 == 0o600
    conn = eng.conn()
    repo.append_event(conn, None, "service", {"x": 1})  # forces WAL/SHM files to exist
    for suffix in ("-wal", "-shm"):
        side = Path(str(eng.layout.db_file) + suffix)
        assert side.exists() and side.stat().st_mode & 0o777 == 0o600
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    conn.close()


def test_init_is_repeatable(safe_env: dict[str, Path]) -> None:
    controller.initialize()
    _eng, report = controller.initialize()
    assert report["migrations_applied"] == []
    assert report["created"] == []


def test_open_requires_init(safe_env: dict[str, Path]) -> None:
    with pytest.raises(PrerequisiteMissing):
        controller.open_engine()


def test_insecure_database_refused(engine: controller.Engine) -> None:
    engine.layout.db_file.chmod(0o644)
    with pytest.raises(UnsafePath):
        engine.conn()
    engine.layout.db_file.chmod(0o600)
    engine.conn().close()


def test_migration_failure_rolls_back(tmp_path: Path, request: pytest.FixtureRequest) -> None:
    db = tmp_path / "s.db"
    conn = connect(db, create=True)
    request.addfinalizer(conn.close)
    broken = Migration(LATEST_VERSION + 1, "broken", ("CREATE TABLE half_done (x INTEGER)", "THIS IS NOT SQL"))
    migrate(conn, backups_dir=None)
    with pytest.raises(sqlite3.OperationalError):
        migrate(conn, backups_dir=tmp_path / "b", migrations=(*MIGRATIONS, broken))
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "half_done" not in tables
    assert current_version(conn) == LATEST_VERSION
    # the pre-migration backup exists and is private
    backups = list((tmp_path / "b").glob(f"state-v{LATEST_VERSION}-*.db"))
    assert len(backups) == 1 and backups[0].stat().st_mode & 0o777 == 0o600


def test_migration_failure_in_hook_rolls_back(tmp_path: Path, request: pytest.FixtureRequest) -> None:
    conn = connect(tmp_path / "s.db", create=True)
    request.addfinalizer(conn.close)

    def boom(_m: Migration) -> None:
        raise RuntimeError("simulated crash before commit")

    with pytest.raises(RuntimeError):
        migrate(conn, backups_dir=None, before_commit=boom)
    assert current_version(conn) == 0
    assert migrate(conn, backups_dir=None) == [m.version for m in MIGRATIONS]
    assert migrate(conn, backups_dir=None) == []


def test_checksum_drift_and_newer_schema_refused(tmp_path: Path, request: pytest.FixtureRequest) -> None:
    conn = connect(tmp_path / "s.db", create=True)
    request.addfinalizer(conn.close)
    migrate(conn, backups_dir=None)
    altered = Migration(1, "initial M1 schema", (*MIGRATIONS[0].statements, "SELECT 1"))
    with pytest.raises(StateCorruption, match="checksum"):
        migrate(conn, backups_dir=None, migrations=(altered,))
    conn.execute("INSERT INTO schema_migrations VALUES (99, 'future', 'x', 'now')")
    with pytest.raises(StateCorruption, match="newer"):
        migrate(conn, backups_dir=None)
    assert LATEST_VERSION == 7  # M1 schema, M2 catalogs, M2 profiles/uncertainty, M3 scanners/findings, M4 AI, M5, M7


def test_write_tx_rolls_back_on_error(engine: controller.Engine) -> None:
    conn = engine.conn()
    with pytest.raises(ValueError), write_tx(conn):
        repo.append_event(conn, None, "service", {"step": 1})
        raise ValueError("abort")
    assert repo.list_events(conn, None) == []
    conn.close()


def test_killed_writer_leaves_no_partial_state(engine: controller.Engine) -> None:
    """A process SIGKILLed inside a transaction must not leave partial rows (interrupted write)."""
    code = (
        "import os, signal, sys\n"
        "from pathlib import Path\n"
        "from safe_framework.store.db import connect\n"
        "c = connect(Path(sys.argv[1]))\n"
        "c.execute('BEGIN IMMEDIATE')\n"
        'c.execute("INSERT INTO events(type, level, created_at, mono_ns, payload_json) VALUES '
        "('service','info','t',0,'{}')\")\n"
        "os.kill(os.getpid(), signal.SIGKILL)\n"
    )
    res = subprocess.run([sys.executable, "-c", code, str(engine.layout.db_file)], check=False)
    assert res.returncode == -9
    conn = engine.conn()
    assert conn.execute("SELECT count(*) FROM events").fetchone()[0] == 0
    assert conn.execute("PRAGMA quick_check").fetchone()[0] == "ok"
    with write_tx(conn):  # the lock was released by the dead writer
        repo.append_event(conn, None, "service", {"after": "crash"})
    conn.close()


def test_concurrent_writers_get_monotonic_sequence(engine: controller.Engine) -> None:
    errors: list[BaseException] = []

    def writer(n: int) -> None:
        conn = engine.conn()
        try:
            for i in range(25):
                repo.append_event(conn, None, "service", {"writer": n, "i": i})
        except BaseException as exc:
            errors.append(exc)
        finally:
            conn.close()

    threads = [threading.Thread(target=writer, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    conn = engine.conn()
    seqs = [e["seq"] for e in repo.list_events(conn, None, limit=1000)]
    conn.close()
    assert len(seqs) == 200 and seqs == sorted(seqs) and len(set(seqs)) == 200


def test_event_payloads_are_redacted_and_bounded(engine: controller.Engine) -> None:
    conn = engine.conn()
    repo.append_event(conn, None, "service", {"token": assemble("safes_", "z" * 40), "msg": assemble("ghp_", "a" * 36)})
    repo.append_event(conn, None, "service", {"blob": ["x" * 3000] * 10})
    evs = repo.list_events(conn, None)
    conn.close()
    assert "zzzz" not in str(evs[0]) and "aaaa" not in str(evs[0])
    assert evs[1]["payload"] == {"truncated": True, "original_bytes": evs[1]["payload"]["original_bytes"]}
    conn = engine.conn()
    with pytest.raises(ValueError, match="unknown event type"):
        repo.append_event(conn, None, "not-a-type", {})
    conn.close()


def test_backup_written_before_migrating_populated_db(tmp_path: Path, request: pytest.FixtureRequest) -> None:
    conn = connect(tmp_path / "s.db", create=True)
    request.addfinalizer(conn.close)
    migrate(conn, backups_dir=None)
    extra = Migration(LATEST_VERSION + 1, "add index", ("CREATE INDEX events_type ON events(type)",))
    assert migrate(conn, backups_dir=tmp_path / "b", migrations=(*MIGRATIONS, extra)) == [LATEST_VERSION + 1]
    assert len(list((tmp_path / "b").glob("*.db"))) == 1
    assert os.stat(tmp_path / "b").st_mode & 0o777 == 0o700
