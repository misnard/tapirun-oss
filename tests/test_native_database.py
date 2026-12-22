"""Upgrade, rollback and error contracts for both durable stores."""

import sqlite3
from contextlib import closing

import pytest

from ios_replay._native import backend
from ios_replay.cloud import store
from ios_replay.cloud.worker import JOURNAL

pytestmark = pytest.mark.skipif(backend is None, reason="native database not installed")


@pytest.mark.parametrize("migrations", [store.MIGRATIONS, JOURNAL])
def test_native_upgrade_and_portable_reopen(tmp_path, monkeypatch, migrations):
    path = tmp_path / "before.sqlite"
    with monkeypatch.context() as m:
        m.setattr(store, "backend", None)
        with closing(store.connect(path, migrations[:1])) as db:
            db.execute("CREATE TABLE sample(k TEXT UNIQUE, b BLOB, n INTEGER, r REAL, v TEXT)")
            db.execute(
                "INSERT INTO sample VALUES(?, ?, ?, ?, ?)", ("clé", b"\x00\xff", 2**55, 1.5, None)
            )
    with closing(store.connect(path, migrations)) as db:
        assert isinstance(db, backend.Database)
        row = db.execute("SELECT *, k FROM sample").fetchone()
        assert tuple(row) == ("clé", b"\x00\xff", 2**55, 1.5, None, "clé")
        assert dict(row)["b"] == row[1] and row["K"] == row[-1]
        assert row[2:4] == (2**55, 1.5)
        for key, expected in (
            ("journal_mode", "wal"),
            ("foreign_keys", 1),
            ("synchronous", 2),
            ("secure_delete", 1),
        ):
            assert db.execute("PRAGMA " + key).fetchone()[0] == expected
        with backend.Transaction(db):
            assert db.execute("UPDATE sample SET v=? WHERE k=?", ("test", "clé")).rowcount == 1
        db.backup_to(tmp_path / "copy.sqlite")
    for database in [path, tmp_path / "copy.sqlite"]:
        with closing(sqlite3.connect(database)) as old:
            assert old.execute("PRAGMA integrity_check").fetchone() == ("ok",)
            assert old.execute("PRAGMA user_version").fetchone() == (len(migrations),)
            assert old.execute("SELECT v FROM sample").fetchone() == ("test",)


def test_failed_migration_rolls_back_schema(tmp_path):
    path = tmp_path / "db.sqlite"
    with pytest.raises(sqlite3.OperationalError):
        store.connect(path, ["CREATE TABLE keep(x);", "CREATE TABLE lost(x); INVALID;"])
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 1
        assert db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall() == [
            ("keep",)
        ]


def test_native_commit_failure_releases_writer(tmp_path):
    migration = """
        CREATE TABLE parent(id INTEGER PRIMARY KEY);
        CREATE TABLE child(k INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);
    """
    with closing(store.connect(tmp_path / "db", [migration])) as db:
        with pytest.raises(sqlite3.IntegrityError), backend.Transaction(db):
            db.execute("INSERT INTO child VALUES(1)")
        assert not db.in_transaction
        with backend.Transaction(db):
            db.execute("INSERT INTO parent VALUES(1)")
        assert db.execute("SELECT * FROM child").fetchall() == []
    with pytest.raises(sqlite3.ProgrammingError):
        db.execute("SELECT 1")
