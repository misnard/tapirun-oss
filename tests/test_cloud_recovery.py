"""Exercise file-backed migrations, storage exhaustion and recovery without any shared host."""

import contextlib
import sqlite3

import pytest

from ios_replay.cloud.identity import organization, principal
from ios_replay.cloud.protocol import digest
from ios_replay.cloud.recovery import backup, restore
from ios_replay.cloud.store import MIGRATIONS, Store, connect, exclusive, private
from ios_replay.common import ReplayError


def test_upgrade_and_full_disk_rolls_back(tmp_path):
    root = private(tmp_path / "data")
    path = root / "control.sqlite"
    with contextlib.closing(connect(path, MIGRATIONS[:1])) as db:
        db.execute("INSERT INTO organizations(id,name,created) VALUES('before','Test',42)")
    store = Store(root)
    with contextlib.closing(store.db) as db:
        assert store.one("PRAGMA user_version")[0] == len(MIGRATIONS)
        assert store.one("SELECT name FROM organizations WHERE id='before'")[0] == "Test"
        pages = store.one("PRAGMA page_count")[0]
        store.run(f"PRAGMA max_page_count={pages}")
        with pytest.raises(sqlite3.OperationalError) as err, store.write():
            store.run("UPDATE organizations SET name='pending'")
            store.run("UPDATE organizations SET name=zeroblob(2097152)")
        assert err.value.sqlite_errorcode == sqlite3.SQLITE_FULL
        assert not db.in_transaction and store.one("SELECT name FROM organizations")[0] == "Test"
        store.run("PRAGMA max_page_count=1000000")
        with store.write():
            organization(store, "Works", "Owner")
        assert store.one("SELECT count(*) FROM organizations")[0] == 2
        store.run("PRAGMA user_version=65535")
    with pytest.raises(ReplayError, match="Update Tapirun"):
        Store(root)


def test_offline_snapshot_forbids_reuse(tmp_path):
    root = private(tmp_path / "source")
    snapshot = tmp_path / "backup"
    dest = tmp_path / "restored"
    db = Store(root)
    try:
        org, token = organization(db, "One", "Owner")
        organization(db, "Two", "Second")
    finally:
        db.db.close()
    with exclusive(root), pytest.raises(ReplayError, match="already in use"):
        backup(root, snapshot)
    meta = backup(root, snapshot)
    assert not list(snapshot.glob("*.key"))
    assert digest(token).encode() not in (snapshot / "control.sqlite").read_bytes()
    with pytest.raises(ReplayError):
        backup(root, snapshot)
    with pytest.raises(ReplayError):
        restore(snapshot, dest, "0" * 64)
    assert not dest.exists()
    assert restore(snapshot, dest, meta["sha256"])["organizations"] == 2
    assert len(list((dest / "recovery").glob("*.key"))) == 2
    recovered = Store(dest)
    with contextlib.closing(recovered.db):
        with pytest.raises(ReplayError):
            principal(recovered, "hash", digest(token))
        replacement = (dest / "recovery" / (org + ".key")).read_text().strip()
        assert principal(recovered, "hash", digest(replacement)).org == org
    with pytest.raises(ReplayError):
        restore(snapshot, dest, meta["sha256"])
    (snapshot / "control.sqlite").write_bytes(b"corrupt")
    with pytest.raises(ReplayError):
        restore(snapshot, tmp_path / "bad", meta["sha256"])
