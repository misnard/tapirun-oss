"""Single-writer storage. A transaction never spans a network or hypervisor operation."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import sqlite3
import stat
import time
from pathlib import Path

from .._native import backend
from ..common import ReplayError

MIGRATIONS = [
    """
CREATE TABLE organizations (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, capacity INTEGER NOT NULL DEFAULT 3,
 queue INTEGER NOT NULL DEFAULT 16, storage INTEGER NOT NULL DEFAULT 4294967296,
 retention INTEGER NOT NULL DEFAULT 168, rpm INTEGER NOT NULL DEFAULT 2400,
 providers TEXT NOT NULL DEFAULT '["ios","android","vm"]',
 rates TEXT NOT NULL DEFAULT '{"ios":0,"android":0,"vm":0}',
 included INTEGER NOT NULL DEFAULT 0, pricing TEXT NOT NULL DEFAULT 'personal',
 created REAL NOT NULL
);
CREATE TABLE users (id TEXT PRIMARY KEY, name TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE members (
 org TEXT NOT NULL REFERENCES organizations, user TEXT NOT NULL REFERENCES users,
 role TEXT NOT NULL, PRIMARY KEY(org,user)
);
CREATE TABLE credentials (
 id TEXT PRIMARY KEY, org TEXT NOT NULL, user TEXT NOT NULL, name TEXT NOT NULL,
 kind TEXT NOT NULL, hash TEXT UNIQUE NOT NULL, permissions TEXT NOT NULL,
 created REAL NOT NULL, expires REAL NOT NULL, revoked REAL
);
CREATE TABLE codes (
 hash TEXT PRIMARY KEY, org TEXT NOT NULL, purpose TEXT NOT NULL, expires REAL NOT NULL,
 role TEXT, name TEXT, creator TEXT
);
CREATE TABLE workers (
 id TEXT PRIMARY KEY, org TEXT NOT NULL REFERENCES organizations, name TEXT NOT NULL,
 hash TEXT UNIQUE NOT NULL, created REAL NOT NULL, seen REAL, boot TEXT,
 draining INTEGER NOT NULL DEFAULT 0, revoked REAL, info TEXT
);
CREATE TABLE leases (
 id TEXT PRIMARY KEY, org TEXT NOT NULL REFERENCES organizations, sid TEXT UNIQUE,
 worker TEXT REFERENCES workers, provider TEXT NOT NULL, state TEXT NOT NULL,
 spec TEXT NOT NULL, info TEXT, project TEXT NOT NULL, agent TEXT NOT NULL,
 cpu INTEGER NOT NULL, memory INTEGER NOT NULL, disk INTEGER NOT NULL,
 priority INTEGER NOT NULL, queued REAL NOT NULL, scheduled REAL, ready REAL, ended REAL,
 rate INTEGER NOT NULL, pricing TEXT NOT NULL
);
CREATE TABLE jobs (
 id TEXT PRIMARY KEY, org TEXT NOT NULL, credential TEXT NOT NULL, lease TEXT NOT NULL REFERENCES leases,
 worker TEXT, method TEXT NOT NULL, path TEXT NOT NULL, params TEXT NOT NULL, media TEXT NOT NULL,
 input BLOB, state TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL, started REAL, ended REAL,
 status INTEGER, output BLOB, sha TEXT, idem TEXT, signature TEXT NOT NULL,
 UNIQUE(org,credential,idem)
);
CREATE TABLE events (
 seq INTEGER PRIMARY KEY, org TEXT NOT NULL, at REAL NOT NULL, actor TEXT NOT NULL,
 event TEXT NOT NULL, target TEXT NOT NULL, correlation TEXT, detail TEXT NOT NULL
);
CREATE INDEX events_org ON events(org,seq);
CREATE INDEX jobs_worker ON jobs(worker,state,created);
CREATE INDEX jobs_lease ON jobs(lease);
CREATE INDEX workers_org ON workers(org);
CREATE INDEX leases_org ON leases(org,state);
CREATE INDEX leases_worker ON leases(worker,state);
""",
    """ALTER TABLE workers ADD COLUMN connected INTEGER NOT NULL DEFAULT 0;
CREATE INDEX jobs_expiry ON jobs(state,expires);
CREATE INDEX leases_queue ON leases(state,priority,queued);
""",
    """
CREATE TABLE objects (
 id TEXT PRIMARY KEY, org TEXT NOT NULL, sid TEXT NOT NULL REFERENCES leases(sid),
 worker TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL, sha256 TEXT NOT NULL,
 bytes INTEGER NOT NULL, offset INTEGER NOT NULL, created REAL NOT NULL, completed REAL,
 expires REAL NOT NULL, UNIQUE(org,sid,name,sha256)
);
CREATE INDEX object_library ON objects(org,completed);
CREATE INDEX object_expiry ON objects(expires);
CREATE TABLE transfers (
 id TEXT PRIMARY KEY, org TEXT NOT NULL, sid TEXT NOT NULL, object TEXT NOT NULL,
 direction TEXT NOT NULL, bytes INTEGER NOT NULL, started REAL NOT NULL, ended REAL NOT NULL
);
CREATE INDEX transfer_meter ON transfers(org,sid);
""",
    """
ALTER TABLE leases ADD COLUMN placement_ms REAL;
CREATE INDEX jobs_meter ON jobs(org, ended);
CREATE INDEX transfers_meter ON transfers(org, ended);
""",
    """
ALTER TABLE leases ADD COLUMN deadline REAL;
CREATE INDEX lease_expiry ON leases(deadline) WHERE ended IS NULL;
CREATE INDEX jobs_started ON jobs(started) WHERE state='running';
CREATE INDEX events_retention ON events(at);
""",
    """
ALTER TABLE jobs ADD COLUMN action TEXT;
CREATE TABLE removals(org TEXT, sid TEXT, hash TEXT, expires REAL, PRIMARY KEY(org,sid,hash));
""",
    """
CREATE TABLE hardware (
 worker TEXT PRIMARY KEY REFERENCES workers, device TEXT NOT NULL, budget TEXT NOT NULL
);
CREATE INDEX hardware_device ON hardware(device);
CREATE TABLE controller (scope TEXT PRIMARY KEY);
INSERT INTO controller VALUES(lower(hex(randomblob(32))));
""",
    """
CREATE TABLE agent_offers (
 hash TEXT PRIMARY KEY REFERENCES codes(hash) ON DELETE CASCADE,
 policy TEXT NOT NULL
);
CREATE TABLE agent_links (
 credential TEXT PRIMARY KEY REFERENCES credentials(id), invitation TEXT UNIQUE NOT NULL,
 origin TEXT NOT NULL, revision TEXT NOT NULL
);
""",
    """
CREATE TABLE projects (
 id TEXT PRIMARY KEY, org TEXT NOT NULL REFERENCES organizations, member TEXT,
 name TEXT NOT NULL, spec TEXT NOT NULL, hash TEXT NOT NULL, created REAL NOT NULL,
 retired REAL
);
CREATE INDEX projects_by_org ON projects(org,created);
CREATE TABLE builders (
 id TEXT PRIMARY KEY, project TEXT NOT NULL REFERENCES projects,
 hash TEXT UNIQUE NOT NULL, expires REAL NOT NULL, revoked REAL, seen REAL
);
CREATE TABLE missions (
 id TEXT PRIMARY KEY, org TEXT NOT NULL REFERENCES organizations,
 project TEXT NOT NULL REFERENCES projects, credential TEXT NOT NULL REFERENCES credentials,
 reference TEXT NOT NULL, signature TEXT NOT NULL, request TEXT NOT NULL,
 providers TEXT NOT NULL, limits_json TEXT NOT NULL, state TEXT NOT NULL, reason TEXT,
 created REAL NOT NULL, deadline REAL NOT NULL, updated REAL NOT NULL, ended REAL,
 UNIQUE(org,project,reference)
);
CREATE INDEX missions_live ON missions(updated) WHERE ended IS NULL;
CREATE INDEX missions_history ON missions(org,created);
CREATE TABLE attempts (
 id TEXT PRIMARY KEY, mission TEXT NOT NULL REFERENCES missions,
 number INTEGER NOT NULL, signature TEXT NOT NULL, revision TEXT NOT NULL, sources TEXT NOT NULL,
 created REAL NOT NULL, UNIQUE(mission,number)
);
CREATE TABLE runs (
 id TEXT PRIMARY KEY, attempt TEXT NOT NULL REFERENCES attempts, provider TEXT NOT NULL,
 state TEXT NOT NULL, step INTEGER NOT NULL DEFAULT 0, lease TEXT UNIQUE REFERENCES leases,
 context TEXT NOT NULL DEFAULT '{}', builder TEXT REFERENCES builders, ticket TEXT, claimed REAL,
 binary BLOB, build_sha TEXT, created REAL NOT NULL, updated REAL NOT NULL, ended REAL,
 UNIQUE(attempt,provider)
);
CREATE TABLE mission_orders (
 run TEXT NOT NULL REFERENCES runs, step INTEGER NOT NULL,
 job TEXT UNIQUE NOT NULL REFERENCES jobs, operation TEXT NOT NULL, PRIMARY KEY(run,step)
);
CREATE TABLE decisions (
 seq INTEGER PRIMARY KEY, mission TEXT NOT NULL REFERENCES missions, at REAL NOT NULL,
 run TEXT, action TEXT NOT NULL, reason TEXT NOT NULL, result TEXT NOT NULL, receipt TEXT
);
CREATE INDEX mission_decisions ON decisions(mission,seq);
""",
    """
CREATE TABLE IF NOT EXISTS google_accounts(
 issuer TEXT NOT NULL, subject TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
 user TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE, PRIMARY KEY(issuer,subject)
);
CREATE TABLE google_attempts(
 state TEXT PRIMARY KEY, browser TEXT NOT NULL, nonce TEXT NOT NULL, invitation TEXT,
 expires REAL NOT NULL
);
CREATE TABLE google_pending(
 browser TEXT PRIMARY KEY, subject TEXT NOT NULL, email TEXT NOT NULL, invitation TEXT,
 expires REAL NOT NULL
);
CREATE TABLE project_grants(
 credential TEXT NOT NULL REFERENCES agent_links(credential),
 project TEXT NOT NULL REFERENCES projects(id), PRIMARY KEY(credential,project)
);
CREATE INDEX member_credentials ON credentials(org,user);

""",
]


def private(folder: Path):
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if folder.is_symlink() or folder.stat().st_mode & 0o077 or folder.stat().st_uid != os.getuid():
        raise ReplayError("private_directory", "Use a private directory owned by this user (0700).")
    return folder


@contextlib.contextmanager
def exclusive(folder: Path, *, wait: float = 0):
    path = private(folder) / "service.lock"
    try:
        fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    except OSError as exc:
        raise ReplayError("foreign_lock", "Unrecognized service lock.", 409) from exc
    with os.fdopen(fd, "a") as lock:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
            raise ReplayError("foreign_lock", "Unrecognized service lock.", 409)
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError as e:
                if time.monotonic() >= deadline:
                    raise ReplayError(
                        "already_running", "This directory is already in use.", 409
                    ) from e
                time.sleep(0.01)
        yield


def connect(path: Path, migrations: list[str]):
    if backend is not None:
        return backend.Database(path, migrations)
    db = sqlite3.connect(path, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA secure_delete=ON")
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version > len(migrations):
        db.close()
        raise ReplayError("schema_too_new", "Update Tapirun before opening this database.")
    for i, sql in enumerate(migrations[version:], version + 1):
        try:
            db.executescript(f"BEGIN IMMEDIATE;\n{sql}\nPRAGMA user_version={i};\nCOMMIT;")
        except Exception:
            db.rollback()
            db.close()
            raise
    return db


class Store:
    def __init__(self, folder: Path):
        self.folder = private(folder)
        self.db = connect(folder / "control.sqlite", MIGRATIONS)
        # A partial index keeps heartbeat lookups independent of the volume of job events.
        self.db.execute(
            """CREATE INDEX IF NOT EXISTS worker_transitions ON events(org,target,seq)
               WHERE event='worker.availability'"""
        )
        self.db.execute(
            """CREATE INDEX IF NOT EXISTS worker_signals ON events(org,target,event,seq)"""
        )

    def one(self, sql, *params):
        if backend is not None:
            return self.db.one(sql, params)
        return self.db.execute(sql, params).fetchone()

    def all(self, sql, *params):
        return self.db.execute(sql, params).fetchall()

    def run(self, sql, *params):
        return self.db.execute(sql, params).rowcount

    def write(self):
        if backend is not None:
            return backend.Transaction(self.db)
        return self._write()

    @contextlib.contextmanager
    def _write(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def event(self, org, actor, event, target, correlation=None, **detail):
        self.run(
            "INSERT INTO events(org,at,actor,event,target,correlation,detail) VALUES(?,?,?,?,?,?,?)",
            org,
            time.time(),
            actor,
            event,
            target,
            correlation,
            json.dumps(detail),
        )
