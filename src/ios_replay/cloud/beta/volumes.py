"""Stopped-volume checks. Recovery backups never replace live credentials."""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import subprocess
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path

from ...common import SESSION_ID, ReplayError, file_name
from ..artifacts import checksum
from ..cli import private_bytes, read_secret, save
from ..identity import principal
from ..protocol import digest
from ..recovery import DATABASE, MANIFEST, backup, copy_object, restore, verify_sqlite
from ..store import MIGRATIONS, Store, exclusive, private

SCHEMA = 10


@contextmanager
def reader(folder):
    path = folder / DATABASE
    if not path.is_file() or path.is_symlink() or folder.is_symlink():
        raise ReplayError("invalid_volume", "Use a separate Tapirun control volume.", 409)
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        if (
            db.execute("PRAGMA user_version").fetchone()[0] not in (7, 8, 9, SCHEMA)
            or len(MIGRATIONS) != SCHEMA
        ):
            raise ReplayError("wrong_schema", "Check the database compatibility matrix.", 409)
        db.execute("BEGIN")
        yield db


def blockers(db, streams=0):
    """Include unpublished receipts, also when a worker has just gone offline."""
    counts = {}
    for name, query in (
        ("leases", "leases WHERE ended IS NULL"),
        ("jobs", "jobs WHERE ended IS NULL"),
        ("uploads", "objects WHERE completed IS NULL"),
    ):
        counts[name] = db.execute("SELECT count(*) FROM " + query).fetchone()[0]
    workers = [
        json.loads(r[0])
        for r in db.execute("SELECT info FROM workers WHERE revoked IS NULL AND info IS NOT NULL")
    ]
    counts["outbox"] = sum(w.get("pending_uploads") or 0 for w in workers)
    counts["streams"] = streams
    if db.execute("PRAGMA user_version").fetchone()[0] >= 9:
        active = db.execute("SELECT count(*) FROM missions WHERE ended IS NULL").fetchone()[0]
        if active:
            counts["missions"] = active
    return counts


def idle(db):
    if any(blockers(db).values()):
        raise ReplayError("busy", "Finish leases, queued jobs and pending transfers first.", 409)


def signature(db, sql, parameters=()):
    h = hashlib.sha256()
    for row in db.execute(sql, parameters):
        h.update(json.dumps(list(row), separators=(",", ":")).encode() + b"\n")
    return h.hexdigest()


def audit(folder, db, *, issued_probe=None):
    """No user names, tokens, file names, or organization identifiers in a receipt."""
    idle(db)
    if (
        db.execute("PRAGMA integrity_check").fetchone()[0] != "ok"
        or db.execute("PRAGMA foreign_key_check").fetchone()
    ):
        raise ReplayError("invalid_volume", "Database integrity check failed.", 409)
    objects = 0
    for row in db.execute("SELECT * FROM objects"):
        if not SESSION_ID.fullmatch(row["id"]):
            raise ReplayError("invalid_volume", "Invalid object identifier.", 409)
        path = folder / "objects" / row["id"] / file_name(row["name"])
        if (
            path.resolve() != folder.resolve() / path.relative_to(folder)
            or not path.is_file()
            or path.stat().st_size != row["bytes"]
            or checksum(path) != row["sha256"]
        ):
            raise ReplayError("object_mismatch", "Historical object missing or altered.", 409)
        objects += 1
    minutes = sum(
        max(1, math.ceil((row[1] - row[0]) / 60))
        for row in db.execute("SELECT ready,ended FROM leases WHERE ready IS NOT NULL")
    )
    # Volatile heartbeats may change after a restart. Preserve all authority,
    # including credentials, worker budgets and revoked identities.
    security = [
        signature(db, "SELECT * FROM credentials WHERE id IS NOT ? ORDER BY rowid", (issued_probe,))
        if table == "credentials"
        else signature(db, "SELECT * FROM " + table + " ORDER BY rowid")
        for table in (
            "organizations",
            "controller",
            "users",
            "members",
            "credentials",
            "codes",
            "hardware",
        )
    ]
    security.append(signature(db, "SELECT id,org,hash,revoked,draining FROM workers ORDER BY id"))
    if db.execute("PRAGMA user_version").fetchone()[0] >= 8:
        for table in ("agent_offers", "agent_links"):
            if db.execute("SELECT 1 FROM " + table).fetchone():
                security.append(signature(db, "SELECT * FROM " + table + " ORDER BY rowid"))
    if db.execute("PRAGMA user_version").fetchone()[0] >= 9:
        for table in (
            "projects",
            "builders",
            "missions",
            "attempts",
            "runs",
            "mission_orders",
            "decisions",
        ):
            if db.execute("SELECT 1 FROM " + table).fetchone():
                security.append(signature(db, "SELECT * FROM " + table + " ORDER BY rowid"))
    if db.execute("PRAGMA user_version").fetchone()[0] >= 10:
        for table in ("google_accounts", "project_grants"):
            if db.execute("SELECT 1 FROM " + table).fetchone():
                security.append(signature(db, "SELECT * FROM " + table + " ORDER BY rowid"))
    return {
        "schema": SCHEMA,
        "objects": objects,
        "minutes": minutes,
        "revoked": db.execute(
            "SELECT count(*) FROM credentials WHERE revoked IS NOT NULL"
        ).fetchone()[0],
        "permissions_sha256": digest(json.dumps(security)),
        "objects_sha256": signature(db, "SELECT * FROM objects ORDER BY id"),
        "leases_sha256": signature(
            db, "SELECT id,sid,org,worker,agent,state,ready,ended,rate FROM leases ORDER BY id"
        ),
        "jobs_sha256": signature(
            db, "SELECT id,lease,state,signature,idem,status,started,ended FROM jobs ORDER BY id"
        ),
        "transfers_sha256": signature(db, "SELECT * FROM transfers ORDER BY id"),
    }


def check_copy(folder):
    """Executed by the proposed (or previous) signed interpreter on a throwaway copy."""
    with reader(folder) as raw:
        idle(raw)
    db = Store(folder)
    try:
        verify_sqlite(db)
        return audit(folder, db.db)
    finally:
        db.db.close()


def copy_current(folder, dest, db):
    """Copy current state under the caller's exclusive lock, never an old recovery snapshot."""
    with closing(sqlite3.connect(dest / DATABASE)) as out:
        db.backup(out)
    (dest / DATABASE).chmod(0o600)
    for row in db.execute("SELECT * FROM objects"):
        copy_object(folder, dest, row)


def import_stopped(source, dest, owner_key=None):
    """Keep live authority on a separately staged successor to a stopped 0.6.1 volume."""
    source = source.expanduser().absolute()
    if (
        not source.is_dir()
        or source.is_symlink()
        or source.resolve() in dest.resolve().parents
        or (source / "managed.json").exists()
        or (source / "managed.json").is_symlink()
        or not (source / DATABASE).is_file()
    ):
        raise ReplayError("invalid_volume", "Use a stopped, separate 0.6.1 control volume.", 409)
    with exclusive(source), reader(source) as raw:
        before = audit(source, raw)
        private(dest)
        copy_current(source, dest, raw)
        secret = read_secret(owner_key or source / "owner.key", None)
        save(dest / "owner.key", secret)
        if (source / "signing.key").exists() or (source / "signing.key").is_symlink():
            # Preserve the exact bytes used for HMAC, including newline handling.
            with (dest / "signing.key").open("xb") as out:
                out.write(private_bytes(source / "signing.key"))
            (dest / "signing.key").chmod(0o600)
        db = Store(dest)
        try:
            who = principal(db, "hash", digest(secret)).require("settings")
            if who.kind != "user" or who.role != "owner" or audit(dest, db.db) != before:
                raise ReplayError("recovery_mismatch", "The current identity or copy differs.", 409)
            db.run("UPDATE workers SET connected=0")
            return who.org, db.one("SELECT scope FROM controller")[0], before
        finally:
            db.db.close()


def prove_compatible(folder, scratch, runtime):
    """Try the target binary with current writes, never with an earlier snapshot."""
    with exclusive(folder), tempfile.TemporaryDirectory(dir=scratch) as name:
        dest = Path(name)
        with reader(folder) as db:
            before = audit(folder, db)
            copy_current(folder, dest, db)
        try:
            r = subprocess.run(
                [runtime, "-IB", "-m", "ios_replay.cloud.beta.service", "check", dest],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=240,
            )
            if r.returncode == 0 and json.loads(r.stdout) == before:
                with reader(folder) as current:
                    if audit(folder, current) == before:
                        return before
        except (ValueError, OSError, subprocess.SubprocessError):
            pass
    raise ReplayError(
        "incompatible_volume",
        "Keep maintenance enabled. Current writes could not be verified.",
        409,
    )


def checkpoint(folder, destination):
    """A crash after publishing the backup resumes by restoring that same backup."""
    private(destination.parent)
    if not destination.exists():
        with exclusive(folder), reader(folder) as db:
            audit(folder, db)
        backup(folder, destination)
    private(destination)
    manifest = destination / MANIFEST
    sha = checksum(manifest)
    with tempfile.TemporaryDirectory(dir=destination.parent) as name:
        copy = Path(name) / "restored"
        result = restore(destination, copy, sha)
        with reader(copy) as restored, exclusive(folder), reader(folder) as original:
            a, b = audit(folder, original), audit(copy, restored)
            # Restore deliberately tombstones credentials and removes pending invites.
            same = all(
                a[k] == b[k]
                for k in (
                    "objects_sha256",
                    "leases_sha256",
                    "minutes",
                    "jobs_sha256",
                    "transfers_sha256",
                )
            )
            roles = "SELECT org,user,role FROM members ORDER BY org,user"
            if (
                not same
                or signature(original, roles) != signature(restored, roles)
                or restored.execute("SELECT 1 FROM workers WHERE revoked IS NULL").fetchone()
            ):
                raise ReplayError(
                    "restore_mismatch", "The test restore does not match the live history.", 409
                )
    return {
        "at": time.time(),
        "sha256": sha,
        "objects": result["objects"],
        "minutes": a["minutes"],
        "restored": True,
    }
