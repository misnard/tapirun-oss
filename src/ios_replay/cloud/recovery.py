"""Offline snapshots with no bearer credentials, signing key, pending work or service state."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import sqlite3
import tempfile
import time
from pathlib import Path

from ..common import SESSION_ID, ReplayError, file_name
from .artifacts import checksum
from .identity import issue
from .protocol import PERMISSIONS
from .store import MIGRATIONS, Store, exclusive, private

DATABASE = "control.sqlite"
MANIFEST = "manifest.json"


@contextlib.contextmanager
def stage(dest: Path):
    if dest.exists() or dest.is_symlink():
        raise ReplayError("file_exists", "Use a new private destination.", 409)
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = Path(tempfile.mkdtemp(prefix=".tapirun-", dir=dest.parent))
    try:
        yield target
        if dest.exists() or dest.is_symlink():
            raise ReplayError("file_exists", "Destination already exists.", 409)
        target.rename(dest)
    finally:
        if target.exists():
            shutil.rmtree(target)


def invalid():
    return ReplayError(
        "invalid_backup", "Snapshot verification failed. Check source and SHA-256.", 422
    )


def verify_sqlite(db):
    if db.one("PRAGMA integrity_check")[0] != "ok" or db.one("PRAGMA foreign_key_check"):
        raise invalid()
    tables = ["leases", "jobs"]
    if db.one("PRAGMA user_version")[0] >= 9:
        tables.append("missions")
    if any(db.one("SELECT 1 FROM " + table + " WHERE ended IS NULL") for table in tables):
        raise ReplayError(
            "active_leases", "Drain workers and finish every session before backup.", 409
        )


def copy_object(source, target, row):
    if not SESSION_ID.fullmatch(row["id"]):
        raise invalid()
    relative = Path("objects") / row["id"] / file_name(row["name"])
    src = source / relative
    if (
        not src.is_file()
        or src.is_symlink()
        or src.parent.is_symlink()
        or (source / "objects").is_symlink()
    ):
        raise invalid()
    dst = target / relative
    private(dst.parent)
    shutil.copyfile(src, dst)
    dst.chmod(0o600)
    if dst.stat().st_size != row["bytes"] or checksum(dst) != row["sha256"]:
        raise invalid()


def backup(root: Path, dest: Path):
    dest = dest.expanduser().absolute()
    if (
        root.resolve() in dest.resolve().parents
        or not (root / DATABASE).is_file()
        or (root / DATABASE).is_symlink()
    ):
        raise ReplayError(
            "invalid_backup", "Use an initialized control plane and a separate output directory."
        )
    with exclusive(root), stage(dest) as target:
        original = Store(root)
        try:
            verify_sqlite(original)
            if hasattr(original.db, "backup_to"):
                original.db.backup_to(target / DATABASE)
            else:
                with contextlib.closing(sqlite3.connect(target / DATABASE)) as out:
                    original.db.backup(out)
        finally:
            original.db.close()
        (target / DATABASE).chmod(0o600)
        db = Store(target)
        now = time.time()
        try:
            with db.write():
                # Ensure a stale snapshot cannot resurrect a credential revoked after the snapshot.
                db.run("DELETE FROM codes")
                db.run("DELETE FROM google_attempts")
                db.run("DELETE FROM google_pending")
                db.run(
                    "UPDATE builders SET revoked=coalesce(revoked,?),hash=lower(hex(randomblob(32)))",
                    now,
                )
                db.run(
                    "UPDATE credentials SET revoked=coalesce(revoked,?),hash=lower(hex(randomblob(32)))",
                    now,
                )
                db.run(
                    "UPDATE workers SET revoked=coalesce(revoked,?),connected=0,hash=lower(hex(randomblob(32)))",
                    now,
                )
                db.run("UPDATE jobs SET input=NULL,output=NULL,params='{}'")
                db.run("DELETE FROM objects WHERE completed IS NULL OR expires<=?", now)
            rows = db.all("SELECT * FROM objects")
            for row in rows:
                copy_object(root, target, row)
            verify_sqlite(db)
            db.db.execute("VACUUM")
            db.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            db.db.close()
        manifest = {
            "format": 1,
            "schema": len(MIGRATIONS),
            "created": now,
            "objects": len(rows),
            "database_sha256": checksum(target / DATABASE),
        }
        (target / MANIFEST).write_text(json.dumps(manifest, sort_keys=True) + "\n")
        (target / MANIFEST).chmod(0o600)
    return {**manifest, "folder": str(dest), "sha256": checksum(dest / MANIFEST)}


def restore(source: Path, root: Path, sha256: str):
    source = source.expanduser().absolute()
    if not source.is_dir():
        raise invalid()
    private(source)
    if source.resolve() in root.resolve().parents:
        raise invalid()
    for file in (source / MANIFEST, source / DATABASE):
        if not file.is_file() or file.is_symlink():
            raise invalid()
    if checksum(source / MANIFEST) != sha256:
        raise invalid()
    manifest = json.loads((source / MANIFEST).read_bytes())
    if manifest.get("format") != 1 or not 1 <= manifest.get("schema", 0) <= len(MIGRATIONS):
        raise invalid()
    with stage(root) as target:
        shutil.copyfile(source / DATABASE, target / DATABASE)
        (target / DATABASE).chmod(0o600)
        if checksum(target / DATABASE) != manifest.get("database_sha256"):
            raise invalid()
        db = Store(target)
        try:
            verify_sqlite(db)
            rows = db.all("SELECT * FROM objects")
            if len(rows) != manifest["objects"]:
                raise invalid()
            for row in rows:
                copy_object(source, target, row)
            private(target / "recovery")
            groups = db.all("SELECT id FROM organizations")
            with db.write():
                for group in groups:
                    org = group["id"]
                    if not SESSION_ID.fullmatch(org):
                        raise invalid()
                    owner = db.one(
                        "SELECT user FROM members WHERE org=? AND role='owner' ORDER BY user", org
                    )
                    if not owner:
                        raise invalid()
                    _, token = issue(
                        db,
                        org,
                        owner["user"],
                        "Recovery",
                        "user",
                        PERMISSIONS["owner"],
                        time.time() + 86400,
                    )
                    with (target / "recovery" / (org + ".key")).open("x") as f:
                        os.fchmod(f.fileno(), 0o600)
                        f.write(token + "\n")
                    db.event(org, "operator", "organization.restored", org)
        finally:
            db.db.close()
    return {
        "folder": str(root),
        "keys": str(root / "recovery"),
        "organizations": len(groups),
        "objects": len(rows),
        "sha256": sha256,
    }


def rollback(root: Path, dest: Path):
    """Export a current, fully drained 0.5 volume. Keep the 0.6 source untouched.

    Unlike disaster recovery this copy keeps *current* credentials and revocations.
    It must be activated instead of, never alongside, its source.
    """
    dest = dest.expanduser().absolute()
    if (
        root.resolve() in dest.resolve().parents
        or not (root / DATABASE).is_file()
        or (root / DATABASE).is_symlink()
        or len(MIGRATIONS) != 10
    ):
        raise ReplayError(
            "invalid_volume", "Use a stopped 0.6 volume and a new private destination."
        )
    with exclusive(root), stage(dest) as target:
        with contextlib.closing(
            sqlite3.connect((root / DATABASE).as_uri() + "?mode=ro", uri=True)
        ) as raw:
            if raw.execute("PRAGMA user_version").fetchone()[0] not in (7, 8, 9, 10):
                raise ReplayError("wrong_schema", "Expected a 0.6 control volume.", 409)
            with contextlib.closing(sqlite3.connect(target / DATABASE)) as out:
                raw.backup(out)
        (target / DATABASE).chmod(0o600)
        db = Store(target)
        try:
            verify_sqlite(db)
            if any(
                db.one("SELECT 1 FROM " + name)
                for name in ("agent_links", "agent_offers", "projects", "google_accounts")
            ):
                raise ReplayError(
                    "incompatible_volume", "Agent delegations require Tapirun 0.9.", 409
                )
            if db.one(
                "SELECT 1 FROM hardware h JOIN workers w ON h.worker=w.id WHERE w.revoked IS NULL"
            ):
                raise ReplayError(
                    "managed_workers",
                    "Retire managed workers first. Version 0.5 cannot enforce owner budgets.",
                    409,
                )
            if db.one("SELECT 1 FROM objects WHERE completed IS NULL"):
                raise ReplayError(
                    "pending_uploads", "Complete pending uploads before rollback.", 409
                )
            objects = db.all("SELECT * FROM objects")
            for row in objects:
                copy_object(root, target, row)
            for name in ("signing.key", "owner.key"):
                src = root / name
                if src.exists() or src.is_symlink():
                    if (
                        not src.is_file()
                        or src.is_symlink()
                        or src.stat().st_mode & 0o077
                        or src.stat().st_uid != os.getuid()
                        or src.stat().st_nlink != 1
                    ):
                        raise invalid()
                    shutil.copyfile(src, target / name)
                    (target / name).chmod(0o600)
            with db.write():
                db.run("UPDATE workers SET info=NULL,connected=0")
                db.run("DELETE FROM codes WHERE purpose='hardware'")
                for table in (
                    "project_grants",
                    "google_pending",
                    "google_attempts",
                    "google_accounts",
                    "decisions",
                    "mission_orders",
                    "runs",
                    "attempts",
                    "missions",
                    "builders",
                    "projects",
                ):
                    db.run("DROP TABLE " + table)
                db.run("DROP TABLE agent_links")
                db.run("DROP TABLE agent_offers")
                db.run("DROP TABLE hardware")
                db.run("DROP TABLE controller")
                for row in db.all("SELECT id FROM organizations"):
                    db.event(row["id"], "operator", "control.rollback", row["id"], schema=6)
                db.run("PRAGMA user_version=6")
            verify_sqlite(db)
            db.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            db.db.close()
    return {
        "schema": 6,
        "objects": len(objects),
        "folder": str(dest),
        "contains_live_credentials": True,
        "database_sha256": checksum(dest / DATABASE),
    }


def export_091(root: Path, dest: Path):
    """Make a stopped copy. Never allow a 0.9.1 server to treat scoped keys as general keys."""
    from .beta.volumes import audit, copy_current, reader
    from .cli import private_bytes

    dest = dest.expanduser().absolute()
    if root.resolve() in dest.resolve().parents or (root / "managed.json").exists():
        raise ReplayError(
            "invalid_volume", "Use a stopped, unmanaged test copy and a separate destination."
        )
    with exclusive(root), stage(dest) as target:
        with reader(root) as source:
            if source.execute("PRAGMA user_version").fetchone()[0] != 10:
                raise ReplayError("wrong_schema", "Expected a Tapirun 1.0 volume.", 409)
            before = audit(root, source)
            copy_current(root, target, source)
        for name in ("signing.key", "owner.key"):
            if (root / name).exists():
                with (target / name).open("xb") as file:
                    os.fchmod(file.fileno(), 0o600)
                    file.write(private_bytes(root / name))
        db = Store(target)
        try:
            with db.write():
                db.run("""DELETE FROM codes WHERE purpose='google' OR creator IN
                        (SELECT id FROM credentials WHERE kind='web')""")
                removed = db.run(
                    """UPDATE credentials SET revoked=?,hash=lower(hex(randomblob(32)))
                         WHERE revoked IS NULL AND (kind='web' OR id IN (SELECT credential FROM project_grants))""",
                    time.time(),
                )
                # Keep the inert subject mapping for a subsequent upgrade. Its foreign
                # key still removes it if the last membership is deleted on 0.9.1.
                for table in ("google_attempts", "google_pending", "project_grants"):
                    db.run("DROP TABLE " + table)
                db.run("DROP INDEX member_credentials")
                db.run("PRAGMA user_version=9")
                for row in db.all("SELECT id FROM organizations"):
                    db.event(row[0], "operator", "control.export", row[0], schema=9)
            after = audit(target, db.db)
            if any(
                before[k] != after[k]
                for k in (
                    "objects_sha256",
                    "leases_sha256",
                    "jobs_sha256",
                    "transfers_sha256",
                    "minutes",
                )
            ):
                raise invalid()
            db.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            db.db.close()
    return {
        "schema": 9,
        "objects": after["objects"],
        "minutes": after["minutes"],
        "revoked": removed,
        "folder": str(dest),
    }
