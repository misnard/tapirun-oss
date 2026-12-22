"""Resumable, immutable private objects. A completed upload no longer depends on a worker."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import os
import shutil
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Annotated, Literal

from fastapi import FastAPI, Header, Query, Request
from fastapi.responses import FileResponse, Response
from pydantic import Field
from starlette.datastructures import Headers

from .._native import backend
from ..common import MIB, ReplayError, file_name
from ..compute import Digest, Identifier
from ..journal import CONTENT_TYPES
from ..models import Model, Share
from ..storage import Local, share
from . import _transfers
from .access import unavailable
from .identity import auth, invited, machine, scoped
from .protocol import key, uid
from .store import private

BLOCK = MIB
RECEIPT_RESERVE = MIB // 2
Part = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,126}$")]


class Upload(Model):
    session: Identifier
    name: Part
    kind: Literal[
        "video", "screenshot", "logs", "report", "scenario", "file", "test", "build", "metadata"
    ]
    sha256: Digest
    bytes: int = Field(ge=0, le=2048 * MIB)


def content_type(name):
    if name.endswith(".diff"):
        return "text/plain"
    return CONTENT_TYPES.get(Path(name).suffix, "application/octet-stream")


def describe(row):
    return {
        k: row[k]
        for k in (
            "id",
            "sid",
            "name",
            "kind",
            "sha256",
            "bytes",
            "offset",
            "created",
            "completed",
            "expires",
        )
    } | {"type": content_type(row["name"])}


checksum = (backend or _transfers).artifact_checksum
write_block = (backend or _transfers).artifact_write


def storage_used(db, org):
    return db.one("SELECT coalesce(sum(bytes),0) FROM objects WHERE org=?", org)[0]


class Library:
    def __init__(self, db):
        self.db = db
        # Optional revocable links are independent of the controller protocol.
        # Older releases can still open this database and expire their objects.
        db.run("""CREATE TABLE IF NOT EXISTS replay_links(
            aid TEXT PRIMARY KEY REFERENCES objects(id) ON DELETE CASCADE,
            id TEXT NOT NULL UNIQUE, expires INTEGER NOT NULL, title TEXT NOT NULL)""")
        self.folder = private(db.folder / "objects")
        secret = db.folder / "signing.key"
        if not secret.exists():
            with secret.open("x") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(key())
        if secret.is_symlink() or secret.stat().st_mode & 0o077:
            raise ReplayError("private_file", "Restrict the signing key to mode 0600.")
        self.links = Local(secret.read_text())
        self.writing = set()
        self.reserve = None

    def protect_downloads(self):
        """Keep space on the SQLite volume for receipts, never in the backup."""
        if self.reserve is not None or shutil.disk_usage(self.db.folder).free < 2 * MIB:
            return
        # A private, unlinked file is reclaimed on process exit. Do not rely on
        # truncate(), which may produce a sparse file without reserving blocks.
        with contextlib.ExitStack() as cleanup:
            reserve = cleanup.enter_context(tempfile.TemporaryFile(dir=self.db.folder))
            reserve.write(bytes(RECEIPT_RESERVE))
            reserve.flush()
            os.fsync(reserve.fileno())
            self.reserve = cleanup.pop_all()

    def release_reserve(self):
        if self.reserve is not None:
            self.reserve.close()
            self.reserve = None

    def record_download(self, row, size, started):
        values = uid(), row["org"], row["sid"], row["id"], "download", size, started, time.time()
        insert = "INSERT INTO transfers VALUES(?,?,?,?,?,?,?,?)"
        try:
            self.db.run(insert, *values)
        except sqlite3.OperationalError as exc:
            if (
                getattr(exc, "sqlite_errorcode", None) != sqlite3.SQLITE_FULL
                or self.reserve is None
            ):
                raise
            # SQLITE_FULL rolled back the single INSERT. Reuse its identity
            # and byte count without resending the HTTP response.
            self.release_reserve()
            self.db.run(insert, *values)

    def path(self, row):
        return self.folder / row["id"] / file_name(row["name"])

    def start(self, w, spec: Upload):
        db = self.db
        now = time.time()
        org = w["org"]
        lease = db.one(
            "SELECT * FROM leases WHERE org=? AND sid=? AND worker=?", org, spec.session, w["id"]
        )
        if not lease:
            raise unavailable()
        policy = db.one("SELECT * FROM organizations WHERE id=?", org)
        if lease["ended"] and lease["ended"] + policy["retention"] * 3600 <= now:
            raise ReplayError("expired", "Session retention elapsed.", 410)
        with db.write():
            if db.one(
                "SELECT 1 FROM removals WHERE org=? AND sid=? AND hash=?",
                org,
                spec.session,
                spec.sha256,
            ):
                raise ReplayError("removed", "The owner removed this object.", 410)
            old = db.one(
                """SELECT * FROM objects WHERE org=? AND sid=? AND name=? AND sha256=?""",
                org,
                spec.session,
                spec.name,
                spec.sha256,
            )
            if old:
                if old["expires"] <= now:
                    raise ReplayError("upload_expired", "Refresh after expiration cleanup.", 409)
                if old["bytes"] != spec.bytes:
                    raise ReplayError("size_conflict", "Inconsistent object metadata.", 409)
                return describe(old)
            if storage_used(db, org) + spec.bytes > policy["storage"]:
                raise ReplayError("storage_quota", "Organization storage quota reached.", 507)
            # Remaining blocks of all open transfers share the same local volume.
            # Committed blocks are already reflected in disk_usage.free.
            promised = db.one(
                "SELECT coalesce(sum(bytes-offset),0) FROM objects WHERE completed IS NULL"
            )[0]
            if shutil.disk_usage(self.folder).free < promised + spec.bytes + 128 * MIB:
                raise ReplayError(
                    "insufficient_storage", "Control plane has insufficient space.", 507
                )
            aid = uid()
            db.run(
                "INSERT INTO objects VALUES(?,?,?,?,?,?,?,?,0,?,NULL,?)",
                aid,
                org,
                spec.session,
                w["id"],
                spec.name,
                spec.kind,
                spec.sha256,
                spec.bytes,
                now,
                now + min(policy["retention"], 24) * 3600,
            )
            private(self.folder / aid)
            return describe(db.one("SELECT * FROM objects WHERE id=?", aid))

    async def put(self, w, aid, offset, data, sha256):
        db = self.db
        row = db.one(
            "SELECT * FROM objects WHERE id=? AND org=? AND worker=?", aid, w["org"], w["id"]
        )
        if not row:
            raise unavailable()
        if row["expires"] <= time.time():
            raise ReplayError("upload_expired", "Refresh the upload reservation.", 409)
        if row["completed"]:
            return describe(row)
        if aid in self.writing or offset != row["offset"]:
            raise ReplayError(
                "offset_conflict", "Refresh upload and resume at its committed offset.", 409
            )
        if len(data) > BLOCK or offset + len(data) > row["bytes"] or (not data and row["bytes"]):
            raise ReplayError("invalid_block", "Check block boundaries.", 422)
        self.writing.add(aid)
        try:
            path = self.path(row)
            end = offset + len(data)
            final = end == row["bytes"]
            actual = await _transfers.disk_io(write_block, path, offset, data, sha256, final)
            if final and actual != row["sha256"]:
                db.run("UPDATE objects SET offset=0 WHERE id=?", aid)
                path.unlink(missing_ok=True)
                raise ReplayError(
                    "checksum_mismatch", "Object SHA-256 mismatch. Restart at byte zero.", 422
                )
            now = time.time()
            with db.write():
                if not db.one(
                    "SELECT 1 FROM workers WHERE id=? AND hash=? AND revoked IS NULL",
                    w["id"],
                    w["hash"],
                ):
                    raise ReplayError("unauthorized", "Worker revoked.", 401)
                if row["expires"] <= now:
                    raise ReplayError("upload_expired", "Refresh the upload reservation.", 409)
                if final:
                    hours = db.one("SELECT retention FROM organizations WHERE id=?", row["org"])[0]
                    db.run(
                        "UPDATE objects SET offset=?,completed=?,expires=? WHERE id=?",
                        end,
                        now,
                        now + hours * 3600,
                        aid,
                    )
                    db.run(
                        "INSERT INTO transfers VALUES(?,?,?,?,?,?,?,?)",
                        aid,
                        row["org"],
                        row["sid"],
                        aid,
                        "upload",
                        end,
                        row["created"],
                        now,
                    )
                    db.event(
                        row["org"],
                        w["id"],
                        "artifact.completed",
                        aid,
                        bytes=end,
                        session=row["sid"],
                    )
                else:
                    db.run("UPDATE objects SET offset=? WHERE id=?", end, aid)
            return describe(db.one("SELECT * FROM objects WHERE id=?", aid))
        finally:
            self.writing.discard(aid)

    def expire(self):
        for row in self.db.all("SELECT * FROM objects WHERE expires<=? LIMIT 100", time.time()):
            if row["id"] in self.writing:
                continue
            path = self.path(row)
            if path.parent.is_symlink():
                continue
            path.unlink(missing_ok=True)
            with contextlib.suppress(OSError):
                path.parent.rmdir()
            with self.db.write():
                self.db.run("DELETE FROM objects WHERE id=?", row["id"])
                self.db.event(row["org"], "retention", "artifact.expired", row["id"])

    def get(self, org, aid):
        row = self.db.one(
            "SELECT * FROM objects WHERE id=? AND org=? AND completed IS NOT NULL AND expires>?",
            aid,
            org,
            time.time(),
        )
        if not row:
            raise unavailable()
        path = self.path(row)
        if (
            not path.is_file()
            or path.is_symlink()
            or path.parent.is_symlink()
            or path.stat().st_size != row["bytes"]
        ):
            raise ReplayError("storage_unavailable", "Artifact unavailable on storage.", 503)
        return row

    def latest(self, org, sid, name):
        row = self.db.one(
            """SELECT id FROM objects WHERE org=? AND sid=? AND name=? AND completed IS NOT NULL
                          AND expires>? ORDER BY created DESC LIMIT 1""",
            org,
            sid,
            name,
            time.time(),
        )
        if not row:
            raise unavailable()
        return self.get(org, row["id"])

    def download(self, row):
        response = Download(
            self.path(row),
            filename=row["name"],
            media_type=content_type(row["name"]),
            headers={
                "X-SHA256": row["sha256"],
                "Content-Security-Policy": "default-src 'none'; sandbox",
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "private, no-store",
            },
        )
        response.library = self
        response.record = row
        return response

    async def link(self, row, who, spec):
        who.require("share", "artifacts")
        expires = min(int(time.time()) + spec.expires, int(row["expires"]))
        if expires <= time.time():
            raise unavailable()
        if spec.target == "local":
            signature = self.links.sign(row["id"], row["name"], row["sha256"], expires)
            url = f"/v1/shared/{row['id']}?expires={expires}&signature={signature}"
            result = {"url": url, "expires_at": expires, "target": "local"}
        else:
            who.require("settings")
            spec.expires = max(1, expires - int(time.time()))
            result = await asyncio.to_thread(share, self.links, row["id"], self.path(row), spec)
        self.db.event(
            row["org"],
            who.id,
            "artifact.shared",
            row["id"],
            expires=expires,
            destination=spec.target,
        )
        return result


class Download(FileResponse):
    """Count delivered body bytes, including ranges. Avoid pathsend bypassing accounting."""

    async def __call__(self, scope, receive, send):
        ranges = Headers(scope=scope).getlist("range")
        if len(ranges) > 1 or (ranges and "," in ranges[0]):
            # Only one contiguous range is supported. Never count multipart
            # envelope bytes as object data.
            rejected = Response(
                status_code=416, headers={"Content-Range": f"bytes */{self.record['bytes']}"}
            )
            return await rejected(scope, receive, send)
        size = 0
        accepted = False
        started = time.time()

        async def meter(message):
            nonlocal size, accepted
            await send(message)
            if message["type"] == "http.response.start":
                accepted = message["status"] in (200, 206)
            elif accepted and message["type"] == "http.response.body":
                size += len(message.get("body", b""))

        try:
            await super().__call__({**scope, "extensions": {}}, receive, meter)
        finally:
            if accepted and (size or not self.record["bytes"]):
                self.library.record_download(self.record, size, started)


# Use the same filter before pagination and for direct or legacy requests.
# A retired project's evidence retains its original member binding.
VISIBLE_SESSIONS = """
    SELECT l.sid FROM leases l
    LEFT JOIN credentials c ON c.id=l.agent
    LEFT JOIN runs r ON r.lease=l.id
    LEFT JOIN attempts a ON a.id=r.attempt
    LEFT JOIN missions m ON m.id=a.mission
    LEFT JOIN projects p ON p.id=m.project
    WHERE l.org=? AND (NOT ? OR c.user=?)
    AND (p.member IS NULL OR p.member=? OR ?)
    AND (NOT ? OR m.project IN (SELECT project FROM project_grants WHERE credential=?))
"""


def scope(db, who):
    return (
        who.org,
        invited(db, who),
        who.user,
        who.user,
        "settings" in who.permissions,
        scoped(db, who),
        who.id,
    )


def require_session(db, who, sid):
    if not db.one(VISIBLE_SESSIONS + " AND l.sid=?", *scope(db, who), sid):
        raise unavailable()


def visible_object(lib, who, aid):
    row = lib.db.one("SELECT sid FROM objects WHERE id=? AND org=?", aid, who.org)
    if not row:
        raise unavailable()
    require_session(lib.db, who, row["sid"])
    return lib.get(who.org, aid)


def register(app: FastAPI):
    @app.post("/v1/worker/uploads")
    async def upload(request: Request, spec: Upload):
        w = machine(request)
        try:
            return app.state.library.start(w, spec)
        except ReplayError as e:
            if e.status == 507:
                app.state.db.event(
                    w["org"], w["id"], "artifact.blocked", spec.session, reason=e.code
                )
            raise

    @app.put("/v1/worker/uploads/{aid}")
    async def chunk(
        request: Request,
        aid: Identifier,
        offset: Annotated[int, Query(ge=0)],
        sha256: Annotated[Digest, Header(alias="X-SHA256")],
    ):
        data = await request.body()
        return await app.state.library.put(machine(request), aid, offset, data, sha256)

    @app.get("/v1/artifacts")
    async def objects(
        request: Request,
        session: Identifier | None = None,
        kind: str | None = None,
        q: str = "",
        limit: int = 200,
    ):
        who = auth(request, "artifacts")
        rows = app.state.db.all(
            f"""SELECT * FROM objects WHERE org=? AND completed IS NOT NULL AND expires>?
            AND sid IN ({VISIBLE_SESSIONS})
            AND (? IS NULL OR sid=?) AND (? IS NULL OR kind=?) AND instr(lower(name),lower(?))>0
            ORDER BY completed DESC LIMIT ?""",
            who.org,
            time.time(),
            *scope(app.state.db, who),
            session,
            session,
            kind,
            kind,
            q[:128],
            max(1, min(1000, limit)),
        )
        return {"artifacts": [describe(r) for r in rows]}

    @app.get("/v1/artifacts/{aid}")
    async def object_info(request: Request, aid: Identifier):
        return describe(visible_object(app.state.library, auth(request, "artifacts"), aid))

    @app.delete("/v1/artifacts/{aid}")
    async def remove_artifact(request: Request, aid: Identifier):
        who = auth(request, "settings", "artifacts")
        db = app.state.db
        lib = app.state.library
        with db.write():
            row = lib.get(who.org, aid)
            if db.one("SELECT 1 FROM leases WHERE sid=? AND ended IS NULL", row["sid"]):
                raise ReplayError(
                    "active_lease", "Finish the session before removing a result.", 409
                )
            db.run(
                "INSERT OR REPLACE INTO removals VALUES(?,?,?,?)",
                who.org,
                row["sid"],
                row["sha256"],
                time.time() + 365 * 86400,
            )
            db.run("UPDATE objects SET expires=0 WHERE id=?", aid)
            db.event(who.org, who.id, "artifact.removed", aid)
        lib.expire()
        return {"removed": True}

    @app.get("/v1/artifacts/{aid}/download", response_class=FileResponse)
    async def download(request: Request, aid: Identifier):
        lib = app.state.library
        return lib.download(visible_object(lib, auth(request, "artifacts"), aid))

    @app.post("/v1/artifacts/{aid}/share")
    async def share_artifact(request: Request, aid: Identifier, spec: Share):
        who = auth(request, "artifacts", "share")
        lib = app.state.library
        return await lib.link(visible_object(lib, who, aid), who, spec)

    @app.get("/v1/shared/{aid}", response_class=FileResponse)
    async def shared(aid: Identifier, expires: int, signature: Digest):
        lib = app.state.library
        row = app.state.db.one("SELECT * FROM objects WHERE id=?", aid)
        if (
            not row
            or expires <= time.time()
            or expires > row["expires"]
            or not hmac.compare_digest(
                lib.links.sign(aid, row["name"], row["sha256"], expires), signature
            )
        ):
            raise ReplayError("invalid_signature", "Link is invalid or expired.", 403)
        return lib.download(lib.get(row["org"], aid))

    @app.get("/v1/sessions/{sid}/artifacts")
    async def legacy_list(request: Request, sid: Identifier):
        who = auth(request, "artifacts")
        org = who.org
        db = app.state.db
        require_session(db, who, sid)
        rows = db.all(
            """SELECT name,bytes FROM objects WHERE org=? AND sid=? AND completed IS NOT NULL
                       AND expires>? AND (org,sid,name,created) IN
                       (SELECT org,sid,name,max(created) FROM objects WHERE org=? AND sid=? AND completed IS NOT NULL GROUP BY name)
                       ORDER BY name""",
            org,
            sid,
            time.time(),
            org,
            sid,
        )
        return {
            "artifacts": [
                {"name": r["name"], "bytes": r["bytes"], "type": content_type(r["name"])}
                for r in rows
            ]
        }

    @app.get("/v1/sessions/{sid}/artifacts/{name}", response_class=FileResponse)
    async def legacy_file(request: Request, sid: Identifier, name: Part):
        lib = app.state.library
        who = auth(request, "artifacts")
        require_session(lib.db, who, sid)
        return lib.download(lib.latest(who.org, sid, name))

    @app.post("/v1/sessions/{sid}/artifacts/{name}/share")
    async def legacy_share(request: Request, sid: Identifier, name: Part, spec: Share):
        who = auth(request, "artifacts", "share")
        lib = app.state.library
        require_session(lib.db, who, sid)
        return await lib.link(lib.latest(who.org, sid, name), who, spec)
