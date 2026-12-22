"""A local upload journal independent of command delivery and provider shutdown."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import time
from pathlib import Path

import httpx

from .._native import backend
from ..common import FILENAME, SESSION_ID, ReplayError
from ..journal import listing
from ..storage import Local
from . import _transfers
from .artifacts import BLOCK as BLOCK
from .artifacts import checksum
from .protocol import digest, uid
from .store import private

log = logging.getLogger(__name__)

# One private relay can carry both the heartbeat and the upload. A MiB queued
# ahead of a heartbeat can outlast the offline deadline on a slow uplink.
FIRST_BLOCK = 64 * 1024
MIN_BLOCK = 16 * 1024
UploadBlocks = (backend or _transfers).UploadBlocks

SCHEMA = """CREATE TABLE publications(
 id TEXT PRIMARY KEY, sid TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL,
 version TEXT NOT NULL, sha TEXT, size INTEGER NOT NULL, created REAL NOT NULL,
 uploaded REAL, retry REAL NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0,
 UNIQUE(sid,name,version)
);
CREATE INDEX publications_pending ON publications(uploaded,retry);
"""


def classify(name):
    if name.startswith("actions-") and name.endswith(".json"):
        return "scenario"
    if name in ("logs.json", "timeline.json") or name.endswith((".txt", ".log")):
        return "logs"
    if name in ("report.json", "junit.xml", "tests.json") or name.endswith(".tap"):
        return "test"
    return {
        ".mp4": "video",
        ".png": "screenshot",
        ".jpg": "screenshot",
        ".html": "report",
        ".json": "metadata",
        ".apk": "build",
        ".zip": "build",
    }.get(Path(name).suffix, "file")


class Publisher:
    def __init__(self, root, db, call, retention):
        self.db = db
        self.call = call
        self.folder = private(root / "outbox")
        self.sessions = root / "mobile" / "sessions"
        self.retention = retention or 7 * 86400
        self.lock = asyncio.Lock()
        self.next_scan = 0
        self.block_bytes = FIRST_BLOCK
        self.native_uploads = False

    def stage(self, sid, name, version, source=None, data=None):
        if self.db.execute(
            "SELECT 1 FROM publications WHERE sid=? AND name=? AND version=?", (sid, name, version)
        ).fetchone():
            return
        oid = uid()
        path = self.folder / oid
        try:
            if source:
                os.link(source, path, follow_symlinks=False)
                if path.is_symlink() or not path.is_file() or Local.version(path) != version:
                    raise ReplayError("file_changed", "Artifact replaced during collection.", 409)
            else:
                with path.open("xb") as file:
                    file.write(data)
                    file.flush()
                    os.fsync(file.fileno())
            self.db.execute(
                """INSERT INTO publications(id,sid,name,kind,version,size,created)
                       VALUES(?,?,?,?,?,?,?)""",
                (oid, sid, name, classify(name), version, path.stat().st_size, time.time()),
            )
        except BaseException:
            path.unlink(missing_ok=True)
            raise

    def scan(self, sid):
        files = self.sessions / sid / "files"
        if not SESSION_ID.fullmatch(sid) or files.parent.is_symlink() or files.is_symlink():
            return
        for item in listing(files):
            name = item["name"]
            path = files / name
            if FILENAME.fullmatch(name):
                with contextlib.suppress(FileNotFoundError):
                    self.stage(sid, name, Local.version(path), source=path)

    def collect(self, job, response):
        if job.path in {"sessions", "prewarm"}:
            return
        sid = job.path.split("/")[1]
        if job.provider != "vm":
            if job.method != "GET" or job.path.endswith("/logs"):
                self.scan(sid)
        elif job.path.endswith("/vm/files") and job.method == "GET" and response.is_success:
            sha = response.headers["x-sha256"]
            if digest(response.content) != sha:
                raise ReplayError("checksum_mismatch", "Guest checksum mismatch.", 502)
            name = Path(job.params["path"]).name
            if not FILENAME.fullmatch(name):
                name = "file-" + sha[:16]
            self.stage(sid, name, sha, data=response.content)

    async def upload(self, row):
        path = self.folder / row["id"]
        if path.is_symlink() or not path.is_file() or path.stat().st_size != row["size"]:
            raise ReplayError("artifact_unavailable", "Missing queued object.", 409)
        sha = row["sha"]
        if not sha:
            sha = await asyncio.to_thread(checksum, path)
            self.db.execute("UPDATE publications SET sha=? WHERE id=?", (sha, row["id"]))
        data = {
            "session": row["sid"],
            "name": row["name"],
            "bytes": row["size"],
            "kind": row["kind"],
            "sha256": sha,
        }
        state = (await self.call("POST", "uploads", json=data)).json()
        # Resume at the server's committed offset even if we lost the last receipt.
        aid = state["id"]
        if not SESSION_ID.fullmatch(aid) or not 0 <= state["offset"] <= row["size"]:
            raise ReplayError("offset_conflict", "Inconsistent block receipt.", 409)
        transfer = (path, row["size"], state["offset"], self.block_bytes, row["attempts"])
        if self.native_uploads and state["completed"] is None:
            reply = await self.call("PUT", "uploads/" + aid, upload=transfer)
            self.block_bytes = reply.extensions["block_bytes"]
            state = reply.json()
        else:
            blocks = UploadBlocks(*transfer)
            with contextlib.closing(blocks):
                self.block_bytes = blocks.block_bytes
                while state["completed"] is None:
                    offset, chunk, block_sha = await _transfers.disk_io(blocks.next_block)
                    started = time.monotonic()
                    state = (
                        await self.call(
                            "PUT",
                            "uploads/" + aid,
                            params={"offset": offset},
                            headers={"X-SHA256": block_sha},
                            content=chunk,
                        )
                    ).json()
                    if state["id"] != aid:
                        raise ReplayError("offset_conflict", "Inconsistent block receipt.", 409)
                    blocks.acknowledge(
                        state["offset"], state["completed"] is not None, time.monotonic() - started
                    )
                    self.block_bytes = blocks.block_bytes
        if (
            state["offset"] != row["size"]
            or state["sha256"] != sha
            or state["bytes"] != row["size"]
        ):
            raise ReplayError("checksum_mismatch", "Incorrect artifact receipt.", 502)
        self.db.execute("UPDATE publications SET uploaded=? WHERE id=?", (time.time(), row["id"]))
        path.unlink(missing_ok=True)

    def pending(self):
        return self.db.execute(
            "SELECT COUNT(*) FROM publications WHERE uploaded IS NULL"
        ).fetchone()[0]

    def unclaimed(self, row, error):
        # Older workers could stage a local timeline when an unused prewarm
        # expired. Only drop the *extra hard link* after an explicit refusal,
        # never when a transfer or an owned session may still be recoverable.
        if (
            error.response.status_code != 404
            or error.request.method != "POST"
            or row["name"] != "timeline.json"
            or not SESSION_ID.fullmatch(row["sid"])
            or self.db.execute("SELECT 1 FROM owned WHERE sid=?", (row["sid"],)).fetchone()
        ):
            return False
        path = self.sessions / row["sid"] / "files" / row["name"]
        with contextlib.suppress(ValueError, OSError):
            body = error.response.json()
            return (
                isinstance(body, dict)
                and isinstance(body.get("error"), dict)
                and body["error"].get("code") == "not_found"
                and path.is_file()
                and not path.is_symlink()
                and (self.folder / row["id"]).samefile(path)
            )
        return False

    async def flush(self, scan=False):
        async with self.lock:
            now = time.time()
            if scan and self.next_scan <= now:
                self.next_scan = now + 30
                self.db.execute(
                    "DELETE FROM receipts WHERE acknowledged IS NOT NULL AND acknowledged<?",
                    (now - 86400,),
                )
                self.db.execute("DELETE FROM owned WHERE created<?", (now - 2 * 86400,))
                for row in self.db.execute(
                    "SELECT DISTINCT sid FROM publications WHERE uploaded IS NOT NULL AND created<?",
                    (now - self.retention,),
                ).fetchall():
                    if not (self.sessions / row["sid"]).exists():
                        self.db.execute(
                            "DELETE FROM publications WHERE sid=? AND uploaded IS NOT NULL",
                            (row["sid"],),
                        )
                # A warm device or a failed local boot has a session directory
                # but no assigned lease. Only revisit durable ownership receipts.
                for row in self.db.execute(
                    "SELECT sid FROM owned WHERE provider IN ('ios','android')"
                ).fetchall():
                    with contextlib.suppress(OSError, ReplayError):
                        self.scan(row["sid"])
                for row in self.db.execute(
                    "SELECT id FROM publications WHERE created<? AND uploaded IS NULL",
                    (now - self.retention,),
                ).fetchall():
                    (self.folder / row["id"]).unlink(missing_ok=True)
                    self.db.execute("UPDATE publications SET uploaded=0 WHERE id=?", (row["id"],))
                for path in self.folder.iterdir():
                    if (
                        SESSION_ID.fullmatch(path.name)
                        and not self.db.execute(
                            "SELECT 1 FROM publications WHERE id=? AND uploaded IS NULL",
                            (path.name,),
                        ).fetchone()
                    ):
                        path.unlink(missing_ok=True)
            for row in self.db.execute(
                "SELECT * FROM publications WHERE uploaded IS NULL AND retry<=? ORDER BY created",
                (now,),
            ).fetchall():
                try:
                    await self.upload(row)
                except (httpx.HTTPError, OSError, ReplayError) as e:
                    if isinstance(e, httpx.HTTPStatusError) and (
                        e.response.status_code == 410 or self.unclaimed(row, e)
                    ):
                        self.db.execute(
                            "UPDATE publications SET uploaded=0 WHERE id=?", (row["id"],)
                        )
                        (self.folder / row["id"]).unlink(missing_ok=True)
                        continue
                    delay = min(60, 2 ** min(row["attempts"], 6))
                    self.db.execute(
                        "UPDATE publications SET attempts=attempts+1,retry=? WHERE id=?",
                        (time.time() + delay, row["id"]),
                    )
                    status = (
                        e.response.status_code if isinstance(e, httpx.HTTPStatusError) else None
                    )
                    log.warning("artifact pending (%s, HTTP %s)", type(e).__name__, status)
                    if isinstance(e, httpx.TransportError):
                        break
