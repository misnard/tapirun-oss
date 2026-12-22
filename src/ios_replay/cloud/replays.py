"""One private video and its display-safe event track, without workspace access."""

import hmac
import json
import os
import re
import time

from fastapi import Request, Response
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse
from pydantic import Field

from .._native import backend
from ..common import ReplayError
from ..compute import Identifier
from ..models import Model
from . import _replay_events
from .access import unavailable
from .artifacts import visible_object
from .identity import auth
from .protocol import digest, uid

PUBLIC = re.compile(r"/v1/replays/[0-9a-f]{32}(?:/video)?")
ROBOTS = "noindex, nofollow, noarchive, nosnippet, noimageindex"
TTL = 7 * 86400
COOKIE = "stackbrd-film"
EMPTY = {"url": None, "expires_at": None, "title": None}


class ReplayOptions(Model):
    title: str = Field(default="", max_length=80, pattern=r"^[^\x00-\x1f\x7f]*$")


def manage(request, aid, method, title=""):
    who = auth(request, "artifacts")
    if not who.web_owner:
        who.require("share")
    lib = request.app.state.library
    db = lib.db
    with db.write():
        row = visible_object(lib, who, aid)
        if backend is not None:
            return backend.manage_replay(
                db.db,
                lib.links.key,
                who.org,
                who.id,
                aid,
                method,
                title,
                time.time(),
                uid() if method == "POST" else None,
            )
        if (
            row["kind"] != "video"
            or row["bytes"] != row["offset"]
            or not re.fullmatch(r"video-[0-9]+\.mp4", row["name"])
        ):
            raise unavailable()
        lease = db.one(
            "SELECT provider,ended FROM leases WHERE sid=? AND org=?", row["sid"], row["org"]
        )
        if not lease or lease["provider"] not in ("android", "ios"):
            raise unavailable()
        now = time.time()
        if method != "GET":
            create = method == "POST"
            if create and lease["ended"] is None:
                raise ReplayError("active_lease", "Finish the run before sharing it.", 409)
            expires = min(int(now) + TTL, int(row["expires"])) if create else 0
            if create and expires <= now:
                raise unavailable()
            if create:
                if db.run(
                    """INSERT INTO replay_links(aid,id,expires,title) VALUES(?,?,?,?)
                    ON CONFLICT(aid) DO UPDATE SET id=excluded.id,expires=excluded.expires,title=excluded.title
                    WHERE replay_links.expires<=?""",
                    aid,
                    uid(),
                    expires,
                    title,
                    now,
                ):
                    db.event(who.org, who.id, "replay.shared", aid, expires=expires)
            elif db.run("DELETE FROM replay_links WHERE aid=?", aid):
                db.event(who.org, who.id, "replay.revoked", aid, expires=0)
        link = db.one("SELECT * FROM replay_links WHERE aid=? AND expires>?", aid, now)
        if not link:
            return EMPTY
        signature = sign(lib, link, row, "page")
        return {
            "url": f"/replay#{link['id']}.{signature}",
            "expires_at": link["expires"],
            "title": link["title"] or None,
        }


def sign(lib, link, row, scope):
    return lib.links.sign("replay-" + scope, link["id"], row["sha256"], link["expires"])


def resolve(request, rid, scope):
    lib = request.app.state.library
    link = lib.db.one("SELECT * FROM replay_links WHERE id=? AND expires>?", rid, time.time())
    if not link:
        raise unavailable()
    row = lib.db.one(
        """SELECT o.* FROM objects o JOIN leases l ON l.sid=o.sid AND l.org=o.org
        WHERE o.id=? AND o.expires>=? AND o.completed IS NOT NULL AND o.offset=o.bytes
        AND o.kind='video' AND l.provider IN ('ios','android') AND l.ended IS NOT NULL""",
        link["aid"],
        link["expires"],
    )
    if not row or not re.fullmatch(r"video-[0-9]+\.mp4", row["name"]):
        raise unavailable()
    expected = sign(lib, link, row, scope)
    if scope == "page":
        valid = hmac.compare_digest(
            request.headers.get("authorization", "").encode(), ("Replay " + expected).encode()
        )
    else:
        valid = hmac.compare_digest(request.cookies.get(COOKIE, "").encode(), expected.encode())
    if not valid:
        raise unavailable()
    return lib, link, lib.get(row["org"], row["id"])


def track(lib, row):
    # A missing, malformed or older sidecar must never expose raw JSON.
    name = row["name"].removesuffix(".mp4") + ".json"
    try:
        meta = lib.latest(row["org"], row["sid"], name)
        if (
            meta["kind"] != "metadata"
            or meta["offset"] != meta["bytes"]
            or meta["bytes"] > _replay_events.MAX_METADATA
        ):
            return None
        with lib.path(meta).open("rb") as f:
            raw = f.read(_replay_events.MAX_METADATA + 1)
        if digest(raw) == meta["sha256"]:
            return _replay_events.project(raw, row["sha256"])
    except (OSError, ValueError, ReplayError):
        pass
    return None


def summary(request, rid):
    lib = request.app.state.library
    if backend is not None:
        body, cookie = backend.replay_summary(
            lib.db.db,
            lib.folder,
            lib.links.key,
            rid,
            request.headers.get("authorization", "").encode(),
            time.time(),
        )
        return json.loads(body), cookie
    lib, link, row = resolve(request, rid, "page")
    info = lib.db.one(
        """SELECT l.provider,r.state FROM leases l LEFT JOIN runs r ON r.lease=l.id
        WHERE l.sid=? AND l.org=?""",
        row["sid"],
        row["org"],
    )
    return {
        "title": link["title"] or None,
        "platform": info["provider"],
        "result": {"passed": "passed", "tested_failed": "failed"}.get(info["state"]),
        "recorded_at": row["created"],
        "expires_at": link["expires"],
        "track": track(lib, row),
    }, sign(lib, link, row, "video")


class ReplayStream(StreamingResponse):
    """Run the pinned Rust reader in Starlette's disk pool. Meter successful ASGI sends."""

    def __init__(self, library, record, media, status, headers):
        self.library = library
        self.record = record
        super().__init__(media, status_code=status, headers=headers)

    async def stream_response(self, send):
        started = time.time()
        sent = 0
        accepted = False

        async def meter(message):
            nonlocal sent, accepted
            await send(message)
            if message["type"] == "http.response.start":
                accepted = True
            elif message["type"] == "http.response.body":
                sent += len(message.get("body", b""))

        try:
            await super().stream_response(meter)
        finally:
            if accepted and (sent or not self.record["bytes"]):
                self.library.record_download(self.record, sent, started)


def stream(request, rid):
    lib = request.app.state.library
    media = backend.replay_video(
        lib.db.db,
        lib.folder,
        lib.links.key,
        rid,
        request.cookies.get(COOKIE, "").encode(),
        time.time(),
    )
    record = media.record()
    # Keep the canonical ETag, Last-Modified, cache and security headers.
    # No path is handed to the server for streaming or reopened after validation.
    base = lib.download(record)
    base.set_stat_headers(os.fstat(media.fileno()))
    headers = base.headers
    status, length, span, error = media.select(
        request.headers.getlist("range"),
        request.headers.get("if-range"),
        headers["etag"],
        headers["last-modified"],
    )
    if status >= 400:
        return PlainTextResponse(error, status, headers={"Content-Range": span} if span else {})
    if span:
        headers["Content-Range"] = span
    headers["Content-Length"] = str(length)
    headers["Content-Disposition"] = "inline"
    return ReplayStream(lib, record, media, status, headers)


def register(app):
    @app.get("/v1/artifacts/{aid}/replay")
    async def current_replay(request: Request, aid: Identifier):
        return manage(request, aid, "GET")

    @app.post("/v1/artifacts/{aid}/replay")
    async def share_replay(request: Request, aid: Identifier, options: ReplayOptions | None = None):
        return manage(request, aid, "POST", options.title.strip() if options else "")

    @app.delete("/v1/artifacts/{aid}/replay")
    async def revoke_replay(request: Request, aid: Identifier):
        return manage(request, aid, "DELETE")

    @app.get("/v1/replays/{rid}")
    async def replay(request: Request, response: Response, rid: Identifier):
        body, cookie = summary(request, rid)
        # Only the video path receives the second, non-interchangeable credential.
        # The public link fragment never appears in HTTP paths or query strings.
        response.set_cookie(
            COOKIE,
            cookie,
            path=f"/v1/replays/{rid}/video",
            httponly=True,
            samesite="strict",
            secure=request.state.channel != "legacy" or request.url.scheme == "https",
        )
        return body

    @app.get("/v1/replays/{rid}/video", response_class=FileResponse)
    async def replay_video(request: Request, rid: Identifier):
        if backend is not None:
            return stream(request, rid)
        lib, _, row = resolve(request, rid, "video")
        video = lib.download(row)
        video.headers["Content-Disposition"] = "inline"
        return video
