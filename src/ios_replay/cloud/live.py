"""One volatile image per viewed mission run. No job, receipt, journal or artifact."""

from __future__ import annotations

import asyncio
import contextlib
import io
import time
from dataclasses import dataclass, field

from fastapi import Request, Response
from PIL import Image

from ..common import ReplayError
from ..compute import Identifier
from .access import unavailable
from .autopilot import records
from .identity import auth, machine, principal
from .protocol import MAX_FRAME, LiveOffer, uid
from .scheduler import online

MAX_FEEDS = 32
MAX_WATCHERS = 8
INTERVAL = 0.6
LIFETIME = 2.5
WATCH = 2
POLL = 6
SCOPES = ("read", "run", "artifacts")


@dataclass(frozen=True)
class Binding:
    mission: str
    run: str
    provider: str
    sid: str
    worker: str
    boot: str


@dataclass
class Frame:
    id: str
    at: float
    data: bytes


@dataclass
class Feed:
    binding: Binding
    watchers: list[str] = field(default_factory=list)
    ready: asyncio.Event = field(default_factory=asyncio.Event)
    frame: Frame | None = None
    ticket: str | None = None
    offered: float = 0


def valid_jpeg(data):
    if not data or len(data) > MAX_FRAME or not data.endswith(b"\xff\xd9"):
        return False
    try:
        # Parse only the header on the controller. Never decompress a worker's pixels.
        with Image.open(io.BytesIO(data), formats=["JPEG"]) as image:
            return image.width <= 480 and image.height <= 1200
    except (ValueError, OSError, Image.DecompressionBombError):
        return False


class Hub:
    """All state lives on the controller event loop. Tickets are single use and boot-bound."""

    def __init__(self, db, gate):
        self.db = db
        self.gate = gate
        self.feeds: dict[str, Feed] = {}
        self.changed = asyncio.Event()

    def expire(self):
        now = time.time()
        for rid, feed in tuple(self.feeds.items()):
            if feed.frame and not 0 <= now - feed.frame.at < LIFETIME:
                feed.frame = None
            if not feed.watchers and not feed.frame:
                del self.feeds[rid]

    def binding(self, who, mid, rid):
        mission = records.mission_for(self.db, who, mid)
        row = self.db.one(
            """SELECT r.provider,r.state,r.ended,l.sid,l.worker,l.deadline,l.state AS lease_state,
               l.ended AS returned,
               a.number=(SELECT max(number) FROM attempts WHERE mission=a.mission) AS current_attempt
               FROM runs r JOIN attempts a ON r.attempt=a.id
               LEFT JOIN leases l ON r.lease=l.id AND l.org=? AND l.provider=r.provider
               WHERE r.id=? AND a.mission=?""",
            who.org,
            rid,
            mid,
        )
        if not row or row["provider"] not in ("android", "ios"):
            raise unavailable()
        now = time.time()
        if (
            row["state"] != "running"
            or row["ended"]
            or row["lease_state"] != "active"
            or row["returned"]
            or not row["sid"]
            or not row["deadline"]
            or row["deadline"] <= now
            or mission["state"] != "running"
            or mission["ended"]
            or not row["current_attempt"]
            or (self.gate and not self.gate.allows(who.id))
        ):
            return None
        try:
            records.permission(self.db, mission, now)
        except ReplayError:
            return None
        worker = self.db.one("SELECT * FROM workers WHERE id=? AND org=?", row["worker"], who.org)
        if not worker or not online(worker, now):
            return None
        return Binding(mid, rid, row["provider"], row["sid"], row["worker"], worker["boot"])

    def viewed(self, feed):
        b = feed.binding
        for cid in set(feed.watchers):
            try:
                who = principal(self.db, "id", cid).require(*SCOPES)
                if self.binding(who, b.mission, b.run) == b:
                    return True
            except ReplayError:
                continue
        return False

    async def watch(self, request, mid, rid, after):
        self.expire()
        who = auth(request, *SCOPES)
        binding = self.binding(who, mid, rid)
        if not binding:
            return None
        feed = self.feeds.get(rid)
        if not feed or feed.binding != binding:
            if len(self.feeds) >= MAX_FEEDS:
                return None
            feed = self.feeds[rid] = Feed(binding)
        if feed.frame and feed.frame.id != after:
            return feed.frame
        if len(feed.watchers) >= MAX_WATCHERS:
            return None
        feed.watchers.append(who.id)
        self.changed.set()
        self.changed = asyncio.Event()
        try:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(feed.ready.wait(), WATCH)
            # Viewer, grants, worker, lease and mission can all change during the wait.
            if self.binding(auth(request, *SCOPES), mid, rid) != binding:
                return None
            frame = feed.frame
            if frame and frame.id != after and 0 <= time.time() - frame.at < LIFETIME:
                return frame
            return None
        finally:
            feed.watchers.remove(who.id)
            self.expire()

    async def pull(self, request, boot):
        deadline = time.monotonic() + POLL
        while (remaining := deadline - time.monotonic()) > 0:
            worker = machine(request)
            if worker["boot"] != boot or not online(worker, time.time()):
                raise ReplayError("stale_worker", "Refresh worker inventory.", 409)
            now = time.monotonic()
            wait = remaining
            # One request at a time per worker. Give the least recently offered run priority.
            for feed in sorted(self.feeds.values(), key=lambda item: item.offered):
                b = feed.binding
                if b.worker != worker["id"] or b.boot != boot or not feed.watchers:
                    continue
                delay = feed.offered + INTERVAL - now
                if delay > 0:
                    wait = min(wait, delay)
                    continue
                if self.viewed(feed):
                    feed.ticket, feed.offered = uid(), now
                    return LiveOffer(ticket=feed.ticket, sid=b.sid, provider=b.provider)
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self.changed.wait(), wait)
        return None

    def publish(self, worker, sid, boot, ticket, data):
        feed = next((f for f in self.feeds.values() if f.ticket == ticket), None)
        if (
            not feed
            or feed.binding.worker != worker["id"]
            or feed.binding.sid != sid
            or worker["boot"] != boot
            or feed.binding.boot != boot
            or time.monotonic() - feed.offered >= LIFETIME
            or not self.viewed(feed)
        ):
            raise unavailable()
        feed.ticket = None
        if not valid_jpeg(data):
            raise ReplayError("invalid_frame", "Expected a small JPEG preview.", 422)
        feed.frame = Frame(uid(), time.time(), data)
        feed.ready.set()
        feed.ready = asyncio.Event()


def register(app):
    jpeg = {"image/jpeg": {"schema": {"type": "string", "format": "binary"}}}

    @app.get(
        "/v1/missions/{mid}/live/{rid}",
        response_class=Response,
        responses={
            200: {
                "description": "Newest available frame of this active mobile run",
                "content": jpeg,
                "headers": {
                    "ETag": {"schema": {"type": "string"}},
                    "X-Frame-ID": {"schema": {"type": "string"}},
                    "X-Frame-At": {"schema": {"type": "number"}},
                },
            },
            204: {"description": "No newer frame available"},
        },
    )
    async def mission_live(
        request: Request, mid: Identifier, rid: Identifier, after: Identifier | None = None
    ):
        """Pass the last frame ID to wait up to two seconds. Only pending viewers request captures."""
        frame = await app.state.live.watch(request, mid, rid, after)
        if not frame:
            return Response(status_code=204)
        return Response(
            frame.data,
            media_type="image/jpeg",
            headers={"X-Frame-ID": frame.id, "X-Frame-At": str(frame.at), "ETag": f'"{frame.id}"'},
        )

    @app.get("/v1/worker/live")
    async def live_offer(request: Request, boot: Identifier) -> LiveOffer | None:
        return await app.state.live.pull(request, boot)

    @app.put(
        "/v1/worker/live/{sid}",
        status_code=204,
        openapi_extra={"requestBody": {"required": True, "content": jpeg}},
    )
    async def live_image(request: Request, sid: Identifier, boot: Identifier, ticket: Identifier):
        if request.headers.get("content-type") != "image/jpeg":
            raise ReplayError("invalid_frame", "Expected image/jpeg.", 415)
        data = await request.body()
        app.state.live.publish(machine(request), sid, boot, ticket, data)
        return Response(status_code=204)
