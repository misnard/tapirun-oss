"""Authenticated outbound polling, independent heartbeats and a durable result outbox."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import random
import signal
import time
from pathlib import Path

import httpx
import psutil

from .._native import backend
from ..common import SESSION_ID, ReplayError, write_json
from ..compute import supported_sizes
from . import _worker, telemetry
from ._worker_http import NativeClient, controller
from .broker import failure
from .budget import PROFILES, Budget, OwnerGuard
from .protocol import HEARTBEAT, OFFLINE, PROTOCOL, Heartbeat, LiveOffer, Work, digest, uid
from .publisher import SCHEMA, Publisher
from .runtime import CATALOG_PERIOD, Runtime
from .store import connect, exclusive
from .vault import require_settled, secret

log = logging.getLogger(__name__)
WorkerJournal = (backend or _worker).WorkerJournal
JOURNAL = [
    """CREATE TABLE receipts(
 id TEXT PRIMARY KEY, created REAL NOT NULL, status INTEGER, body BLOB, sha TEXT, acknowledged REAL
);""",
    SCHEMA,
    "CREATE TABLE owned(sid TEXT PRIMARY KEY,provider TEXT NOT NULL,org TEXT NOT NULL,created REAL NOT NULL);",
    "CREATE TABLE binding(slot INTEGER PRIMARY KEY CHECK(slot=1),worker TEXT NOT NULL,org TEXT NOT NULL);",
]


def open_journal(root: Path, config):
    """Do not resume an outbox under a replacement identity, including after a crash."""
    db = connect(root / "receipts.sqlite", JOURNAL)
    try:
        WorkerJournal(db, config["organization"]).bind(config["id"])
        return db
    except BaseException:
        db.close()
        raise


class Worker:
    def __init__(self, root: Path, runtime: Runtime):
        self.root = root
        self.runtime = runtime
        self.stop = asyncio.Event()
        self.online = asyncio.Event()
        self.refresh = asyncio.Event()
        self.reporting = asyncio.Lock()
        self.boot = uid()
        self.tasks = set()
        self.publishing = set()
        self.last = None
        self.last_contact = None
        self.extensions = []
        self.fatal = False
        self.guard = None

    @property
    def db(self):
        return self._db

    @db.setter
    def db(self, connection):
        self._db = connection
        self.journal = WorkerJournal(connection, self.config["organization"])

    async def call(self, method, path, **options):
        r = await self.http.request(method, path, **options)
        if r.status_code in (401, 403, 426):
            self.stop.set()
            self.fatal = True
            raise ReplayError(
                "worker_refused", "Worker credentials or protocol rejected.", r.status_code
            )
        return r.raise_for_status()

    async def check_controller(self):
        response = await self.call("GET", "identity")
        who = response.json()
        if who.get("managed") is not True:
            raise ReplayError(
                "update_required",
                "Check the original managed worker association and controller (0.6 or later).",
                426,
            )
        if any(who.get(k) != self.config[k] for k in ("organization", "id")):
            raise ReplayError("identity_mismatch", "Check the worker association.", 409)

    async def heartbeat(self, *, offline=False):
        async with self.reporting:
            await self.report(offline=offline)

    async def report(self, *, offline):
        if not offline and self.last_contact and time.time() - self.last_contact >= OFFLINE:
            # The monotonic clock can stop during macOS sleep. Never republish an old
            # catalog on wake, even if its monotonic age still looks acceptable.
            await self.runtime.refresh_catalog()
        snapshot = self.guard.snapshot() if self.guard else None
        cap = await self.runtime.inventory() if not offline else self.last
        if cap is None:
            return
        self.last = cap
        fields = set()
        cap = cap.model_copy(deep=True)
        if self.guard:
            if not offline:
                self.guard.reconcile(cap.inventory.sessions, snapshot)
            cap.owner = self.guard.state()
            cap.inventory.capacity = min(cap.inventory.capacity, cap.owner.budget.sessions)
            if cap.owner.reason:
                cap.diagnostics.append("Owner admission paused: " + cap.owner.reason)
                if cap.health == "healthy":
                    cap.health = "degraded"
        else:
            fields.add("owner")
        pending = self.publisher.pending()
        if "pending_uploads" in self.extensions:
            cap.pending_uploads = pending
        else:
            fields.add("pending_uploads")
            if pending:
                cap.diagnostics.append(f"{pending} artifact(s) awaiting upload.")
        body = Heartbeat(capacity=cap, protocol=PROTOCOL, boot=self.boot, offline=offline)
        if "graphical_session" in self.extensions:
            body.graphical_session = self.runtime.graphical_session
        if "prewarm" in self.extensions:
            cap.supports_prewarm = self.runtime.mobile and not self.guard
        else:
            fields.add("supports_prewarm")
        if "lifetime" in self.extensions:
            cap.lifetime_seconds = self.runtime.limits.lifetime
        else:
            fields.add("lifetime_seconds")
        if "vm_sizes" in self.extensions and "vm" in cap.devices:
            cap.vm_sizes = supported_sizes(cap.cores, cap.memory_mib)
            if self.guard:
                cap.vm_sizes = [
                    s
                    for s in cap.vm_sizes
                    if self.guard.budget.fits([(s.cpu, s.memory_mib, s.disk_mib)])
                ]
        else:
            fields.add("vm_sizes")
        reply = await self.call(
            "POST",
            "heartbeat",
            json=body.model_dump(
                mode="json",
                exclude={"capacity": fields, "graphical_session": body.graphical_session is None},
            ),
        )
        control = reply.json()
        self.extensions = control.get("extensions", [])
        if self.guard and "owner_budget" not in self.extensions:
            self.fatal = True
            raise ReplayError(
                "update_required", "This controller cannot enforce owner budgets.", 426
            )
        if not offline:
            self.last_contact = time.time()
            self.online.set()
            local = {s.id: s.provider for s in cap.inventory.sessions}
            for sid in set(control.get("release", [])) & local.keys():
                if not SESSION_ID.fullmatch(sid) or not self.owns(sid, local[sid]):
                    continue
                closed = await self.runtime.release(sid, local[sid], self.config["organization"])
                if closed.status_code in (200, 404):
                    self.released(sid)
                    telemetry.emit("lease.reconciled", session=sid)
        write_json(
            self.root / "status.json",
            {
                "id": self.config["id"],
                "pid": os.getpid(),
                "started": psutil.Process().create_time(),
                "seen": time.time(),
                "online": not offline,
                "draining": reply.json()["draining"],
                "providers": [p.id for p in cap.providers],
                "active": len(cap.inventory.sessions),
                "starting": self.guard.starting() if self.guard else 0,
                "pending_uploads": pending,
                "owner": cap.owner.model_dump() if cap.owner else None,
                "health": cap.health,
            },
        )

    def released(self, sid):
        """Close the local receipt and capacity together after a confirmed deletion."""
        self.journal.release(sid)
        self._release_capacity(sid)

    def _release_capacity(self, sid):
        if self.guard:
            self.guard.release(sid)
            self.refresh.set()

    def owns(self, sid, provider):
        return self.journal.owns(sid, provider)

    async def send(self, jid):
        if jid in self.publishing:
            # The journal is durable before uploading. A concurrent receipt scan
            # must not expose the result while its first publication is in flight.
            return
        row = self.journal.receipt(jid)
        if row is None:
            return
        r = await self.call(
            "PUT",
            f"jobs/{jid}/result",
            params={"status": row["status"]},
            content=row["body"],
            headers={"X-SHA256": row["sha"]} if row["sha"] else {},
        )
        self.journal.acknowledge(jid, r.json()["state"], time.time())

    async def flush(self):
        await self.flush_receipts()
        await self.publisher.flush(scan=True)

    async def flush_receipts(self):
        for jid in self.journal.pending():
            await self.send(jid)

    async def perform(self, job, body):
        if not self.guard or job.method != "POST" or job.path not in ("sessions", "prewarm"):
            return await self.runtime.perform(job, body)
        from ..compute import ComputeCreate
        from ..models import Create

        try:
            if job.path == "prewarm":
                raise ReplayError("owner_budget", "Managed workers do not hold warm devices.", 409)
            spec = (ComputeCreate if job.provider == "vm" else Create).model_validate_json(body)
            if (
                (spec.provider or "ios") != job.provider
                or len(body) != job.size
                or digest(body) != job.sha256
            ):
                raise ReplayError("invalid_job", "Unexpected lease request.", 422)
            limits = PROFILES[job.provider]
            if job.provider == "vm":
                limits = (spec.cpu, spec.memory_mib, spec.disk_mib)
            self.guard.reserve(job.id, limits)
        except ReplayError as exc:
            self.refresh.set()
            return httpx.Response(exc.status, json=exc.payload())
        sid = None
        try:
            response = await self.runtime.perform(job, body)
            if response.status_code == 201:
                created = response.json()["id"]
                if not isinstance(created, str) or not SESSION_ID.fullmatch(created):
                    raise ReplayError("invalid_session", "Unexpected lease ID.", 502)
                sid = created
            return response
        finally:
            self.guard.finish(job.id, sid)
            self.refresh.set()

    def _collect(self, job, response):
        try:
            self.publisher.collect(job, response)
            return bool(self.publisher.pending())
        except (OSError, ReplayError) as err:
            log.warning("artifact collection failed (%s)", type(err).__name__)
            return False

    def _interrupted(self, job, exc):
        telemetry.emit(
            "job.interrupted", level=logging.WARNING, job=job.id, reason=type(exc).__name__
        )
        self.journal.failed(job.id, failure())

    @staticmethod
    def _receipt(job, status):
        telemetry.emit("job.receipt", job=job.id, status=status, provider=job.provider)

    async def execute(self, job):
        if backend is None:
            return await self._execute_portable(job)
        execution = backend.WorkerJob(self, job)
        result = None
        try:
            while True:
                try:
                    operation = execution.advance(result, time.time())
                    if operation is None:
                        return
                    result = None
                    result = await operation
                except Exception as exc:
                    if not execution.interrupted(exc, isinstance(exc, httpx.HTTPError)):
                        raise
        finally:
            execution.close()

    async def _execute_portable(self, job):
        # Mark intent on stable storage before any local operation. Only the receipt
        # can be retransmitted; even a crashed worker never reissues the request.
        if not self.journal.claim(job.id, time.time()):
            await self.send(job.id)
            return
        publish = False
        try:
            self.journal.authorize(job)
            body = (
                await self.call("POST", f"jobs/{job.id}/begin", params={"boot": self.boot})
            ).content
            res = await self.perform(job, body)
            status = res.status_code
            if job.path == "prewarm" and res.is_success:
                # The controller must see the prepared capacity before reporting success.
                await self.heartbeat()
            publish = self._collect(job, res)
            prewarmed, released = self.journal.complete(job, res, time.time())
        except Exception as exc:
            status = 503
            self._interrupted(job, exc)
        else:
            if prewarmed:
                self.refresh.set()
            if released:
                self._release_capacity(released)
        self._receipt(job, status)
        if publish:
            # Both the local receipt and outbox now survive a crash mid-upload.
            self.publishing.add(job.id)
            try:
                await self.publisher.flush()
            finally:
                self.publishing.discard(job.id)
                self.refresh.set()
        with contextlib.suppress(httpx.HTTPError):
            await self.send(job.id)

    async def poll(self):
        if len(self.tasks) >= 16:
            await asyncio.wait(self.tasks, return_when=asyncio.FIRST_COMPLETED)
        reply = await self.call("POST", "pull", params={"boot": self.boot})
        if reply.json() is not None:
            job = Work.model_validate_json(reply.content)
            task = asyncio.create_task(self.execute(job))
            self.tasks.add(task)
            task.add_done_callback(self.finished)

    def finished(self, task):
        self.tasks.discard(task)
        if not task.cancelled() and (error := task.exception()):
            telemetry.emit("worker.failed", level=logging.ERROR, reason=type(error).__name__)
            self.fatal = True
            self.stop.set()

    async def pause(self, seconds, wake=None):
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for((wake or self.stop).wait(), seconds)

    @staticmethod
    def disconnected(error, backoff):
        telemetry.emit(
            "worker.disconnected",
            level=logging.WARNING,
            reason=type(error).__name__,
            retry_seconds=backoff,
        )

    async def retry(self, fn, period=0, once=False, *, wake=None):
        backoff = 0.25
        while not self.stop.is_set():
            if wake is not None:
                wake.clear()
            try:
                await fn()
                if once:
                    return
                backoff = 0.25
                if period:
                    await self.pause(period, wake)
            except httpx.HTTPError as e:
                self.disconnected(e, backoff)
                # A restarted controller asks for a heartbeat. Once accepted,
                # a long previous backoff must not delay the first new command.
                if (
                    wake is self.online
                    and isinstance(e, httpx.HTTPStatusError)
                    and e.response.status_code == 409
                ):
                    self.refresh.set()
                await self.pause(backoff * random.uniform(0.75, 1.25), wake)
                backoff = min(10, backoff * 2)

    async def live_once(self):
        # This optional channel must never mark the worker fatal or retry a stale image.
        reply = await self.http.get("live", params={"boot": self.boot}, timeout=9)
        if reply.raise_for_status().json() is None:
            return
        offer = LiveOffer.model_validate_json(reply.content)
        if not self.owns(offer.sid, offer.provider):
            return
        data = await asyncio.to_thread(self.runtime.live_preview, offer.sid, offer.provider)
        if data and not self.stop.is_set() and self.owns(offer.sid, offer.provider):
            await self.http.put(
                "live/" + offer.sid,
                params={"boot": self.boot, "ticket": offer.ticket},
                headers={"Content-Type": "image/jpeg"},
                content=data,
                timeout=2,
            )

    async def live_tick(self):
        if (
            "mission_live" not in self.extensions
            or not self.runtime.mobile
            or not self.journal.mobile()
        ):
            return False
        await self.live_once()
        return True

    async def live_loop(self):
        while not self.stop.is_set():
            try:
                await self.pause(0.05 if await self.live_tick() else 0.5)
            except Exception:
                # A disconnected viewer, unavailable display or old controller cannot interrupt a job.
                await self.pause(1)

    async def maintain_catalog(self):
        while not self.stop.is_set():
            await self.pause(CATALOG_PERIOD)
            if not self.stop.is_set():
                await self.retry(self.runtime.refresh_catalog, once=True)

    async def run(self):
        from .cli import private_json
        from .setup import check_home, machine_tag

        with exclusive(self.root):
            require_settled(self.root)
            path = self.root / "identity.json"
            self.config = private_json(path)
            token = secret(self.config)
            if self.config.get("device"):
                check_home(self.root)
                if machine_tag(self.config["scope"]) != self.config["device"]:
                    raise ReplayError(
                        "identity_mismatch", "This worker belongs to a different machine.", 409
                    )
            async with contextlib.AsyncExitStack() as stack:
                self.db = open_journal(self.root, self.config)
                stack.callback(self.db.close)
                if self.config.get("device"):
                    self.guard = OwnerGuard(
                        self.root, Budget.model_validate(self.config["budget"]), self.db
                    )
                    stack.callback(self.guard.close)
                self.publisher = Publisher(
                    self.root, self.db, self.call, self.runtime.limits.retention
                )
                self.journal.recover(failure())
                self.http = await stack.enter_async_context(
                    controller(self.config["url"], token, self.guard.budget if self.guard else None)
                )
                self.publisher.native_uploads = isinstance(self.http, NativeClient)
                if self.guard:
                    await self.retry(self.check_controller, once=True)
                    if self.stop.is_set():
                        return
                await self.runtime.open(stack)
                # Settle claimed effects before changing boot ID. A large upload must
                # not postpone the first inventory or the return of a healthy engine.
                await self.retry(self.flush_receipts, once=True)
                await self.retry(self.heartbeat, once=True)
                if isinstance(self.http, NativeClient):
                    loops = [
                        asyncio.create_task(self.http.supervise(self, HEARTBEAT, CATALOG_PERIOD))
                    ]
                else:
                    loops = [
                        asyncio.create_task(coro)
                        for coro in (
                            self.retry(self.heartbeat, HEARTBEAT, wake=self.refresh),
                            self.maintain_catalog(),
                            self.live_loop(),
                            self.retry(self.poll, wake=self.online),
                            self.retry(self.flush, HEARTBEAT),
                            self.stop.wait(),
                        )
                    ]
                try:
                    done, _ = await asyncio.wait(loops, return_when=asyncio.FIRST_COMPLETED)
                    for t in done:
                        t.result()
                finally:
                    self.stop.set()
                    for t in loops:
                        t.cancel()
                    await asyncio.gather(*loops, return_exceptions=True)
                    if self.tasks:
                        await asyncio.gather(*self.tasks, return_exceptions=True)
                    if not self.fatal:
                        with contextlib.suppress(httpx.HTTPError):
                            await self.heartbeat(offline=True)


async def start(root, image, sha256, mobile):
    telemetry.configure()
    worker = Worker(root, Runtime(root, image, sha256, mobile))
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, worker.stop.set)
    await worker.run()
