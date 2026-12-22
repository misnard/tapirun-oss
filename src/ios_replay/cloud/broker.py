"""Persist requests before dispatch. A claimed operation is never delivered a second time."""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import time

from .._native import backend
from ..common import ReplayError
from ..models import action_adapter
from ..responses import Created, Released, Warm
from . import availability
from .autopilot import orders
from .identity import Principal, principal
from .protocol import (
    OFFLINE,
    POLL,
    Heartbeat,
    Placement,
    Work,
    compatible,
    digest,
    uid,
    valid_operation,
)
from .scheduler import admitting, offers_image, online, resources, schedule, sizes, within_budget
from .store import Store


def failure(
    code="outcome_unknown", message="Effect uncertain. Inspect the session before continuing."
):
    return json.dumps(ReplayError(code, message).payload()).encode()


_UNKNOWN = failure()
_REFUSED = failure("not_dispatched", "Worker could not claim the request.")
_TIMED_OUT = failure("queue_timeout", "Deadline reached before dispatch.")


def authorize(who, method, path):
    who.require("read" if method == "GET" else "run")
    if path == "prewarm":
        who.require("fleet")
    if method == "GET" and path.endswith(("/vm/files", "/preview")):
        who.require("artifacts")


def finish(db, rid, at, state):
    db.run("UPDATE leases SET state=?,ended=? WHERE id=? AND ended IS NULL", state, at, rid)


def abandon(db, job, now, exc):
    db.run(
        "UPDATE jobs SET state='cancelled',input=NULL,ended=?,status=?,output=? WHERE id=?",
        now,
        exc.status,
        json.dumps(exc.payload()).encode(),
        job["id"],
    )
    if job["path"] in ("sessions", "prewarm"):
        finish(db, job["lease"], now, "cancelled")
    db.event(job["org"], "scheduler", "job.cancelled", job["lease"], job["id"], reason=exc.code)


class Broker:
    def __init__(self, db: Store, *, approved=None, gate=None):
        self.db = db
        self.approved = approved
        self.gate = gate
        self.changed = asyncio.Event()
        # Backoff only. The durable eligibility check is the unclaimed job in
        # SQLite. Reopening the controller cannot redispatch a started effect.
        self.offered_until: dict[str, float] = {}

    def notify(self):
        self.changed.set()
        self.changed = asyncio.Event()

    def submit(
        self,
        who: Principal,
        method,
        path,
        params,
        media,
        payload,
        idem=None,
        spec: Placement | None = None,
        *,
        order: orders.Order | None = None,
    ):
        db = self.db
        create = spec is not None
        now = time.time()
        jid = uid()
        params = json.dumps(params, sort_keys=True)
        signature = digest(json.dumps([method, path, params, media, digest(payload)]))
        if order:
            idem = f"_mission_{order.run}_{order.step}"
        elif idem and idem.startswith("_mission_"):
            raise orders.denied()
        if idem and not re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", idem):
            raise ReplayError("invalid_key", "Invalid idempotency key.", 422)
        authorize(who, method, path)
        prepare = path == "prewarm"
        cool = prepare and method == "DELETE"
        if prepare and (not create or spec.provider == "vm" or (cool and not spec.host)):
            raise ReplayError("invalid_preparation", "Select an eligible mobile provider.", 422)
        if create:
            self.maintain()
        with db.write():
            if idem and backend is not None:
                previous = backend.previous_job(db.db, who.org, who.id, idem, signature)
                if previous:
                    return previous
            elif idem:
                previous = db.one(
                    "SELECT * FROM jobs WHERE org=? AND credential=? AND idem=?",
                    who.org,
                    who.id,
                    idem,
                )
                if previous:
                    if previous["signature"] != signature:
                        raise ReplayError(
                            "key_conflict", "This key already refers to another request.", 409
                        )
                    return previous["id"]
            if create:
                who.require("run")
                if self.gate and method == "POST":
                    self.gate.admit(db, who, spec)
                policy = db.one("SELECT * FROM organizations WHERE id=?", who.org)
                provider = spec.provider or "ios"
                if spec.host and not db.one(
                    "SELECT 1 FROM workers WHERE id=? AND org=? AND revoked IS NULL",
                    spec.host,
                    who.org,
                ):
                    raise ReplayError("unknown_worker", "Worker unavailable.", 404)
                cpu, memory, disk = (0, 0, 0) if cool else resources(spec)
                db.run(
                    """INSERT INTO leases(id,org,provider,state,spec,project,agent,cpu,memory,disk,priority,queued,rate,pricing)
                       VALUES(?,?,?,'queued',?,?,?,?,?,?,?,?,?,?)""",
                    jid,
                    who.org,
                    provider,
                    spec.model_dump_json(),
                    spec.project,
                    who.id,
                    cpu,
                    memory,
                    disk,
                    spec.priority,
                    now,
                    json.loads(policy["rates"])[provider],
                    policy["pricing"],
                )
                rid, wid, state, expires = jid, None, "queued", now + spec.wait_seconds
                payload = spec.local().model_dump_json(exclude_none=True).encode()
                if cool:
                    wid, state, expires, payload = spec.host, "pending", now + 30, b""
                    db.run(
                        "UPDATE leases SET worker=?,scheduled=?,state='cooling' WHERE id=?",
                        wid,
                        now,
                        rid,
                    )
            else:
                sid = path.split("/")[1]
                row = db.one(
                    "SELECT * FROM leases WHERE sid=? AND org=? AND ended IS NULL", sid, who.org
                )
                if not row or not valid_operation(method, path, row["provider"]):
                    raise ReplayError("unknown_session", "Session unavailable.", 404)
                provider = row["provider"]
                if (
                    not order
                    and (method != "GET" or path.endswith("/vm/files"))
                    and db.one("SELECT 1 FROM runs WHERE lease=?", row["id"])
                ):
                    raise orders.denied()
                if self.approved is not None and method == "POST" and not order:
                    self.approved.check(row["provider"], path, payload, media)
                rid, wid, state, expires = row["id"], row["worker"], "pending", now + 30
                w = db.one("SELECT * FROM workers WHERE id=? AND org=?", wid, who.org)
                if not w or not online(w, now):
                    raise ReplayError("provider_offline", "Worker disconnected.", 503)
            db.run(
                """INSERT INTO jobs(id,org,credential,lease,worker,method,path,params,media,input,state,created,expires,idem,signature)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                jid,
                who.org,
                who.id,
                rid,
                wid,
                method,
                path,
                params,
                media,
                payload,
                state,
                now,
                expires,
                idem or None,
                signature,
            )
            if order:
                order.bind(db, who, jid, rid, method, path, provider, media, payload, now)
            if method == "POST" and path.endswith("/actions"):
                with contextlib.suppress(ValueError):
                    operation = action_adapter.validate_json(payload).op
                    db.run("UPDATE jobs SET action=? WHERE id=?", operation, jid)
            if create and not cool:
                try:
                    schedule(
                        db,
                        db.one("SELECT * FROM leases WHERE id=?", rid),
                        policy,
                        now,
                        prepare=prepare,
                    )
                except ReplayError as exc:
                    if prepare or not spec.wait_seconds or exc.status not in (409, 429):
                        raise
                    if (
                        db.one(
                            "SELECT count(*) FROM leases WHERE org=? AND state='queued'", who.org
                        )[0]
                        > policy["queue"]
                    ):
                        raise ReplayError("queue_full", "Organization queue full.", 429) from exc
                    db.event(who.org, who.id, "lease.queued", rid, jid)
        self.notify()
        return jid

    def unknown(self, job, now):
        self.db.run(
            "UPDATE jobs SET state='unknown',status=503,input=NULL,ended=?,output=? WHERE id=?",
            now,
            failure(),
            job["id"],
        )
        if job["path"] in ("sessions", "prewarm"):
            finish(self.db, job["lease"], now, "unknown")
        self.db.event(job["org"], job["worker"], "job.unknown", job["lease"], job["id"])

    def purge(self):
        now = time.time()
        with self.db.write():
            if backend is not None:
                return backend.purge_jobs(self.db.db, now)
            self.db.run("DELETE FROM codes WHERE expires<=?", now)
            self.db.run("DELETE FROM removals WHERE expires<=?", now)
            self.db.run("DELETE FROM events WHERE at<?", now - 90 * 86400)
            self.db.run(
                """UPDATE jobs SET output=NULL,input=NULL,params='{}'
                       WHERE ended IS NOT NULL AND (output IS NOT NULL OR params!='{}')
                       AND ended + min(86400,(SELECT retention*3600 FROM organizations WHERE id=jobs.org)) <=?""",
                now,
            )
            self.db.run(
                """UPDATE leases SET info=NULL,spec='{}'
                       WHERE ended IS NOT NULL AND (info IS NOT NULL OR spec!='{}')
                       AND ended+(SELECT retention*3600 FROM organizations WHERE id=leases.org)<=?""",
                now,
            )

    def revoke(self, wid):
        # A revoked worker cannot publish more results. Freeze usage and preserve
        # an explicit unknown outcome for operations that were already claimed.
        db = self.db
        now = time.time()
        for job in db.all("SELECT * FROM jobs WHERE worker=? AND ended IS NULL", wid):
            if job["state"] == "running":
                self.unknown(job, now)
            else:
                abandon(db, job, now, ReplayError("worker_revoked", "Worker revoked.", 409))
        db.run(
            "UPDATE leases SET state='revoked',ended=? WHERE worker=? AND ended IS NULL", now, wid
        )

    def maintain(self):
        now = time.time()
        db = self.db
        with db.write():
            for w in db.all(
                "SELECT * FROM workers WHERE connected=1 AND seen<=? AND revoked IS NULL",
                now - OFFLINE,
            ):
                db.run("UPDATE workers SET connected=0 WHERE id=?", w["id"])
                db.event(w["org"], w["id"], "worker.timeout", w["id"])
                availability.observe(db, w["id"])
            # Never keep orphaned leases or pending effects indefinitely. The worker
            # enforces the same hard lifetime using its own monotonic clock.
            if backend is not None:
                expired = backend.expire_jobs(db.db, now, _UNKNOWN, _TIMED_OUT)
            else:
                for row in db.all("SELECT * FROM leases WHERE deadline<=? AND ended IS NULL", now):
                    finish(db, row["id"], row["deadline"], "expired")
                    db.event(row["org"], "scheduler", "lease.expired", row["sid"], row["id"])
                lost = db.all("SELECT * FROM jobs WHERE state='running' AND started<=?", now - 600)
                for job in lost:
                    self.unknown(job, now)
                stale = db.all(
                    "SELECT * FROM jobs WHERE state IN ('queued','pending','offered') AND expires<=?",
                    now,
                )
                for j in stale:
                    abandon(
                        db,
                        j,
                        now,
                        ReplayError("queue_timeout", "Deadline reached before dispatch.", 429),
                    )
                expired = bool(stale or lost)
            queue = db.all(
                """SELECT l.*,j.credential,ROW_NUMBER() OVER (PARTITION BY l.org
                         ORDER BY l.priority+CAST((?-l.queued)/30 AS INTEGER) DESC,l.queued) AS turn
                         FROM leases l JOIN jobs j ON j.id=l.id WHERE l.state='queued'
                         ORDER BY turn,l.queued""",
                now,
            )
            for lease in queue:
                if self.gate and not self.gate.allows(lease["credential"]):
                    continue
                try:
                    principal(db, "id", lease["credential"]).require("run")
                    schedule(
                        db,
                        lease,
                        db.one("SELECT * FROM organizations WHERE id=?", lease["org"]),
                        now,
                    )
                except ReplayError as exc:
                    if exc.status not in (409, 429):
                        abandon(db, db.one("SELECT * FROM jobs WHERE id=?", lease["id"]), now, exc)
        if queue or expired:
            self.notify()

    def heartbeat(self, w, body: Heartbeat):
        compatible(body.protocol)
        now = time.time()
        db = self.db
        wid = w["id"]
        with db.write():
            hw = db.one("SELECT budget FROM hardware WHERE worker=?", wid)
            owner = body.capacity.owner
            if bool(hw) != bool(owner):
                raise ReplayError("incompatible_worker", "Owner policy negotiation failed.", 426)
            if owner:
                # Only the machine owner may change these settings, never a client.
                if json.loads(hw["budget"]) != owner.budget.model_dump():
                    db.run(
                        "UPDATE hardware SET budget=? WHERE worker=?",
                        owner.budget.model_dump_json(),
                        wid,
                    )
                    db.event(w["org"], wid, "worker.budget", wid)
                inv = body.capacity.inventory
                inv.capacity = min(inv.capacity, owner.budget.sessions)
                body.capacity.supports_prewarm = False
            availability.missed_signal(db, w, now)
            availability.observe_session(db, w, body)
            if body.offline or not online(w, now) or w["boot"] != body.boot:
                db.event(w["org"], wid, "worker.offline" if body.offline else "worker.online", wid)
            current = {s.id: s for s in body.capacity.inventory.sessions}
            if backend is not None:
                release = backend.worker_inventory(
                    db.db,
                    wid,
                    w["org"],
                    now,
                    body.boot,
                    body.offline,
                    body.capacity.model_dump_json(),
                    [
                        (sid, item.model_dump_json(exclude_unset=True))
                        for sid, item in current.items()
                    ],
                    _UNKNOWN,
                )
                availability.observe(db, wid)
            else:
                db.run(
                    "UPDATE workers SET info=?,seen=?,boot=?,connected=? WHERE id=?",
                    body.capacity.model_dump_json(),
                    now,
                    body.boot,
                    int(not body.offline),
                    wid,
                )
                if w["boot"] and w["boot"] != body.boot:
                    # The worker flushes its durable completion outbox before changing epoch.
                    for j in db.all("SELECT * FROM jobs WHERE worker=? AND state='running'", wid):
                        self.unknown(j, now)
                for row in db.all(
                    "SELECT * FROM leases WHERE worker=? AND ready IS NOT NULL AND ended IS NULL",
                    wid,
                ):
                    if row["sid"] in current:
                        db.run(
                            "UPDATE leases SET info=? WHERE id=?",
                            current[row["sid"]].model_dump_json(exclude_unset=True),
                            row["id"],
                        )
                    elif row["ready"] < now - 2 or w["boot"] != body.boot:
                        # The device disappears from local inventory before its DELETE
                        # receipt is published (especially while uploading a final film).
                        # Let that receipt decide the terminal state. A changed boot,
                        # the job timeout and the hard lease deadline remain authoritative.
                        if db.one(
                            """SELECT 1 FROM jobs WHERE lease=? AND worker=? AND method='DELETE'
                               AND path=? AND state='running' AND ended IS NULL""",
                            row["id"],
                            wid,
                            "sessions/" + row["sid"],
                        ):
                            continue
                        finish(db, row["id"], now, "expired")
                        db.event(w["org"], wid, "lease.expired", row["sid"])
                availability.observe(db, wid)
                # A local create can still be in the outbox. Only release an
                # untracked local lease once all create outcomes are resolved.
                release = []
                if not body.offline and not db.one(
                    "SELECT 1 FROM jobs WHERE worker=? AND path='sessions' AND ended IS NULL", wid
                ):
                    release = [
                        sid
                        for sid in current
                        if not db.one(
                            "SELECT 1 FROM leases WHERE sid=? AND worker=? AND ended IS NULL",
                            sid,
                            wid,
                        )
                    ]
        self.notify()
        return {
            "protocol": body.protocol,
            "draining": bool(w["draining"]),
            "extensions": [
                "lifetime",
                "vm_sizes",
                "prewarm",
                "pending_uploads",
                "owner_budget",
                "graphical_session",
                "mission_live",
            ],
            "release": release,
        }

    async def pull(self, w, boot, request):
        deadline = time.monotonic() + POLL
        db = self.db
        while True:
            if await request.is_disconnected():
                return None
            now = time.time()
            clock = time.monotonic()
            wake = deadline
            self.offered_until = {jid: at for jid, at in self.offered_until.items() if at > clock}
            with db.write():
                live = db.one("SELECT * FROM workers WHERE id=? AND hash=?", w["id"], w["hash"])
                if not live or live["boot"] != boot or not online(live, now):
                    raise ReplayError(
                        "refresh_required", "Refresh worker identity and inventory.", 409
                    )
                fields = (
                    "j.id,j.org,j.lease,j.credential,j.method,j.path,j.params,j.media,j.state"
                    if backend is not None
                    else "j.*"
                )
                for j in db.all(
                    f"""SELECT {fields},l.provider FROM jobs j JOIN leases l ON j.lease=l.id
                    WHERE j.worker=? AND j.org=? AND j.state IN ('pending','offered')
                    AND j.started IS NULL AND j.ended IS NULL AND j.expires>?
                    AND l.ended IS NULL ORDER BY j.created""",
                    w["id"],
                    w["org"],
                    now,
                ):
                    if j["id"] in self.offered_until:
                        wake = min(wake, self.offered_until[j["id"]])
                        continue
                    try:
                        who = orders.authorize_job(db, j, now)
                        authorize(who, j["method"], j["path"])
                        if (
                            j["method"] == "POST"
                            and j["path"] in ("sessions", "prewarm")
                            and (live["draining"] or (self.gate and not self.gate.allows(who.id)))
                        ):
                            raise ReplayError("draining", "Worker in maintenance.", 409)
                    except ReplayError as exc:
                        abandon(db, j, now, exc)
                        self.notify()
                        continue
                    if backend is not None:
                        size, sha = backend.offer_job(db.db, w["id"], w["org"], boot, j["id"], now)
                    else:
                        size, sha = len(j["input"]), digest(j["input"])
                        if j["state"] == "pending":
                            db.run("UPDATE jobs SET state='offered' WHERE id=?", j["id"])
                        else:
                            db.event(w["org"], w["id"], "job.reoffered", j["lease"], j["id"])
                    work = Work(
                        id=j["id"],
                        org=w["org"],
                        provider=j["provider"],
                        method=j["method"],
                        path=j["path"],
                        params=json.loads(j["params"]),
                        media_type=j["media"],
                        size=size,
                        sha256=sha,
                    )
                    self.offered_until[j["id"]] = time.monotonic() + 3
                    return work
            left = wake - time.monotonic()
            if time.monotonic() >= deadline:
                return None
            try:
                await asyncio.wait_for(self.changed.wait(), max(0, left))
            except TimeoutError:
                if wake == deadline:
                    return None

    def check_claim(self, w, job):
        who = orders.authorize_job(self.db, job, time.time())
        authorize(who, job["method"], job["path"])
        if job["path"] in ("sessions", "prewarm") and job["method"] == "POST":
            if self.gate and not self.gate.allows(who.id):
                raise ReplayError("draining", "Control plane in maintenance.", 409)
            enabled = json.loads(
                self.db.one("SELECT providers FROM organizations WHERE id=?", w["org"])[0]
            )
            info = json.loads(w["info"])
            if job["provider"] not in availability.qualified(info):
                raise ReplayError(
                    "inventory_changed", "The requested engine is no longer qualified.", 409
                )
            spec = Placement.model_validate_json(job["spec"])
            if job["provider"] == "vm" and (
                not offers_image(info, spec) or resources(spec) not in sizes(info)
            ):
                raise ReplayError("inventory_changed", "VM image or profile has changed.", 409)
            if info.get("owner") and not within_budget(
                info,
                self.db.all("SELECT * FROM leases WHERE worker=? AND ended IS NULL", w["id"]),
            ):
                raise ReplayError("owner_budget", "Owner resource limits have changed.", 409)
            if w["draining"] or not admitting(info, time.time()) or job["provider"] not in enabled:
                raise ReplayError("draining", "Worker no longer admitting sessions.", 409)

    def begin(self, w, boot, jid):
        # This is the dispatch boundary. Only a worker with durable local intent
        # can claim the input. Lost offers may be presented again with the same
        # ID until expiry. Exactly one claim can ever cross this boundary.
        db = self.db
        now = time.time()
        with db.write():
            # A different heartbeat may have landed between authenticating the
            # worker and acquiring the dispatch lock. Use the current inventory.
            w = db.one("SELECT * FROM workers WHERE id=? AND org=?", w["id"], w["org"])
            job = db.one(
                """SELECT j.*,l.provider,l.spec,l.ended AS closed FROM jobs j JOIN leases l ON j.lease=l.id
                       WHERE j.id=? AND j.worker=? AND j.org=? AND j.state='offered'""",
                jid,
                w["id"],
                w["org"],
            )
            if (
                not job
                or w["boot"] != boot
                or not online(w, now)
                or job["expires"] <= now
                or job["closed"]
            ):
                raise ReplayError("claim_refused", "Offer is no longer valid.", 409)
            try:
                self.check_claim(w, job)
            except ReplayError as exc:
                # The worker is authenticated. A lost client permission must
                # cancel just this offer, never take the whole worker offline.
                abandon(db, job, now, exc)
                refusal = (
                    ReplayError("claim_refused", "Client authorization has changed.", 409)
                    if exc.status in (401, 403)
                    else exc
                )
            else:
                if backend is not None:
                    backend.claim_job(db.db, w["id"], w["org"], boot, jid, now)
                else:
                    db.run(
                        "UPDATE jobs SET state='running',started=?,input=NULL WHERE id=?", now, jid
                    )
                return job["input"]
        self.notify()
        raise refusal

    def complete(self, w, jid, status, result, sha=None):
        db = self.db
        now = time.time()
        if backend is not None:

            def validate(lease, created, cooling):
                try:
                    if not created:
                        (Released if cooling else Warm).model_validate_json(result)
                        return True
                    info = Created.model_validate_json(result)
                except ValueError as exc:
                    if not created:
                        return False
                    raise ReplayError("bad_lease", "Unexpected lease response.", 422) from exc
                ordinary = now + (json.loads(w["info"]).get("lifetime_seconds") or 86400)
                return (
                    info.id,
                    info.provider,
                    info.model_dump_json(exclude_unset=True, exclude={"prewarmed", "queue_ms"}),
                    orders.deadline(db, lease, now, ordinary),
                )

            with db.write():
                state, changed = backend.complete_job(
                    db.db,
                    w["id"],
                    w["org"],
                    jid,
                    now,
                    status,
                    result,
                    sha,
                    _UNKNOWN,
                    _REFUSED,
                    validate,
                )
            if changed:
                self.notify()
            return {"state": state}
        with db.write():
            j = db.one(
                "SELECT * FROM jobs WHERE id=? AND worker=? AND org=?", jid, w["id"], w["org"]
            )
            if not j:
                raise ReplayError("unknown_job", "Job unavailable.", 404)
            if j["state"] == "offered" and status >= 400:
                abandon(
                    db,
                    j,
                    now,
                    ReplayError("not_dispatched", "Worker could not claim the request.", 409),
                )
                self.notify()
                return {"state": "cancelled"}
            if j["state"] != "running":
                return {"state": j["state"]}
            if status == 503 and result == failure():
                self.unknown(j, now)
                self.notify()
                return {"state": "unknown"}
            rid = j["lease"]
            row = db.one("SELECT * FROM leases WHERE id=?", rid)
            if j["path"] == "prewarm":
                cooling = j["method"] == "DELETE"
                if status == 200:
                    try:
                        (Released if cooling else Warm).model_validate_json(result)
                    except ValueError:
                        self.unknown(j, now)
                        self.notify()
                        return {"state": "unknown"}
                finish(
                    db,
                    rid,
                    now,
                    ("cooled" if cooling else "prepared") if status == 200 else "failed",
                )
                db.event(
                    j["org"],
                    j["credential"],
                    "worker.cool" if cooling else "worker.prewarm",
                    w["id"],
                    jid,
                    status=status,
                )
            elif j["path"] == "sessions":
                if status == 201:
                    try:
                        info = Created.model_validate_json(result)
                        if info.provider != row["provider"] or db.one(
                            "SELECT 1 FROM leases WHERE sid=?", info.id
                        ):
                            raise ValueError
                    except ValueError as exc:
                        raise ReplayError("bad_lease", "Unexpected lease response.", 422) from exc
                    db.run(
                        "UPDATE leases SET state='active',ready=?,deadline=?,sid=?,info=? WHERE id=?",
                        now,
                        orders.deadline(
                            db,
                            rid,
                            now,
                            now + (json.loads(w["info"]).get("lifetime_seconds") or 86400),
                        ),
                        info.id,
                        info.model_dump_json(exclude_unset=True, exclude={"prewarmed", "queue_ms"}),
                        rid,
                    )
                else:
                    finish(db, rid, now, "failed")
            elif (
                j["method"] == "DELETE"
                and j["path"] == f"sessions/{row['sid']}"
                and status in (200, 404)
            ):
                finish(db, rid, now, "destroyed")
            db.run(
                "UPDATE jobs SET input=NULL,state='done',ended=?,status=?,output=?,sha=? WHERE id=?",
                now,
                status,
                result,
                sha,
                jid,
            )
            if j["method"] != "GET" or status >= 400:
                db.event(
                    j["org"],
                    j["credential"],
                    "job.completed",
                    row["sid"] or rid,
                    jid,
                    operation=j["method"] + " " + j["path"],
                    action=j["action"],
                    status=status,
                    elapsed_ms=round((now - j["created"]) * 1000, 2),
                )
        self.notify()
        return {"state": "done"}

    async def wait(self, who, jid):
        deadline = time.monotonic() + 580
        while True:
            j = self.db.one(
                "SELECT state,status,output,sha,method,path FROM jobs WHERE id=? AND org=?",
                jid,
                who.org,
            )
            if j["status"]:
                current = principal(self.db, "id", who.id)
                authorize(current, j["method"], j["path"])
                if j["output"] is None:
                    raise ReplayError(
                        "result_expired",
                        "Receipt expired. Inspect history. Do not retry the operation.",
                        410,
                    )
                self.db.run(
                    "UPDATE jobs SET output=NULL,params='{}' WHERE id=? AND idem IS NULL AND state='done'",
                    jid,
                )
                return j
            if time.monotonic() > deadline:
                raise ReplayError(
                    "outcome_unknown", f"Check job {jid} before any other action.", 504
                )
            try:
                await asyncio.wait_for(self.changed.wait(), 5)
            except TimeoutError:
                principal(self.db, "id", who.id)
