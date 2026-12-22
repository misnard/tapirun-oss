"""Read-only inventory and asynchronous admission APIs."""

from __future__ import annotations

import json
import time

from fastapi import FastAPI, Request

from .. import __version__
from ..common import ReplayError
from ..compute import Identifier
from . import availability
from .access import unavailable
from .broker import abandon
from .identity import auth
from .protocol import PROTOCOL, Placement
from .scheduler import PROFILES, discovery, disk_forecast, resources, select, sizes, workers


def fleet(db, org, *, row=None, barrier=None, disks=True):
    policy = db.one("SELECT * FROM organizations WHERE id=?", org)
    used = db.one(
        "SELECT count(*) FROM leases WHERE org=? AND ended IS NULL AND worker IS NOT NULL", org
    )[0]
    remaining = max(0, policy["capacity"] - used)
    hosts = []
    allowed = json.loads(policy["providers"])
    for worker in [row] if row is not None else workers(db, org):
        host = availability.describe(db, worker, policy, remaining, barrier=barrier)
        if disks:
            host["disk_by_provider"] = disk_forecast(db, worker, host, allowed)
        hosts.append(host)
    return policy, used, hosts


def capacity(db, org, *, barrier=None):
    policy, used, hosts = fleet(db, org, barrier=barrier, disks=False)
    providers = set(json.loads(policy["providers"]))
    available = [
        h for h in hosts if h["state"] == "healthy" and providers.intersection(h["qualified"])
    ]
    queued = db.one("SELECT count(*) FROM leases WHERE org=? AND state='queued'", org)[0]
    slots = sum(h["capacity"] for h in available)

    free = sum(h["available"] for h in available)
    remaining = max(0, policy["capacity"] - used)
    return {
        "hosts": len(hosts),
        "healthy": len(available),
        "offline": sum(h["state"] == "offline" for h in hosts),
        "capacity": min(policy["capacity"], slots),
        "active": used,
        "available": min(remaining, free),
        "queue_limit": policy["queue"],
        "queued": queued,
        "quota": policy["capacity"],
        "by_provider": {
            k: min(remaining, sum(h["by_provider"][k] for h in available)) for k in PROFILES
        },
    }


def history(db, org, limit):
    rows = db.all(
        """SELECT l.id AS request_id,l.sid AS id,l.provider,l.state,l.worker,l.queued,l.scheduled,l.ready,l.ended,
                l.project,l.agent,l.priority,l.cpu,l.memory AS memory_mib,l.disk AS disk_mib,l.info,j.expires
                FROM leases l JOIN jobs j ON l.id=j.id WHERE l.org=? AND j.path='sessions'
                ORDER BY l.ended IS NULL DESC,l.queued DESC LIMIT ?""",
        org,
        limit,
    )
    return [{**dict(row), "info": json.loads(row["info"] or "{}")} for row in rows]


def outcome(row):
    return "outcome_unknown" if row["state"] == "unknown" else row["state"]


def job_summary(row):
    result = {
        k: row[k]
        for k in (
            "id",
            "lease",
            "worker",
            "method",
            "path",
            "state",
            "created",
            "expires",
            "started",
            "ended",
            "status",
        )
    }
    return {**result, "outcome": outcome(row)}


def register(app: FastAPI, barrier=lambda: None):
    @app.get("/v1/capacity")
    async def fleet_capacity(request: Request):
        return capacity(app.state.db, auth(request, "read").org, barrier=barrier())

    @app.get("/v1/images")
    async def images(request: Request):
        org = auth(request, "read").org
        db = app.state.db
        result = {}
        for p in discovery(db, org).providers:
            if p.status == "enabled":
                result[p.id] = discovery(db, org, p.id)["runtimes"]
        profiles = set()
        if "vm" in result:
            for w in workers(db, org, True):
                info = json.loads(w["info"])
                if "vm" in info.get("devices", {}):
                    profiles.update(sizes(info))
        return {
            "images": result,
            "vm_sizes": [
                {"cpu": cpu, "memory_mib": memory, "disk_mib": disk}
                for cpu, memory, disk in sorted(profiles)
            ],
            "profiles": {
                k: {"cpu": v[0], "memory_mib": v[1], "disk_mib": v[2]}
                for k, v in PROFILES.items()
                if k in result
            },
        }

    @app.get("/v1/doctor")
    @app.get("/v1/health")
    async def health(request: Request):
        org = auth(request, "read").org
        db = app.state.db
        limits = capacity(db, org, barrier=barrier())
        return {
            "ok": not app.state.monitor.done() and not app.state.degraded,
            "storage": "degraded" if app.state.degraded else "ok",
            "version": __version__,
            "protocol": PROTOCOL,
            "time": time.time(),
            "providers": discovery(db, org).providers,
            **limits,
        }

    @app.get("/v1/history")
    async def list_history(request: Request, limit: int = 200):
        return {
            "sessions": history(app.state.db, auth(request, "read").org, max(1, min(1000, limit)))
        }

    @app.get("/v1/timeline/{sid}")
    async def timeline(request: Request, sid: Identifier, limit: int = 100):
        org = auth(request, "read").org
        db = app.state.db
        lease = db.one("SELECT id FROM leases WHERE org=? AND sid=?", org, sid)
        if not lease:
            raise unavailable()
        rows = db.all(
            """SELECT j.id,j.method,j.path,j.action,j.created,j.ended,j.state,j.status,c.name as agent
             FROM jobs j LEFT JOIN credentials c ON j.credential=c.id
             WHERE j.lease=? AND j.org=? AND (j.method!='GET' OR j.status>=400)
             ORDER BY j.created DESC LIMIT ?""",
            lease["id"],
            org,
            max(1, min(250, limit)),
        )
        return {"actions": [{**dict(row), "outcome": outcome(row)} for row in rows]}

    @app.post("/v1/estimate")
    async def estimate(request: Request, spec: Placement):
        org = auth(request, "read").org
        db = app.state.db
        policy = db.one("SELECT * FROM organizations WHERE id=?", org)
        provider = spec.provider or "ios"
        if provider not in json.loads(policy["providers"]):
            raise ReplayError("forbidden", "Provider disabled.", 403)
        cpu, memory, disk = resources(spec)
        wid = select(db, org, spec)
        return {
            "worker": wid,
            "provider": provider,
            "cpu": cpu,
            "memory_mib": memory,
            "disk_mib": disk,
            "cents_per_minute": 0
            if policy["pricing"] == "personal"
            else json.loads(policy["rates"])[provider],
            "mode": "test",
            "pricing": policy["pricing"],
        }

    @app.post("/v1/reservations", status_code=202)
    async def reserve(request: Request, spec: Placement):
        who = auth(request, "run")
        jid = app.state.broker.submit(
            who,
            "POST",
            "sessions",
            {},
            "application/json",
            await request.body(),
            request.headers.get("idempotency-key"),
            spec,
        )
        request.state.job = jid
        return job_summary(app.state.db.one("SELECT * FROM jobs WHERE id=?", jid))

    @app.get("/v1/jobs/{jid}")
    async def get_job(request: Request, jid: Identifier):
        who = auth(request, "read")
        db = app.state.db
        row = db.one("SELECT * FROM jobs WHERE id=? AND org=?", jid, who.org)
        if not row:
            raise unavailable()
        return {
            **job_summary(row),
            "session": db.one("SELECT sid FROM leases WHERE id=?", row["lease"])[0],
        }

    @app.delete("/v1/jobs/{jid}")
    async def cancel(request: Request, jid: Identifier):
        who = auth(request, "run")
        db = app.state.db
        with db.write():
            row = db.one("SELECT * FROM jobs WHERE id=? AND org=?", jid, who.org)
            if not row:
                raise unavailable()
            if row["state"] not in ("queued", "pending", "offered"):
                raise ReplayError(
                    "already_dispatched", "Inspect this job. Execution may have begun.", 409
                )
            abandon(
                db, row, time.time(), ReplayError("cancelled", "Cancelled before delivery.", 409)
            )
            db.event(who.org, who.id, "queue.cancelled", row["lease"], jid)
        app.state.broker.notify()
        return {"id": jid, "state": "cancelled"}
