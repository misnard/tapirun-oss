"""Test-only accounting derived from unique reservations and immutable transfer receipts."""

from __future__ import annotations

import json
import math
import time
from collections import Counter
from statistics import mean

import psutil
from fastapi import FastAPI, Request

from .._native import backend
from ..compute import Identifier
from .access import settings
from .artifacts import storage_used
from .availability import intervals
from .discovery import capacity
from .identity import auth


def percentiles(values):
    ordered = sorted(values)

    def percentile(q):
        return round(ordered[max(0, math.ceil(q * len(ordered)) - 1)], 3) if ordered else None

    return {"samples": len(ordered), "p50_ms": percentile(0.5), "p95_ms": percentile(0.95)}


def usage(db, org, *, statement=False):
    policy = settings(db, org)
    now = time.time()
    if backend is not None:
        totals = json.loads(backend.usage_totals(db.db, org, now, statement))
        limits = capacity(db, org)
        return {
            **totals,
            "pending": limits["active"] - totals["active"],
            "queued": limits["queued"],
            "offline": limits["offline"],
            "pricing": policy["pricing"],
            "rates": policy["rates"],
            "storage_quota": policy["storage"],
        }
    rows = db.all(
        """SELECT l.*,c.name AS actor FROM leases l LEFT JOIN credentials c ON c.id=l.agent
                   WHERE l.org=? AND l.ready IS NOT NULL ORDER BY l.ready,l.id""",
        org,
    )
    usage_by = {k: Counter() for k in ("provider", "project", "worker", "agent")}
    credits = policy["included"]
    lines = []
    charges = minutes = active = billable = seconds = 0
    transfers = db.all(
        """SELECT sid,direction,sum(bytes) AS total FROM transfers WHERE org=? GROUP BY sid,direction""",
        org,
    )
    traffic = {(r["sid"], r["direction"]): r["total"] for r in transfers}
    sizes = {
        r["sid"]: r["bytes"]
        for r in db.all(
            "SELECT sid,sum(bytes) AS bytes FROM objects WHERE org=? AND completed IS NOT NULL GROUP BY sid",
            org,
        )
    }
    for row in rows:
        duration = max(0, (row["ended"] or now) - row["ready"])
        active += int(row["ended"] is None)
        minute = max(1, math.ceil(duration / 60))
        included = min(credits, minute) if row["pricing"] != "personal" else 0
        credits -= included
        paid = 0 if row["pricing"] == "personal" else minute - included
        price = paid * row["rate"]
        charges += price
        minutes += minute
        seconds += duration
        billable += paid
        for group, counter in usage_by.items():
            counter[row[group]] += minute
        if statement:
            sid = row["sid"]
            scheduled = row["scheduled"] if row["scheduled"] is not None else row["ready"]
            lines.append(
                {
                    "session": sid,
                    "organization": org,
                    "provider": row["provider"],
                    "worker": row["worker"],
                    "agent": row["agent"],
                    "name": row["actor"],
                    "project": row["project"],
                    "requested_at": row["queued"],
                    "reserved_at": scheduled,
                    "ready_at": row["ready"],
                    "ended_at": row["ended"],
                    "queue_ms": round((scheduled - row["queued"]) * 1000, 3),
                    "placement_ms": row["placement_ms"],
                    "startup_ms": round((row["ready"] - scheduled) * 1000, 3),
                    "reserved_seconds": round((row["ended"] or now) - scheduled, 3),
                    "used_seconds": round(duration, 3),
                    "cpu": row["cpu"],
                    "memory_mib": row["memory"],
                    "disk_mib": row["disk"],
                    "minutes": minute,
                    "included": included,
                    "billable_minutes": paid,
                    "pricing": row["pricing"],
                    "cents_per_minute": row["rate"],
                    "estimated_cents": price,
                    "storage_bytes": sizes.get(sid, 0),
                    "upload_bytes": traffic.get((sid, "upload"), 0),
                    "download_bytes": traffic.get((sid, "download"), 0),
                }
            )
    limits = capacity(db, org)
    return {
        "organization": org,
        "mode": "test",
        "sessions": len(rows),
        "active": active,
        "pending": limits["active"] - active,
        "queued": limits["queued"],
        "offline": limits["offline"],
        "minutes": minutes,
        "used_seconds": round(seconds, 3),
        "estimated_cents": charges,
        "included_remaining": credits,
        "billable_minutes": billable,
        "pricing": policy["pricing"],
        "rates": policy["rates"],
        "storage_bytes": sum(sizes.values()),
        "storage_reserved": storage_used(db, org),
        "storage_quota": policy["storage"],
        "upload_bytes": sum(r["total"] for r in transfers if r["direction"] == "upload"),
        "download_bytes": sum(r["total"] for r in transfers if r["direction"] == "download"),
        **{"by_" + k: dict(v) for k, v in usage_by.items()},
        **({"lines": lines, "generated_at": now} if statement else {}),
    }


def register(app: FastAPI):
    @app.get("/v1/usage")
    async def get_usage(request: Request):
        return usage(app.state.db, auth(request, "read").org)

    @app.get("/v1/usage/statement")
    async def statement(request: Request):
        return usage(app.state.db, auth(request, "read").org, statement=True)

    @app.get("/v1/stats")
    async def stats(request: Request):
        org = auth(request, "read").org
        db = app.state.db
        rows = db.all(
            "SELECT info FROM leases WHERE org=? AND ended IS NULL AND ready IS NOT NULL ORDER BY queued",
            org,
        )
        return {
            **capacity(db, org),
            "sessions": [json.loads(r["info"]) for r in rows],
            "usage": usage(db, org),
        }

    @app.get("/v1/activity")
    async def activity(request: Request, limit: int = 50):
        org = auth(request, "read").org
        if backend is not None:
            rows = backend.activity(app.state.db.db, org, max(1, min(250, limit)))
            return {"events": json.loads(rows)}
        events = app.state.db.all(
            """SELECT seq,at,event,target,detail,correlation FROM events
                    WHERE org=? AND (event LIKE 'job.%' OR event LIKE 'worker.%' OR event LIKE 'lease.%'
                    OR event LIKE 'artifact.%') ORDER BY seq DESC LIMIT ?""",
            org,
            max(1, min(250, limit)),
        )
        return {"events": [{**dict(e), "detail": json.loads(e["detail"])} for e in events]}

    @app.get("/v1/incidents")
    async def incidents(request: Request, worker: Identifier | None = None):
        org = auth(request, "read").org
        if backend is not None:
            return {
                "incidents": json.loads(backend.incidents(app.state.db.db, org, worker)),
                "intervals": intervals(app.state.db, org, worker),
            }
        events = app.state.db.all(
            """SELECT seq,at,event,target,detail,correlation FROM events WHERE org=?
            AND (? IS NULL OR target=? OR actor=? OR correlation IN
                 (SELECT id FROM jobs WHERE org=? AND worker=?))
            AND (event IN ('worker.timeout','worker.offline','job.unknown','artifact.blocked','lease.expired')
            OR (event='job.completed' AND json_extract(detail,'$.status')>=500)) ORDER BY seq DESC LIMIT 100""",
            org,
            worker,
            worker,
            worker,
            org,
            worker,
        )
        return {
            "incidents": [{**dict(e), "detail": json.loads(e["detail"])} for e in events],
            "intervals": intervals(app.state.db, org, worker),
        }

    @app.get("/v1/metrics")
    async def metrics(request: Request):
        org = auth(request, "read").org
        db = app.state.db
        return {
            "capacity": capacity(db, org),
            **timings(db, org),
            **(
                {"control_rss_bytes": psutil.Process().memory_info().rss}
                if "fleet" in auth(request).permissions
                else {}
            ),
        }


def timings(db, org):
    if backend is not None:
        return json.loads(backend.service_metrics(db.db, org))
    rows = db.all(
        """SELECT placement_ms,(scheduled-queued)*1000 AS schedule,(ready-scheduled)*1000 AS boot
                   FROM leases WHERE org=? AND ready IS NOT NULL ORDER BY ready DESC LIMIT 1000""",
        org,
    )
    actions = db.all(
        """SELECT (ended-started)*1000 AS elapsed FROM jobs WHERE org=? AND method!='GET'
                      AND path!='sessions' AND state='done' ORDER BY ended DESC LIMIT 1000""",
        org,
    )
    transfers = db.all(
        "SELECT (ended-started)*1000 AS elapsed FROM transfers WHERE org=? ORDER BY ended DESC LIMIT 1000",
        org,
    )
    boots = [r["boot"] for r in rows if r["boot"] is not None]
    return {
        "scheduler": percentiles(
            [r["placement_ms"] for r in rows if r["placement_ms"] is not None]
        ),
        "queue": percentiles([r["schedule"] for r in rows if r["schedule"] is not None]),
        "startup": percentiles(boots),
        "mean_startup_ms": round(mean(boots), 2) if boots else None,
        "actions": percentiles([r["elapsed"] for r in actions if r["elapsed"] is not None]),
        "transfers": percentiles([r["elapsed"] for r in transfers if r["elapsed"] is not None]),
    }
