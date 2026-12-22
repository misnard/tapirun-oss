"""Bind a mission step to one durable broker receipt in the dispatch transaction."""

from __future__ import annotations

import json
from dataclasses import dataclass

from ..._native import backend
from ...common import ReplayError
from ..identity import Principal, principal
from ..ingress import Approved, Build
from .records import minutes, permission, spent

RESERVE = -1
RETURN = -2


def denied():
    return ReplayError("mission_order", "This lease belongs to a managed mission.", 409)


def cleanup(mission):
    # No bearer token or general service account. The only allowed operation
    # after revocation is DELETE of this exact, previously assigned lease.
    return Principal(
        mission["org"],
        "",
        mission["credential"],
        "Return",
        "developer",
        "system",
        frozenset({"run"}),
    )


def minimum_minutes(db, mid, now):
    """Include unbilled siblings. Simultaneous boots still need one minute each."""
    not_ready = db.one(
        """SELECT count(*) FROM attempts a JOIN runs r ON r.attempt=a.id
           LEFT JOIN leases l ON r.lease=l.id WHERE a.mission=? AND r.ended IS NULL
           AND l.ready IS NULL AND l.ended IS NULL""",
        mid,
    )[0]
    return spent(db, mid, now) + not_ready


def authorize_job(db, job, now):
    row = db.one(
        """SELECT m.*,r.lease,o.step,l.sid,l.deadline AS lease_deadline FROM mission_orders o JOIN runs r ON r.id=o.run
           JOIN attempts a ON a.id=r.attempt JOIN missions m ON m.id=a.mission
           JOIN leases l ON l.id=r.lease WHERE o.job=?""",
        job["id"],
    )
    if not row:
        return principal(db, "id", job["credential"])
    if backend is not None:
        if backend.mission_cleanup(row, job):
            return cleanup(row)
    else:
        if (
            job["credential"] != row["credential"]
            or job["org"] != row["org"]
            or job["lease"] != row["lease"]
        ):
            raise denied()
        if row["step"] == RETURN:
            if job["method"] != "DELETE" or job["path"] != "sessions/" + row["sid"]:
                raise denied()
            return cleanup(row)
    who = permission(db, row, now)
    if row["lease_deadline"] is not None and row["lease_deadline"] <= now:
        raise ReplayError("lease_expired", "Lease unavailable.", 409)
    budget = json.loads(row["limits_json"])["minutes"]
    if minimum_minutes(db, row["id"], now) > budget:
        raise ReplayError("minutes_budget", "Minute budget reached.", 409)
    return who


def deadline(db, lease, now, ordinary):
    row = db.one(
        """SELECT m.* FROM missions m JOIN attempts a ON a.mission=m.id
                  JOIN runs r ON r.attempt=a.id WHERE r.lease=?""",
        lease,
    )
    if not row:
        return ordinary
    # Budget in whole billable minutes. Never grant the same minute to two live
    # devices. Returned siblings release any unused part of their allocation.
    peers = db.all(
        """SELECT r.ended AS closed,l.ready,l.ended,l.deadline
           FROM attempts a JOIN runs r ON a.id=r.attempt LEFT JOIN leases l ON l.id=r.lease
           WHERE a.mission=?""",
        row["id"],
    )
    remaining = json.loads(row["limits_json"])["minutes"]
    if backend is not None:
        return backend.mission_deadline(peers, remaining, row["deadline"], now, ordinary)
    waiting = 0
    for peer in peers:
        if peer["ready"] is not None:
            remaining -= minutes(
                {"ready": peer["ready"], "returned": peer["ended"] or peer["deadline"]}, now
            )
        elif peer["closed"] is None and peer["ended"] is None:
            waiting += 1
    available = remaining // max(1, waiting)
    return max(now, min(ordinary, now + 60 * available, row["deadline"]))


@dataclass(frozen=True)
class Order:
    run: str
    step: int
    operation: str

    def bind(self, db, who, jid, rid, method, path, provider, media, payload, now):
        row = db.one(
            """SELECT m.*,r.lease,r.provider,r.step,r.build_sha,r.state AS phase,l.sid,
                      p.spec FROM runs r JOIN attempts a ON a.id=r.attempt
                      JOIN missions m ON a.mission=m.id JOIN projects p ON p.id=m.project
                      LEFT JOIN leases l ON l.id=r.lease WHERE r.id=?""",
            self.run,
        )
        if backend is not None:
            backend.mission_bind(row, who, self.step, jid, rid, (method, path, provider))
        elif (
            not row
            or row["org"] != who.org
            or row["credential"] != who.id
            or row["provider"] != provider
        ):
            raise denied()
        elif self.step == RESERVE:
            if (
                row["lease"]
                or rid != jid
                or path != "sessions"
                or method != "POST"
                or row["phase"] != "placing"
            ):
                raise denied()
        elif row["lease"] != rid:
            raise denied()
        elif self.step == RETURN:
            if method != "DELETE" or path != "sessions/" + row["sid"]:
                raise denied()
        elif self.step < 0 or row["step"] != self.step or row["phase"] != "running":
            raise denied()
        if self.step == RESERVE:
            db.run("UPDATE runs SET lease=? WHERE id=?", rid, self.run)
        elif self.step != RETURN and provider != "vm" and method == "POST":
            spec = json.loads(row["spec"])["targets"][provider]["mobile"]
            build = Build(bundle=spec["bundle"], sha256=row["build_sha"])
            Approved(**{provider: [build]}).check(provider, path, payload, media)
        db.run(
            "INSERT INTO mission_orders VALUES(?,?,?,?)", self.run, self.step, jid, self.operation
        )
        authorize_job(db, db.one("SELECT * FROM jobs WHERE id=?", jid), now)
