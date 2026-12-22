"""Advance persisted work, without depending on the lifetime of an HTTP or MCP client.

Independent provider runs share the mission budget. The broker owns dispatch and receipts.
The monitor only projects a completed receipt or submits a step that has no order.
"""

from __future__ import annotations

import json
import re
import time

from ..._native import backend
from ...common import ReplayError
from ...responses import Created
from .. import scheduler, telemetry
from ..broker import abandon
from ..identity import principal
from ..protocol import Placement
from . import evidence, orders, plan, records
from .spec import Limits, canonical

WAITABLE = {
    "quota",
    "capacity",
    "provider_unavailable",
    "provider_offline",
    "device_unavailable",
    "unsupported_profile",
    "builder_unavailable",
    "building",
}
EXPIRED = {"minutes_budget", "duration_budget", "attempts_budget", "lease_expired"}
UNCLAIMED = {"queued", "pending", "offered"}


def current(db, mid, rid=None):
    return db.one(
        """SELECT r.id,r.state,r.lease,r.step,r.provider,r.context,r.attempt,r.build_sha,
                  r.created,r.updated,r.builder,r.claimed
           FROM runs r JOIN attempts a ON a.id=r.attempt
           WHERE a.mission=? AND r.ended IS NULL AND (? IS NULL OR r.id=?)
           ORDER BY a.number,r.rowid LIMIT 1""",
        mid,
        rid,
        rid,
    )


def receipt(db, run, step):
    return db.one(
        """SELECT j.id,j.state,j.ended,j.output,j.sha,j.status,o.operation FROM jobs j
        JOIN mission_orders o ON j.id=o.job WHERE o.run=? AND o.step=?""",
        run["id"],
        step,
    )


def ensure_success(job):
    if backend is not None:
        return backend.mission_receipt(job)
    if job["state"] == "unknown" or job["output"] is None:
        raise ReplayError("outcome_unknown", "The effect cannot be confirmed.", 409)
    if job["state"] != "done" or not 200 <= job["status"] < 300:
        code = "operation_failed"
        try:
            candidate = json.loads(job["output"])["error"]["code"]
            if re.fullmatch(r"[a-z_]{1,48}", candidate):
                code = candidate
        except (ValueError, TypeError, KeyError):
            pass
        raise ReplayError(code, "Inspect the operation receipt.", 409)


def previous_machine(db, mid, provider):
    row = db.one(
        """SELECT r.context FROM attempts a JOIN runs r ON r.attempt=a.id
        WHERE a.mission=? AND r.provider=? AND a.number=1 AND r.ended IS NOT NULL""",
        mid,
        provider,
    )
    return json.loads(row[0]) if row else {}


def placement(db, mid, provider, target):
    first = previous_machine(db, mid, provider)
    system = first.get("system") or target.system
    if provider == "vm":
        return Placement(provider="vm", project="mission-" + mid, image=system or target.model)
    return Placement(
        provider=provider,
        project="mission-" + mid,
        model=first.get("model") or target.model,
        **{provider: system},
    )


def reconciled(db, lease, worker):
    if not lease["ended"] or db.one(
        "SELECT 1 FROM jobs WHERE lease=? AND ended IS NULL", lease["id"]
    ):
        return False
    if not lease["worker"] or lease["state"] == "cancelled":
        return True
    if not worker or not scheduler.online(worker, time.time()) or worker["seen"] < lease["ended"]:
        return False
    info = json.loads(worker["info"])
    if info.get("pending_uploads") or db.one(
        "SELECT 1 FROM objects WHERE org=? AND sid=? AND completed IS NULL",
        lease["org"],
        lease["sid"],
    ):
        return False
    for item in info["inventory"]["sessions"]:
        if item["id"] == lease["sid"] or not db.one(
            "SELECT 1 FROM leases WHERE worker=? AND sid=? AND ended IS NULL",
            worker["id"],
            item["id"],
        ):
            return False
    return True


def stop(db, mid, reason):
    row = db.one("SELECT * FROM missions WHERE id=?", mid)
    if not row or row["ended"]:
        return
    if row["state"] != "stopping" or (reason == "outcome_unknown" and row["reason"] != reason):
        records.change(db, mid, "stopping", reason)
    for job in db.all(
        """SELECT j.* FROM jobs j JOIN mission_orders o ON o.job=j.id
                  JOIN runs r ON r.id=o.run JOIN attempts a ON a.id=r.attempt
                  WHERE a.mission=? AND o.step!=? AND j.state IN ('queued','pending','offered')""",
        mid,
        orders.RETURN,
    ):
        abandon(db, job, time.time(), ReplayError("mission_stopped", "Mission stopped.", 409))


def terminal(reason):
    if reason in ("outcome_unknown", "cancelled"):
        return reason
    return "expired" if reason in EXPIRED else "failed"


class Mission:
    def __init__(self, broker, library, row, rid=None):
        self.broker = broker
        self.db = broker.db
        self.library = library
        self.row = row
        self.mid = row["id"]
        self.limits = Limits.model_validate_json(row["limits_json"])
        self.run = current(self.db, self.mid, rid)
        self.ctx = json.loads(self.run["context"]) if self.run else {}
        self.lease = (
            self.db.one("SELECT * FROM leases WHERE id=?", self.run["lease"])
            if self.run and self.run["lease"]
            else None
        )

    def log(self, action, reason, result, receipt=None):
        records.decide(
            self.db, self.mid, action, reason, result, run=self.run["id"], receipt=receipt
        )

    def save(self, state, *, done=False, next_step=False):
        now = time.time()
        self.db.run(
            """UPDATE runs SET state=?,context=?,updated=?,ended=?,step=step+?,
                 binary=CASE WHEN ? THEN NULL ELSE binary END,build_sha=coalesce(?,build_sha) WHERE id=?""",
            state,
            canonical(self.ctx),
            now,
            now if done else None,
            int(next_step),
            done or state == "returning" or next_step,
            self.ctx.get("binary_sha"),
            self.run["id"],
        )

    def transition(self, state, reason, *, job=None, done=False):
        self.ctx.pop("waiting", None)
        self.ctx.pop("since", None)
        self.ctx["step"] = state
        with self.db.write():
            self.save(state, done=done)
            self.log(state, reason, "confirmed", job)

    def wait(self, reason, *, bounded=True):
        # A mission occupying its own last slot falls back to serial execution.
        # This is not a new wait for external capacity. The overall deadline still applies.
        if backend is not None:
            changed = backend.mission_wait(self.ctx, reason, bounded, time.time())
        elif bounded and self.ctx.get("since") is None:
            self.ctx["since"] = time.time()
            changed = True
        elif not bounded and "since" in self.ctx:
            self.ctx.pop("since")
            changed = True
        else:
            changed = False
        if changed or self.ctx.get("waiting") != reason:
            self.ctx["waiting"] = reason
            with self.db.write():
                self.log("wait", reason, self.run["state"])
                self.save(self.run["state"])
        if bounded and time.time() - self.ctx["since"] >= self.limits.wait:
            raise ReplayError(reason, "Waiting budget exhausted.", 409)

    def check(self):
        now = time.time()
        if self.row["deadline"] <= now:
            raise ReplayError("duration_budget", "Elapsed time limit reached.", 409)
        who = principal(self.db, "id", self.row["credential"]).require("read", "run", "artifacts")
        project_row = records.project_for(self.db, who, self.row["project"])
        if self.broker.gate and not self.broker.gate.allows(who.id):
            raise ReplayError("draining", "Fleet is draining.", 409)
        allowed = json.loads(
            self.db.one("SELECT providers FROM organizations WHERE id=?", who.org)[0]
        )
        if not set(json.loads(self.row["providers"])) <= set(allowed):
            raise ReplayError("provider_disabled", "Provider disabled.", 403)
        if (
            not self.lease
            and self.run
            and orders.minimum_minutes(self.db, self.mid, now) > self.limits.minutes
        ):
            raise ReplayError("minutes_budget", "Minute limit reached.", 409)
        return who, project_row

    def prepare(self, who, target):
        provider = self.run["provider"]
        if self.lease:
            job = receipt(self.db, self.run, orders.RESERVE)
            if job["ended"]:
                ensure_success(job)
                self._accept_machine(job)
                return True
            return
        phase = self.run["state"]
        if phase == "building":
            if self.run["builder"] and not self.db.one(
                "SELECT 1 FROM builders WHERE id=? AND revoked IS NULL AND expires>?",
                self.run["builder"],
                time.time(),
            ):
                raise ReplayError(
                    "builder_revoked", "The assigned builder lost authorization.", 409
                )
            # A single approved compiler may serve both mobile targets in
            # sequence. Its current job has its own bounded wait already.
            if self.run["builder"]:
                self.wait("building")
            else:
                sibling = self.db.one(
                    """SELECT 1 FROM runs WHERE attempt=? AND state='building'
                       AND builder IS NOT NULL AND ended IS NULL""",
                    self.run["attempt"],
                )
                self.wait("builder_unavailable", bounded=not sibling)
            return
        spec = placement(self.db, self.mid, provider, target)
        try:
            if phase == "pending":
                if target.mobile:
                    scheduler.select(self.db, who.org, spec)
                    self.transition("building", "provider_available")
                    return
                self.transition("placing", "placement_requested")
                return True
            jid = self._reserve(who, spec)
        except ReplayError as exc:
            if exc.code not in WAITABLE:
                raise
            sibling = exc.code in ("quota", "capacity") and self.db.one(
                """SELECT 1 FROM runs r JOIN leases l ON l.id=r.lease
                   WHERE r.attempt=? AND r.id!=? AND l.ended IS NULL""",
                self.run["attempt"],
                self.run["id"],
            )
            self.wait(getattr(exc, "reason", None) or exc.code, bounded=not sibling)
            return
        self.transition("placing", provider, job=jid)

    def _accept_machine(self, job):
        provider = self.run["provider"]
        machine = Created.model_validate_json(job["output"])
        system = {"ios": machine.ios, "android": machine.android, "vm": machine.image}[provider]
        first = previous_machine(self.db, self.mid, provider)
        if first and (first.get("system") != system or first.get("model") != machine.model):
            raise ReplayError("machine_changed", "Reproduction environment changed.", 409)
        self.ctx.update(model=machine.model, system=system)
        self.ctx.update(prewarmed=machine.prewarmed, queue_ms=machine.queue_ms)
        if machine.ready_ms is not None:
            self.ctx["ready_ms"] = machine.ready_ms
        self.transition("running", "lease_ready", job=job["id"])

    def _reserve(self, who, spec):
        return self.broker.submit(
            who,
            "POST",
            "sessions",
            {},
            "application/json",
            spec.model_dump_json().encode(),
            spec=spec,
            order=orders.Order(self.run["id"], orders.RESERVE, "reserve"),
        )

    def record_failure(self, job, exc):
        from .diagnosis import capture

        if capture(self.ctx, self.run, job, exc.code):
            with self.db.write():
                self.save(self.run["state"])

    def _plan(self, target, attempt, job):
        step = self.run["step"]
        if target.mobile:
            binary = None
            if step == 0 and not job:
                binary = self.db.one("SELECT binary FROM runs WHERE id=?", self.run["id"])[0]
                plan.check(binary, "missing_build")
            return plan.mobile_call(target, self.run["provider"], step, binary)
        files = target.files | json.loads(attempt["sources"])["vm"]
        return plan.compute_call(target, files, step, self.ctx)

    def _dispatch(self, who, call):
        return self.broker.submit(
            who,
            call.method,
            "sessions/" + self.lease["sid"] + "/" + call.path,
            call.params,
            call.media,
            call.data,
            order=orders.Order(self.run["id"], self.run["step"], call.label),
        )

    def _dispatched(self, call, target, jid):
        self.ctx.pop("waiting", None)
        self.ctx.pop("since", None)
        self.ctx["step"] = call.label
        if call.label == "assert":
            self.ctx["pending_assertion"] = plan.expectation(
                target.mobile.steps[self.run["step"] - 3], self.ctx
            )
        with self.db.write():
            self.log(call.label, "approved_test", "dispatched", jid)
            self.save("running")

    def _project_receipt(self, call, target, job):
        if target.mobile:
            result = plan.mobile_receipt(call, target, self.run["step"], job["output"], self.ctx)
        else:
            result = plan.compute_receipt(call, target, job["output"], job["sha"], self.ctx)
        with self.db.write():
            self.log(call.label, "worker_receipt", result, job["id"])
            self.save("running", next_step=True)

    def execute(self, who, target, attempt):
        job = receipt(self.db, self.run, self.run["step"])
        if job and not job["ended"]:
            return
        if job:
            try:
                ensure_success(job)
            except ReplayError as exc:
                self.record_failure(job, exc)
                raise
        if self.lease["ended"]:
            raise ReplayError("lease_expired", "Lease unavailable.", 409)
        call = self._plan(target, attempt, job)
        if not call:
            self.transition("returning", "tests_complete")
            return True
        if not job:
            try:
                jid = self._dispatch(who, call)
            except ReplayError as exc:
                if exc.code != "provider_offline":
                    raise
                self.wait(exc.code)
                return
            self._dispatched(call, target, jid)
            return
        plan.check(job["operation"] == call.label)
        self._project_receipt(call, target, job)
        return True

    def _release(self):
        return self.broker.submit(
            orders.cleanup(self.row),
            "DELETE",
            "sessions/" + self.lease["sid"],
            {},
            "application/json",
            b"",
            order=orders.Order(self.run["id"], orders.RETURN, "return"),
        )

    def return_lease(self):
        lease = self.lease
        if not lease:
            return True
        pending = self.db.one("SELECT id FROM jobs WHERE lease=? AND ended IS NULL", lease["id"])
        if pending:
            self.wait("awaiting_receipt", bounded=False)
            return False
        if not lease["ended"]:
            if not lease["sid"] or receipt(self.db, self.run, orders.RETURN):
                self.wait("awaiting_inventory", bounded=False)
                return False
            try:
                jid = self._release()
            except ReplayError as exc:
                if exc.code not in ("unknown_session", "provider_offline"):
                    raise
                self.wait("worker_offline", bounded=False)
                return False
            self.transition("returning", "release_requested", job=jid)
            return False
        worker = self.db.one("SELECT * FROM workers WHERE id=?", lease["worker"])
        if not reconciled(self.db, lease, worker):
            self.wait("awaiting_inventory", bounded=False)
            return False
        self.ctx["clean"] = True
        return True

    def halt(self):
        if self.run:
            # A dispatched inspection without a complete receipt proves neither
            # presence nor absence. Keep it separate from the scored assertions.
            if pending := self.ctx.pop("pending_assertion", None):
                self.ctx["unobserved"] = {
                    **pending,
                    "observation": "unavailable",
                    "reason": self.row["reason"],
                }
            if self.run["state"] != "returning" and self.lease:
                self.transition("returning", self.row["reason"])
                return
            if not self.return_lease():
                return
            unknown = self.lease and self.db.one(
                "SELECT 1 FROM jobs WHERE lease=? AND state='unknown'", self.lease["id"]
            )
            self._stop_run(self.row["reason"], unknown)
            return
        self._finish_stop(self.row["reason"])

    def _stop_run(self, reason, unknown):
        if unknown:
            reason = "outcome_unknown"
            with self.db.write():
                stop(self.db, self.mid, reason)
        self.ctx["error"] = reason
        self.transition("stopped", reason, done=True)

    def _finish_stop(self, reason):
        with self.db.write():
            records.change(self.db, self.mid, terminal(reason), reason)

    def conclude(self, project, attempt):
        rows = self.db.all("SELECT state,context FROM runs WHERE attempt=?", attempt["id"])
        repair = project.repair and not records.local_build(self.row)
        number = attempt["number"]
        # Meter all returned leases. The final cleanup can itself cross a minute boundary.
        used = records.spent(self.db, self.mid, time.time())
        if backend is not None:
            state, reason = backend.mission_conclude(
                rows, repair, used, number, self.limits.attempts, self.limits.minutes
            )
            with self.db.write():
                records.change(self.db, self.mid, state, reason)
            return
        success = all(r["state"] == "passed" for r in rows)
        compile_failed = any(json.loads(r["context"]).get("error") == "build_failed" for r in rows)
        failure = None
        if used > self.limits.minutes:
            failure = "minutes_budget"
        elif repair and number == 1 and any(r["state"] != "tested_failed" for r in rows):
            failure = "initial_failure_missing"
        elif not success:
            if not repair:
                failure = "test_failed"
            elif number >= self.limits.attempts:
                failure = "attempts_budget"
            elif used + len(rows) > self.limits.minutes:
                failure = "minutes_budget"
        with self.db.write():
            if failure:
                records.change(self.db, self.mid, terminal(failure), failure)
            else:
                records.change(
                    self.db,
                    self.mid,
                    "succeeded" if success else "needs_repair",
                    None if success else ("build_failed" if compile_failed else "test_failed"),
                )

    async def advance(self):
        if backend is not None:
            proof = backend.mission_advance(self)
            if proof is not None:
                backend.mission_verified(self, await proof)
            return
        if self.row["state"] == "stopping":
            self.halt()
            return
        who, approved = self.check()
        if self.row["state"] == "needs_repair":
            return
        project = records.approved_project(approved)
        attempt = records.latest(self.db, self.mid)
        if not self.run:
            self.conclude(project, attempt)
            return
        # A local transition can immediately submit the next order. The
        # final receipt may also yield tests_complete then a return order.
        # Bound local work and yield as soon as the worker has something to do.
        target = project.targets[self.run["provider"]]
        for _ in range(3):
            if not await self.advance_step(who, project, attempt, target):
                break
            self.run = current(self.db, self.mid, self.run["id"])

    async def advance_step(self, who, project, attempt, target):
        run = self.run
        if run["state"] == "returning":
            if self.return_lease():
                self.transition("verifying", "inventory_reconciled")
        elif run["state"] == "verifying":
            worker = self.db.one("SELECT * FROM workers WHERE id=?", self.lease["worker"])
            report = await evidence.seal(
                self.library, self.row, project, attempt, run, self.lease, worker, self.ctx
            )
            self.ctx["report"] = report
            passed = all(a["passed"] for a in self.ctx["assertions"])
            self.transition("passed" if passed else "tested_failed", "proof_verified", done=True)
        elif run["state"] == "running":
            return self.execute(who, target, attempt)
        else:
            return self.prepare(who, target)


async def advance_runs(broker, library, mid):
    db = broker.db
    runs = db.all(
        """SELECT r.id FROM runs r JOIN attempts a ON a.id=r.attempt
           WHERE a.mission=? AND r.ended IS NULL ORDER BY a.number,r.rowid""",
        mid,
    )
    for (rid,) in runs or [(None,)]:
        # An earlier seal may have awaited disk I/O. Re-read cancellation,
        # builder deliveries and revocation before every provider. Never hold
        # an SQL transaction across an await. Stop after the first new order.
        row = db.one("SELECT * FROM missions WHERE id=? AND ended IS NULL", mid)
        if not row:
            return
        mission = Mission(broker, library, row, rid)
        if not rid or mission.run:
            await mission.advance()


async def advance(broker, library):
    db = broker.db
    for (mid,) in db.all("SELECT id FROM missions WHERE ended IS NULL ORDER BY updated"):
        try:
            await advance_runs(broker, library, mid)
            continue
        except ReplayError as exc:
            reason = exc.code
        except (ValueError, TypeError, KeyError, IndexError, AttributeError) as exc:
            # Close only this mission. Never print untrusted source, tests or payloads.
            telemetry.emit("mission.invalid", mission=mid, reason=type(exc).__name__)
            reason = "invalid_receipt"
        with db.write():
            stop(db, mid, reason)
