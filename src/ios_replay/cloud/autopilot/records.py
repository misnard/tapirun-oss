"""Tenant-scoped records. A run is one provider on one immutable source revision."""

from __future__ import annotations

import json
import math
import time

from ..._native import backend
from ...common import ReplayError
from ..access import unavailable
from ..artifacts import describe
from ..identity import invited, principal, scoped
from ..protocol import uid
from .diagnosis import diagnose
from .spec import Limits, Project, apply_edits, canonical, filtered, fingerprint

TERMINAL = {"succeeded", "failed", "cancelled", "expired", "outcome_unknown"}


def local_build(row):
    # Colons cannot occur in a client-supplied reference (spec.Token).
    return ":build:" in row["reference"]


def project_for(db, who, pid, *, active=True):
    row = db.one("SELECT * FROM projects WHERE id=? AND org=?", pid, who.org)
    if (
        not row
        or (active and row["retired"])
        or (
            scoped(db, who)
            and not db.one(
                "SELECT 1 FROM project_grants WHERE credential=? AND project=?", who.id, pid
            )
        )
        or (row["member"] and row["member"] != who.user and "settings" not in who.permissions)
    ):
        raise unavailable()
    return row


def mission_for(db, who, mid):
    row = db.one("SELECT * FROM missions WHERE id=? AND org=?", mid, who.org)
    if not row or (
        invited(db, who)
        and not db.one(
            "SELECT 1 FROM credentials WHERE id=? AND user=?", row["credential"], who.user
        )
    ):
        raise unavailable()
    project_for(db, who, row["project"], active=False)
    return row


def approved_project(row):
    project = Project.model_validate_json(row["spec"])
    if project.identity() != row["hash"]:
        raise ReplayError("project_changed", "Check approved template integrity.", 409)
    return project


def visible_projects(db, who):
    return db.all(
        """SELECT * FROM projects WHERE org=? AND retired IS NULL
           AND (member IS NULL OR member=? OR ?)
           AND (NOT ? OR id IN (SELECT project FROM project_grants WHERE credential=?))
           ORDER BY created DESC LIMIT 50""",
        who.org,
        who.user,
        "settings" in who.permissions,
        scoped(db, who),
        who.id,
    )


def list_projects(db, who):
    result = []
    can_submit = who.kind == "service" and scoped(db, who)
    can_select = who.kind == "web" or who.role == "owner" or can_submit
    for row in visible_projects(db, who):
        project = approved_project(row)
        if project.build_only and not can_select:
            continue
        mobile = {p: t.mobile.bundle for p, t in project.targets.items() if t.mobile}
        result.append(
            {
                "id": row["id"],
                "name": project.name,
                "request": project.request,
                "fingerprint": row["hash"],
                "limits": project.limits.model_dump(),
                "providers": list(project.targets),
                **({"local_builds": mobile} if mobile and can_select else {}),
                **({"build_only": True} if project.build_only else {}),
                "repair": project.repair,
                "editable": {p: t.editable for p, t in project.targets.items()},
                "tests": {p: t.tests() for p, t in project.targets.items()},
            }
        )
    return result


def decide(db, mid, action, reason, result, *, run=None, receipt=None):
    now = time.time()
    db.run(
        "INSERT INTO decisions(mission,at,run,action,reason,result,receipt) VALUES(?,?,?,?,?,?,?)",
        mid,
        now,
        run,
        action,
        filtered(reason),
        filtered(result),
        receipt,
    )
    db.run("UPDATE missions SET updated=? WHERE id=?", now, mid)


def change(db, mid, state, reason=None):
    now = time.time()
    db.run(
        "UPDATE missions SET state=?,reason=?,updated=?,ended=? WHERE id=? AND ended IS NULL",
        state,
        reason,
        now,
        now if state in TERMINAL else None,
        mid,
    )
    decide(db, mid, "mission", reason or "confirmed", state)


def latest(db, mid):
    return db.one("SELECT * FROM attempts WHERE mission=? ORDER BY number DESC LIMIT 1", mid)


def runs(db, mid):
    return db.all(
        """SELECT r.id,r.provider,r.state,r.lease,r.context,r.build_sha,r.created,r.updated,r.ended,
            a.number,a.revision,l.worker,l.sid,l.ready,l.ended AS returned,l.state AS lease_state,
            w.name AS host FROM attempts a JOIN runs r ON r.attempt=a.id
            LEFT JOIN leases l ON r.lease=l.id LEFT JOIN workers w ON l.worker=w.id
            WHERE a.mission=? ORDER BY a.number,r.rowid""",
        mid,
    )


def minutes(lease, now):
    if not lease["ready"]:
        return 0
    return max(1, math.ceil(((lease["returned"] or now) - lease["ready"]) / 60))


def spent(db, mid, now):
    rows = db.all(
        """SELECT l.ready,l.ended AS returned FROM leases l JOIN runs r ON l.id=r.lease
                     JOIN attempts a ON r.attempt=a.id WHERE a.mission=?""",
        mid,
    )
    if backend is not None:
        return backend.mission_spent(rows, now)
    return sum(minutes(r, now) for r in rows)


def permission(db, mission, now):
    if mission["state"] != "running" or mission["ended"]:
        raise ReplayError("mission_stopped", "Mission no longer dispatchable.", 409)
    if mission["deadline"] <= now:
        raise ReplayError("duration_budget", "Mission deadline reached.", 409)
    who = principal(db, "id", mission["credential"]).require("run", "read", "artifacts")
    project_for(db, who, mission["project"])
    if local_build(mission):
        from .local_builds import require_approval

        run = db.one(
            """SELECT r.provider,r.build_sha FROM runs r JOIN attempts a ON r.attempt=a.id
               WHERE a.mission=?""",
            mission["id"],
        )
        require_approval(db, who, mission["project"], run["provider"], run["build_sha"])
    enabled = json.loads(db.one("SELECT providers FROM organizations WHERE id=?", who.org)[0])
    if not set(json.loads(mission["providers"])) <= set(enabled):
        raise ReplayError("provider_disabled", "Provider disabled.", 403)
    return who


def next_attempt(db, project, mid, providers, sources, number, signature, reason):
    aid = uid()
    now = time.time()
    db.run(
        "INSERT INTO attempts VALUES(?,?,?,?,?,?,?)",
        aid,
        mid,
        number,
        signature,
        project.revision(sources),
        canonical(sources),
        now,
    )
    for provider in providers:
        db.run(
            "INSERT INTO runs(id,attempt,provider,state,created,updated) VALUES(?,?,?,'pending',?,?)",
            uid(),
            aid,
            provider,
            now,
            now,
        )
    db.run("UPDATE missions SET state='running',reason=NULL WHERE id=?", mid)
    decide(
        db,
        mid,
        "test" if number == 1 else "repair",
        reason,
        f"attempt {number} · {', '.join(providers)}",
    )


def start(db, who, body, *, local=None):
    pid = body.project
    project = approved_project(project_for(db, who, pid))
    if local is None and project.build_only:
        raise ReplayError("build_required", "Supply an approved local build for this plan.", 422)
    if local is None and sorted(body.providers) != sorted(project.targets):
        raise ReplayError("providers_mismatch", "Select each required platform exactly once.", 422)
    limits = (body.limits or project.limits).model_dump()
    if any(v > getattr(project.limits, k) for k, v in limits.items()):
        raise ReplayError("mission_budget", "Requested limits exceed the approved budget.", 403)
    sig = fingerprint(body.model_dump())
    # Shared templates retain one idempotency namespace per invited member.
    reference = (
        f"{who.user}:{body.reference}" if who.kind == "web" or scoped(db, who) else body.reference
    )
    if local is not None:
        from .local_builds import build_signature, require_approval

        (provider,) = body.providers
        sha, binary = local
        reference = f"{who.user}:build:{body.reference}"
        sig = build_signature(pid, provider, sha)
        limits["attempts"] = 1
    existing = db.one(
        "SELECT * FROM missions WHERE project=? AND reference=? AND org=?",
        pid,
        reference,
        who.org,
    )
    if existing:
        # A conflicting reference must not disclose a different member's mission.
        mission_for(db, who, existing["id"])
        if existing["signature"] != sig:
            raise ReplayError(
                "key_conflict",
                f"This reference belongs to mission {existing['id']} ({existing['state']}). "
                "No new mission was started. Inspect the existing mission.",
                409,
            )
        return existing["id"]
    if local is not None:
        require_approval(db, who, pid, provider, sha)
        # A queued upload holds a binary until its install order is acknowledged.
        if db.one(
            """SELECT 1 FROM runs r JOIN attempts a ON a.id=r.attempt
               JOIN missions m ON a.mission=m.id JOIN credentials c ON m.credential=c.id
               WHERE c.user=? AND m.org=? AND r.binary IS NOT NULL AND m.reference LIKE '%:build:%'""",
            who.user,
            who.org,
        ):
            raise ReplayError("build_pending", "Wait for the previous binary to install.", 409)
    now = time.time()
    mid = uid()
    db.run(
        """INSERT INTO missions(id,org,project,credential,reference,signature,request,providers,
           limits_json,state,created,deadline,updated) VALUES(?,?,?,?,?,?,?,?,?,'running',?,?,?)""",
        mid,
        who.org,
        pid,
        who.id,
        reference,
        sig,
        project.request,
        canonical(body.providers),
        canonical(limits),
        now,
        now + limits["seconds"],
        now,
    )
    if local is None:
        next_attempt(db, project, mid, body.providers, project.initial(), 1, sig, body.reason)
    else:
        # Binary QA has no source revision or repair. The revision is the tested file's hash.
        aid, rid = uid(), uid()
        db.run("INSERT INTO attempts VALUES(?,?,1,?,?,'{}',?)", aid, mid, sig, sha, now)
        db.run(
            """INSERT INTO runs(id,attempt,provider,state,binary,build_sha,created,updated)
               VALUES(?,?,?,'placing',?,?,?,?)""",
            rid,
            aid,
            provider,
            binary,
            sha,
            now,
            now,
        )
        decide(db, mid, "build", body.reason, "approved_local_build", run=rid, receipt=sha)
    db.event(who.org, who.id, "mission.created", mid)
    return mid


def checked_sources(project, attempt):
    sources = json.loads(attempt["sources"])
    if (
        set(sources) != set(project.targets)
        or any(
            set(files) != set(project.targets[provider].editable)
            for provider, files in sources.items()
        )
        or project.revision(sources) != attempt["revision"]
    ):
        raise ReplayError("revision_conflict", "Check the stored revision.", 409)
    return sources


def repair(db, who, mid, body):
    row = mission_for(db, who, mid)
    if local_build(row):
        raise ReplayError("not_repairable", "Fix the local build and approve its new digest.", 409)
    if row["credential"] != who.id:
        raise ReplayError("wrong_agent", "Use the original delegation.", 403)
    sig = fingerprint(body.model_dump())
    previous = db.one(
        "SELECT signature FROM attempts WHERE mission=? AND number=?", mid, body.attempt + 1
    )
    if previous:
        if previous[0] == sig:
            return
        current = latest(db, mid)
        raise ReplayError(
            "revision_conflict",
            f"A different correction already exists. No new attempt or reservation. "
            f"Read attempt {current['number']} at revision {current['revision']}.",
            409,
        )
    attempt = latest(db, mid)
    if row["state"] != "needs_repair" or attempt["number"] != body.attempt:
        hint = (
            f"Use attempt {attempt['number']} for this revision. "
            "The server assigns the next number only after acceptance."
            if row["state"] == "needs_repair"
            else "Corrections require the needs_repair state."
        )
        raise ReplayError(
            "not_repairable",
            f"Mission {row['state']}, attempt {attempt['number']}, revision {attempt['revision']}. "
            f"{hint} This request created no attempt, build, reservation or charge.",
            409,
        )
    now = time.time()
    limits = Limits.model_validate_json(row["limits_json"])
    providers = json.loads(row["providers"])
    if (
        now >= row["deadline"]
        or body.attempt >= limits.attempts
        or spent(db, mid, now) + len(providers) > limits.minutes
    ):
        raise ReplayError("mission_budget", "No budget left for a complete rerun.", 409)
    project = approved_project(project_for(db, who, row["project"]))
    current = checked_sources(project, attempt)
    try:
        sources = apply_edits(project, current, body.edits)
    except ReplayError as exc:
        raise ReplayError(
            exc.code,
            f"{exc} Entire proposal rejected. Attempt {attempt['number']}, revision "
            f"{attempt['revision']} and billed minutes unchanged. No build or reservation. "
            "Read the editable source for this attempt before revising the proposal.",
            exc.status,
        ) from exc
    next_attempt(db, project, mid, providers, sources, body.attempt + 1, sig, body.reason)


def summary(db, row):
    now = row["ended"] or time.time()
    limits = json.loads(row["limits_json"])
    used = spent(db, row["id"], now)
    attempt = latest(db, row["id"])
    title = db.one("SELECT name FROM projects WHERE id=?", row["project"])[0]
    return {
        "id": row["id"],
        **(
            {"local_build": True, "reference": row["reference"].split(":", 2)[2]}
            if local_build(row)
            else {}
        ),
        "project": row["project"],
        "name": title,
        "request": row["request"],
        "state": row["state"],
        "reason": row["reason"],
        "providers": json.loads(row["providers"]),
        "created": row["created"],
        "ended": row["ended"],
        "elapsed_seconds": round(now - row["created"], 2),
        "limits": limits,
        "remaining_seconds": max(0, int(row["deadline"] - now)),
        "minutes": used,
        "remaining_minutes": max(0, limits["minutes"] - used),
        "attempt": attempt["number"],
        "remaining_attempts": limits["attempts"] - attempt["number"],
        "revision": attempt["revision"],
    }


def history(db, who, *, mine=False, project=None):
    return [
        summary(db, row)
        for row in db.all(
            """SELECT m.* FROM missions m JOIN projects p ON m.project=p.id
           JOIN credentials c ON m.credential=c.id WHERE m.org=?
           AND (p.member IS NULL OR p.member=? OR ?) AND (NOT ? OR c.user=?)
           AND (NOT ? OR m.project IN (SELECT project FROM project_grants WHERE credential=?))
           AND (? IS NULL OR m.project=?)
           ORDER BY m.created DESC, m.rowid DESC LIMIT 100""",
            who.org,
            who.user,
            "settings" in who.permissions,
            mine or invited(db, who),
            who.user,
            scoped(db, who),
            who.id,
            project,
            project,
        )
    ]


def detail(db, who, mid, *, after_event=0):
    row = mission_for(db, who, mid)
    project = approved_project(project_for(db, who, row["project"], active=False))
    result = summary(db, row)
    entries = []
    now = time.time()
    for r in runs(db, mid):
        ctx = json.loads(r["context"])
        files = []
        if r["sid"] and "artifacts" in who.permissions:
            files = [
                describe(f)
                for f in db.all(
                    """SELECT * FROM objects WHERE org=? AND sid=? AND completed IS NOT NULL AND expires>?
                   ORDER BY completed""",
                    who.org,
                    r["sid"],
                    now,
                )
            ]
        missing = []
        if "artifacts" in who.permissions:
            for name, sha in ctx.get("required", {}).items():
                if not any(f["name"] == name and (not sha or f["sha256"] == sha) for f in files):
                    missing.append(name)
            if ctx.get("report"):
                if not any(f["id"] == ctx["report"] for f in files):
                    missing.append("assertions.json")
                if r["number"] > 1 and not any(f["name"] == "changes.diff" for f in files):
                    missing.append("changes.diff")
        entries.append(
            {
                **({"missing": missing} if missing else {}),
                "id": r["id"],
                "attempt": r["number"],
                "provider": r["provider"],
                "state": r["state"],
                "revision": r["revision"],
                "build_sha256": r["build_sha"],
                "test_sha256": project.targets[r["provider"]].tests(),
                "lease": r["lease"],
                "session": r["sid"],
                "worker": r["worker"],
                "host": r["host"],
                "lease_state": r["lease_state"],
                "minutes": minutes(r, now),
                "artifacts": files,
                "proposal_available": (
                    r["number"] > 1
                    and r["state"] == "stopped"
                    and {"read", "run", "artifacts"} <= set(who.permissions)
                ),
                **{
                    k: ctx[k]
                    for k in (
                        "step",
                        "model",
                        "system",
                        "prewarmed",
                        "queue_ms",
                        "ready_ms",
                        "assertions",
                        "unobserved",
                        "error",
                        "location",
                        "waiting",
                        "clean",
                        "video",
                        "counts",
                    )
                    if k in ctx
                },
            }
        )
        if incident := diagnose(ctx):
            entries[-1]["diagnosis"] = incident
    # Journal entries belong to this mission, but sequence numbers span the whole store.
    # Collectors need the original decision even after a long, multi-provider repair.
    events = db.all(
        "SELECT * FROM decisions WHERE mission=? AND seq>? ORDER BY seq", mid, after_event
    )
    return {
        **result,
        "runs": entries,
        "events": [dict(e) for e in events],
        "can_cancel": bool(
            not row["ended"]
            and row["state"] != "stopping"
            and "run" in who.permissions
            and (row["credential"] == who.id or who.kind == "web" or "settings" in who.permissions)
        ),
        "editable": {} if local_build(row) else {p: t.editable for p, t in project.targets.items()},
        "clean": all(not r["lease"] or r.get("clean") for r in entries),
    }
