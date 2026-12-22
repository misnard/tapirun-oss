"""A builder can only claim approved revisions of one project and return their binaries."""

from __future__ import annotations

import json
import re
import time
from typing import Annotated, Literal

from fastapi import FastAPI, Header, Request
from pydantic import Field

from ...common import MIB, ReplayError
from ...compute import Digest, Identifier
from ...models import Model
from ..access import unavailable
from ..delegation import owner
from ..identity import auth
from ..ingress import denied
from ..protocol import digest, uid
from . import records
from .engine import stop
from .spec import BUILD_CATEGORIES, canonical, source_lines

MAX_BUILD = 64 * MIB
BuildCategory = Literal[
    "syntax_error",
    "unknown_symbol",
    "type_mismatch",
    "type_inference",
    "immutable_value",
    "argument_mismatch",
    "redeclaration",
]


class Authorization(Model):
    project: Identifier
    fingerprint: Digest = Field(repr=False)
    lifetime: int = Field(default=14400, ge=60, le=86400, strict=True)


class Claim(Model):
    template: Digest
    provider: Literal["ios", "android"]
    ticket: Identifier


def authenticate(request):
    if request.state.channel not in ("legacy", "owner"):
        raise denied()
    row = request.app.state.db.one(
        """SELECT b.*,p.org FROM builders b JOIN projects p ON b.project=p.id
             WHERE b.hash=? AND b.revoked IS NULL AND b.expires>? AND p.retired IS NULL""",
        request.state.fingerprint,
        time.time(),
    )
    if not row:
        raise ReplayError("unauthorized", "Builder authorization unavailable.", 401)
    return row


def claim(db, builder, spec):
    now = time.time()
    pid = builder["project"]
    row = db.one(
        "SELECT * FROM projects WHERE id=? AND hash=? AND org=?", pid, spec.template, builder["org"]
    )
    if not row:
        raise unavailable()
    project = records.approved_project(row)
    if spec.provider not in project.targets:
        raise unavailable()
    db.run("UPDATE builders SET seen=? WHERE id=?", now, builder["id"])
    run = db.one(
        """SELECT r.id,r.builder,r.ticket,a.sources,a.revision,a.mission FROM runs r
              JOIN attempts a ON a.id=r.attempt JOIN missions m ON m.id=a.mission
              WHERE r.state='building' AND r.provider=? AND m.project=? AND m.state='running'
              AND (r.builder IS NULL OR (r.builder=? AND r.ticket=?))
              ORDER BY (r.ticket IS NOT NULL) DESC,r.created LIMIT 1""",
        spec.provider,
        pid,
        builder["id"],
        spec.ticket,
    )
    if not run:
        return {}
    mission = db.one("SELECT * FROM missions WHERE id=?", run["mission"])
    records.permission(db, mission, now)
    if not run["builder"]:
        db.run(
            "UPDATE runs SET builder=?,ticket=?,claimed=?,updated=? WHERE id=?",
            builder["id"],
            spec.ticket,
            now,
            now,
            run["id"],
        )
        records.decide(
            db,
            mission["id"],
            "build",
            spec.provider,
            "claimed",
            run=run["id"],
            receipt=builder["id"],
        )
    target = project.targets[spec.provider]
    files = json.loads(run["sources"])[spec.provider]
    return {
        "id": run["id"],
        "provider": spec.provider,
        "template": row["hash"],
        "revision": run["revision"],
        "files": files,
        "source_sha256": records.fingerprint(target.files | files),
        "test_sha256": target.tests(),
        # A builder may reuse intermediates only between revisions of this
        # mission. Do not send tenant or member details to the build process.
        "cache_scope": records.fingerprint(
            [builder["org"], pid, builder["id"], run["mission"], spec.provider, row["hash"]]
        ),
        "expires": min(builder["expires"], mission["deadline"]),
    }


def location_in(sources, value):
    """Only allow coordinates inside editable code. The name comes from the approved copy."""
    if value and re.fullmatch(r"[0-9]{1,2}:[1-9][0-9]{0,5}:[1-9][0-9]{0,5}", value):
        index, line, column = map(int, value.split(":"))
        if index < len(sources):
            name = sorted(sources)[index]
            text = source_lines(sources[name])
            if line <= len(text) and column <= len(text[line - 1].rstrip("\r\n").encode()) + 1:
                return {"path": name, "line": line, "column": column}
    raise ReplayError("invalid_location", "Expected a position in an editable source.", 422)


def deliver(db, builder, rid, ticket, sha, data, location=None, category=None):
    row = db.one(
        """SELECT r.id,r.state,r.build_sha,r.context,r.attempt,r.provider,a.number,a.mission FROM runs r JOIN attempts a ON a.id=r.attempt
          JOIN missions m ON a.mission=m.id WHERE r.id=? AND r.ticket=? AND r.builder=? AND m.project=?""",
        rid,
        ticket,
        builder["id"],
        builder["project"],
    )
    if not row:
        raise unavailable()
    if digest(data) != sha or len(data) > MAX_BUILD:
        raise ReplayError("checksum_mismatch", "Check the binary digest.", 422)
    if data and location is not None:
        raise ReplayError("invalid_location", "A successful build has no error location.", 422)
    if category is not None and (location is None or category not in BUILD_CATEGORIES):
        raise ReplayError("invalid_category", "Expected a known category and error location.", 422)
    if row["build_sha"] == sha:
        return {"id": rid, "sha256": sha}
    if not data and json.loads(row["context"]).get("error") == "build_failed":
        return {"id": rid, "error": "build_failed"}
    if row["state"] != "building":
        raise ReplayError("build_closed", "Build no longer expected.", 409)
    mid = row["mission"]
    records.permission(db, db.one("SELECT * FROM missions WHERE id=?", mid), time.time())
    if not data:
        context = {"error": "build_failed", "step": "build"}
        if location is not None:
            sources = db.one("SELECT sources FROM attempts WHERE id=?", row["attempt"])[0]
            context["location"] = location_in(json.loads(sources)[row["provider"]], location)
            if category is not None:
                context["location"]["category"] = category
        records.decide(db, mid, "build", "compiler", "failed", run=rid, receipt=builder["id"])
        if row["number"] == 1:
            # A build failure is never proof of the initial test failure.
            db.run("UPDATE runs SET context=? WHERE id=?", canonical(context), rid)
            stop(db, mid, "build_failed")
        else:
            # No lease on this run. Preserve prior evidence and allow a new
            # patch against this revision if the same mission has budget left.
            now = time.time()
            db.run(
                """UPDATE runs SET state='stopped',ended=?,updated=?,binary=NULL,
                context=CASE WHEN id=? THEN ?
                ELSE '{"error":"skipped","step":"stopped"}' END
                WHERE attempt=? AND ended IS NULL AND lease IS NULL""",
                now,
                now,
                rid,
                canonical(context),
                row["attempt"],
            )
        return {"id": rid, "error": "build_failed"}
    if not data.startswith(b"PK\x03\x04"):
        raise ReplayError("invalid_build", "Return a ZIP or APK.", 422)
    db.run(
        """UPDATE runs SET state='placing',binary=?,build_sha=?,context='{}',updated=?
              WHERE id=?""",
        data,
        sha,
        time.time(),
        rid,
    )
    records.decide(
        db, mid, "build", "approved_template", "received", run=rid, receipt=builder["id"]
    )
    return {"id": rid, "sha256": sha}


def register(app: FastAPI):
    @app.post("/v1/builders", status_code=201)
    async def authorize_builder(request: Request, spec: Authorization) -> dict:
        who = auth(request, "settings")
        owner(who)
        db = app.state.db
        with db.write():
            project = records.project_for(db, who, spec.project)
            if any(
                db.one("SELECT 1 FROM " + table + " WHERE hash=?", spec.fingerprint)
                for table in ("builders", "credentials", "workers", "codes")
            ):
                raise ReplayError("key_conflict", "Use a fresh builder key.", 409)
            bid = uid()
            expires = time.time() + spec.lifetime
            db.run(
                "INSERT INTO builders VALUES(?,?,?,?,NULL,NULL)",
                bid,
                spec.project,
                spec.fingerprint,
                expires,
            )
            db.event(who.org, who.id, "builder.authorized", bid, project=spec.project)
        return {"id": bid, "expires": expires, "template": project["hash"]}

    @app.delete("/v1/builders/{bid}")
    async def revoke_builder(request: Request, bid: Identifier) -> dict:
        who = auth(request, "settings")
        owner(who)
        db = app.state.db
        with db.write():
            if not db.run(
                """UPDATE builders SET revoked=coalesce(revoked,?) WHERE id=?
                      AND project IN (SELECT id FROM projects WHERE org=?)""",
                time.time(),
                bid,
                who.org,
            ):
                raise unavailable()
            db.event(who.org, who.id, "builder.revoked", bid)
        return {"id": bid, "revoked": True}

    @app.post("/v1/builder/claim")
    async def claim_build(request: Request, spec: Claim) -> dict:
        db = app.state.db
        with db.write():
            return claim(db, authenticate(request), spec)

    @app.put("/v1/builder/jobs/{rid}")
    async def submit_build(
        request: Request,
        rid: Identifier,
        ticket: Identifier,
        x_sha256: Annotated[Digest, Header()],
        x_build_location: Annotated[str | None, Header(max_length=16)] = None,
        x_build_category: Annotated[BuildCategory | None, Header()] = None,
    ) -> dict:
        data = await request.body()
        db = app.state.db
        with db.write():
            return deliver(
                db,
                authenticate(request),
                rid,
                ticket,
                x_sha256,
                data,
                x_build_location,
                x_build_category,
            )
