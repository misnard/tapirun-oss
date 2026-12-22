"""Client and owner interfaces to the persisted mission journal."""

from __future__ import annotations

import asyncio
import json
import re
import time
from itertools import islice

from fastapi import FastAPI, Query, Request

from ...common import ReplayError
from ...compute import Identifier
from ...models import ProviderName
from ..access import unavailable
from ..delegation import owner
from ..identity import auth
from ..protocol import digest, uid
from . import engine, local_builds, records
from .spec import (
    Proposal,
    ProposalNumber,
    Registration,
    Repair,
    SourceContext,
    SourceLine,
    SourceSearch,
    Start,
    changes,
    confirmed_taps,
    source_lines,
    source_name,
)

PAGE_CHARACTERS = 10000
LINE_CHARACTERS = 2000


def source_fragment(text, search=""):
    """Keep the first match visible without treating a casefolded offset as a source column."""
    width = LINE_CHARACTERS
    if len(text) <= width:
        return {"text": text}
    start = 0
    if search and search.casefold() not in text[:width].casefold():
        offset = text.casefold().index(search.casefold())
        # One original character can expand into several characters after case folding.
        for column, char in enumerate(text):
            offset -= len(char.casefold())
            if offset < 0:
                start = min(len(text) - width, max(0, column - width // 2))
                break
    return {"text": text[start : start + width], "clipped": True, "first_column": start + 1}


def source_page(lines, search, line, context):
    """Keep the requested matches before spending the rest of the response on context."""
    first = line - 1
    if search:
        term = search.casefold()
        matches = [i for i in range(first, len(lines)) if term in lines[i].casefold()]
    else:
        matches = [first] if first < len(lines) else []
    selected = {}
    remaining = PAGE_CHARACTERS
    for pos in matches[:10]:
        fragment = source_fragment(lines[pos], search)
        if len(fragment["text"]) > remaining:
            break
        selected[pos] = fragment
        remaining -= len(fragment["text"])
    hits = list(selected)
    more = matches[len(hits)] + 1 if len(hits) < len(matches) else None
    limited = False
    for distance in range(1, context + 1):
        for hit in hits:
            for pos in (hit - distance, hit + distance):
                if 0 <= pos < len(lines) and pos not in selected:
                    fragment = source_fragment(lines[pos])
                    if len(fragment["text"]) > remaining:
                        limited = True
                        continue
                    selected[pos] = fragment
                    remaining -= len(fragment["text"])
    return {
        "matches": len(matches),
        "matching_lines": [pos + 1 for pos in hits],
        "next_line": more,
        "lines": [{"line": pos + 1, **selected[pos]} for pos in sorted(selected)],
        "truncated": more is not None
        or limited
        or any(r.get("clipped") for r in selected.values()),
    }


def term_locations(lines, search, line):
    """Navigation only. No replacement is ever inferred from individual words."""
    words = {}
    for word in re.findall(r"\w{3,}", search):
        words.setdefault(word.casefold(), word)
        if len(words) == 8:
            break
    result = []
    folded = [s.casefold() for s in lines[line - 1 :]]
    for term, word in words.items():
        hits = [n for n, s in enumerate(folded, line) if term in s]
        if hits:
            result.append({"term": word, "matches": len(hits), "matching_lines": hits[:5]})
        if len(result) == 4:
            break
    return result


def tap_references(db, attempt, provider, lines, page, context):
    """Locate quoted UI strings, without attributing the failure to any matching line."""
    run = db.one(
        "SELECT id FROM runs WHERE attempt=? AND provider=? AND state='tested_failed'",
        attempt["id"],
        provider,
    )
    if not run:
        return {}
    events = db.all(
        "SELECT * FROM decisions WHERE mission=? AND run=? ORDER BY seq",
        attempt["mission"],
        run["id"],
    )
    labels = dict.fromkeys(confirmed_taps(events, run["id"]))
    references = []
    centers = set()
    for label in labels:
        if not label or "…" in label or '"' in label:
            continue
        literal = f'"{label}"'
        hits = list(islice((n for n, text in enumerate(lines, 1) if literal in text), 3))
        if hits:
            references.append({"label": label, "lines": hits})
            centers.update(hits)
    if not references:
        return {}

    # Keep the original page intact. Spend only unused space on nearby lines, with
    # each line appearing at most once even when several controls share a label.
    seen = {row["line"] for row in page["lines"]}
    remaining = PAGE_CHARACTERS - sum(len(row["text"]) for row in page["lines"])
    extra = []
    for distance in range(min(context, 8) + 1):
        for center in sorted(centers):
            for n in (center - distance, center + distance):
                if 1 <= n <= len(lines) and n not in seen:
                    seen.add(n)
                    text = lines[n - 1]
                    if len(text) <= min(remaining, LINE_CHARACTERS):
                        extra.append({"line": n, "text": text})
                        remaining -= len(text)
    return {"tap_literals": references, "tap_context": sorted(extra, key=lambda r: r["line"])}


def excerpt(db, who, mid, provider, path, search, line, context, number=None):
    try:
        row = records.mission_for(db, who, mid)
    except ReplayError as exc:
        if exc.status != 404:
            raise
        # Explain a project/mission mix-up only to an authorized member.
        records.project_for(db, who, mid)
        raise ReplayError(
            "mission_required",
            "This ID is a project template. Source belongs to a mission created by tapirun_start_mission.",
            409,
        ) from exc
    if records.local_build(row):
        raise ReplayError("no_sources", "Local binary QA has no remote editable sources.", 409)
    project = records.approved_project(records.project_for(db, who, row["project"]))
    attempt = (
        records.latest(db, mid)
        if number is None
        else db.one("SELECT * FROM attempts WHERE mission=? AND number=?", mid, number)
    )
    if not attempt:
        raise unavailable()
    sources = records.checked_sources(project, attempt).get(provider, {})
    path = source_name(sources, path)
    if path is None:
        raise unavailable()
    lines = [text.removesuffix("\n") for text in source_lines(sources[path])]
    page = source_page(lines, search, line, context)
    if (
        row["state"] == "needs_repair"
        and provider in ("ios", "android")
        and line == 1
        and not search
        and context
    ):
        page.update(tap_references(db, attempt, provider, lines, page, context))
    if not page["matches"] and "\\" in search:
        # Some clients quote punctuation as if this were a regular expression.
        # Never interpret a pattern or relax a literal edit. Show the other spelling
        # separately and only when it occurs in this same authorized source.
        literal = re.sub(r"\\([.()\[\]{}+*?^$|])", r"\1", search)
        if literal != search:
            suggestion = source_page(lines, literal, line, context)
            if suggestion["matches"]:
                page["suggestion"] = {"search": literal, **suggestion}
    if (
        search
        and not page["matches"]
        and "suggestion" not in page
        and (terms := term_locations(lines, search, line))
    ):
        page["terms"] = terms
    return {
        "provider": provider,
        "path": path,
        "revision": attempt["revision"],
        "attempt": attempt["number"],
        "total_lines": len(lines),
        **page,
    }


def register(app: FastAPI):
    local_builds.register(app)

    @app.post("/v1/projects", status_code=201)
    async def approve_project(request: Request, spec: Registration) -> dict:
        who = auth(request, "settings", "run")
        owner(who)
        db = app.state.db
        with db.write():
            if spec.member and not db.one(
                "SELECT 1 FROM members WHERE org=? AND user=?", who.org, spec.member
            ):
                raise unavailable()
            project = spec.project
            pid = uid()
            db.run(
                "INSERT INTO projects VALUES(?,?,?,?,?,?,?,NULL)",
                pid,
                who.org,
                spec.member,
                project.name,
                project.model_dump_json(),
                project.identity(),
                time.time(),
            )
            db.event(
                who.org,
                who.id,
                "project.approved",
                pid,
                member=spec.member,
                template=project.identity(),
            )
        return {
            "id": pid,
            "name": project.name,
            "fingerprint": project.identity(),
            "member": spec.member,
        }

    @app.delete("/v1/projects/{pid}")
    async def retire_project(request: Request, pid: Identifier) -> dict:
        who = auth(request, "settings")
        owner(who)
        db = app.state.db
        with db.write():
            records.project_for(db, who, pid, active=False)
            now = time.time()
            db.run("UPDATE projects SET retired=coalesce(retired,?) WHERE id=?", now, pid)
            db.run("UPDATE builders SET revoked=coalesce(revoked,?) WHERE project=?", now, pid)
            for row in db.all("SELECT id FROM missions WHERE project=? AND ended IS NULL", pid):
                engine.stop(db, row["id"], "project_retired")
            db.event(who.org, who.id, "project.retired", pid)
        app.state.broker.notify()
        return {"id": pid, "retired": True}

    @app.get("/v1/projects")
    async def projects(request: Request) -> dict:
        return {"projects": records.list_projects(app.state.db, auth(request, "read"))}

    @app.post("/v1/missions", status_code=202)
    async def start_mission(request: Request, spec: Start) -> dict:
        who = auth(request, "read", "run", "artifacts")
        db = app.state.db
        with db.write():
            mid = records.start(db, who, spec)
        app.state.mission_ready.set()
        return records.detail(db, who, mid)

    @app.get("/v1/missions")
    async def mission_history(
        request: Request, mine: bool = False, project: Identifier | None = None
    ) -> dict:
        who = auth(request, "read")
        return {"missions": records.history(app.state.db, who, mine=mine, project=project)}

    @app.get("/v1/missions/{mid}")
    async def mission(
        request: Request,
        mid: Identifier,
        after_event: int = Query(0, ge=0, le=2**63 - 1),
    ) -> dict:
        """Return full mission state. To follow the journal, pass the last event sequence seen."""
        return records.detail(app.state.db, auth(request, "read"), mid, after_event=after_event)

    @app.get("/v1/missions/{mid}/source")
    async def mission_source(
        request: Request,
        mid: Identifier,
        provider: ProviderName,
        path: str = Query(min_length=1, max_length=220),
        search: SourceSearch = "",
        line: SourceLine = 1,
        context: SourceContext = 5,
        attempt: int | None = Query(None, ge=1, le=5),
    ) -> dict:
        return excerpt(
            app.state.db,
            auth(request, "read", "run", "artifacts"),
            mid,
            provider,
            path,
            search,
            line,
            context,
            attempt,
        )

    @app.get("/v1/missions/{mid}/proposals/{number}")
    async def mission_proposal(
        request: Request, mid: Identifier, number: ProposalNumber
    ) -> Proposal:
        """Recover exactly the accepted edit, including after a cancelled or incomplete replay."""
        who = auth(request, "read", "run", "artifacts")
        db = app.state.db
        mission = records.mission_for(db, who, mid)
        project = records.approved_project(
            records.project_for(db, who, mission["project"], active=False)
        )
        attempt = db.one("SELECT * FROM attempts WHERE mission=? AND number=?", mid, number)
        if not attempt:
            raise unavailable()
        sources = json.loads(attempt["sources"])
        if project.revision(sources) != attempt["revision"]:
            raise ReplayError("revision_conflict", "Check the proposed revision.", 409)
        states = [r[0] for r in db.all("SELECT state FROM runs WHERE attempt=?", attempt["id"])]
        status = "unverified"
        if "tested_failed" in states:
            status = "failed"
        elif (
            mission["state"] == "succeeded"
            and len(states) == len(project.targets)
            and all(s == "passed" for s in states)
        ):
            status = "passed"
        patch = await asyncio.to_thread(changes, project, sources)
        return Proposal(
            mission=mid,
            attempt=number,
            revision=attempt["revision"],
            status=status,
            sha256=digest(patch),
            bytes=len(patch),
            diff=patch.decode(),
        )

    @app.post("/v1/missions/{mid}/repair", status_code=202)
    async def repair_mission(request: Request, mid: Identifier, spec: Repair) -> dict:
        who = auth(request, "read", "run", "artifacts")
        db = app.state.db
        with db.write():
            records.repair(db, who, mid, spec)
        return records.detail(db, who, mid)

    @app.post("/v1/missions/{mid}/cancel", status_code=202)
    async def cancel_mission(request: Request, mid: Identifier) -> dict:
        who = auth(request, "read", "run")
        db = app.state.db
        with db.write():
            row = records.mission_for(db, who, mid)
            if (
                who.id != row["credential"]
                and who.kind != "web"
                and "settings" not in who.permissions
            ):
                raise ReplayError(
                    "wrong_agent", "Only the original agent or the owner can cancel.", 403
                )
            engine.stop(db, mid, "cancelled")
        app.state.broker.notify()
        return records.detail(db, who, mid)
