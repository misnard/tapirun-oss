"""Verify the worker's contents and publish the test report after return."""

from __future__ import annotations

import asyncio
import json
import time

from ..._native import backend
from ..artifacts import BLOCK, Upload, checksum
from ..protocol import digest
from .plan import check
from .spec import canonical, changes


async def publish(library, worker, lease, name, kind, data):
    obj = library.start(
        worker,
        Upload(session=lease["sid"], name=name, kind=kind, bytes=len(data), sha256=digest(data)),
    )
    while not obj["completed"]:
        offset = obj["offset"]
        block = data[offset : offset + BLOCK]
        obj = await library.put(worker, obj["id"], offset, block, digest(block))
    return obj


async def verify(library, lease, required):
    result = []
    for name, sha in required.items():
        if backend is not None:
            item = backend.MissionArtifact(library, lease, name, time.time(), sha)
            result.append(await asyncio.to_thread(item.verify))
            continue
        row = library.db.one(
            """SELECT * FROM objects WHERE org=? AND sid=? AND name=? AND completed IS NOT NULL
            AND expires>? AND (? IS NULL OR sha256=?) ORDER BY completed DESC LIMIT 1""",
            lease["org"],
            lease["sid"],
            name,
            time.time(),
            sha,
            sha,
        )
        check(row and row["bytes"] and row["bytes"] == row["offset"], "missing_artifact")
        try:
            actual = await asyncio.to_thread(checksum, library.path(row))
        except FileNotFoundError:
            actual = None
        check(actual == row["sha256"], "checksum_mismatch")
        result.append({k: row[k] for k in ("id", "name", "kind", "sha256", "bytes")})
    return result


async def seal(library, mission, project, attempt, run, lease, worker, ctx):
    """Deterministic after a restart. No timestamps from the publishing operation."""
    if backend is not None:
        required = backend.mission_required(lease, ctx)
    else:
        check(lease["state"] == "destroyed", "return_unconfirmed")
        check(ctx.get("assertions"), "assertions_missing")
        required = ctx.get("required", {})
        check(required, "missing_artifact")
    files = await verify(library, lease, required)
    if attempt["number"] > 1:
        patch = await asyncio.to_thread(changes, project, json.loads(attempt["sources"]))
        check(patch, "empty_patch")
        obj = await publish(library, worker, lease, "changes.diff", "file", patch)
        files.append({k: obj[k] for k in ("id", "name", "kind", "sha256", "bytes")})
    report = (backend.mission_report if backend is not None else _report)(
        mission, project, attempt, run, lease, ctx, files
    )
    receipt = await publish(
        library, worker, lease, "assertions.json", "test", canonical(report).encode()
    )
    return receipt["id"]


def _report(mission, project, attempt, run, lease, ctx, files):
    return {
        "mission": mission["id"],
        "project": mission["project"],
        "project_sha256": project.identity(),
        "provider": run["provider"],
        "attempt": attempt["number"],
        "revision": attempt["revision"],
        "test_sha256": project.targets[run["provider"]].tests(),
        "build_sha256": run["build_sha"],
        "lease": lease["id"],
        "session": lease["sid"],
        "worker": lease["worker"],
        "returned": lease["ended"],
        "files": files,
        **{
            k: ctx[k]
            for k in ("assertions", "command", "exit", "video", "counts", "model", "system")
            if k in ctx
        },
    }
