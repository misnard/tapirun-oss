"""A bounded first mission. Only read-only library queries are repeated."""

from __future__ import annotations

import re
import time
from pathlib import Path

from ..client import Client
from ..common import ReplayError
from ..vm.client import VM
from .protocol import Placement, digest, uid

NAME = "architecture.txt"
PATH = "/work/" + NAME
COMMAND = ["/bin/sh", "-c", "uname -m > /work/architecture.txt && cat /work/architecture.txt"]


def ready(client, who):
    if who["kind"] != "service" or set(who["permissions"]) != {"read", "run", "artifacts"}:
        raise ReplayError(
            "agent_scope",
            "Ask your owner for a temporary service key limited to read, run and artifacts.",
            403,
        )
    deployment = client.request("GET", "deployment")
    actual = deployment.get("observed")
    if not (
        deployment["mode"] == "open"
        and deployment["status"] in ("verified", "rolled_back")
        and actual
        and actual["intact"]
        and actual["api"]
        and actual["api"] == actual["console"] == actual["catalog"]
    ):
        raise ReplayError(
            "deployment_unverified",
            "Open Deployment. Wait for a verified release with admissions open.",
            409,
        )
    if not client.capacity()["by_provider"].get("vm"):
        # The estimate explains the actual schedule, image or resource failure.
        client.request("POST", "estimate", json={"provider": "vm"})
        raise ReplayError("capacity", "Check the team quota and free a Compute slot in Fleet.", 429)
    return actual["api"]


def inspect(sid, cause):
    return ReplayError(
        "outcome_unknown",
        f"Inspect session {sid} in History before continuing ({cause.code}). "
        "Do not repeat the command. Release the VM once its state is known.",
        503,
    )


def extract(client, sid):
    vm = VM(client, sid)
    try:
        result = vm.run(COMMAND, timeout_seconds=10)
        if (
            result.code
            or result.timed_out
            or result.cancelled
            or not re.fullmatch(rb"[A-Za-z0-9._-]{1,48}\n", result.stdout)
        ):
            raise ReplayError("guest_error", "Check uname and /work in the approved VM image.", 422)
        receipt, data = vm.download(PATH)
        if data != result.stdout or receipt.sha256 != digest(data):
            raise ReplayError("checksum_mismatch", "Check the extracted file in the library.", 422)
    except ReplayError as exc:
        # Keep an uncertain lease inspectable, even when the response was lost
        # while waiting for the guest. Never issue a second create or command.
        if exc.status >= 500 or exc.code == "outcome_unknown":
            raise inspect(sid, exc) from exc
        release(client, sid)
        raise
    release(client, sid)
    return data


def release(client, sid):
    try:
        if client.destroy(sid)["state"] != "destroyed":
            raise ReplayError("release_unconfirmed", "Release not confirmed.", 503)
    except ReplayError as exc:
        raise inspect(sid, exc) from exc


def retained(client, sid, expected):
    end = time.monotonic() + 45
    while True:
        items = [
            item
            for item in client.artifact_library(session=sid)["artifacts"]
            if item["name"] == NAME and item["sid"] == sid
        ]
        if items:
            if len(items) != 1 or items[0]["sha256"] != digest(expected):
                raise ReplayError(
                    "checksum_mismatch", f"Inspect the conflicting library results for {sid}.", 409
                )
            return items[0]
        if time.monotonic() >= end:
            raise ReplayError(
                "upload_pending",
                f"VM {sid} returned. Check pending uploads in Fleet, then search Results for {sid}.",
                409,
            )
        time.sleep(0.5)


def run(client: Client, destination: Path | None = None):
    started = time.monotonic()
    who = client.whoami()
    if who.get("mission_only"):
        return first_mission(client, destination, started)
    revision = ready(client, who)
    project = "Pilot-" + uid()[:10]
    try:
        lease = client.create(Placement(provider="vm", project=project), idempotency_key=project)
    except ReplayError as exc:
        if exc.status >= 500:
            raise ReplayError(
                "outcome_unknown", f"Inspect {project} in History. Do not retry creation.", 503
            ) from exc
        raise
    sid = lease["id"]
    expected = extract(client, sid)
    item = retained(client, sid, expected)
    history = next((r for r in client.history(250)["sessions"] if r["id"] == sid), None)
    if not history or history["state"] != "destroyed":
        raise ReplayError(
            "release_unconfirmed", f"Check session {sid} in History before continuing.", 409
        )
    path = client.download_artifact(item["id"], destination)
    if path.read_bytes() != expected:
        raise ReplayError(
            "checksum_mismatch", f"Discard this copy and inspect result {item['id']}.", 502
        )
    return {
        "revision": revision,
        "project": project,
        "session": sid,
        "worker": history["worker"],
        "returned": True,
        "artifact": item["id"],
        "name": NAME,
        "architecture": expected.decode("ascii").strip(),
        "bytes": len(expected),
        "sha256": digest(expected),
        "verified": True,
        "path": str(path),
        "mission_seconds": round(time.monotonic() - started, 3),
    }


def first_mission(client, destination, started):
    """Use a stable reference on the per-member project, including after a lost reply."""
    from .autopilot.progress import read_progress
    from .onboarding import WELCOME, WELCOME_BYTES, WELCOME_FILE

    candidates = [
        p for p in client.projects()["projects"] if p["fingerprint"] == WELCOME.identity()
    ]
    if len(candidates) != 1:
        raise ReplayError("welcome_unavailable", "Ask the team to check the welcome project.", 409)
    pid = candidates[0]["id"]
    detail = client.request(
        "POST",
        "missions",
        json={
            "project": pid,
            "reference": "welcome",
            "providers": ["vm"],
            "reason": "Verify my first VM result",
        },
    )
    mid = detail["id"]
    deadline = time.monotonic() + 190
    while detail["state"] in ("running", "stopping") and time.monotonic() < deadline:
        time.sleep(0.5)
        detail = read_progress(client, "missions/" + mid, deadline=deadline)
    if detail["state"] != "succeeded" or not detail["clean"] or len(detail["runs"]) != 1:
        raise ReplayError(
            "welcome_incomplete",
            f"Inspect mission {mid} ({detail['reason'] or detail['state']}). Check VM capacity and budget.",
            409,
        )
    run = detail["runs"][0]
    items = [
        f
        for f in run["artifacts"]
        if f["name"] == WELCOME_FILE
        and f["sid"] == run["session"]
        and f["sha256"] == digest(WELCOME_BYTES)
    ]
    if len(items) != 1 or not run["clean"]:
        raise ReplayError("missing_artifact", f"Check the result for mission {mid}.", 409)
    item = items[0]
    path = client.download_artifact(item["id"], destination, expected=item)
    if path.read_bytes() != WELCOME_BYTES:
        raise ReplayError("checksum_mismatch", "Check the retained welcome file.", 502)
    return {
        "mission": mid,
        "project": pid,
        "session": run["session"],
        "returned": True,
        "artifact": item["id"],
        "name": WELCOME_FILE,
        "bytes": item["bytes"],
        "sha256": item["sha256"],
        "path": str(path),
        "verified": True,
        "mission_seconds": round(time.monotonic() - started, 3),
    }
