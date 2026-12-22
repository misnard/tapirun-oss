"""Small, agent-facing summaries. Full history and binary evidence stay in the private library."""

from __future__ import annotations

import time
from typing import Annotated

from pydantic import Field

from ...client import session_id
from ...common import ReplayError
from ...models import ProviderName
from .progress import interrupted, read_progress
from .review import primary
from .spec import (
    AttemptNumber,
    Edits,
    ProposalNumber,
    Providers,
    Reason,
    SourceContext,
    SourceLine,
    SourceSearch,
    Token,
    confirmed_taps,
)

GUEST_TOOLS = {
    "tapirun_identity",
    "tapirun_capacity",
    "tapirun_results",
    "tapirun_first_result",
    "tapirun_projects",
    "tapirun_missions",
    "tapirun_start_mission",
    "tapirun_mission",
    "tapirun_source",
    "tapirun_repair",
    "tapirun_cancel_mission",
}

GUIDE_URI = "tapirun://workspace/guide"
MISSION_HINT = (
    "Use the mission ID from tapirun_start_mission or tapirun_missions. "
    "Project and session IDs are different."
)
MissionId = Annotated[str, Field(description=MISSION_HINT)]
GUIDE_DESCRIPTION = (
    "Remote iOS, Android and VM projects are available through the tapirun_projects tool. "
    "Use tapirun_missions for existing runs, including after reconnecting."
)
GUEST_INSTRUCTIONS = (
    GUIDE_DESCRIPTION + " A project is an approved template, a mission is its execution. "
    "The local folder can be empty. Tapirun tools inspect and edit a private copy. "
    "The server persists missions, releases devices and verifies results. "
    'For readback call tapirun_results {"operation":"review"} without starting a run. '
    "After a disconnect, resume the same mission ID with tapirun_mission. "
    "Cite the verified review and manifest or all visible primary IDs by attempt and platform, "
    "including every video before and after. Disclose missing or unverified pieces. "
    "Respect client approvals. Never repeat an unknown action. Success requires receipts."
)


def workspace_guide():
    """Public tool index. Catalog discovery must never read private workspace data."""
    return (
        GUEST_INSTRUCTIONS + "\n"
        "\nRead or resume\n"
        "Review defaults to the latest mission by creation time. Optionally pass mission "
        "or project, never both. Report state, clean and any issues separately.\n"
        'tapirun_missions {"compact":true} lists up to ten recent missions. '
        "If more is true, use {} for up to 100 recent missions.\n"
        "For mission_active or tracking_interrupted, check the existing run with "
        'tapirun_mission {"mission":"ID","compact":true,"wait_seconds":0}. '
        "For outcome_unknown, stop and reconcile with the owner.\n"
        "\nRun only when requested\n"
        "tapirun_identity and tapirun_capacity describe access and availability. "
        "tapirun_first_result starts or retrieves the authorized VM welcome check.\n"
        "Use tapirun_projects to check limits and providers. Call tapirun_start_mission "
        "with project, all required providers and a reason for a source project.\n"
        "For a local APK or Simulator ZIP, select one approved provider and pass local_build "
        "with check_only=true before upload. Reuse the reference and follow any existing "
        "mission. Upload only after approval.\n"
        "For needs_repair, tapirun_source reads approved files. tapirun_repair proposes "
        "and tests edits for that attempt. tapirun_cancel_mission requires an explicit request.\n"
        "Only use tools enabled by your client."
    )


def result_detail(client, mid):
    detail = client.request("GET", mission_path(mid))
    if detail["id"] != mid:
        raise ReplayError("mission_mismatch", "Check the selected mission.", 409)
    return detail


def list_results(client, mid, kind, search, limit):
    """Keep the original attempt and platform, even for files with identical names."""
    detail = result_detail(client, mid)
    records = []
    seen = set()
    query = search.casefold()
    for run in detail["runs"]:
        for obj in run["artifacts"]:
            if obj["id"] in seen or not run["session"] or obj["sid"] != run["session"]:
                raise ReplayError("artifact_mismatch", "Check the session for each object.", 409)
            seen.add(obj["id"])
            if kind is not None and obj["kind"] != kind:
                continue
            if query not in obj["name"].casefold():
                continue
            records.append((run, obj))
    records.sort(key=lambda pair: pair[1]["completed"], reverse=True)
    return {
        "id": mid,
        "state": detail["state"],
        "clean": detail["clean"],
        "total": len(records),
        "truncated": len(records) > limit,
        "artifacts": [
            {
                "provider": run["provider"],
                "attempt": run["attempt"],
                **{k: obj[k] for k in ("id", "sid", "name", "kind", "bytes", "sha256")},
            }
            for run, obj in records[:limit]
        ],
    }


def collect_mission(client, mid):
    """Use the same per-run checks and immutable local manifest as the CLI."""
    from .cli import collect

    detail = result_detail(client, mid)
    if detail["state"] in ("running", "stopping") or not detail["clean"]:
        raise ReplayError("mission_active", "Wait for confirmed return before collecting.", 409)
    items = {obj["id"]: obj for run in detail["runs"] for obj in run["artifacts"]}
    if not items:
        raise ReplayError("no_artifacts", "No retained files available for this mission.", 404)
    result = collect(client, detail, None)
    files = result.pop("files")
    result["artifacts"] = [
        {
            "id": f["artifact"],
            "name": obj["name"],
            **{k: f[k] for k in ("path", "provider", "attempt", "sha256")},
        }
        for f in files
        if primary(obj := items[f["artifact"]])
    ]
    return result


def brief(detail, compact=False):
    summary = {
        k: detail[k]
        for k in (
            "id",
            "state",
            "attempt",
            "remaining_attempts",
            "remaining_seconds",
            "minutes",
            "remaining_minutes",
            "clean",
            "reason",
        )
    }
    entries = []
    if detail.get("local_build"):
        summary.update(local_build=True, reference=detail["reference"])
    for run in detail["runs"]:
        entry = {
            k: run[k]
            for k in (
                "attempt",
                "provider",
                "session",
                "state",
                "step",
                "host",
                "prewarmed",
                "queue_ms",
                "ready_ms",
                "waiting",
                "counts",
                "error",
                "location",
                "diagnosis",
                "revision",
                "build_sha256",
                "test_sha256",
                "video",
                "unobserved",
            )
            if run.get(k) is not None
        }
        if run.get("assertions"):
            entry["assertions"] = run["assertions"]
            entry["counts"] = {
                "passed": sum(a["passed"] for a in run["assertions"]),
                "total": len(run["assertions"]),
            }
        if (
            run["attempt"] == detail["attempt"]
            and detail["state"] == "needs_repair"
            and run["state"] == "tested_failed"
        ):
            taps = confirmed_taps(detail["events"], run["id"])
            if taps:
                entry["confirmed_taps"] = taps
        if run.get("proposal_available"):
            entry["proposal_available"] = True
        if run["artifacts"]:
            keys = ("name", "id", "sha256") if detail["state"] != "needs_repair" else ("name", "id")
            entry["files"] = [{k: obj[k] for k in keys} for obj in run["artifacts"] if primary(obj)]
        if compact:
            for key in (
                "host",
                "revision",
                "test_sha256",
                "video",
                "prewarmed",
                "queue_ms",
                "ready_ms",
            ):
                entry.pop(key, None)
            if not detail.get("local_build"):
                entry.pop("build_sha256", None)
            failures = [a for a in entry.pop("assertions", []) if not a["passed"]]
            if failures:
                entry["failures"] = failures[:3]
                if len(failures) > 3:
                    entry["more_failures"] = len(failures) - 3
            for file in entry.get("files", []):
                file.pop("sha256", None)
        entries.append(entry)
    summary["runs"] = entries
    summary["closed"] = detail.get("ended") is not None
    if summary["closed"] and detail["state"] == "succeeded" and detail["clean"]:
        summary["receipt"] = (
            "Tests passed and resources returned. Report this mission ID, verdict and file "
            "references. Retained files can be collected without another execution."
        )
    if detail["state"] == "outcome_unknown":
        summary["receipt"] = "Unconfirmed effect. Do not retry. Reconcile receipts with the owner."
    if summary["closed"] and detail["state"] == "expired":
        summary["budget_note"] = (
            "This mission is closed. Unused time or minutes cannot restart it. "
            "Existing results remain readable subject to retention and access."
        )
    if detail["state"] == "needs_repair":
        summary["editable"] = detail["editable"]
    if compact and summary["closed"]:
        for key in ("remaining_seconds", "remaining_minutes", "remaining_attempts"):
            summary.pop(key, None)
        if summary["state"] == "succeeded" and summary["clean"]:
            summary["receipt"] = "Passed and returned. Verify files with tapirun_results(review)."
    return summary


def mission_path(value):
    try:
        return "missions/" + session_id(value)
    except ReplayError as exc:
        raise ReplayError("mission_required", MISSION_HINT) from exc


def excerpts(lines):
    """Keep contiguous code verbatim. Position metadata is never part of a literal edit."""
    groups = []
    previous = None
    for row in lines:
        if row.get("clipped"):
            # Never concatenate text on opposite sides of an omitted source fragment.
            groups.append(
                {
                    "first_line": row["line"],
                    "first_column": row["first_column"],
                    "clipped": True,
                    "source": [row["text"]],
                }
            )
            previous = None
            continue
        if previous is None or row["line"] != previous + 1:
            groups.append({"first_line": row["line"], "source": []})
        groups[-1]["source"].append(row["text"])
        previous = row["line"]
    return [{**group, "source": "\n".join(group["source"])} for group in groups]


def source_summary(result):
    def page(data):
        return {
            "matches": data["matches"],
            "matching_lines": data.get("matching_lines"),
            "next_line": data.get("next_line"),
            "truncated": data["truncated"],
            "excerpts": excerpts(data["lines"]),
        }

    summary = {
        "path": result["path"],
        "provider": result["provider"],
        "revision": result["revision"],
        "attempt": result["attempt"],
        "total_lines": result["total_lines"],
        **page(result),
    }
    if suggestion := result.get("suggestion"):
        summary["suggestion"] = {"search": suggestion["search"], **page(suggestion)}
    if terms := result.get("terms"):
        summary["terms"] = terms
    if literals := result.get("tap_literals"):
        summary["tap_literals"] = literals
    if extra := result.get("tap_context"):
        summary["tap_excerpts"] = excerpts(extra)
    return summary


def wait(client, detail, seconds, *, compact=False):
    seconds = max(0, min(seconds, 480, detail.get("limits", {}).get("wait", 480)))
    end = time.monotonic() + seconds
    while detail["state"] in ("running", "stopping") and time.monotonic() < end:
        time.sleep(max(0, min(1, seconds / 2, end - time.monotonic())))
        if time.monotonic() >= end:
            break
        try:
            detail = read_progress(client, mission_path(detail["id"]), deadline=end)
        except ReplayError as exc:
            if not interrupted(exc):
                raise
            # The action was accepted. Keep its ID and explicitly label the stale receipt.
            return {
                **brief(detail, compact),
                "tracking_interrupted": True,
                "hint": "Last confirmed state. Reconnect with tapirun_mission and this ID. Do not resubmit.",
            }
    return brief(detail, compact)


def register(tool, client, mission_wait=40):
    @tool
    def tapirun_projects(compact: bool = False):
        """Discover approved test projects, execution limits and free capacity by provider. Project IDs identify templates only."""
        results = client.projects()
        if compact:
            return {
                "projects": [
                    {
                        "project": p["id"],
                        "name": p["name"],
                        "providers": p["providers"],
                        **({"local_builds": p["local_builds"]} if p.get("local_builds") else {}),
                        **({"build_only": True} if p.get("build_only") else {}),
                    }
                    for p in results["projects"]
                ]
            }
        previous = client.missions(mine=True)["missions"]
        latest = {m["project"]: {"id": m["id"], "state": m["state"]} for m in reversed(previous)}
        return {
            "capacity": client.capacity(),
            "projects": [
                {
                    "project": p["id"],
                    "latest_mission": latest.get(p["id"]),
                    **({"local_builds": p["local_builds"]} if p.get("local_builds") else {}),
                    **({"build_only": True} if p.get("build_only") else {}),
                    **{k: p[k] for k in ("name", "request", "providers", "limits", "repair")},
                }
                for p in results["projects"]
            ],
        }

    @tool
    def tapirun_missions(compact: bool = False):
        """Find existing missions after reconnecting, newest creation first. Use tapirun_results(operation='review') to verify all evidence."""
        items = client.missions(mine=True)["missions"]

        def entry(m, keys):
            result = {k: m[k] for k in keys}
            if m.get("local_build"):
                result.update(local_build=True, reference=m["reference"])
            return result

        if compact:
            return {
                "missions": [entry(m, ("id", "project", "state")) for m in items[:10]],
                "more": len(items) > 10,
            }
        return {
            "missions": [
                entry(m, ("id", "project", "name", "state", "attempt", "reason", "minutes"))
                for m in items
            ]
        }

    @tool
    def tapirun_start_mission(
        providers: Providers,
        reason: Reason,
        project: str | None = None,
        wait_seconds: int = mission_wait,
        local_build: Annotated[str, Field(min_length=1, max_length=4096)] | None = None,
        check_only: bool = False,
        reference: Token | None = None,
        compact: bool | None = None,
    ):
        """Start the approved tests for all project providers. Omit project only for a single project.
        For build_only projects supply local_build. Use one project, one provider and an absolute APK or Simulator ZIP path (256 MiB).
        Set check_only=true to check owner approval without upload. Otherwise upload and reserve.
        Local runs use compact summaries and a stable file-based reference by default. Keep it on retry."""
        if local_build is not None:
            from .products import submit

            result = submit(client, local_build, project, providers, reason, reference, check_only)
            if check_only:
                return result
            return wait(client, result, wait_seconds, compact=compact is not False)
        if check_only or reference is not None:
            raise ReplayError(
                "build_required", "Use check_only or reference only with local_build.", 422
            )
        if project is None:
            available = client.projects()["projects"]
            if len(available) != 1:
                raise ReplayError(
                    "project_required", "Choose one project ID from tapirun_projects."
                )
            project = available[0]["id"]
        result = client.request(
            "POST",
            "missions",
            json={"project": session_id(project), "providers": providers, "reason": reason},
        )
        return wait(client, result, wait_seconds, compact=bool(compact))

    @tool
    def tapirun_mission(
        mission: MissionId,
        wait_seconds: int = mission_wait,
        proposal_attempt: ProposalNumber | None = None,
        compact: bool = False,
    ):
        """Inspect a mission with assertions, budget, per-run session IDs and file IDs. To save one proposed diff instead,
        set proposal_attempt to its attempt number. An unverified proposal has no passing test verdict."""
        path = mission_path(mission)
        if proposal_attempt is not None:
            from .cli import export_proposal

            return export_proposal(client, mission, proposal_attempt)
        return wait(client, read_progress(client, path), wait_seconds, compact=compact)

    @tool
    def tapirun_source(
        mission: MissionId,
        provider: ProviderName,
        path: str,
        search: SourceSearch = "",
        line: SourceLine = 1,
        context: SourceContext | None = None,
        attempt: AttemptNumber | None = None,
    ):
        """Read editable code by filename and line, with surrounding context. Optional search is a
        case-insensitive literal text, without regex escapes. For further matches pass next_line as line.
        Omit attempt for current code, or pin an earlier attempt to inspect its exact revision.
        The first page may also locate literal labels from confirmed taps in a failed mobile test.
        If the full text is absent, terms may list lines containing individual words.
        Requires a mission ID, distinct from the project ID."""
        result = client.request(
            "GET",
            mission_path(mission) + "/source",
            params={
                "provider": provider,
                "path": path,
                "search": search,
                "line": line,
                **({"attempt": attempt} if attempt is not None else {}),
                "context": context if context is not None else (4 if search else 36),
            },
        )
        return source_summary(result)

    @tool
    def tapirun_repair(
        mission: MissionId,
        attempt: AttemptNumber,
        reason: Reason,
        edits: Edits,
        wait_seconds: int = mission_wait,
        compact: bool = False,
    ):
        """For needs_repair, submit changes against the returned attempt number, including failed builds.
        The server increments attempt after acceptance. Send edits as a JSON array of objects.
        Use short, unique, exact source text for before. Edits across providers are applied in order
        or rejected together. Acceptance rebuilds and reruns the same tests."""
        result = client.request(
            "POST",
            mission_path(mission) + "/repair",
            json={"attempt": attempt, "reason": reason, "edits": [e.model_dump() for e in edits]},
        )
        return wait(client, result, wait_seconds, compact=compact)

    @tool
    def tapirun_cancel_mission(mission: MissionId):
        """Cancel only on user request. Return is confirmed once clean is true and the state is terminal."""
        return brief(client.request("POST", mission_path(mission) + "/cancel"))


def review_mission(client, mission=None, project=None, dest=None):
    """Collect a fresh, read-only view. A failure on one file never verifies the others by proxy."""
    from .cli import collect

    if mission is not None and project is not None:
        raise ReplayError("ambiguous_request", "Specify one mission or one project.")
    if mission is None:
        params = {"mine": True}
        if project is not None:
            params["project"] = session_id(project)
        history = client.request("GET", "missions", params=params)["missions"]
        if not history:
            raise ReplayError("not_found", "No mission in the selected scope.", 404)
        mission = history[0]["id"]
    detail = result_detail(client, mission)
    if project is not None and detail["project"] != project:
        raise ReplayError("mission_mismatch", "Check the selected project.", 409)
    if detail["state"] in ("running", "stopping") or not detail["clean"]:
        raise ReplayError(
            "mission_active",
            f"Mission {mission} is {detail['state']}. Return is not confirmed.",
            409,
        )
    result = collect(client, detail, dest, review=True)
    verified = {f["artifact"]: f for f in result.pop("files")}
    runs = []
    videos = []
    for run in detail["runs"]:
        files = []
        for item in run["artifacts"]:
            if item["id"] not in verified or not primary(item):
                continue
            if item["name"].endswith(".mp4"):
                videos.append(item["id"])
            files.append(
                {k: item[k] for k in ("id", "name", "bytes", "sha256")}
                | {"path": verified[item["id"]]["path"]}
            )
        tests = run.get("assertions", [])
        runs.append(
            {
                "attempt": run["attempt"],
                "provider": run["provider"],
                "state": run["state"],
                "error": run.get("error"),
                "passed": sum(t["passed"] is True for t in tests),
                "total": len(tests),
                "files": files,
            }
        )
    return {
        **result,
        "project": detail["project"],
        "name": detail["name"],
        "reason": detail.get("reason"),
        "complete": not result["issues"] and bool(verified),
        "videos": videos,
        "verification": "Size and SHA-256 recalculated on received bytes for listed files only.",
        "runs": runs,
    }
