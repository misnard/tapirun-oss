"""Compact discovery and receipts for a single stdio server serving the entire fleet."""

from __future__ import annotations

from typing import Literal

from ..common import ReplayError


def register(tool, client):
    @tool
    def tapirun_identity():
        """Check the current member, organization and effective permissions. No credential material."""
        return client.whoami()

    @tool
    def tapirun_first_result():
        """Run the authorized VM welcome check. Verify the retained file after return. Never repeat an uncertain mission."""
        from .pilot import run

        return run(client)

    @tool
    def tapirun_incidents(worker: str | None = None):
        """List recent contact and resource incidents with affected reservations. Inspect before acting."""
        result = client.incidents(worker)
        return {key: items[:20] for key, items in result.items()}

    @tool
    def tapirun_deployment():
        """Check the observed software revisions, admission status, engines and retained results."""
        return client.request("GET", "deployment")

    @tool
    def tapirun_hosts(host: str | None = None):
        """List private workers, or inspect a host ID with diagnostics and local images."""
        if host is not None:
            return client.hosts(host)
        return {
            "hosts": [
                {
                    k: h[k]
                    for k in (
                        "id",
                        "name",
                        "state",
                        "active",
                        "capacity",
                        "arch",
                        "system",
                        "last_seen",
                        "connected_since",
                        "qualified",
                        "available",
                        "by_provider",
                        "pending_uploads",
                        "reason",
                        "admission",
                        "graphical_session",
                        "last_ios_command",
                    )
                    if k in h
                }
                | {"providers": [p["id"] for p in h.get("providers", [])]}
                for h in client.hosts()["hosts"]
            ]
        }

    @tool
    def tapirun_capacity():
        """Available slots, queue and quotas in the current organization."""
        return client.capacity()

    @tool
    def tapirun_images():
        """Discover runtime versions and profiles. Use a vm runtime id as image for an exact match."""
        result = client.images()
        return {
            "profiles": result["profiles"],
            "vm_sizes": result.get("vm_sizes", []),
            "images": {
                k: [
                    {"id": r["id"], "version": r["version"]}
                    | ({"models": [m["id"] for m in r["models"]]} if k == "vm" else {})
                    for r in v
                ]
                for k, v in result["images"].items()
            },
        }

    @tool
    def tapirun_job(job: str, operation: Literal["show", "cancel"] = "show"):
        """Inspect a reservation or operation. Cancel only before dispatch. Never replay an unknown effect."""
        return client.job(job) if operation == "show" else client.cancel(job)

    @tool
    def tapirun_history(limit: int = 10):
        """Recent sessions and queue entries, including destroyed machines."""
        return {
            "sessions": [
                {k: r[k] for k in ("id", "request_id", "provider", "project", "worker", "state")}
                for r in client.history(max(1, min(50, limit)))["sessions"]
            ]
        }

    @tool
    def tapirun_usage():
        """Test usage and remaining credits in this organization."""
        result = client.usage()
        return {k: v for k, v in result.items() if k not in ("by_agent", "by_worker", "by_project")}

    @tool
    def tapirun_results(
        operation: Literal["list", "download", "collect", "review"] = "list",
        artifact: str | None = None,
        session: str | None = None,
        kind: str | None = None,
        search: str = "",
        limit: int = 20,
        mission: str | None = None,
        project: str | None = None,
    ):
        """For verified results use operation=review. Defaults to your latest created mission,
        optionally within one project ID, or pass an exact mission ID. No execution. Return every
        before/after video ID, reports and diff or link the local review and manifest. Report gaps.
        List by mission or individual run session, optionally filtering by kind or name.
        Download by artifact ID. To save all retained files for a returned
        mission in one call, use operation=collect with mission ID only. Verifies SHA-256 and returns
        the offline review page, manifest and main file paths relative to their directory."""
        if operation == "review":
            from .autopilot.tools import review_mission

            if any((artifact, session, kind, search)) or limit != 20:
                raise ReplayError("ambiguous_request", "Choose a mission or project ID only.")
            return review_mission(client, mission, project)
        if project is not None:
            raise ReplayError("unexpected_project", "Use a project ID only with review.")
        if operation == "collect":
            from .autopilot.tools import collect_mission

            if not mission or any((artifact, session, kind, search)) or limit != 20:
                raise ReplayError("mission_required", "Use collect with a mission ID only.")
            return collect_mission(client, mission)
        limit = max(1, min(100, limit))
        if mission is not None:
            from .autopilot.tools import list_results

            if operation != "list" or session is not None or artifact is not None:
                raise ReplayError("unexpected_mission", "Choose a mission, session or artifact.")
            return list_results(client, mission, kind, search, limit)
        if operation == "download":
            if not artifact:
                raise ReplayError("id_required", "Select an artifact ID.")
            from .artifacts import checksum

            path = client.download_artifact(artifact)
            return {
                "artifact": artifact,
                "path": str(path),
                "sha256": checksum(path),
                "verified": True,
            }
        rows = client.artifact_library(session=session, kind=kind, q=search, limit=limit)
        if session and not rows["artifacts"]:
            return {
                "artifacts": [],
                "hint": "No matching files. Use mission for a mission ID, session for one run only.",
            }
        return {
            "artifacts": [
                {k: r[k] for k in ("id", "sid", "kind", "name", "bytes", "sha256") if k in r}
                for r in rows["artifacts"]
            ]
        }
