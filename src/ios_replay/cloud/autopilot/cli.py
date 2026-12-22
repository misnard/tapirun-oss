"""Commands for approved projects, builder authorizations and durable missions."""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

from ...client import Client, output_dir, session_id
from ...common import ReplayError, file_name
from ..cli import private_bytes, save
from ..protocol import digest, key
from .progress import read_progress
from .review import build_location, expected, observation, render_review
from .spec import Project, Repair, Start, canonical

COMMANDS = {"project", "builder", "mission"}


def configure(sub):
    projects = sub.add_parser(
        "project", help="Review or approve a frozen test project"
    ).add_subparsers(dest="verb", required=True)
    projects.add_parser("list")
    approve = projects.add_parser("approve")
    approve.add_argument("template", type=Path)
    approve.add_argument("--member", help="Restrict this project to one member and the owner")
    projects.add_parser("retire").add_argument("id")
    builders = sub.add_parser("builder", help="Manage project-specific compilation").add_subparsers(
        dest="verb", required=True
    )
    grant = builders.add_parser("grant")
    grant.add_argument("project")
    grant.add_argument("--key-file", required=True, type=Path)
    grant.add_argument("--lifetime", type=int, default=14400)
    builders.add_parser("revoke").add_argument("id")
    serve = builders.add_parser("serve")
    serve.add_argument("--template", required=True, type=Path)
    serve.add_argument("--fingerprint", required=True, help="SHA-256 of the approved project")
    serve.add_argument("--key-file", required=True, type=Path)
    serve.add_argument("--provider", choices=("ios", "android"))
    serve.add_argument("--once", action="store_true")
    missions = sub.add_parser(
        "mission", help="Run, watch and recover approved projects"
    ).add_subparsers(dest="verb", required=True)
    missions.add_parser("list")
    review = missions.add_parser(
        "review", help="Verify retained evidence without starting a machine"
    )
    choice = review.add_mutually_exclusive_group()
    choice.add_argument("--mission")
    choice.add_argument("--project")
    start = missions.add_parser("start")
    start.add_argument("project")
    start.add_argument(
        "--provider",
        dest="providers",
        choices=("ios", "android", "vm"),
        required=True,
        action="append",
    )
    start.add_argument("--reason", required=True)
    start.add_argument("--reference", default="default")
    for option in ("seconds", "minutes", "attempts", "wait"):
        start.add_argument("--" + option, type=int)
    for name in ("show", "watch", "cancel", "collect", "repair", "source", "proposal"):
        verb = missions.add_parser(name)
        verb.add_argument("id")
        if name == "proposal":
            verb.add_argument(
                "--attempt",
                type=int,
                required=True,
                help="Repair attempt to recover, starting at 2",
            )
        if name == "repair":
            verb.add_argument(
                "proposal", type=Path, help="Attempt, reason and literal edits as JSON"
            )
        if name == "source":
            verb.add_argument("provider", choices=("ios", "android", "vm"))
            verb.add_argument("path")
            verb.add_argument("--search", default="")
            verb.add_argument("--attempt", type=int, help="Read this immutable attempt")
            verb.add_argument("--line", type=int, default=1)
            verb.add_argument("--context", type=int, default=5)


def render(result, events):
    active = next(
        (r for r in result["runs"] if r["state"] not in ("passed", "tested_failed", "stopped")),
        None,
    )
    step = " · ".join(
        str(s)
        for s in (
            result["id"],
            result["state"],
            result["reason"],
            active and active["provider"],
            active and active["host"],
            active and active.get("step"),
            active and active.get("waiting"),
        )
        if s
    )
    budget = (
        f"{int(result['elapsed_seconds'])} s écoulées · {result['remaining_seconds']} s et "
        f"{result['remaining_minutes']} min restantes · essai {result['attempt']}/{result['limits']['attempts']}"
    )
    from .diagnosis import describe_incident

    diagnostics = [
        f"{run['provider']} · {where}"
        for run in result["runs"]
        if run["attempt"] == result["attempt"] and (where := build_location(run))
    ]
    if result["state"] not in ("running", "stopping"):
        for run in result["runs"]:
            if incident := run.get("diagnosis"):
                diagnostics.append(
                    f"{run['provider']} · essai {run['attempt']} · {describe_incident(incident)}"
                )
            tests = [a for a in run.get("assertions", []) if not a["passed"]]
            if run.get("unobserved"):
                tests.append(run["unobserved"])
            for test in tests:
                diagnostics.append(
                    f"{run['provider']} · essai {run['attempt']} · {test['label']} · "
                    f"attendu {expected(test['expected'])} · observé {observation(test)} · "
                    f"révision {run['revision']} · build {run.get('build_sha256') or '—'}"
                )
    return "\n".join(
        [step, budget]
        + diagnostics
        + [f"{e['seq']}  {e['action']} · {e['reason']} → {e['result']}" for e in events]
    )


def watch(client, path):
    def reconnect(delay):
        print(f"Liaison interrompue · nouvelle lecture dans {delay} s", file=sys.stderr, flush=True)

    seq = 0
    journal = []
    while True:
        detail = read_progress(client, path, after_event=seq, notify=reconnect)
        events = [e for e in detail["events"] if e["seq"] > seq]
        journal.extend(events)
        print(render(detail, events), file=sys.stderr, flush=True)
        if detail["state"] not in ("running", "stopping"):
            return {**detail, "events": journal}
        if events:
            seq = events[-1]["seq"]
        time.sleep(2)


def result_folder(mid, dest):
    dest = (dest or output_dir(mid)).expanduser().absolute()
    dest.mkdir(parents=True, mode=0o700, exist_ok=True)
    if dest.is_symlink() or dest.stat().st_uid != os.getuid() or dest.stat().st_mode & 0o077:
        raise ReplayError("private_folder", "Select a private result folder (0700).", 403)
    return dest


def publish_once(path, body):
    """A crash before the link must not leave a truncated file under its final name."""
    with tempfile.NamedTemporaryFile(dir=path.parent) as temp:
        temp.write(body)
        temp.flush()
        os.fsync(temp.fileno())
        try:
            os.link(temp.name, path)
        except FileExistsError:
            if private_bytes(path) != body:
                raise ReplayError("file_exists", "Choose a fresh destination.", 409) from None


def export_proposal(client, mid, attempt, dest=None):
    """Keep unsealed proposals distinct from changes.diff in the verified test reports."""
    receipt = client.proposal(mid, attempt)
    body = receipt.pop("diff").encode()
    folder = result_folder(mid, dest)
    path = folder / f"proposal-{attempt}-{receipt['sha256'][:12]}.diff"
    publish_once(path, body)
    return {**receipt, "local": str(path)}


def collect(client, detail, dest, *, review=False):
    """Keep immutable copies in separate session directories, even for repeated filenames."""
    dest = result_folder(detail["id"], dest)
    files = []
    issues = []
    seen = set()
    for run in detail["runs"]:
        if review:
            issues.extend(
                {
                    "name": name,
                    "provider": run["provider"],
                    "attempt": run["attempt"],
                    "error": "missing_artifact",
                }
                for name in run.get("missing", [])
            )
        for item in run["artifacts"]:
            aid = session_id(item["id"])
            if aid in seen or item["sid"] != run["session"]:
                raise ReplayError("artifact_mismatch", "Check the session for each object.", 409)
            seen.add(aid)
            path = dest / session_id(run["id"]) / aid / file_name(item["name"])
            if (
                any(p.is_symlink() for p in (path.parent.parent, path.parent, path))
                or path.is_dir()
                or not path.resolve().is_relative_to(dest.resolve())
            ):
                raise ReplayError("invalid_path", "Select a new private result folder.", 409)
            try:
                if review and path.exists():
                    # A cached copy must not hide a missing or altered remote object.
                    with tempfile.TemporaryDirectory(dir=dest) as folder:
                        client.download_artifact(aid, Path(folder) / "check", expected=item)
                client.download_artifact(aid, path, expected=item)
            except ReplayError as exc:
                if not review or exc.code not in {
                    "not_found",
                    "storage_unavailable",
                    "hash_mismatch",
                    "bad_length",
                    "incomplete_download",
                    "artifact_mismatch",
                    "file_exists",
                }:
                    raise
                issues.append(
                    {
                        "id": aid,
                        "name": item["name"],
                        "attempt": run["attempt"],
                        "provider": run["provider"],
                        "error": exc.code,
                    }
                )
                continue
            files.append(
                {
                    "artifact": aid,
                    "bytes": item["bytes"],
                    "path": str(path.relative_to(dest)),
                    "sha256": item["sha256"],
                    "attempt": run["attempt"],
                    "provider": run["provider"],
                }
            )
    manifest = canonical(
        {"mission": detail, "files": files, **({"issues": issues} if review else {})}
    )
    name = dest / ("manifest-" + digest(manifest)[:12] + ".json")
    body = (manifest + "\n").encode()
    checksum = digest(body)
    page = render_review(detail, files, name.name, checksum)
    index = dest / ("review-" + digest(page)[:12] + ".html")
    publish_once(name, body)
    publish_once(index, page)
    return {
        "id": detail["id"],
        "state": detail["state"],
        "clean": detail["clean"],
        "minutes": detail["minutes"],
        "manifest": str(name),
        "manifest_sha256": checksum,
        "review": str(index),
        "verified": len(files),
        **({"issues": issues} if review else {}),
        "files": files,
    }


def commands(client, args):
    op = args.verb
    if args.command == "project":
        if op == "list":
            return client.projects()
        if op == "retire":
            return client.request("DELETE", "projects/" + session_id(args.id))
        template = Project.model_validate_json(args.template.read_bytes())
        result = client.request(
            "POST",
            "projects",
            json={"project": template.model_dump(mode="json"), "member": args.member},
        )
        if result["fingerprint"] != template.identity():
            raise ReplayError(
                "checksum_mismatch", "Check the project before granting a builder.", 409
            )
        return result
    if args.command == "builder":
        if op == "revoke":
            return client.request("DELETE", "builders/" + session_id(args.id))
        project = session_id(args.project)
        new_key = key()
        save(args.key_file, new_key)
        return client.request(
            "POST",
            "builders",
            json={"project": project, "fingerprint": digest(new_key), "lifetime": args.lifetime},
        )
    if op == "review":
        from .tools import review_mission

        return review_mission(client, args.mission, args.project, args.output)
    if op == "list":
        return client.missions()
    if op == "start":
        limits = {
            k: getattr(args, k)
            for k in ("seconds", "minutes", "attempts", "wait")
            if getattr(args, k) is not None
        }
        if limits:
            projects = client.projects()["projects"]
            approved = next((p["limits"] for p in projects if p["id"] == args.project), {})
            limits = approved | limits
        start = Start(
            project=args.project,
            providers=args.providers,
            reason=args.reason,
            reference=args.reference,
            limits=limits or None,
        )
        return client.request("POST", "missions", json=start.model_dump(mode="json"))
    path = "missions/" + session_id(args.id)
    if op == "watch":
        return watch(client, path)
    if op == "proposal":
        return export_proposal(client, args.id, args.attempt, args.output)
    if op == "cancel":
        return client.request("POST", path + "/cancel")
    if op == "repair":
        proposal = Repair.model_validate_json(args.proposal.read_bytes())
        return client.request("POST", path + "/repair", json=proposal.model_dump())
    if op == "source":
        return client.request(
            "GET",
            path + "/source",
            params={
                k: getattr(args, k)
                for k in ("provider", "path", "search", "line", "context", "attempt")
                if getattr(args, k, None) is not None
            },
        )
    detail = client.mission(args.id)
    return collect(client, detail, args.output) if op == "collect" else detail


def execute(args):
    os.umask(0o077)
    if args.command == "builder" and args.verb == "serve":
        from .compiler import serve

        return serve(args)
    with Client(args.url) as client:
        return commands(client, args)
