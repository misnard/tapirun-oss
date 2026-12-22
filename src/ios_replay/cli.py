"""ios-replay command line. The same client runs on macOS and Linux."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from pydantic import ValidationError

from . import __version__
from .client import Client
from .cloud import cli as cloud_cli
from .cloud.autopilot import cli as mission_cli
from .common import ReplayError
from .models import (
    Appearance,
    Capture,
    Create,
    Key,
    Location,
    Motion,
    Permission,
    Point,
    Recording,
    Replay,
    Rotate,
    Scenario,
    Selector,
    Share,
    Text,
    Touch,
    Wait,
)
from .vm import cli as vm_cli


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ReplayError("usage", message)


def options() -> Parser:
    p = Parser(add_help=False, allow_abbrev=False)
    p.add_argument(
        "--json", action="store_true", help="compact machine-readable output, including errors"
    )
    p.add_argument("--url", help="daemon origin (or IOS_REPLAY_URL)")
    p.add_argument("--guest", type=Path, help="private guest profile returned by tapirun join")
    p.add_argument(
        "--session", metavar="ID", help="override the last session created on this origin"
    )
    p.add_argument("--no-download", action="store_true", help="return descriptors only")
    p.add_argument("-o", "--output", type=Path, help="local destination file or existing directory")
    return p


def parser() -> Parser:
    p = Parser(
        prog="tapirun" if Path(sys.argv[0]).name == "tapirun" else "ios-replay",
        description="Tapirun — private machines for agents. Discover backends with providers.",
        parents=[options()],
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    vm_cli.configure(sub)
    cloud_cli.configure(sub)
    mission_cli.configure(sub)
    sub.add_parser("providers", help="discover enabled and planned machine providers")
    allocate = sub.add_parser("create", help="reserve a machine by provider")
    allocate.add_argument("provider", choices=["ios", "android", "vm"])
    allocate.add_argument("--device", "--model", dest="model")
    allocate.add_argument("--ios")
    allocate.add_argument("--wait-seconds", type=float, default=0)
    cloud_cli.allocate_options(allocate)
    sub.add_parser("destroy", help="release the selected session").add_argument("id", nargs="?")
    sub.add_parser("mcp", help="start the MCP server over stdio").add_argument(
        "--mission-wait", type=int, default=40, help="MCP wait per call (0–480 seconds)"
    )
    service = sub.add_parser("service", help="manage the private macOS login agent")
    service.add_argument("action", choices=["install", "status", "uninstall"])
    service.add_argument("--port", type=int, default=8765)
    compute = sub.add_parser("compute", help="run the dedicated loopback VM node")
    compute.add_argument("--image", type=Path, required=True)
    compute.add_argument("--sha256", required=True, help="independently approved image fingerprint")
    compute.add_argument("--port", type=int, default=8767)
    fleet = sub.add_parser("fleet", help="local multi-provider gateway")
    fleet.add_argument("config", type=Path)
    fleet.add_argument("--port", type=int, default=8766)
    sub.add_parser("keygen", help="generate a private organization key").add_argument(
        "path", type=Path
    )
    serve = sub.add_parser("serve", help="start the private REST daemon on a host")
    serve.add_argument("--host", default="127.0.0.1", choices=["127.0.0.1", "::1"])
    serve.add_argument("--port", type=int, default=8765)
    doctor = sub.add_parser("doctor", help="check Android, Xcode and host runtimes")
    doctor.add_argument(
        "--local", action="store_true", help="check host dependencies before starting the daemon"
    )
    doctor.add_argument(
        "--provider",
        choices=["ios", "android"],
        help="with --local, check only this mobile toolchain and exit 1 if unavailable",
    )
    sub.add_parser("devices", help="list compatible model and OS pairs").add_argument(
        "--provider", choices=["ios", "android", "vm"], default="ios"
    )
    sub.add_parser("usage", help="show organization test minutes").add_argument(
        "--statement", action="store_true"
    )
    sub.add_parser("stats", help="show host resources and session capacity")
    sessions = sub.add_parser("session", help="manage a private device").add_subparsers(
        dest="verb", required=True
    )
    warm = sessions.add_parser("prewarm")
    warm.add_argument("--device", "--model", dest="model")
    warm.add_argument("--ios")
    sessions.add_parser("cool")
    new = sessions.add_parser("create")
    new.add_argument("--device", "--model", dest="model")
    new.add_argument("--ios")
    new.add_argument(
        "--wait-seconds", type=float, default=0, help="queue timeout when the host is full"
    )
    for verb in ("list", "show", "boot", "shutdown", "destroy"):
        sessions.add_parser(verb)
    run = sub.add_parser(
        "run", help="install, launch, record a scenario, download MP4 and HTML, then release"
    )
    source = run.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--app", type=Path, help="iOS Simulator .app or ZIP, or standalone Android APK"
    )
    source.add_argument("--product", help="iOS .app from the private build catalog")
    source.add_argument("--project", type=Path, help="trusted Xcode or Gradle project directory")
    run.add_argument("--build-host", help="SSH alias of the trusted build host")
    run.add_argument("--scheme", help="Xcode scheme for a trusted iOS project")
    run.add_argument("--module", help="Android Gradle application module (default app)")
    run.add_argument("--scenario", type=Path, required=True)
    run.add_argument("--video", type=Path, required=True)
    run.add_argument("--settle-seconds", type=float, default=0)
    run.add_argument("--device", "--model", dest="model")
    for command in (warm, new, run):
        command.add_argument("--provider", choices=["ios", "android"], default="ios")
    for command in (warm, new, run, allocate):
        command.add_argument("--android", help="release, API level or full SDK image ID")
        command.add_argument(
            "--snapshot", action="store_true", help="Android Quick Boot for this session only"
        )
    run.add_argument("--ios")
    run.add_argument("--pace-ms", type=int, default=450)
    run.add_argument("--wait-seconds", type=float, default=90)
    sub.add_parser("products", help="list .app builds in the Mac's configured directory")
    install = sub.add_parser("install", help="upload a simulator .app, ZIP, or Android APK")
    build = install.add_mutually_exclusive_group(required=True)
    build.add_argument("path", nargs="?", type=Path)
    build.add_argument("--product", help="exact .app name from ios-replay products")
    sub.add_parser("launch", help="launch an installed or system app").add_argument("bundle")
    sub.add_parser("uninstall", help="remove an app uploaded to this session").add_argument(
        "bundle"
    )
    for cmd in ("stop", "reset"):
        sub.add_parser(cmd, help=f"{cmd} the app, defaults to the foreground bundle").add_argument(
            "bundle", nargs="?"
        )
    inspect = sub.add_parser("inspect", help="read the accessibility tree")
    inspect.add_argument("--full", action="store_true")
    inspect.add_argument("--limit", type=int, default=80)
    sub.add_parser("appearance").add_argument("mode", choices=["light", "dark"])
    sub.add_parser("rotate").add_argument("orientation", choices=["portrait", "left", "right"])
    location = sub.add_parser("location", help="latitude longitude, or clear")
    location.add_argument("latitude")
    location.add_argument("longitude", nargs="?", type=float)
    permission = sub.add_parser("permission")
    permission.add_argument("action", choices=["grant", "revoke", "reset"])
    permission.add_argument("service")
    permission.add_argument("bundle")
    for cmd in ("tap", "long-press", "wait"):
        part = sub.add_parser(cmd, help=f"{cmd} by label, value, placeholder or accessibility ID")
        part.add_argument("text", nargs="?")
        part.add_argument("--id", dest="identifier")
        part.add_argument("--role")
        part.add_argument("--index", type=int, help="zero-based when several controls match")
        part.add_argument("--contains", action="store_true")
        part.add_argument("--timeout", type=float, default=8 if cmd == "wait" else 4)
        if cmd != "wait":
            part.add_argument(
                "--at", nargs=2, type=float, metavar=("X", "Y"), help="iOS points or Android pixels"
            )
        if cmd == "long-press":
            part.add_argument("--duration", type=float, default=0.8)
    for cmd in ("swipe", "scroll"):
        part = sub.add_parser(cmd, help="move a finger in a direction or between two points")
        part.add_argument("direction", nargs="?", choices=["up", "down", "left", "right"])
        part.add_argument("--from", dest="start", nargs=2, type=float, metavar=("X", "Y"))
        part.add_argument("--to", dest="end", nargs=2, type=float, metavar=("X", "Y"))
        part.add_argument("--velocity", type=float)
    typing = sub.add_parser("type", help="type into the focused field")
    typing.add_argument("text", nargs="?", help="omit with --stdin")
    typing.add_argument("--stdin", action="store_true")
    typing.add_argument(
        "--sensitive",
        action="store_true",
        help="omit text from saved actions, prevents automatic replay",
    )
    sub.add_parser("key", help="send a software keyboard key").add_argument(
        "key", choices=["return", "delete", "space", "back", "home", "recents"]
    )
    for nav in ("back", "home", "recents"):
        sub.add_parser(nav, help=f"Android {nav} key")
    shot = sub.add_parser("screenshot", help="capture and download an image")
    shot.add_argument("--format", choices=["png", "jpeg"], default="png")
    shot.add_argument("--width", type=int)
    logs = sub.add_parser("logs", help="read console and crash evidence")
    logs.add_argument("--lines", type=int, default=100)
    logs.add_argument("--unified", action="store_true")
    record = sub.add_parser(
        "record", help="start a capture or stop and download MP4 files"
    ).add_subparsers(dest="verb", required=True)
    record.add_parser("stop")
    replay = sub.add_parser("replay", help="record a saved JSON scenario on the launched app")
    replay.add_argument("path", type=Path)
    replay.add_argument("--pace-ms", type=int, default=450)
    replay.add_argument("--preserve-delays", action="store_true")
    for part in (record.add_parser("start"), replay, run):
        part.add_argument(
            "--canvas", choices=["native", "story", "square", "wide"], default="native"
        )
        part.add_argument("--touches", action="store_true")
        part.add_argument("--trim-idle", action="store_true")
    sub.add_parser("report", help="generate and download a portable HTML session report")
    files = sub.add_parser("artifacts", help="list or retrieve retained files").add_subparsers(
        dest="verb", required=True
    )
    library = files.add_parser("list")
    library.add_argument("--kind")
    library.add_argument("--search", default="")
    library.add_argument("--limit", type=int, default=200)
    files.add_parser("download", help="resume and verify by Cloud artifact ID").add_argument("id")
    files.add_parser("get").add_argument("name")
    share = files.add_parser("share", help="sign a temporary URL for one artifact")
    share.add_argument("name")
    share.add_argument("--target", choices=["local", "s3", "r2"], default="local")
    share.add_argument("--expires", type=int, default=900, help="seconds, up to 86400")
    return p


def point(coords) -> Point | None:
    return Point(x=coords[0], y=coords[1]) if coords else None


def parse_step(args):
    op = args.command.replace("-", "_")
    if op == "appearance":
        return Appearance(op=op, mode=args.mode)
    if op == "rotate":
        return Rotate(op=op, orientation=args.orientation)
    if op == "permission":
        return Permission(op=op, action=args.action, service=args.service, bundle=args.bundle)
    if op == "location":
        return Location(
            op=op,
            latitude=None if args.latitude == "clear" else args.latitude,
            longitude=args.longitude,
        )
    if op in ("tap", "long_press", "wait"):
        if (at := getattr(args, "at", None)) and (
            args.text or args.identifier or args.role or args.index is not None or args.contains
        ):
            raise ReplayError("usage", "Combine --at only with a duration or timeout.")
        target = point(at) or Selector(
            text=args.text,
            identifier=args.identifier,
            role=args.role,
            index=args.index,
            contains=args.contains,
        )
        if op == "wait":
            return Wait(op=op, target=target, timeout=args.timeout)
        return Touch(
            op=op, target=target, timeout=args.timeout, duration=getattr(args, "duration", 0.8)
        )
    if op in ("swipe", "scroll"):
        return Motion(
            op=op,
            direction=args.direction,
            start=point(args.start),
            end=point(args.end),
            velocity=args.velocity,
        )
    if op == "type":
        if args.stdin == (args.text is not None):
            raise ReplayError("usage", "Provide text or --stdin.")
        value = sys.stdin.read(1026).removesuffix("\n") if args.stdin else args.text
        return Text(op=op, text=value, sensitive=args.sensitive)
    if op in ("back", "home", "recents"):
        return Key(op="key", key=op)
    if op == "key":
        return Key(op=op, key=args.key)
    if op == "screenshot":
        return Capture(op=op, format=args.format, width=args.width)
    raise ReplayError("usage", "Unknown action.")


def device_spec(args) -> Create:
    return Create(
        provider=args.provider,
        model=args.model,
        ios=args.ios,
        android=args.android,
        snapshot=args.snapshot,
        wait_seconds=getattr(args, "wait_seconds", 0),
    )


def execute(client: Client, args) -> dict:
    cmd = args.command
    if cmd == "create":
        return cloud_cli.create(client, args, device_spec(args))
    if cmd == "invite-google":
        item = client.request(
            "POST", "google/invitations", json={"email": args.email, "role": args.role}
        )
        code = item.pop("code")
        try:
            cloud_cli.save(args.code_file, code)
        except (OSError, ReplayError):
            from .cloud.protocol import digest

            client.request("DELETE", "invitations/" + digest(code)[:32])
            raise
        return {**item, "file": str(args.code_file)}
    if cmd == "first-result":
        from .cloud.pilot import run

        return run(client, args.output)
    if cmd == "incidents":
        params = {"worker": args.worker} if args.worker else {}
        return client.request("GET", "incidents", params=params)
    if cmd in ("capacity", "health", "images", "history", "sessions", "deployment"):
        return client.request("GET", cmd)
    if cmd in ("job", "cancel"):
        from .client import session_id

        return client.request("GET" if cmd == "job" else "DELETE", "jobs/" + session_id(args.id))
    if cmd == "exec":
        from .compute import Command
        from .vm.client import VM, result_json

        vm = VM(client, args.id)
        command = vm.start(Command(argv=["/bin/sh", "-c", args.line], timeout_seconds=args.timeout))
        return result_json(command["id"], vm.wait(command["id"]))
    if cmd == "destroy":
        return client.destroy(client.selected(args.id or args.session))
    if cmd == "run":
        from .journey import run_journey

        if args.session or args.output or args.no_download:
            raise ReplayError("usage", "run owns a fresh session and uses --video for its files.")
        plan = Replay(
            scenario=Scenario.model_validate_json(args.scenario.read_bytes()),
            pace_ms=args.pace_ms,
            canvas=args.canvas,
            touches=args.touches,
            trim_idle=args.trim_idle,
        )
        device = device_spec(args)
        if args.provider == "android" and (args.product or args.scheme):
            raise ReplayError("usage", "Android uses --app or --project, with optional --module.")
        if args.module and args.provider != "android":
            raise ReplayError("usage", "--module selects an Android Gradle module.")
        if args.project:
            from .build import compiled

            video = args.video.expanduser()
            if (
                video.suffix.lower() != ".mp4"
                or video.exists()
                or video.with_suffix(".html").exists()
            ):
                raise ReplayError("usage", "Choose an unused .mp4 and .html destination.")
            with compiled(
                args.project,
                args.module or args.scheme,
                args.build_host,
                video.with_suffix(".build.log"),
                android=args.provider == "android",
            ) as app:
                return run_journey(
                    client,
                    settle_seconds=args.settle_seconds,
                    plan=plan,
                    device=device,
                    app=app,
                    video=video,
                )
        if args.build_host or args.scheme or args.module:
            raise ReplayError("usage", "--build-host, --module and --scheme require --project.")
        return run_journey(
            client,
            plan=plan,
            device=device,
            app=args.app,
            product=args.product,
            settle_seconds=args.settle_seconds,
            video=args.video,
        )
    if cmd == "devices":
        return client.devices(args.provider)
    if cmd == "usage" and args.statement:
        return client.usage(statement=True)
    if cmd == "artifacts" and args.verb == "download":
        return {"path": str(client.download_artifact(args.id, args.output))}
    if (
        cmd == "artifacts"
        and args.verb == "list"
        and (
            args.kind
            or args.search
            or (
                Path(sys.argv[0]).name == "tapirun"
                and not args.session
                and not os.getenv("IOS_REPLAY_SESSION")
            )
        )
    ):
        try:
            return client.artifact_library(
                session=args.session or os.getenv("IOS_REPLAY_SESSION") or None,
                kind=args.kind,
                q=args.search,
                limit=args.limit,
            )
        except ReplayError as exc:
            if exc.status not in (404, 405) or args.kind or args.search:
                raise
            # A direct host predating Cloud only knows the selected session.
    if cmd in ("providers", "doctor", "stats", "products", "usage"):
        return client.request("GET", cmd)
    if cmd == "session":
        if args.verb == "prewarm":
            return client.prewarm(device_spec(args))
        if args.verb == "cool":
            return client.cool()
        if args.verb == "create":
            return client.create(device_spec(args))
        if args.verb == "list":
            return client.request("GET", "sessions")
    sid = client.selected(args.session)
    if cmd == "vm":
        return vm_cli.execute(client, sid, args)
    if cmd == "session":
        if args.verb == "destroy":
            return client.destroy(sid)
        return client.get(sid) if args.verb == "show" else client.post(sid, args.verb)
    if cmd == "install":
        if args.product:
            return client.install_product(sid, args.product)
        return client.install(sid, args.path)
    if cmd in ("launch", "reset", "stop", "uninstall"):
        return client.post(sid, cmd, {"bundle": args.bundle} if args.bundle else None)
    if cmd == "inspect":
        return client.inspect(sid, full=args.full, limit=args.limit)
    if cmd == "logs":
        return client.logs(sid, lines=args.lines, unified=args.unified)
    if cmd == "artifacts":
        if args.verb == "list":
            return client.get(sid, "artifacts")
        if args.verb == "share":
            return client.share(sid, args.name, Share(target=args.target, expires=args.expires))
        return {"path": str(client.download(sid, args.name, args.output))}
    if cmd == "report":
        result = client.report(sid)
    elif cmd == "record":
        if args.verb == "start":
            spec = Recording(canvas=args.canvas, touches=args.touches, trim_idle=args.trim_idle)
            return client.start_recording(sid, spec)
        result = client.stop_recording(sid)
    elif cmd == "replay":
        scenario = Scenario.model_validate_json(args.path.read_bytes())
        result = client.replay(
            sid,
            Replay(
                scenario=scenario,
                canvas=args.canvas,
                touches=args.touches,
                trim_idle=args.trim_idle,
                pace_ms=args.pace_ms,
                preserve_delays=args.preserve_delays,
            ),
        )
    else:
        result = client.action(sid, parse_step(args))
    if not args.no_download:
        result = client.save_media(sid, result, args.output)
    return result


def launch(args) -> dict | None:
    if args.command in {"invite", "join", "leave"}:
        from .cloud import join

        return join.execute(args)
    if args.guest:
        from .cloud.join import activate

        activate(args.guest, args.url)
    if args.command in mission_cli.COMMANDS:
        return mission_cli.execute(args)
    if args.command in {"control", "worker", "hosts", "whoami", "login", "logout", "beta", "probe"}:
        return cloud_cli.execute(args)
    if args.command == "mcp":
        from .mcp_server import run

        run(
            args.url,
            name="tapirun" if Path(sys.argv[0]).name == "tapirun" else "ios-replay",
            guest=bool(args.guest),
            mission_wait=args.mission_wait,
        )
        return None
    if args.command == "keygen":
        from .config import keygen

        return keygen(args.path)
    if args.command == "compute":
        from .common import home
        from .vm.api import serve as serve_compute

        serve_compute(args.image, args.sha256, home() / "compute", args.port)
        return None
    if args.command == "fleet":
        from .fleet import serve_fleet

        serve_fleet(args.config, args.port)
        return None
    if args.command == "service":
        from .service import service

        return service(args.action, args.port)
    if args.command == "serve":
        if not 1 <= args.port <= 65535:
            raise ReplayError("usage", "Invalid port.")
        from .api import serve

        serve(args.host, args.port, json_events=args.json)
        return None
    if args.command == "doctor":
        if args.provider and not args.local:
            raise ReplayError("usage", "doctor --provider requires --local.")
        if args.local:
            from .catalog import host_doctor

            return host_doctor(args.provider)
    with Client(args.url, remember=args.command != "run") as client:
        return execute(client, args)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    compact = "--json" in argv
    try:
        # Permit global flags before or after a verb for agent-generated commands.
        global_args, words = options().parse_known_args(argv)
        args = parser().parse_args(words, namespace=global_args)
        result = launch(args)
        if result is None:
            # The MCP transport owns stdout and can close it on EOF.
            return 0
        if (
            not compact
            and sys.stdout.isatty()
            and (
                args.command == "incidents"
                or (args.command == "hosts" and args.verb in ("list", "describe"))
            )
        ):
            from .cloud.availability import render

            print(render(result))
            return 0
        if (
            args.command == "worker"
            and args.verb == "inspect"
            and not compact
            and sys.stdout.isatty()
        ):
            from .cloud.inspection import describe

            print(describe(result))
            return 0
        print(
            json.dumps(
                result,
                ensure_ascii=False,
                indent=None if compact else 2,
                separators=(",", ":") if compact else None,
            )
        )
        return 0
    except ReplayError as exc:
        error = exc
    except ValidationError as exc:
        error = ReplayError(
            "invalid_arguments",
            str(
                exc.errors(include_input=False, include_url=False, include_context=False)[0]["msg"]
            ),
        )
    except ImportError as exc:
        error = ReplayError(
            "dependency", f"Install the host extra on the provider (missing {exc.name})."
        )
    except (OSError, ValueError) as exc:
        error = ReplayError("local_error", str(exc))
    except KeyboardInterrupt:
        error = ReplayError(
            "interrupted", "Interrupted. Check session list and artifacts before retrying."
        )
    print(
        json.dumps(error.payload(), ensure_ascii=False), file=sys.stdout if compact else sys.stderr
    )
    return 2 if error.status in (400, 422) else 1
