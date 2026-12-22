"""Portable stdio server. No listening MCP socket or local Xcode dependency."""

from __future__ import annotations

import asyncio
import base64
import functools
import inspect
import json
from pathlib import Path
from typing import Literal

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ResourceError, ToolError
from mcp.types import CallToolResult, ImageContent, TextContent
from pydantic import ValidationError

from .client import Client
from .cloud import tools as cloud_tools
from .cloud.autopilot import tools as mission_tools
from .cloud.protocol import Placement
from .common import ReplayError
from .models import (
    Canvas,
    Capture,
    Create,
    Direction,
    Key,
    KeyName,
    Motion,
    Point,
    ProviderName,
    Recording,
    Replay,
    Scenario,
    Selector,
    Share,
    SystemAction,
    Text,
    Touch,
    Wait,
)
from .vm.tools import register


def response(data: dict, image: ImageContent | None = None, *, failed=False) -> CallToolResult:
    text = TextContent(
        type="text", text=json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    )
    return CallToolResult(
        content=[text, image] if image else [text], structuredContent=data, isError=failed
    )


class GuestServer(FastMCP):
    """Keep validation errors raised before the tool handler free of caller data."""

    async def read_resource(self, uri):
        if str(uri) != mission_tools.GUIDE_URI:
            raise ResourceError("Unknown guest resource. Check the resource list.")
        return await super().read_resource(uri)

    async def call_tool(self, name, arguments):
        try:
            return await super().call_tool(name, arguments)
        except ToolError as exc:
            if not isinstance(exc.__cause__, ValidationError):
                raise ToolError(
                    "Guest tool unavailable. Check the tool list and mission state."
                ) from None
            return invalid_arguments(exc.__cause__, before_call=True)


_ARGUMENT_NAMES = frozenset(
    {
        "mission",
        "provider",
        "providers",
        "edits",
        "attempt",
        "proposal_attempt",
        "reason",
        "context",
        "line",
        "path",
        "search",
        "wait_seconds",
    }
)


def invalid_arguments(error, *, before_call=False):
    issue = error.errors(include_input=False, include_context=False, include_url=False)[0]
    # Unknown argument names can also contain user input. Display only known fields.
    field = next(iter(issue["loc"]), None)
    prefix = f"{field}: " if field in _ARGUMENT_NAMES else ""
    if field == "edits" and len(issue["loc"]) == 3:
        _, index, prop = issue["loc"]
        if (
            isinstance(index, int)
            and 0 <= index < 20
            and prop in ("provider", "path", "before", "after")
        ):
            prefix = f"edits[{index}].{prop}: "
    message = (
        issue["msg"]
        if issue["type"] not in ("value_error", "assertion_error")
        else "Check the tool's input schema."
    )
    if before_call and field == "mission" and issue["type"] in ("missing", "string_type"):
        message = f"{message}. {mission_tools.MISSION_HINT} No action was sent."
    if before_call and field == "edits" and issue["type"] == "list_type":
        message = (
            "Send a JSON array, even for one edit. Each object needs provider, path, before "
            "and after. Remove any quotes around the array. No action was sent."
        )
    return response(ReplayError("invalid_arguments", prefix + message, 422).payload(), failed=True)


def create_server(
    client: Client, *, name: str = "ios-replay", guest: bool = False, mission_wait: int = 40
) -> FastMCP:
    factory = GuestServer if guest else FastMCP
    server = factory(
        name,
        log_level="WARNING",
        instructions=mission_tools.GUEST_INSTRUCTIONS
        if guest
        else (
            "Discover tapirun_providers and tapirun_devices, then tapirun_create. Install a client APK "
            "or a simulator build, launch its bundle, and use tapirun_inspect and tapirun_wait. "
            "Coordinates are Android pixels or iOS points. Stop recording before destroy. "
            "For vm use tapirun_vm_upload, tapirun_vm_exec and tapirun_vm_download (inline=false for binaries). "
            "On Cloud use tapirun_hosts, tapirun_capacity, tapirun_results and tapirun_usage. "
            "Arguments named session default to the last session this server created."
        ),
    )

    def tool(fn):
        if guest and fn.__name__ not in mission_tools.GUEST_TOOLS:
            return fn

        @functools.wraps(fn)
        async def handler(**kwargs):
            try:
                result = await asyncio.to_thread(fn, **kwargs)
                return result if isinstance(result, CallToolResult) else response(result)
            except ReplayError as exc:
                return response(exc.payload(), failed=True)
            except ValidationError as exc:
                return invalid_arguments(exc)
            except OSError as exc:
                message = "Check access to the private results folder." if guest else str(exc)
                return response(ReplayError("local_file", message).payload(), failed=True)

        # Python 3.13 strips common docstring indentation at compile time.
        # Keep the exported MCP contract identical on all supported runtimes.
        handler.__doc__ = inspect.getdoc(fn)
        if fn.__name__.startswith("ios_") and fn.__name__ not in {
            "ios_devices",
            "ios_products",
            "ios_session",
        }:
            server.tool(name="tapirun_" + fn.__name__[4:], structured_output=False)(handler)
        return server.tool(structured_output=False)(handler)

    @tool
    def tapirun_providers():
        """Discover configured providers and capabilities. Planned providers cannot allocate."""
        return client.request("GET", "providers")

    @tool
    def tapirun_devices(provider: ProviderName = "ios"):
        """List installed images, OS versions and models available for a provider."""
        return client.devices(provider)

    @tool
    def tapirun_create(
        provider: ProviderName,
        device: str | None = None,
        ios: str | None = None,
        android: str | None = None,
        snapshot: bool = False,
        wait_seconds: float = 0,
        host: str | None = None,
        image: str | None = None,
        arch: str | None = None,
        cpu: int | None = None,
        memory_mib: int | None = None,
        disk_mib: int | None = None,
        project: str | None = None,
        priority: int | None = None,
        enqueue: bool = False,
        idempotency_key: str | None = None,
    ):
        """Request a machine. Omit host for automatic placement. On Cloud, enqueue returns a job ID."""
        options = {
            "host": host,
            "image": image,
            "arch": arch,
            "cpu": cpu,
            "memory_mib": memory_mib,
            "disk_mib": disk_mib,
            "project": project,
            "priority": priority,
        }
        extra = {k: v for k, v in options.items() if v is not None}
        model = Placement if extra or enqueue else Create
        spec = model(
            provider=provider,
            model=device,
            ios=ios,
            android=android,
            snapshot=snapshot,
            wait_seconds=wait_seconds or (300 if enqueue else 0),
            **extra,
        )
        request = client.reserve if enqueue else client.create
        return request(spec, idempotency_key=idempotency_key) if idempotency_key else request(spec)

    @tool
    def tapirun_prewarm(
        provider: ProviderName,
        device: str | None = None,
        ios: str | None = None,
        android: str | None = None,
        snapshot: bool = False,
    ):
        """Prepare a fresh mobile device for a matching create. Cloud requires fleet and run."""
        spec = Create(provider=provider, model=device, ios=ios, android=android, snapshot=snapshot)
        return client.prewarm(spec)

    @tool
    def tapirun_cool():
        """Release unclaimed devices only. On Cloud this spans connected private workers and requires fleet and run."""
        return client.cool()

    @tool
    def tapirun_session(
        operation: Literal["list", "show", "boot", "shutdown"], session: str | None = None
    ):
        """List available leases or get, boot or shut down one private device."""
        if operation == "list":
            return client.request("GET", "sessions")
        sid = client.selected(session)
        return client.get(sid) if operation == "show" else client.post(sid, operation)

    @tool
    def tapirun_launch(bundle: str, session: str | None = None):
        """Launch an Android package or iOS bundle identifier."""
        return client.launch(client.selected(session), bundle)

    @tool
    def tapirun_uninstall(bundle: str, session: str | None = None):
        """Uninstall an upload from this session."""
        return client.uninstall(client.selected(session), bundle)

    @tool
    def tapirun_destroy(session: str | None = None):
        """Release one session and retain its artifacts according to host policy."""
        return client.destroy(client.selected(session))

    @tool
    def ios_doctor():
        """Check host runtimes, Android SDK, Xcode and acceleration."""
        return client.request("GET", "doctor")

    @tool
    def ios_devices():
        """List installed iOS versions and model names accepted by ios_session."""
        catalog = client.request("GET", "devices")["runtimes"]
        return {
            "runtimes": [
                {"ios": r["version"], "models": [m["name"] for m in r["models"]]} for r in catalog
            ]
        }

    @tool
    def ios_stats():
        """Get host CPU, memory, disk, queue and session utilization."""
        return client.request("GET", "stats")

    @tool
    def ios_session(
        operation: Literal[
            "create", "list", "show", "boot", "shutdown", "destroy", "prewarm", "cool"
        ],
        session: str | None = None,
        model: str | None = None,
        ios: str | None = None,
        wait_seconds: float = 0,
    ):
        """Create and boot a fresh simulator, list sessions or manage one by ID. Destroy keeps artifacts."""
        if operation == "prewarm":
            return client.prewarm(Create(model=model, ios=ios))
        if operation == "cool":
            return client.cool()
        if operation == "create":
            return client.create(Create(model=model, ios=ios, wait_seconds=wait_seconds))
        if operation == "list":
            return client.request("GET", "sessions")
        sid = client.selected(session)
        if operation == "show":
            return client.get(sid)
        if operation == "destroy":
            return client.destroy(sid)
        return client.post(sid, operation)

    @tool
    def ios_system(step: SystemAction, session: str | None = None):
        """Set appearance, rotation, GPS or an app permission. Location without coordinates clears GPS."""
        return client.action(client.selected(session), step)

    @tool
    def ios_products():
        """List builds on the Mac explicitly made available by its operator."""
        return client.request("GET", "products")

    @tool
    def ios_install(
        path: str | None = None, product: str | None = None, session: str | None = None
    ):
        """Pass a client .apk, .app or .zip path, or an iOS product name."""
        if bool(path) == bool(product):
            raise ReplayError("invalid_product", "Choose a local path or a Mac product.")
        sid = client.selected(session)
        if product:
            return client.install_product(sid, product)
        return client.install(sid, Path(path))

    @tool
    def ios_app(
        operation: Literal["launch", "stop", "reset"],
        bundle: str | None = None,
        session: str | None = None,
    ):
        """Launch a bundle or stop/reset the foreground app. Reset clears user data for an uploaded app."""
        return client.post(
            client.selected(session), operation, {"bundle": bundle} if bundle else None
        )

    @tool
    def ios_inspect(session: str | None = None, limit: int = 50, full: bool = False):
        """Compact visible accessibility nodes and point coordinates. full returns the nested tree."""
        return client.get(client.selected(session), "inspect", limit=limit, full=full)

    @tool
    def ios_tap(
        text: str | None = None,
        identifier: str | None = None,
        x: float | None = None,
        y: float | None = None,
        role: str | None = None,
        index: int | None = None,
        contains: bool = False,
        long_press: float | None = None,
        timeout: float = 4,
        session: str | None = None,
    ):
        """Tap by text, identifier or (x,y) in iOS points or Android pixels. long_press specifies seconds. index is zero-based."""
        if x is not None or y is not None:
            if text or identifier or role or index is not None or contains:
                raise ReplayError(
                    "invalid_target", "Choose coordinates or an accessibility selector."
                )
            target = Point(x=x, y=y)
        else:
            target = Selector(
                text=text, identifier=identifier, role=role, index=index, contains=contains
            )
        step = Touch(
            op="long_press" if long_press is not None else "tap",
            target=target,
            duration=long_press if long_press is not None else 0.8,
            timeout=timeout,
        )
        return client.action(client.selected(session), step)

    @tool
    def ios_swipe(
        direction: Direction | None = None,
        scroll: bool = False,
        start: Point | None = None,
        end: Point | None = None,
        velocity: float | None = None,
        session: str | None = None,
    ):
        """Move a finger up, down, left or right, or pass start/end points. scroll gives a shorter drag."""
        step = Motion(
            op="scroll" if scroll else "swipe",
            direction=direction,
            start=start,
            end=end,
            velocity=velocity,
        )
        return client.action(client.selected(session), step)

    @tool
    def ios_type(text: str, sensitive: bool = False, session: str | None = None):
        """Type into the focused field. sensitive omits text from the action journal and disables replay."""
        return client.action(
            client.selected(session), Text(op="type", text=text, sensitive=sensitive)
        )

    @tool
    def ios_key(key: KeyName, session: str | None = None):
        """Press return, delete or space, or use Android back, home and recents."""
        return client.action(client.selected(session), Key(op="key", key=key))

    @tool
    def ios_wait(
        text: str | None = None,
        identifier: str | None = None,
        role: str | None = None,
        index: int | None = None,
        contains: bool = False,
        timeout: float = 8,
        session: str | None = None,
    ):
        """Assert a visible accessibility label, value, placeholder or ID. Returns only the match."""
        target = Selector(
            text=text, identifier=identifier, role=role, index=index, contains=contains
        )
        return client.action(
            client.selected(session), Wait(op="wait", target=target, timeout=timeout)
        )

    @tool
    def ios_screenshot(
        width: int | None = 402,
        format: Literal["png", "jpeg"] = "jpeg",
        inline: bool = True,
        session: str | None = None,
    ):
        """Capture a screenshot. Null width keeps native pixels. inline=false returns only the descriptor."""
        sid = client.selected(session)
        result = client.action(sid, Capture(op="screenshot", width=width, format=format))
        if not inline:
            return result
        file = result["artifact"]
        if file["bytes"] > 4 * 1024**2:
            return {**result, "hint": "Use tapirun_artifacts download or request a smaller image."}
        path = client.download(sid, file["name"])
        image = ImageContent(
            type="image", data=base64.b64encode(path.read_bytes()).decode(), mimeType=file["type"]
        )
        return response({**result, "path": str(path)}, image)

    @tool
    def ios_logs(lines: int = 20, unified: bool = False, session: str | None = None):
        """Read process state, crash evidence and recent lines. unified includes system log entries."""
        return client.logs(client.selected(session), lines=lines, unified=unified)

    @tool
    def ios_record(
        operation: Literal["start", "stop"],
        touches: bool = False,
        trim_idle: bool = False,
        canvas: Canvas = "native",
        session: str | None = None,
    ):
        """Start recording with optional touch markers and idle cuts, or stop to finalize MP4 and JSON."""
        sid = client.selected(session)
        if operation == "start":
            return client.start_recording(
                sid, Recording(canvas=canvas, touches=touches, trim_idle=trim_idle)
            )
        return client.stop_recording(sid)

    @tool
    def ios_replay(
        path: str,
        pace_ms: int = 450,
        preserve_delays: bool = False,
        touches: bool = False,
        trim_idle: bool = False,
        canvas: Canvas = "native",
        session: str | None = None,
    ):
        """Record a local scenario JSON against the launched app. Reset first if the scenario requires it."""
        scenario = Scenario.model_validate_json(Path(path).expanduser().read_bytes())
        return client.replay(
            client.selected(session),
            Replay(
                scenario=scenario,
                pace_ms=pace_ms,
                preserve_delays=preserve_delays,
                canvas=canvas,
                touches=touches,
                trim_idle=trim_idle,
            ),
        )

    @tool
    def ios_report(session: str | None = None, download: bool = True):
        """Generate a portable HTML session report. Save locally by default after recording stops."""
        sid = client.selected(session)
        result = client.report(sid)
        return client.save_media(sid, result) if download else result

    @tool
    def ios_artifacts(
        operation: Literal["list", "download"], name: str | None = None, session: str | None = None
    ):
        """List or download a file to the client's output folder. Pass session explicitly after destroy."""
        sid = client.selected(session)
        if operation == "list":
            return client.artifacts(sid)
        if not name:
            raise ReplayError("name_required", "Specify a name from the artifact list.")
        return {"path": str(client.download(sid, name))}

    @tool
    def ios_share(
        name: str,
        target: Literal["local", "s3", "r2"] = "local",
        expires: int = 900,
        session: str | None = None,
    ):
        """Sign a temporary GET link. Local uses this tunnel. Remote targets upload to a private bucket."""
        return client.share(client.selected(session), name, Share(target=target, expires=expires))

    if guest:
        server.resource(
            mission_tools.GUIDE_URI,
            name="Tapirun workspace",
            description=mission_tools.GUIDE_DESCRIPTION,
            mime_type="text/plain",
        )(mission_tools.workspace_guide)
    cloud_tools.register(tool, client)
    mission_tools.register(tool, client, mission_wait)
    register(tool, client)
    return server


def run(
    url: str | None = None, *, name: str = "ios-replay", guest: bool = False, mission_wait: int = 40
) -> None:
    with Client(url) as client:
        create_server(client, name=name, guest=guest, mission_wait=mission_wait).run(
            transport="stdio"
        )
