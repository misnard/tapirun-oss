"""Loopback control plane. The worker always initiates the connection."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import sqlite3
import time
from pathlib import Path

from fastapi import FastAPI, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.staticfiles import StaticFiles

from .. import __version__
from .._native import backend
from ..api import error_response
from ..common import MIB, ReplayError
from ..compute import Identifier
from ..fleet import fingerprint
from ..models import ProviderName
from ..responses import Released, Warm
from . import (
    _admission,
    access,
    artifacts,
    availability,
    contract,
    delegation,
    distribution,
    google,
    live,
    meter,
    onboarding,
    replays,
    telemetry,
)
from . import discovery as inventory
from .autopilot import api as missions
from .autopilot import builds, engine, local_builds
from .beta import status
from .broker import Broker
from .identity import auth, enroll, enrollment_code, machine, preview, scoped
from .ingress import Approved, Listeners, check_client
from .protocol import Enroll, Heartbeat, PairingCode, Placement, Work, digest, uid
from .scheduler import discovery, online, workers
from .store import Store, exclusive

# Serve only known Vite outputs. Never expose a worker root or controller state.
PUBLIC = re.compile(
    r"^/(?:index\.html|favicon\.svg|assets/[\w.-]+\.(?:js|css|woff2?)|openapi(?:-cloud|-compute|-mobile)?\.json|measurements/[\w-]+\.json|demo/(?:ios|android)/[\w.-]+\.(?:html|mp4|jpg|json|png))?$"
)


# Keep control traffic responsive while untrusted clients stream large bodies.
# Separate the return channel so accepted jobs can finish under client load.
NATIVE_READS = frozenset(
    f"/v1/{name}"
    for name in ("whoami", "organization", "members", "invitations", "keys", "sessions")
)
REQUEST_BUDGET = 544 * MIB
WORKER_BUDGET = 128 * MIB
SESSION_WRITE = re.compile(r"/v1/sessions/[0-9a-f]{32}/(install|vm/files|vm/commands)")
RESULT = re.compile(r"/v1/worker/jobs/[0-9a-f]{32}/result")


def body_limit(request: Request, path: str):
    if request.method == "POST" and (match := local_builds.UPLOAD.fullmatch(path)):
        return local_builds.admission(request, *match.groups())
    if request.method == "PUT" and path.startswith("/v1/worker/live/"):
        return live.MAX_FRAME
    if request.method == "PUT" and re.fullmatch(r"/v1/builder/jobs/[0-9a-f]{32}", path):
        return builds.MAX_BUILD
    if request.method == "POST" and (match := SESSION_WRITE.fullmatch(path)):
        auth(request, "run")
        return {"install": 512, "vm/files": 16, "vm/commands": 3}[match[1]] * MIB
    if request.method == "PUT" and RESULT.fullmatch(path):
        return 16 * MIB
    return MIB


def create_control(
    folder: Path,
    console: Path | None = None,
    *,
    packages: Path | None = None,
    pin: str | None = None,
    listeners: Listeners | None = None,
    approved: Approved | None = None,
    gate=None,
) -> FastAPI:
    if listeners and approved is None:
        approved = Approved()

    @contextlib.asynccontextmanager
    async def lifespan(app):
        # A concurrent local status check may own the lock for an instant.
        # Recheck the generation under the lock before opening the database.
        with exclusive(folder, wait=0.25 if gate else 0):
            if gate:
                gate.state()
            if not gate and (folder / "managed.json").exists():
                raise ReplayError("managed_target", "Start this volume through tapirun beta.", 409)
            db = app.state.db = Store(folder)
            with db.write():
                for row in db.all("SELECT * FROM workers WHERE revoked IS NULL AND connected=1"):
                    # Previously connected workers must prove their presence to this process.
                    availability.observe(db, row["id"], disconnected=True)
                db.run("UPDATE workers SET connected=0")
            app.state.library = artifacts.Library(db)
            app.state.live = live.Hub(db, gate)
            broker = app.state.broker = Broker(db, approved=approved, gate=gate)

            app.state.mission_ready = asyncio.Event()

            async def monitor():
                next_expiry = 0
                while True:
                    try:
                        can_purge = not gate or gate.tick(app)
                        if can_purge and time.monotonic() >= next_expiry:
                            app.state.library.expire()
                            broker.purge()
                            next_expiry = time.monotonic() + 30
                        app.state.live.expire()
                        broker.maintain()
                        app.state.mission_ready.clear()
                        await engine.advance(broker, app.state.library)
                        # An idle WAL transaction can succeed on a full disk.
                        if status.low_space(folder):
                            raise OSError("Control volume full")
                        app.state.library.protect_downloads()
                        if app.state.degraded:
                            telemetry.emit("storage.recovered")
                        app.state.degraded = False
                        with contextlib.suppress(TimeoutError):
                            await asyncio.wait_for(app.state.mission_ready.wait(), timeout=0.2)
                    except (OSError, sqlite3.OperationalError) as err:
                        if not app.state.degraded:
                            telemetry.emit(
                                "storage.degraded", level=logging.ERROR, reason=type(err).__name__
                            )
                        app.state.degraded = True
                        await asyncio.sleep(2)

            app.state.degraded = False
            task = app.state.monitor = asyncio.create_task(monitor())
            try:
                yield
            finally:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
                app.state.library.release_reserve()
                db.db.close()

    app = FastAPI(
        title="Tapirun Cloud",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        redirect_slashes=False,
    )

    if gate:
        app.add_middleware(status.Transfers, gate=gate)
    catalog = distribution.register(app, packages, pin, gate=gate)
    status.register(app, console, catalog, gate)
    provider = google.configured(folder) if listeners else None
    google.register(app, provider)
    onboarding.register(app, provider, catalog)
    access.register(app)
    delegation.register(app)
    builds.register(app)
    missions.register(app)
    live.register(app)
    artifacts.register(app)
    replays.register(app)
    meter.register(app)
    admission = (backend or _admission).Admission()

    def throttle(bucket, maximum):
        admission.throttle(bucket, maximum, time.monotonic())

    @app.middleware("http")
    async def guard(request: Request, call_next):
        start = time.perf_counter()
        path = request.scope["path"]
        request.state.fingerprint = fingerprint(request.headers.get("authorization", "").encode())
        request.state.correlation = uid()
        is_worker = path.startswith("/v1/worker/")
        reserved = 0
        try:
            request.state.channel = listeners.channel(request) if listeners else "legacy"
            if gate:
                gate.guard(request, path)
            if request.method == "GET" and replays.PUBLIC.fullmatch(path):
                # The public reader has its own video-scoped credential, even
                # for a browser already signed into a different workspace.
                pass
            elif request.method in ("GET", "HEAD") and console and path == "/replay":
                pass
            elif google.browser(request, provider):
                throttle("google", 120)
            elif (
                console
                and request.method in ("GET", "HEAD")
                and PUBLIC.fullmatch(path)
                and path != "/openapi.json"
            ) or (path.startswith("/v1/shared/") and request.method == "GET"):
                pass
            elif path not in (
                "/v1/worker/register",
                "/v1/worker/preview",
                "/v1/invitations/accept",
                "/v1/agent-invitations/accept",
            ):
                if path == "/v1/worker/retire" and request.method == "POST":
                    # The handler also recognizes the final key of a revoked worker,
                    # solely to confirm a removal after losing the original response.
                    throttle("retirement", 120)
                elif path.startswith("/v1/worker/"):
                    machine(request)
                elif path.startswith("/v1/builder/"):
                    builder = builds.authenticate(request)
                    throttle(builder["id"], 240)
                else:
                    who = auth(request)
                    google.restrict(request, who)
                    if request.state.channel == "client":
                        check_client(app.state.db, who)
                    throttle(
                        who.id,
                        app.state.db.one("SELECT rpm FROM organizations WHERE id=?", who.org)[0],
                    )
            else:
                throttle("enrollment", 120)
            lengths = request.headers.getlist("content-length")
            if len(lengths) > 1 or "transfer-encoding" in request.headers:
                raise ReplayError("length_required", "Set one Content-Length.", 411)
            if request.method in ("POST", "PUT", "PATCH"):
                size = lengths[0] if lengths else ""
                if not size.isdecimal() or len(size) > 10:
                    raise ReplayError("length_required", "Set Content-Length.", 411)
                limit = body_limit(request, path)
                length = int(size)
                maximum = WORKER_BUDGET if is_worker else REQUEST_BUDGET
                admission.reserve(is_worker, length, limit, maximum)
                reserved = length
                async with asyncio.timeout(240 if limit > MIB else 30):
                    if len(await request.body()) != length:
                        raise ReplayError("invalid_body", "Incomplete body.", 400)
            elif lengths and lengths != ["0"]:
                raise ReplayError("unexpected_body", "This method does not accept a body.", 400)
            if (
                (
                    local_builds.UPLOAD.fullmatch(path)
                    or path
                    in (
                        "/v1/sessions",
                        "/v1/reservations",
                        "/v1/prewarm",
                        "/v1/missions",
                        "/v1/projects",
                    )
                )
                and request.method == "POST"
                and (app.state.degraded or status.low_space(folder))
            ):
                raise ReplayError("storage_unavailable", "Check control plane storage.", 507)
            if backend is not None and request.method == "GET" and path in NATIVE_READS:
                # The outer guard is shared with the portable router. Never replay a
                # rejected native request through another implementation.
                current = auth(request)
                db = app.state.db
                available = 0
                if path == "/v1/sessions":
                    current.require("read")
                    available = sum(
                        json.loads(w["info"])["inventory"]["capacity"]
                        for w in workers(db, current.org, True)
                    )
                request.state.native_route = path
                response = Response(
                    backend.control_read(db.db, path, current, available, time.time()),
                    media_type="application/json",
                )
            else:
                response = await call_next(request)
        except ReplayError as exc:
            response = error_response(exc)
        except TimeoutError:
            response = error_response(ReplayError("request_timeout", "Body not received.", 408))
        except (sqlite3.OperationalError, OSError):
            response = error_response(
                ReplayError("storage_unavailable", "Check control plane storage.", 507)
            )
        finally:
            admission.release(is_worker, reserved)
        if response.status_code == 429:
            response.headers["Retry-After"] = "60"
        response.headers.update(
            {
                "Cache-Control": "private, no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "X-Frame-Options": "DENY",
                "X-Request-ID": request.state.correlation,
            }
        )
        if path == "/replay" or path.startswith("/v1/replays/"):
            response.headers["X-Robots-Tag"] = replays.ROBOTS
            response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if path in ("/", "/index.html", "/replay"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; connect-src 'self'; object-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-src blob:; media-src 'self' blob:; img-src 'self' data: blob:; base-uri 'none'; frame-ancestors 'none'"
            )
        if hasattr(request.state, "job"):
            response.headers["X-Job-ID"] = request.state.job
        telemetry.request_finished(request, response, start)
        return response

    @app.exception_handler(ReplayError)
    async def failure(request, exc):
        return error_response(exc)

    @app.exception_handler(RequestValidationError)
    async def invalid(request, exc):
        return error_response(ReplayError("invalid_request", "Check request fields.", 422))

    @app.get("/v1/whoami")
    async def whoami(request: Request):
        who = auth(request)
        return {
            "organization": who.org,
            "user": who.user,
            "key": who.id,
            "name": who.name,
            "role": who.role,
            "kind": who.kind,
            "permissions": sorted(who.permissions),
            **({"mission_only": True} if scoped(app.state.db, who) else {}),
        }

    @app.post("/v1/hosts/codes")
    async def code(request: Request):
        return enrollment_code(app.state.db, auth(request, "fleet"))

    @app.post("/v1/hosts/pairing")
    async def pairing(request: Request):
        return enrollment_code(app.state.db, auth(request, "fleet"), hardware=True)

    @app.post("/v1/worker/preview")
    async def review(body: PairingCode):
        return preview(app.state.db, body.code)

    @app.post("/v1/worker/register", status_code=201)
    async def register(body: Enroll):
        return enroll(app.state.db, body)

    @app.post("/v1/worker/heartbeat")
    async def heartbeat(request: Request, body: Heartbeat):
        return app.state.broker.heartbeat(machine(request), body)

    @app.post("/v1/worker/pull")
    async def pull(request: Request, boot: Identifier) -> Work | None:
        return await app.state.broker.pull(machine(request), boot, request)

    @app.post("/v1/worker/jobs/{jid}/begin")
    async def begin(request: Request, jid: Identifier, boot: Identifier):
        content = app.state.broker.begin(machine(request), boot, jid)
        return Response(content, media_type="application/octet-stream")

    @app.put("/v1/worker/jobs/{jid}/result")
    async def result(request: Request, jid: Identifier, status: int = Query(ge=200, le=599)):
        content = await request.body()
        sha = request.headers.get("x-sha256")
        if sha and digest(content) != sha:
            raise ReplayError("checksum_mismatch", "Result checksum mismatch.", 422)
        return app.state.broker.complete(machine(request), jid, status, content, sha)

    def admission_barrier():
        if app.state.degraded or status.low_space(folder):
            return "storage_unavailable"
        if gate and gate.state()["mode"] != "open":
            return "maintenance"
        return None

    inventory.register(app, admission_barrier)

    @app.get("/v1/hosts")
    async def hosts(request: Request):
        db = app.state.db
        org = auth(request, "read").org
        return {"hosts": inventory.fleet(db, org, barrier=admission_barrier())[2]}

    @app.get("/v1/hosts/{wid}")
    async def show_worker(request: Request, wid: Identifier):
        db = app.state.db
        w = db.one("SELECT * FROM workers WHERE id=? AND org=?", wid, auth(request, "read").org)
        if not w:
            raise ReplayError("unknown_worker", "Worker unavailable.", 404)
        return inventory.fleet(db, w["org"], row=w, barrier=admission_barrier())[2][0]

    @app.get("/v1/providers")
    async def providers(request: Request):
        return discovery(app.state.db, auth(request, "read").org)

    @app.get("/v1/devices")
    async def devices(request: Request, provider: ProviderName = "ios"):
        return discovery(app.state.db, auth(request, "read").org, provider)

    @app.get("/v1/sessions")
    async def sessions(request: Request):
        org = auth(request, "read").org
        db = app.state.db
        rows = db.all("SELECT * FROM leases WHERE org=? AND ended IS NULL ORDER BY queued", org)
        policy = db.one("SELECT * FROM organizations WHERE id=?", org)
        capacity = sum(
            json.loads(w["info"])["inventory"]["capacity"] for w in workers(db, org, True)
        )
        return {
            "sessions": [json.loads(r["info"]) for r in rows if r["info"]],
            "capacity": min(capacity, policy["capacity"]),
            "queued": sum(not r["ready"] for r in rows),
        }

    async def route(request, who, path, spec=None):
        broker = app.state.broker
        media = request.headers.get("content-type", "application/json").split(";")[0]
        if media not in (
            "application/zip",
            "application/octet-stream",
            "application/json",
            "application/vnd.android.package-archive",
        ):
            raise ReplayError("unsupported_media", "Unsupported media type.", 415)
        jid = broker.submit(
            who,
            request.method,
            path,
            dict(request.query_params),
            media,
            await request.body(),
            request.headers.get("idempotency-key"),
            spec,
        )
        request.state.job = jid
        j = await broker.wait(who, jid)
        headers = {"X-Job-ID": jid}
        if j["sha"]:
            headers["X-SHA256"] = j["sha"]
        return Response(
            j["output"],
            status_code=j["status"],
            headers=headers,
            media_type="image/jpeg"
            if j["sha"] and path.endswith("/preview")
            else "application/octet-stream"
            if j["sha"]
            else "application/json",
        )

    @app.post("/v1/prewarm", response_model=Warm, response_model_exclude_unset=True)
    async def prewarm(request: Request, spec: Placement):
        """Prepare one unused, organization-private mobile device. Requires run and fleet."""
        return await route(request, auth(request, "run", "fleet"), "prewarm", spec)

    @app.delete("/v1/prewarm", response_model=Released)
    async def cool(request: Request, host: Identifier | None = None):
        """Release only unclaimed devices on connected organization workers."""
        who = auth(request, "run", "fleet")
        db = app.state.db
        broker = app.state.broker
        jobs = []
        for row in workers(db, who.org):
            if (host and row["id"] != host) or not online(row, time.time()):
                continue
            info = json.loads(row["info"])
            profiles = info["inventory"]["warm_profiles"]
            if not info.get("supports_prewarm") or not profiles:
                continue
            spec = Placement(provider=profiles[0]["provider"], host=row["id"])
            jobs.append(
                broker.submit(who, "DELETE", "prewarm", {}, "application/json", b"", spec=spec)
            )
        released = 0
        for jid in jobs:
            job = await broker.wait(who, jid)
            if job["status"] != 200:
                return Response(
                    job["output"],
                    status_code=job["status"],
                    media_type="application/json",
                    headers={"X-Job-ID": jid},
                )
            released += Released.model_validate_json(job["output"]).released
        return Released(released=released)

    @app.post("/v1/sessions", status_code=201)
    async def create(request: Request, spec: Placement | None = None):
        return await route(request, auth(request, "run"), "sessions", spec or Placement())

    @app.api_route("/v1/sessions/{sid}", methods=["GET", "DELETE"], include_in_schema=False)
    async def session(request: Request, sid: Identifier):
        return await route(request, auth(request), f"sessions/{sid}")

    @app.api_route(
        "/v1/sessions/{sid}/{part:path}", methods=["GET", "POST", "DELETE"], include_in_schema=False
    )
    async def action(request: Request, sid: Identifier, part: str):
        return await route(request, auth(request), f"sessions/{sid}/{part}")

    if console:
        console = console.expanduser().resolve()
        if not (console / "index.html").is_file() or not (console / "assets").is_dir():
            raise ReplayError("invalid_console", "Provide the compiled site directory.")

        # Restrict the static fallback even for authenticated callers.
        @app.api_route("/{path:path}", methods=["GET", "HEAD"], include_in_schema=False)
        async def web(request: Request, path: str):
            if path == "replay":
                path = "index.html"
            if not PUBLIC.fullmatch("/" + path) or (gate and not gate.release.serves(path)):
                raise ReplayError("not_found", "Resource unavailable.", 404)
            return await static.get_response(path or "index.html", request.scope)

        static = StaticFiles(directory=str(console))
    contract.register(app)
    return app


def serve(
    folder: Path,
    port: int,
    console: Path | None = None,
    *,
    packages=None,
    pin=None,
    listeners=None,
    approved=None,
):
    import uvicorn

    if not 1 <= port <= 65535:
        raise ReplayError("invalid_port", "Choose an available loopback port.")
    telemetry.configure()
    config = uvicorn.Config(
        create_control(
            folder, console, packages=packages, pin=pin, listeners=listeners, approved=approved
        ),
        host="127.0.0.1",
        port=port,
        access_log=False,
        proxy_headers=False,
        ws="none",
        timeout_graceful_shutdown=12,
    )
    server = uvicorn.Server(config)
    if listeners:
        with listeners.bind() as sockets:
            server.run(sockets=sockets)
    else:
        server.run()
    if not server.started:
        raise ReplayError("startup_failed", "The private control plane did not start.", 409)
