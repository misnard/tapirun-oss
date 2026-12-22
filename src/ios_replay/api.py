"""Private REST transport. Handlers only accept session IDs, never Simulator UDIDs."""

import asyncio
import hmac
import json
import logging
import os
import re
import tempfile
from collections.abc import Iterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Query, Request
from fastapi.concurrency import contextmanager_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPBearer
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from . import __version__
from . import responses as out
from .android.sdk import SDK
from .apps import MAX_ARCHIVE, archive, product, products
from .catalog import Catalog, host_doctor
from .common import MIB, ReplayError, home
from .config import Limits, token
from .journal import CONTENT_TYPES, artifact, listing
from .models import Action, Application, Create, Product, ProviderName, Recording, Replay, Share
from .provider import Provider
from .report import report
from .simctl import catalog
from .storage import Local, revision, share

log = logging.getLogger(__name__)
APK = "application/vnd.android.package-archive"
ZIP_BODY = {
    "requestBody": {
        "required": True,
        "content": {
            typ: {"schema": {"type": "string", "format": "binary"}}
            for typ in ("application/zip", APK)
        },
    }
}
SESS = "/sessions/{sid}"
FILE_RESPONSES = {
    200: {
        "description": "Complete artifact",
        "content": {
            t: {"schema": {"type": "string", "format": "binary"}} for t in CONTENT_TYPES.values()
        },
    },
    206: {"description": "Partial content for a byte range"},
}
ERRORS = {
    401: {"model": out.Failure, "description": "Invalid bearer token"},
    422: {"model": out.Failure, "description": "Invalid request or unsupported device"},
    "default": {"model": out.Failure, "description": "Stable provider error code and message"},
}


def error_response(exc: ReplayError) -> JSONResponse:
    headers = {"WWW-Authenticate": "Bearer"} if exc.status == 401 else {}
    return JSONResponse(exc.payload(), status_code=exc.status, headers=headers)


def create_app(provider: Provider, secret: str) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app):
        await run_in_threadpool(provider.start)
        try:
            yield
        finally:
            await run_in_threadpool(provider.close)

    app = FastAPI(
        title="Tapirun",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        description="Private iOS and Android sessions. Coordinates use iOS points or Android pixels. Upload one zipped simulator .app or one APK. After deletion only retained artifacts can be read.",
    )
    links = Local(secret)
    api = APIRouter(
        prefix="/v1", dependencies=[Depends(HTTPBearer(auto_error=False))], responses=ERRORS
    )

    @app.middleware("http")
    async def guard(request: Request, call_next):
        # Authenticate before reading a body, including ZIP uploads and /openapi.json.
        authorization = request.headers.get("authorization", "")
        signed_route = request.method == "GET" and re.fullmatch(
            r"/share/[a-f0-9]{32}/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,126}", request.url.path
        )
        if not signed_route and not hmac.compare_digest(
            authorization.encode(), b"Bearer " + secret.encode()
        ):
            return error_response(
                ReplayError("unauthorized", "A valid bearer token is required.", 401)
            )
        if request.method in ("POST", "PUT", "PATCH"):
            size = request.headers.get("content-length")
            if (
                size is None
                or not size.isdecimal()
                or len(size) > 12
                or "transfer-encoding" in request.headers
            ):
                return error_response(ReplayError("length_required", "Set Content-Length.", 411))
            limit = MAX_ARCHIVE if request.url.path.endswith("/install") else MIB
            if int(size) > limit:
                return error_response(
                    ReplayError("body_too_large", f"Body exceeds {limit // MIB} MiB.", 413)
                )
            if limit == MIB and int(size):
                # Starlette replays the cached JSON body to the route. ZIPs stay streamed.
                try:
                    async with asyncio.timeout(min(30, provider.limits.upload)):
                        await request.body()
                except TimeoutError:
                    return error_response(
                        ReplayError("request_timeout", "Request body timed out.", 408)
                    )
                except ClientDisconnect:
                    return error_response(
                        ReplayError("disconnected", "Incomplete request body.", 400)
                    )
        response = await call_next(request)
        response.headers["Cache-Control"] = "private, no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.exception_handler(ReplayError)
    async def replay_error(request, exc):
        return error_response(exc)

    @app.exception_handler(RequestValidationError)
    async def validation(request, exc):
        # Pydantic errors normally include the rejected input, including typed text.
        issue = exc.errors()[0]
        field = ".".join(map(str, issue.get("loc", ())))
        return error_response(ReplayError("invalid_request", f"{field}: {issue['msg']}"[:400], 422))

    @app.exception_handler(Exception)
    async def unexpected(request, exc):
        log.error("Request failed (%s)", type(exc).__name__)
        return error_response(
            ReplayError("internal", "Internal provider failure. Check the host daemon.", 500)
        )

    @api.get("/providers", tags=["Host"], response_model=Catalog)
    def providers():
        """Configured backends and supported actions. Use sessions for free capacity."""
        return provider.registry.catalog()

    @api.get("/doctor", tags=["Host"], response_model=out.Diagnosis)
    def check_host() -> dict:
        return host_doctor()

    @api.get(
        "/devices", tags=["Host"], response_model=out.Catalog, response_model_exclude_unset=True
    )
    def devices(kind: Annotated[ProviderName, Query(alias="provider")] = "ios") -> dict:
        """Installed runtimes and supported profiles. Never lists personal devices."""
        if not provider.registry.supports(kind):
            raise ReplayError("provider_unavailable", f"{kind} unavailable on this host.", 409)
        return {"runtimes": SDK.detect().inventory() if kind == "android" else catalog()}

    @api.get(
        "/stats", tags=["Host"], response_model=out.Resources, response_model_exclude_unset=True
    )
    def stats() -> dict:
        return provider.stats()

    @api.post(
        "/prewarm", tags=["Sessions"], response_model=out.Warm, response_model_exclude_unset=True
    )
    def prewarm(options: Create):
        """Reserve one fresh device until a matching creation or expiry."""
        return provider.create(options, reserve=True)

    @api.delete("/prewarm", tags=["Sessions"], response_model=out.Released)
    def cool():
        """Release only unclaimed devices."""
        return provider.cool()

    @api.get(
        "/sessions", tags=["Sessions"], response_model=out.Leases, response_model_exclude_unset=True
    )
    def list_sessions() -> dict:
        return provider.list()

    @api.post(
        "/sessions",
        status_code=201,
        tags=["Sessions"],
        response_model=out.Created,
        response_model_exclude_unset=True,
        responses={
            429: {"model": out.Failure, "description": "No slot available or queue timeout"},
            507: {"model": out.Failure, "description": "Insufficient disk space"},
        },
    )
    def create_session(options: Create | None = None) -> dict:
        """Wait for a slot, create a new device and return once its UI runner is ready."""
        return provider.create(options or Create())

    @api.get(SESS, tags=["Sessions"], response_model=out.Lease, response_model_exclude_unset=True)
    def session_info(sid: str) -> dict:
        return provider.get(sid).info()

    @api.delete(
        SESS, tags=["Sessions"], response_model=out.Lease, response_model_exclude_unset=True
    )
    def delete_session(sid: str) -> dict:
        """Release only this session's device. Stop recording before deletion to save the MP4."""
        return provider.destroy(sid)

    @api.post(
        SESS + "/boot",
        tags=["Sessions"],
        response_model=out.Lease,
        response_model_exclude_unset=True,
    )
    def boot(sid: str) -> dict:
        with provider.use(sid) as s, provider.boot_slot():
            return s.boot()

    @api.post(
        SESS + "/shutdown",
        tags=["Sessions"],
        response_model=out.Lease,
        response_model_exclude_unset=True,
    )
    def shutdown(sid: str) -> dict:
        with provider.use(sid) as s:
            return s.shutdown()

    @api.get("/products", tags=["Apps"], response_model=out.Products)
    def builds() -> dict:
        """List the simulator builds in IOS_REPLAY_APPS_DIR. Empty by default."""
        return {
            "products": [
                {"name": name, "bundle": bundle} for name, (_, bundle) in products().items()
            ]
        }

    @api.post(SESS + "/install-product", tags=["Apps"], response_model=Application)
    def install_product(sid: str, build: Product) -> dict:
        """Install by exact catalog name without sending the Mac's build through the client."""
        with provider.use(sid) as s:
            if s.provider_name != "ios":
                raise ReplayError(
                    "unsupported_action", "Use the APK upload endpoint for Android.", 422
                )
            with archive(product(build.name)) as source:
                return s.install(source, reserve=os.fstat(source.fileno()).st_size)

    @api.post(SESS + "/install", tags=["Apps"], openapi_extra=ZIP_BODY, response_model=Application)
    async def install(sid: str, request: Request) -> dict:
        """Send a zipped simulator .app or a standalone Android APK with Content-Length (512 MiB max)."""
        content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
        if content_type not in ("application/zip", APK):
            raise ReplayError(
                "zip_required",
                "Send application/zip or application/vnd.android.package-archive bytes.",
                415,
            )
        size = int(request.headers["content-length"])
        # A single upload can reserve a session. The deadline bounds both its lock
        # and its unlinked temporary file, including for a stalled connection.
        async with contextmanager_in_threadpool(provider.use(sid)) as session:
            if (session.provider_name == "android") != (content_type == APK):
                raise ReplayError(
                    "wrong_platform", "Use an APK for Android and an app ZIP for iOS.", 415
                )
            await run_in_threadpool(session.check_space, size)
            with tempfile.TemporaryFile(dir=provider.base) as temp:
                received = 0
                try:
                    async with asyncio.timeout(provider.limits.upload):
                        async for chunk in request.stream():
                            received += len(chunk)
                            if received > size:
                                raise ReplayError(
                                    "body_too_large", "Maximum upload size exceeded.", 413
                                )
                            await run_in_threadpool(temp.write, chunk)
                except ClientDisconnect as exc:
                    raise ReplayError(
                        "disconnected", "Upload cancelled before installation.", 400
                    ) from exc
                except TimeoutError as exc:
                    raise ReplayError("upload_timeout", "Upload deadline exceeded.", 408) from exc
                if received != size:
                    raise ReplayError(
                        "incomplete_upload", "Upload size differs from Content-Length.", 400
                    )
                temp.seek(0)
                return await run_in_threadpool(session.install, temp, reserve=size)

    @api.post(SESS + "/uninstall", tags=["Apps"], response_model=Application)
    def uninstall(sid: str, app: Application) -> dict:
        """Only remove packages installed by this lease."""
        with provider.use(sid) as s:
            return s.uninstall(app.bundle)

    @api.post(SESS + "/launch", tags=["Apps"], response_model=out.Launched)
    def launch(sid: str, app: Application) -> dict:
        with provider.use(sid) as s:
            return s.launch(app.bundle)

    @api.post(SESS + "/stop", tags=["Apps"], response_model=out.Stopped)
    def stop(sid: str, app: Application | None = None) -> dict:
        with provider.use(sid) as s:
            return s.stop(app.bundle if app else None)

    @api.post(SESS + "/reset", tags=["Apps"], response_model=out.Launched)
    def reset(sid: str, app: Application | None = None) -> dict:
        """Reset a session upload and launch it. Android clears package data."""
        with provider.use(sid) as s:
            return s.reset(app.bundle if app else None)

    @api.get(
        SESS + "/inspect",
        tags=["Automation"],
        response_model=out.CompactTree | out.Tree,
        response_model_exclude_unset=True,
    )
    def inspect_ui(sid: str, full: bool = False, limit: int = Query(80, ge=1, le=500)) -> dict:
        """Compact on-screen nodes, or the full hierarchical accessibility tree."""
        with provider.use(sid) as s:
            return s.inspect(full, limit)

    @api.post(
        SESS + "/actions",
        tags=["Automation"],
        response_model=out.ActionResult,
        response_model_exclude_unset=True,
    )
    def action(sid: str, step: Action) -> dict:
        """Tap, long press, swipe, scroll, type, key, wait for an AX selector, or save a screenshot."""
        with provider.use(sid) as s:
            return s.action(step)

    @api.get(
        SESS + "/logs", tags=["Apps"], response_model=out.Logs, response_model_exclude_unset=True
    )
    def logs(sid: str, lines: int = Query(100, ge=1, le=1000), unified: bool = False) -> dict:
        """Read the current app's process status and console. Optionally add simulator unified logs."""
        with provider.use(sid) as s:
            return s.logs(lines, unified)

    @api.post(SESS + "/record/start", tags=["Video"], response_model=out.Started)
    def record_start(sid: str, options: Recording | None = None) -> dict:
        with provider.use(sid) as s:
            return s.start_recording(options or Recording())

    @api.post(SESS + "/record/stop", tags=["Video"], response_model=out.Movie)
    def record_stop(sid: str) -> dict:
        """Finish recording and return MP4, thumbnail, actions JSON and metadata descriptors."""
        with provider.use(sid) as s:
            return s.stop_recording()

    @api.post(SESS + "/replay", tags=["Video"], response_model=out.Movie)
    def replay(sid: str, plan: Replay) -> dict:
        """Run and record up to 200 actions on the foreground app, initially in the expected state."""
        with provider.use(sid) as s:
            return s.replay(plan)

    @api.post(SESS + "/report", tags=["Artifacts"], response_model=out.Report)
    def session_report(sid: str) -> dict:
        """Generate a self-contained HTML report with videos, screenshots and a seekable timeline."""
        with provider.use(sid) as s:
            return report(s)

    @api.get(SESS + "/artifacts", tags=["Artifacts"], response_model=out.Artifacts)
    def artifacts(sid: str) -> dict:
        return {"artifacts": listing(provider.files(sid))}

    def download_revision(sid: str, name: str) -> Iterator[Path]:
        with revision(artifact(provider.files(sid), name)) as path:
            yield path

    @api.get(
        SESS + "/artifacts/{name}",
        tags=["Artifacts"],
        response_class=FileResponse,
        responses=FILE_RESPONSES,
    )
    def download(path: Annotated[Path, Depends(download_revision)]) -> FileResponse:
        """Download a retained file, including after device deletion. Supports HTTP Range."""
        return FileResponse(path, media_type=CONTENT_TYPES[path.suffix], filename=path.name)

    @api.post(SESS + "/artifacts/{name}/share", tags=["Artifacts"], response_model=out.Link)
    def share_artifact(sid: str, name: str, options: Share | None = None) -> dict:
        """Sign a relative local URL, or explicitly copy to the configured private bucket."""
        with revision(artifact(provider.files(sid), name)) as path:
            return share(links, sid, path, options or Share())

    def signed_revision(
        sid: str, name: str, v: str, expires: int, signature: str
    ) -> Iterator[Path]:
        links.verify(sid, name, v, expires, signature)
        # A request-scoped yield dependency lives until the response is sent.
        with revision(artifact(provider.files(sid), name)) as path:
            yield links.resolve(path.parent, name, v)

    @app.get(
        "/share/{sid}/{name}",
        tags=["Artifacts"],
        response_class=FileResponse,
        responses={
            **FILE_RESPONSES,
            403: {"model": out.Failure},
            410: {"model": out.Failure},
            422: {"model": out.Failure},
        },
    )
    def signed_download(path: Annotated[Path, Depends(signed_revision)]) -> FileResponse:
        """Fetch only the signed file revision before expiry. No bearer token required."""
        return FileResponse(
            path,
            media_type=CONTENT_TYPES[path.suffix],
            filename=path.name,
            content_disposition_type="inline",
        )

    app.include_router(api)
    return app


def serve(host: str, port: int, *, json_events: bool = False) -> None:
    import uvicorn

    if host not in ("127.0.0.1", "::1"):
        raise ReplayError("unsafe_bind", "Bind to 127.0.0.1 or ::1. Use SSH for remote access.")
    provider = Provider(home(), Limits.from_env())
    app = create_app(provider, token(create=True))

    class Server(uvicorn.Server):
        async def startup(self, sockets=None):
            await super().startup(sockets=sockets)
            # Lifespan startup alone does not guarantee that the port was bound.
            if json_events and self.started:
                address = f"[{host}]" if ":" in host else host
                bound = self.servers[0].sockets[0].getsockname()[1]
                print(
                    json.dumps({"event": "ready", "url": f"http://{address}:{bound}"}), flush=True
                )

    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        access_log=False,
        proxy_headers=False,
        timeout_keep_alive=10,
        limit_concurrency=64,
        ws="none",
    )
    server = Server(config)
    try:
        server.run()
    except KeyboardInterrupt:
        if not server.started:
            raise
    except SystemExit as exc:
        raise ReplayError(
            "bind_failed", "Cannot start listener. Check the Mac address and port.", 503
        ) from exc
    if not server.started:
        raise ReplayError("startup_failed", "Cannot start provider. Check the Mac daemon log.", 503)
