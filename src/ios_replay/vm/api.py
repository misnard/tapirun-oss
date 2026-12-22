"""Authenticated loopback Compute node. A fleet may combine this with mobile nodes."""

from __future__ import annotations

import asyncio
import hmac
import io
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, FastAPI, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.security import HTTPBearer
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from .. import __version__
from .. import responses as out
from .._native import backend
from ..api import ERRORS, SESS, error_response
from ..catalog import Catalog, describe
from ..common import MIB, ReplayError
from ..compute import Command, ComputeCreate, Digest, File, GuestFile, Identifier, Lease, Snapshot
from ..config import Limits, token
from .channel import MAX_FILE
from .image import Image
from .node import Checkpoint, CommandInfo, Node, Output, Status

VM = SESS + "/vm"
BINARY = {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}


def organization(request: Request) -> str:
    tenant = request.headers.get("x-stackbrd-tenant", "direct")
    valid = (
        backend.vm_tenant(tenant)
        if backend is not None
        else (tenant == "direct" or re.fullmatch("org-[0-9a-f]{48}", tenant))
    )
    if not valid:
        raise ReplayError("invalid_tenant", "Invalid gateway identity.", 403)
    return tenant


def identity(sid: Identifier, request: Request) -> Lease:
    return Lease(organization=organization(request), session=sid)


Owner = Annotated[Lease, Depends(identity)]


def request_size(request: Request, credential: bytes) -> int | None:
    auth = request.headers.get("authorization", "").encode()
    size = request.headers.get("content-length", "")
    transfer = "transfer-encoding" in request.headers
    if backend is not None:
        return backend.vm_http_guard(
            auth, credential, request.method, request.url.path, size, transfer
        )
    if not hmac.compare_digest(auth, credential):
        raise ReplayError("unauthorized", "Invalid node credential.", 401)
    if request.method not in ("POST", "PUT", "PATCH"):
        return None
    if not re.fullmatch("[0-9]{1,10}", size) or transfer:
        raise ReplayError("length_required", "Set Content-Length.", 411)
    path = request.url.path
    limit = MAX_FILE if path.endswith("/files") else 3 * MIB if path.endswith("/commands") else 8192
    if int(size) > limit:
        raise ReplayError("body_too_large", "Request too large.", 413)
    return int(size)


def create_compute(node: Node, secret: str) -> FastAPI:
    credential = b"Bearer " + secret.encode()

    @asynccontextmanager
    async def lifespan(app):
        await run_in_threadpool(node.start)
        try:
            yield
        finally:
            await run_in_threadpool(node.close)

    app = FastAPI(
        title="Tapirun Compute",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        lifespan=lifespan,
        description="A private Linux VM per lease. Commands run in the guest only.",
    )
    api = APIRouter(
        prefix="/v1", dependencies=[Depends(HTTPBearer(auto_error=False))], responses=ERRORS
    )

    @app.middleware("http")
    async def guard(request: Request, call_next):
        try:
            size = request_size(request, credential)
        except ReplayError as exc:
            return error_response(exc)
        if size is not None:
            try:
                async with asyncio.timeout(min(60, node.limits.upload)):
                    if len(await request.body()) != size:
                        return error_response(
                            ReplayError("invalid_length", "Incomplete body.", 400)
                        )
            except (TimeoutError, ClientDisconnect):
                return error_response(ReplayError("request_timeout", "Incomplete body.", 408))
        result = await call_next(request)
        result.headers["cache-control"] = "private, no-store"
        result.headers["x-content-type-options"] = "nosniff"
        return result

    @app.exception_handler(ReplayError)
    async def failure(request, exc):
        return error_response(exc)

    @app.exception_handler(RequestValidationError)
    async def invalid(request, exc):
        return error_response(
            ReplayError("invalid_request", "Check parameters and guest paths.", 422)
        )

    @api.get("/providers")
    def providers() -> Catalog:
        return describe({"vm"} if node.enabled() else set(), compute=True)

    @api.get("/doctor")
    def doctor():
        return {"ok": node.enabled(), "compute": node.probe}

    @api.get("/devices")
    def devices(provider: Literal["vm"]) -> out.Catalog:
        if not node.enabled():
            raise ReplayError("provider_unavailable", "Requalify this host.", 409)
        return out.Catalog(
            runtimes=[
                out.Runtime(
                    id=node.image.sha256,
                    version="13",
                    abi=node.image.abi,
                    models=[out.DeviceType(id=node.image.model, name=node.image.model)],
                )
            ]
        )

    @api.get("/stats")
    def stats() -> out.Resources:
        return out.Resources(**node.stats())

    @api.get("/sessions")
    def sessions() -> out.Leases:
        return out.Leases(**node.inventory())

    @api.post("/sessions", status_code=201, response_model=out.Created)
    def create(spec: ComputeCreate, request: Request):
        """Select provider vm. The operator pins the image and network policy."""
        return node.create(organization(request), spec)

    @api.get(SESS, response_model=out.Lease)
    def show(owner: Owner):
        with node.lock:
            return node._slot(owner).brief(node.machine)

    @api.delete(SESS, response_model=out.Lease)
    def release(owner: Owner):
        return node.release(owner)

    @api.get(VM)
    def status(owner: Owner) -> Status:
        return node.status(owner)

    @api.post(VM + "/commands", status_code=202)
    def start(owner: Owner, command: Command) -> CommandInfo:
        """Start once. Inspect status after a lost response. Stdin is base64."""
        return node.execute(owner, command)

    @api.get(VM + "/commands/{cmd}")
    def output(
        owner: Owner,
        cmd: Identifier,
        out: int = Query(0, ge=0),
        err: int = Query(0, ge=0),
        wait: float = Query(0, ge=0, le=2),
    ) -> Output:
        """Read a bounded slice of each stream using byte offsets and optional long polling."""
        return node.read(owner, cmd, out, err, wait)

    @api.delete(VM + "/commands/{cmd}")
    def interrupt(owner: Owner, cmd: Identifier) -> CommandInfo:
        """Request cancellation and continue reading until done."""
        return node.interrupt(owner, cmd)

    @api.post(VM + "/files", openapi_extra={"requestBody": {"required": True, "content": BINARY}})
    async def upload(owner: Owner, path: GuestFile, sha256: Digest, request: Request) -> File:
        """Send an exact regular file of up to 16 MiB under /work."""
        data = await request.body()
        file = File(path=path, sha256=sha256, size=len(data))
        with node.operation(owner, "upload"):
            await run_in_threadpool(node.driver.upload, owner, file, io.BytesIO(data))
        return file

    @api.get(
        VM + "/files",
        response_class=Response,
        responses={
            200: {"content": BINARY, "headers": {"X-SHA256": {"schema": {"type": "string"}}}}
        },
    )
    def download(owner: Owner, path: GuestFile):
        """The client must verify Content-Length and X-SHA256 before publishing."""
        with node.operation(owner, "download"):
            buffer = io.BytesIO()
            meta = node.driver.download(owner, path, buffer)
        return Response(
            buffer.getvalue(),
            media_type="application/octet-stream",
            headers={"X-SHA256": meta.sha256},
        )

    @api.post(VM + "/snapshots")
    def snapshot(owner: Owner) -> Checkpoint:
        """Replace the private cold checkpoint of /work. Linux reboots."""
        with node.operation(owner, "snapshot"):
            snap = node.driver.snapshot(owner)
        return Checkpoint(id=snap.id)

    @api.post(VM + "/snapshots/{checkpoint}/restore")
    def restore(owner: Owner, checkpoint: Identifier) -> Status:
        """Restore only the current authenticated checkpoint of this lease."""
        with node.operation(owner, "restore"):
            snap = Snapshot(owner=owner, id=checkpoint, image_sha256=node.image.sha256)
            node.driver.restore(owner, snap)
        return node.status(owner)

    app.include_router(api)
    return app


def serve(image: Path, sha256: str, root: Path, port: int):
    import uvicorn

    if not 1 <= port <= 65535:
        raise ReplayError("usage", "Choose a loopback port.", 400)
    node = Node(root, Image.verify(image, sha256), Limits.from_env())
    uvicorn.run(
        create_compute(node, token(create=True)),
        host="127.0.0.1",
        port=port,
        access_log=False,
        proxy_headers=False,
        ws="none",
    )
