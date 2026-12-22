"""Single-process private scheduler over independent loopback tunnels."""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import hashlib
import hmac
import math
import re
import sqlite3
import time
from collections import Counter, defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import Field, model_validator

from ._native import backend
from .catalog import FLEET_CAPABILITIES, VM_CAPABILITIES, enabled
from .catalog import Catalog as Providers
from .common import MIB, SESSION_ID, ReplayError
from .config import keygen as keygen
from .fleet_routing import Host, capabilities, merge_devices
from .models import Create, Model
from .responses import Catalog, Created, Leases


class Node(Model):
    port: int = Field(ge=1, le=65535)
    token_file: Path


class Organization(Model):
    keys: list[Path] = Field(default_factory=list)
    key_sha256: list[Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]] = Field(default_factory=list)
    nodes: list[str] = Field(min_length=1)
    capacity: int = Field(ge=1, le=128)
    queue: int = Field(default=8, ge=0, le=128)
    cents_per_minute: int = Field(default=0, ge=0, le=100000)


class Config(Model):
    nodes: dict[str, Node] = Field(min_length=1)
    organizations: dict[str, Organization] = Field(min_length=1)

    @model_validator(mode="after")
    def unique(self):
        if len({n.port for n in self.nodes.values()}) != len(self.nodes):
            raise ValueError("Duplicate provider port.")
        for org in self.organizations.values():
            if not org.keys and not org.key_sha256:
                raise ValueError(
                    "An organization needs at least one private key or client fingerprint."
                )
            if not set(org.nodes) <= self.nodes.keys() or len(set(org.nodes)) != len(org.nodes):
                raise ValueError("Check organization nodes.")
        return self


def fingerprint(header: bytes) -> str:
    if backend is not None:
        return backend.bearer_fingerprint(header)
    if not re.fullmatch(rb"Bearer [A-Za-z0-9_-]{32,128}", header):
        return ""
    return hashlib.sha256(header[7:]).hexdigest()


def secret(path: Path) -> bytes:
    if not path.is_absolute() or path.is_symlink() or path.stat().st_mode & 0o077:
        raise ReplayError("bad_key", "Use absolute, private 0600 key files.")
    value = path.read_bytes().strip()
    if not re.fullmatch(rb"[A-Za-z0-9_-]{32,128}", value):
        raise ReplayError("bad_key", "Generate a private key with keygen.")
    return b"Bearer " + value


class Ledger:
    def __init__(self, path: Path):
        self.db = sqlite3.connect(path)
        self.db.execute("""CREATE TABLE IF NOT EXISTS leases
            (id TEXT PRIMARY KEY, org TEXT, node TEXT, start REAL, end REAL)""")

    def start(self, sid, org, node):
        with self.db:
            self.db.execute(
                "INSERT INTO leases VALUES(?,?,?,?,NULL)", (sid, org, node, time.time())
            )

    def finish(self, sid):
        with self.db:
            self.db.execute(
                "UPDATE leases SET end=? WHERE id=? AND end IS NULL", (time.time(), sid)
            )

    def owner(self, sid, org):
        row = self.db.execute("SELECT node FROM leases WHERE id=? AND org=?", (sid, org)).fetchone()
        return row[0] if row else None

    def usage(self, org, rate):
        now = time.time()
        rows = self.db.execute("SELECT start,end FROM leases WHERE org=?", (org,)).fetchall()
        minutes = sum(max(1, math.ceil(((end or now) - start) / 60)) for start, end in rows)
        return {
            "organization": org,
            "mode": "test",
            "sessions": len(rows),
            "active": sum(end is None for _, end in rows),
            "minutes": minutes,
            "cents_per_minute": rate,
            "estimated_cents": minutes * rate,
        }


# Only the subset necessary for remote, untrusted clients. No provider keys,
# local build catalog, host file paths or signed links cross the gateway.
ROUTE = re.compile(
    r"(?:vm(?:/files|/commands(?:/[a-f0-9]{32})?|/snapshots(?:/[a-f0-9]{32}/restore)?)?|boot|shutdown|install|uninstall|launch|stop|reset|inspect|actions|logs|record/(?:start|stop)|replay|report|artifacts(?:/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,126})?)"
)


def create_fleet(config: Config, folder: Path) -> FastAPI:
    auth = {k: secret(n.token_file) for k, n in config.nodes.items()}
    keys = [
        (digest, name, path)
        for name, org in config.organizations.items()
        for digest, path in [
            *((x, None) for x in org.key_sha256),
            *((fingerprint(secret(path)), path) for path in org.keys),
        ]
    ]
    if len({fingerprint(v) for v in auth.values()} | {k for k, _, _ in keys}) != len(auth) + len(
        keys
    ):
        raise ReplayError(
            "bad_key", "Use separate credentials for every provider and organization key."
        )

    def authenticate(credential):
        for value, name, path in keys:
            if hmac.compare_digest(value, credential):
                # Deleting or rotating a key file revokes even a polling terminal.
                try:
                    if path is None or hmac.compare_digest(fingerprint(secret(path)), credential):
                        return name
                except (OSError, ReplayError):
                    return None
        return None

    pending = Counter()
    allocating = Counter()
    queues = defaultdict(deque)

    @asynccontextmanager
    async def lifespan(app):
        folder.mkdir(parents=True, mode=0o700, exist_ok=True)
        with (folder / "gateway.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            app.state.ledger = Ledger(folder / "usage.sqlite")
            try:
                async with httpx.AsyncClient(
                    timeout=600, trust_env=False, follow_redirects=False
                ) as client:
                    app.state.http = client
                    collector = asyncio.create_task(reconcile())
                    try:
                        yield
                    finally:
                        collector.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            await collector
            finally:
                app.state.ledger.db.close()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    def upstream(node, path):
        return f"http://127.0.0.1:{config.nodes[node].port}/v1/{path}"

    async def query(node, path, model, **params):
        try:
            r = await app.state.http.get(
                upstream(node, path),
                headers={"Authorization": auth[node]},
                params=params,
                timeout=5,
            )
            r.raise_for_status()
            return model.model_validate_json(r.content)
        except (httpx.HTTPError, ValueError):
            return None

    async def snapshot(node, kind=None, discover=False):
        if discover:
            inventory, providers = await asyncio.gather(
                query(node, "sessions", Leases), query(node, "providers", Providers)
            )
            if inventory is None or providers is None:
                return None
            enabled_here = {
                p.id: p
                for p in providers.providers
                if p.status == "enabled"
                and p.id in FLEET_CAPABILITIES
                and (p.id != "vm" or set(VM_CAPABILITIES) <= set(p.capabilities))
            }
        else:
            inventory = await query(node, "sessions", Leases)
            if inventory is None:
                return None
            enabled_here = {}
        host = Host(node, inventory, enabled_here)
        if kind in enabled_here:
            host.devices = await query(node, "devices", Catalog, provider=kind)
            if host.devices is None:
                return None
        return host

    async def observe(nodes, kind=None, discover=False):
        before = time.time()
        results = await asyncio.gather(*(snapshot(n, kind, discover) for n in nodes))
        online = [h for h in results if h is not None]
        ledger = app.state.ledger
        # Ignore leases opened while this inventory was in flight. Never infer
        # release from a timeout, invalid payload or disconnected tunnel.
        for host in online:
            active = {s.id for s in host.inventory.sessions}
            rows = ledger.db.execute(
                "SELECT id FROM leases WHERE node=? AND end IS NULL AND start<=?",
                (host.name, before),
            ).fetchall()
            for (sid,) in rows:
                if sid not in active:
                    ledger.finish(sid)
        return online, len(nodes) - len(online)

    async def reconcile():
        while True:
            await asyncio.sleep(30)
            await observe(config.nodes)

    def queued(org):
        return sum(len(q) for (tenant, _), q in queues.items() if tenant == org)

    async def acquire(org, spec, request):
        kind = enabled(spec, FLEET_CAPABILITIES)
        policy = config.organizations[org]
        ticket = object()
        fifo = queues[org, kind]
        # A queue of zero disables waiting, including run's default wait_seconds.
        # It must still be possible to take a slot that is available immediately.
        if fifo and (not spec.wait_seconds or queued(org) >= policy.queue):
            raise ReplayError("queue_full", "Organization request queue is full.", 429)
        fifo.append(ticket)
        deadline = time.monotonic() + spec.wait_seconds
        try:
            while True:
                if await request.is_disconnected():
                    raise ReplayError("disconnected", "Caller left the queue.", 499)
                status, code, detail = 429, "capacity", "No available slot."
                if fifo[0] is ticket:
                    hosts, offline = await observe(policy.nodes, kind, True)
                    supported = [h for h in hosts if kind in h.providers]
                    matches = [
                        (rank, h.name)
                        for h in supported
                        if (rank := h.rank(spec, allocating[h.name])) is not None
                    ]
                    # Single event loop. No await between the budget check and the reservation.
                    usage = app.state.ledger.usage(org, policy.cents_per_minute)
                    if usage["active"] + pending[org] >= policy.capacity:
                        code, detail = "quota", "Organization session limit reached."
                    elif matches and max(matches)[0][1] > 0:
                        node = max(matches)[1]
                        allocating[node] += 1
                        pending[org] += 1
                        return node
                    elif not matches:
                        if offline:
                            status, code, detail = (
                                503,
                                "provider_offline",
                                "No compatible online host.",
                            )
                        elif not supported:
                            raise ReplayError(
                                "provider_unavailable",
                                f"{kind} unavailable for this organization.",
                                409,
                            )
                        else:
                            raise ReplayError(
                                "device_unavailable",
                                "No matching device or runtime on the permitted hosts.",
                                422,
                            )
                remaining = deadline - time.monotonic()
                if remaining > 0 and queued(org) > policy.queue:
                    raise ReplayError("queue_full", "Organization request queue is full.", 429)
                if remaining <= 0:
                    if spec.wait_seconds and status == 429:
                        raise ReplayError(
                            "queue_timeout", "No slot before the requested deadline.", 429
                        )
                    raise ReplayError(code, detail, status)
                await asyncio.sleep(min(remaining, 0.5))
        finally:
            fifo.remove(ticket)

    @app.exception_handler(ReplayError)
    async def failure(request, exc):
        return JSONResponse(exc.payload(), status_code=exc.status)

    @app.exception_handler(httpx.HTTPError)
    async def unavailable(request, exc):
        return JSONResponse(
            {"error": {"code": "provider_offline", "message": "Check provider before retrying."}},
            status_code=503,
        )

    @app.api_route("/v1/{path:path}", methods=["GET", "POST", "DELETE"])
    async def gateway(path: str, request: Request):
        credential = fingerprint(request.headers.get("authorization", "").encode())
        org = authenticate(credential)
        if org is None:
            raise ReplayError("unauthorized", "Invalid API key.", 401)
        # Only the gateway derives the tenant header. Never forward a client value.
        tenant = "org-" + hashlib.sha256(org.encode()).hexdigest()[:48]
        policy = config.organizations[org]
        ledger = app.state.ledger
        client = app.state.http
        method = request.method
        length = request.headers.get("content-length", "0")
        limit = MIB
        if path.endswith("/install"):
            limit = 512 * MIB
        elif path.endswith("/vm/files"):
            limit = 16 * MIB
        elif path.endswith("/vm/commands"):
            limit = 3 * MIB
        if (
            "transfer-encoding" in request.headers
            or not re.fullmatch(r"[0-9]{1,10}", length)
            or int(length) > limit
        ):
            raise ReplayError("invalid_body", "Invalid request size.", 413)
        if path in ("providers", "doctor", "devices", "sessions", "usage", "stats"):
            if method == "POST" and path == "sessions":
                try:
                    spec = Create.model_validate_json(await request.body() or b"{}")
                except ValueError as exc:
                    raise ReplayError("invalid_arguments", "Check device options.", 422) from exc
                start = time.monotonic()
                node = await acquire(org, spec, request)
                try:
                    if authenticate(credential) != org:
                        raise ReplayError("unauthorized", "API key revoked during admission.", 401)
                    # An interrupted upstream POST may have succeeded. Never duplicate it.
                    options = spec.model_dump(
                        exclude_defaults=True, exclude_none=True, exclude={"wait_seconds"}
                    )
                    response = await client.post(
                        upstream(node, "sessions"),
                        headers={"Authorization": auth[node], "X-Stackbrd-Tenant": tenant},
                        json=options,
                    )
                    try:
                        data = response.json()
                        if response.is_success:
                            created = Created.model_validate(data)
                            if created.provider != (spec.provider or "ios"):
                                raise ValueError("Wrong lease type")
                            ledger.start(created.id, org, node)
                            data["queue_ms"] = max(
                                created.queue_ms,
                                round((time.monotonic() - start) * 1000)
                                - (0 if created.prewarmed else created.ready_ms or 0),
                            )
                    except ValueError as exc:
                        raise ReplayError(
                            "provider_protocol",
                            "Invalid response from the host. Check its inventory.",
                            502,
                        ) from exc
                    return JSONResponse(data, status_code=response.status_code)
                finally:
                    pending[org] -= 1
                    allocating[node] -= 1
            if method != "GET":
                raise ReplayError("method", "Method unavailable.", 405)
            if path in ("providers", "doctor", "devices"):
                kind = request.query_params.get("provider", "ios") if path == "devices" else None
                if kind is not None and kind not in FLEET_CAPABILITIES:
                    raise ReplayError("provider_unavailable", "Unsupported provider.", 409)
                hosts, offline = await observe(policy.nodes, kind, True)
                catalog = capabilities(hosts)
                if path == "providers":
                    return catalog
                if path == "doctor":
                    return {
                        "ok": any(h.providers for h in hosts),
                        "hosts": len(hosts),
                        "offline": offline,
                        "providers": catalog.providers,
                    }
                if not any(h.devices is not None for h in hosts):
                    if offline:
                        raise ReplayError("provider_offline", "No compatible online host.", 503)
                    raise ReplayError(
                        "provider_unavailable", "Provider unavailable for this organization.", 409
                    )
                return merge_devices(hosts)
            hosts, offline = await observe(policy.nodes)
            visible = [
                s.model_dump(exclude_unset=True)
                for host in hosts
                for s in host.inventory.sessions
                if ledger.owner(s.id, org) == host.name
            ]
            usage = ledger.usage(org, policy.cents_per_minute)
            if path == "usage":
                return {**usage, "pending": pending[org], "queued": queued(org), "offline": offline}
            capacity = sum(h.inventory.capacity for h in hosts)
            result = {
                "sessions": visible,
                "capacity": min(capacity, policy.capacity),
                "queued": queued(org) + pending[org],
                "offline": offline,
            }
            if path == "stats":
                result.update(usage=usage, hosts=len(hosts))
            return result
        parts = path.split("/", 2)
        sid = parts[1] if len(parts) > 1 else ""
        if (
            parts[0] != "sessions"
            or not SESSION_ID.fullmatch(sid)
            or (len(parts) == 3 and not ROUTE.fullmatch(parts[2]))
        ):
            raise ReplayError("not_found", "Route unavailable.", 404)
        node = ledger.owner(sid, org)
        if node not in policy.nodes:
            raise ReplayError("unknown_session", "Session unavailable.", 404)
        headers = {"Authorization": auth[node], "X-Stackbrd-Tenant": tenant}
        body = None
        if method == "POST":
            headers.update(
                {
                    "Content-Type": request.headers.get("content-type", "application/json"),
                    "Content-Length": length,
                }
            )
            body = request.stream()
        req = client.build_request(
            method, upstream(node, path), headers=headers, params=request.query_params, content=body
        )
        res = await client.send(req, stream=True)
        if method == "DELETE" and len(parts) == 2 and res.is_success:
            ledger.finish(sid)

        async def chunks():
            try:
                async for chunk in res.aiter_bytes():
                    yield chunk
            finally:
                await res.aclose()

        return StreamingResponse(
            chunks(),
            status_code=res.status_code,
            headers={
                k: v
                for k, v in res.headers.items()
                if k
                in {
                    "content-type",
                    "content-length",
                    "content-disposition",
                    "x-sha256",
                    "cache-control",
                }
            },
        )

    return app


def serve_fleet(path: Path, port: int):
    import uvicorn

    config = Config.model_validate_json(path.read_bytes())
    if not 1 <= port <= 65535 or port in {node.port for node in config.nodes.values()}:
        raise ReplayError("invalid_port", "Choose a free loopback port.")
    uvicorn.run(
        create_fleet(config, path.resolve().parent / "fleet-state"),
        host="127.0.0.1",
        port=port,
        access_log=False,
        proxy_headers=False,
        ws="none",
    )
