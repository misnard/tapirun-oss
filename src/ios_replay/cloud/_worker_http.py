"""Async boundary for the outbound worker. Tokio owns sockets and transfer pacing."""

from __future__ import annotations

import asyncio
from functools import partial

import httpx

from .._native import backend
from ..common import ReplayError
from ..config import endpoint
from .budget import PacedTransport


def controller(url, token, budget=None):
    origin = endpoint(url)
    if backend is not None:
        return NativeClient(origin, token, budget)
    return httpx.AsyncClient(
        base_url=origin + "/v1/worker/",
        headers={"Authorization": "Bearer " + token},
        transport=PacedTransport(budget) if budget else None,
        timeout=httpx.Timeout(30, connect=5),
        trust_env=False,
        follow_redirects=False,
    )


def _deliver(future, failure, status, headers, body, block_bytes):
    # This runs on the asyncio owner thread, including when a stop and the
    # last response byte arrive simultaneously.
    if not future.done():
        future.set_result((failure, status, headers, body, block_bytes))


class NativeClient:
    def __init__(self, origin, token, budget):
        self.base = origin + "/v1/worker/"
        self.pending = set()
        self.transport = backend.WorkerTransport(
            origin, token, budget.network_mib_s if budget else None
        )

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        for future in self.pending:
            future.cancel()
        self.transport.close()

    async def request(self, method, path, *, timeout=30, upload=None, **options):
        # Keep HTTPX's request serialization and public response/error contract.
        # The credential stays in Rust and is never part of a diagnostic URL.
        request = httpx.Request(method, self.base + path, **options)
        loop = asyncio.get_running_loop()
        future = loop.create_future()
        done = partial(loop.call_soon_threadsafe, _deliver, future)
        if upload is not None:
            if method != "PUT" or not path.startswith("uploads/"):
                raise ValueError("Invalid worker upload.")
            operation = self.transport.upload(done, path.removeprefix("uploads/"), upload)
        else:
            operation = self.transport.submit(
                done,
                method,
                str(request.url),
                (request.headers.get("content-type"), request.headers.get("x-sha256")),
                request.content,
                timeout,
            )
        self.pending.add(future)
        try:
            failure, status, headers, body, block_bytes = await future
        finally:
            self.pending.discard(future)
            if future.cancelled():
                operation.cancel()
        if failure == "receipt":
            raise ReplayError("offset_conflict", "Inconsistent block receipt.", 409)
        if failure == "disk":
            raise ReplayError("artifact_unavailable", "Missing queued object.", 409)
        if failure:
            error = {
                "connect": httpx.ConnectError,
                "connect_timeout": httpx.ConnectTimeout,
                "timeout": httpx.ReadTimeout,
                "interrupted": httpx.ReadError,
            }[failure]
            raise error("Worker connection interrupted.", request=request)
        response = httpx.Response(status, headers=headers, content=body, request=request)
        if upload is not None:
            response.extensions["block_bytes"] = block_bytes
        return response

    async def get(self, path, **options):
        return await self.request("GET", path, **options)

    async def put(self, path, **options):
        return await self.request("PUT", path, **options)

    async def supervise(self, worker, heartbeat, catalog):
        """Keep Python device operations and SQLite on their original event loop."""
        loop = asyncio.get_running_loop()
        failed = loop.create_future()
        in_flight = set()
        closed = False
        effects = {
            "heartbeat": worker.heartbeat,
            "poll": worker.poll,
            "publish": worker.flush,
            "live": worker.live_tick,
            "catalog": worker.runtime.refresh_catalog,
        }

        async def invoke(name, backoff, tick):
            try:
                result = await effects[name]()
                tick.finish(-1 if name == "live" and not result else 0)
            except Exception as exc:
                if name == "live":
                    tick.finish(1)
                elif isinstance(exc, httpx.HTTPError):
                    worker.disconnected(exc, backoff)
                    tick.finish(
                        exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else 1
                    )
                elif not failed.done():
                    failed.set_exception(exc)

        def dispatch(name, backoff, tick):
            # A callback may already be queued when the service begins draining.
            if closed or worker.stop.is_set() or failed.done():
                return
            task = asyncio.create_task(invoke(name, backoff, tick))
            in_flight.add(task)
            task.add_done_callback(in_flight.discard)

        async def forward(event, wake):
            while True:
                await event.wait()
                event.clear()
                wake()

        worker.refresh.clear()
        worker.online.clear()
        scheduler = self.transport.schedule(
            partial(loop.call_soon_threadsafe, dispatch), heartbeat, catalog
        )
        stopped = asyncio.create_task(worker.stop.wait())
        bridges = [
            stopped,
            asyncio.create_task(forward(worker.refresh, scheduler.refresh)),
            asyncio.create_task(forward(worker.online, scheduler.online)),
        ]
        try:
            await asyncio.wait([failed, *bridges], return_when=asyncio.FIRST_COMPLETED)
            if failed.done():
                failed.result()
            for bridge in bridges:
                if bridge.done():
                    bridge.result()
        finally:
            closed = True
            scheduler.close()
            tasks = [*bridges, *in_flight]
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
