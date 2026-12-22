"""Loopback-only worker protocol with a synthetic runtime and real SQLite receipts."""

import asyncio
import contextlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import AsyncMock
from urllib.parse import urlsplit

import httpx
import pytest

from ios_replay._native import backend
from ios_replay.cloud import _worker_http, worker
from ios_replay.cloud.budget import Budget
from ios_replay.cloud.cli import write_json
from ios_replay.cloud.protocol import Capacity, Work, digest, key, uid
from ios_replay.cloud.worker import Worker, open_journal
from ios_replay.common import ReplayError


@pytest.fixture(params=[False, True], ids=["portable", "native"])
def lab(request, monkeypatch):
    if request.param and backend is None:
        pytest.skip("optional extension")
    monkeypatch.setattr(_worker_http, "backend", backend if request.param else None)
    monkeypatch.setattr(worker, "backend", backend if request.param else None)
    lab = SimpleNamespace(
        token=key(),
        requests=[],
        release=threading.Event(),
        blocked=threading.Event(),
        handler=lambda method, path, data: (200, b"{}"),
        native=request.param,
    )

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def dispatch(self):
            data = self.rfile.read(int(self.headers.get("content-length", 0)))
            if self.headers.get("authorization") != "Bearer " + lab.token:
                self.send_error(403)
                return
            lab.requests.append((self.command, self.path, data, self.headers))
            status, body = lab.handler(
                self.command, urlsplit(self.path).path.removeprefix("/v1/worker/"), data
            )
            if status is None:
                self.close_connection = True
                return
            if status == "wait":
                lab.blocked.set()
                lab.release.wait(5)
                status = 200
            self.send_response(status)
            if status == 307:
                self.send_header("Location", "/do-not-follow")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-SHA256", digest(body))
            self.end_headers()
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                self.wfile.write(body)

        do_GET = do_POST = do_PUT = dispatch

    class Controller(ThreadingHTTPServer):
        request_queue_size = 64

    with Controller(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        lab.url = f"http://127.0.0.1:{server.server_port}"
        try:
            yield lab
        finally:
            lab.release.set()
            server.shutdown()
            thread.join()


@pytest.mark.asyncio
async def test_real_transport_never_redirects_or_repeats_a_lost_receipt(lab):
    async with _worker_http.controller(lab.url, lab.token) as client:
        lab.handler = lambda *_: (307, b"redirect")
        response = await client.get("identity")
        assert response.status_code == 307 and not response.history
        lab.handler = lambda *_: (None, b"")
        with pytest.raises(httpx.TransportError) as error:
            await client.request("POST", "jobs/" + uid() + "/begin", params={"boot": uid()})
        assert lab.token not in str(error.value)
        assert len(lab.requests) == 2
        assert lab.requests[-1][-1]["content-length"] == "0"


@pytest.mark.asyncio
async def test_control_bypasses_aggregate_transfer_budget(lab):
    async with _worker_http.controller(lab.url, lab.token, Budget(network_mib_s=1)) as client:
        payload = bytes(range(256)) * 1024
        aid = uid()
        lab.handler = lambda method, path, data: (200, data)
        started = time.monotonic()
        upload = asyncio.create_task(
            client.put(
                "uploads/" + aid,
                params={"offset": 0},
                content=payload,
                headers={"X-SHA256": digest(payload)},
            )
        )
        await asyncio.sleep(0.04)
        result = await client.request("POST", "heartbeat", json={"status": "é"})
        assert result.json() == {"status": "é"}
        assert not upload.done()
        response = await upload
        assert response.content == payload and response.headers["x-sha256"] == digest(payload)
        assert time.monotonic() - started >= 0.49
        _method, path, data, headers = next(c for c in lab.requests if c[0] == "PUT")
        assert path == f"/v1/worker/uploads/{aid}?offset=0"
        assert headers["x-sha256"] == digest(data) == digest(payload)


@pytest.mark.asyncio
async def test_slow_poll_timeout_and_cancellation_do_not_stall_control(lab):
    lab.handler = lambda _, path, data: ("wait" if path == "pull" else 200, b"{}")
    async with _worker_http.controller(lab.url, lab.token) as client:
        with pytest.raises(httpx.TimeoutException):
            await client.request("POST", "pull", timeout=0.1)
        lab.blocked.clear()
        poll = asyncio.create_task(client.request("POST", "pull"))
        assert await asyncio.to_thread(lab.blocked.wait, 2)
        poll.cancel()
        with pytest.raises(asyncio.CancelledError):
            await poll
        assert (await client.get("identity")).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403, 426])
async def test_credential_or_protocol_refusal_is_fatal(lab, tmp_path, status):
    worker = Worker(tmp_path, None)
    lab.handler = lambda *_: (status, b"{}")
    async with _worker_http.controller(lab.url, lab.token) as worker.http:
        with pytest.raises(ReplayError) as error:
            await worker.call("POST", "heartbeat", json={})
        assert error.value.code == "worker_refused"
        assert worker.fatal and worker.stop.is_set()


@pytest.mark.asyncio
async def test_service_loop_owns_effect_once_and_reports_offline(lab, tmp_path):
    sid, org, jid = uid(), uid(), uid()
    cfg = {"url": lab.url, "token": lab.token, "organization": org, "id": uid()}
    write_json(tmp_path / "identity.json", cfg)
    capacity = Capacity(
        system="Linux",
        arch="x86_64",
        cores=4,
        cpu_percent=0,
        memory_mib=8192,
        available_mib=4096,
        disk_mib=8192,
        free_mib=4096,
        virtualization=[],
        xcode=[],
        providers=[],
        devices={},
        version="test",
        health="healthy",
        inventory={"sessions": [], "capacity": 3, "queued": 0},
    )
    job = Work(
        id=jid,
        org=org,
        provider="ios",
        method="POST",
        path="sessions",
        params={},
        media_type="application/json",
        size=2,
        sha256=digest(b"{}"),
    )
    runtime = SimpleNamespace(
        open=AsyncMock(),
        refresh_catalog=AsyncMock(),
        inventory=AsyncMock(return_value=capacity),
        perform=AsyncMock(return_value=httpx.Response(201, json={"id": sid})),
        mobile=True,
        limits=SimpleNamespace(retention=300),
    )
    worker = Worker(tmp_path, runtime)
    completed = threading.Event()
    pulls = []

    def handler(method, path, data):
        if path == "heartbeat":
            return 200, b'{"draining":false}'
        if path == "pull":
            pulls.append(path)
            if len(pulls) > 2:
                return "wait", b"null"
            return 200, job.model_dump_json().encode()
        if path.endswith("/begin"):
            return 200, b"{}"
        if path.endswith("/result"):
            completed.set()
            return 200, b'{"state":"done"}'
        return 404, b"{}"

    lab.handler = handler
    task = asyncio.create_task(worker.run())
    try:
        assert await asyncio.to_thread(completed.wait, 3)
    finally:
        worker.stop.set()
        await asyncio.wait_for(task, 5)
    runtime.perform.assert_awaited_once_with(job, b"{}")
    heartbeats = [
        json.loads(data) for _, path, data, _ in lab.requests if path.endswith("/heartbeat")
    ]
    assert not heartbeats[0]["offline"] and heartbeats[-1]["offline"]
    assert sum("/begin?" in path for _, path, _, _ in lab.requests) == 1
    assert not json.loads((tmp_path / "status.json").read_bytes())["online"]
    with contextlib.closing(open_journal(tmp_path, cfg)) as db:
        row = db.execute(
            "SELECT status,acknowledged,body FROM receipts WHERE id=?", (jid,)
        ).fetchone()
        assert row["status"] == 201 and row["body"] is None and row["acknowledged"]


@pytest.mark.asyncio
async def test_saturated_worker_still_sends_heartbeat(lab, monkeypatch):
    # A saturated worker has sixteen concurrent jobs and an independent
    # inventory. No proxy variable may divert its authenticated requests.
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY", "")
    slots = 16
    active = threading.Event()
    entered = set()
    lock = threading.Lock()

    def hold(method, path, data):
        if path == "heartbeat":
            return 200, b"{}"
        with lock:
            entered.add(path)
            if len(entered) == slots:
                active.set()
        return "wait", b"{}"

    lab.handler = hold
    async with _worker_http.controller(lab.url, lab.token) as client:
        jobs = [
            asyncio.create_task(
                client.request("POST", "jobs/" + uid() + "/begin", params={"boot": uid()})
            )
            for _ in range(slots)
        ]
        try:
            assert await asyncio.to_thread(active.wait, 3)
            assert (
                await asyncio.wait_for(client.request("POST", "heartbeat", json={}), 1)
            ).status_code == 200
            assert not any(job.done() for job in jobs)
        finally:
            lab.release.set()
            await asyncio.gather(*jobs)
        assert len(lab.requests) == slots + 1


@pytest.mark.asyncio
@pytest.mark.skipif(backend is None, reason="optional native extension")
async def test_native_poll_409_wakes_heartbeat_and_long_backoff(tmp_path):
    worker = Worker(tmp_path, SimpleNamespace(refresh_catalog=AsyncMock(), mobile=False))
    blocked = asyncio.Event()
    retry = asyncio.Event()
    beats = []
    polls = []

    async def pulse():
        beats.append(1)
        if len(beats) == 2:
            worker.online.set()

    async def pull():
        polls.append(1)
        if len(polls) == 1:
            await asyncio.sleep(0.02)
            httpx.Response(
                409, request=httpx.Request("POST", "http://test/pull")
            ).raise_for_status()
        retry.set()
        await blocked.wait()

    worker.heartbeat = pulse
    worker.poll = pull
    worker.flush = AsyncMock()
    async with _worker_http.controller("http://127.0.0.1", key()) as client:
        task = asyncio.create_task(client.supervise(worker, 30, 30))
        try:
            await asyncio.wait_for(retry.wait(), 2)
            assert len(beats) == 2 and len(polls) == 2
        finally:
            worker.stop.set()
            await asyncio.wait_for(task, 2)


@pytest.mark.skipif(backend is None, reason="optional native extension")
def test_worker_credential_never_leaves_controller_origin():
    transport = backend.WorkerTransport("http://127.0.0.1:1234", key(), None)
    try:
        for url in [
            "http://127.0.0.1:5678/v1/worker/identity",
            "http://127.0.0.1:1234/v1/sessions",
            "http://user@127.0.0.1:1234/v1/worker/identity",
        ]:
            with pytest.raises(ValueError):
                transport.submit(None, "GET", url, (None, None), b"", 30)
    finally:
        transport.close()


@pytest.mark.asyncio
async def test_publication_resumes_from_server_offset_after_lost_ack(lab, tmp_path):
    from ios_replay.cloud.publisher import Publisher

    sid, aid = uid(), uid()
    cfg = {"organization": uid(), "id": uid()}
    data = bytes(range(256)) * 5000 + b"end"
    sha = digest(data)
    received = bytearray()
    offsets = []

    def serve(method, path, payload):
        if method == "POST":
            assert path == "uploads"
            assert json.loads(payload)["sha256"] == sha
        else:
            assert path == "uploads/" + aid
            _, route, _, headers = lab.requests[-1]
            assert headers["x-sha256"] == digest(payload)
            assert route.endswith("?offset=" + str(len(received)))
            offsets.append(len(received))
            received.extend(payload)
            if len(offsets) == 1:
                return None, b""
        state = {
            "id": aid,
            "bytes": len(data),
            "sha256": sha,
            "offset": len(received),
            "completed": 1 if len(received) == len(data) else None,
        }
        return 200, json.dumps(state).encode()

    lab.handler = serve
    worker = Worker(tmp_path, None)
    async with _worker_http.controller(lab.url, lab.token) as worker.http:
        with contextlib.closing(open_journal(tmp_path, cfg)) as db:
            publisher = Publisher(tmp_path, db, worker.call, 300)
            publisher.native_uploads = lab.native
            publisher.stage(sid, "binary", sha, data=data)
            await publisher.flush()
            assert publisher.pending() == 1 and len(received) == 65536
            db.execute("UPDATE publications SET retry=0")
            await publisher.flush()
            assert publisher.pending() == 0
    assert offsets[:2] == [0, 65536] and received == data
    assert not list((tmp_path / "outbox").iterdir())


@pytest.mark.asyncio
async def test_publisher_stops_on_inconsistent_receipt_and_keeps_source(lab, tmp_path):
    from ios_replay.cloud.publisher import Publisher

    aid = uid()
    cfg = {"organization": uid(), "id": uid()}
    data = b"x" * 65537

    def serve(method, path, payload):
        return 200, json.dumps({"id": aid, "offset": 0, "completed": None}).encode()

    lab.handler = serve
    worker = Worker(tmp_path, None)
    async with _worker_http.controller(lab.url, lab.token) as worker.http:
        with contextlib.closing(open_journal(tmp_path, cfg)) as db:
            publisher = Publisher(tmp_path, db, worker.call, 300)
            publisher.native_uploads = lab.native
            publisher.stage(uid(), "file", digest(data), data=data)
            await publisher.flush()
            assert publisher.pending() == 1
            assert len(lab.requests) == 2
            assert next(publisher.folder.iterdir()).read_bytes() == data
