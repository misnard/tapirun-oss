"""Cross-check the worker journal on disk, including interrupted local effects."""

import asyncio
from contextlib import closing
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import httpx
import pytest

from ios_replay._native import backend
from ios_replay.cloud import _worker, worker
from ios_replay.cloud.broker import failure
from ios_replay.cloud.protocol import Work, digest, uid
from ios_replay.common import ReplayError


@pytest.fixture(params=[_worker, backend], ids=["portable", "native"])
def node(request, tmp_path, monkeypatch):
    if request.param is None:
        pytest.skip("optional extension")
    monkeypatch.setattr(worker, "backend", None if request.param is _worker else request.param)
    monkeypatch.setattr(worker, "WorkerJournal", request.param.WorkerJournal)
    w = worker.Worker(tmp_path, SimpleNamespace(perform=AsyncMock()))
    w.config = {"organization": uid(), "id": uid()}
    w.publisher = Mock()
    w.publisher.pending.return_value = 0
    with closing(worker.open_journal(tmp_path, w.config)) as w.db:
        yield w


def assignment(node, path="sessions", method="POST"):
    return Work(
        id=uid(),
        org=node.config["organization"],
        provider="ios",
        method=method,
        path=path,
        params={},
        media_type="application/json",
        size=2,
        sha256=digest(b"{}"),
    )


def test_durable_binding_and_crash_recovery(node):
    job = assignment(node)
    assert node.journal.claim(job.id, 100)
    assert not node.journal.claim(job.id, 110)
    assert not node.journal.pending()
    assert node.journal.receipt(job.id) is None
    with pytest.raises(ReplayError, match="original identity"):
        node.journal.bind(uid())
    node.journal.recover(failure())
    assert node.journal.pending() == [job.id]
    assert node.journal.receipt(job.id)["body"] == failure()
    assert not node.journal.claim(job.id, 120)
    node.journal.acknowledge(job.id, "running", 130)
    assert node.journal.receipt(job.id)["status"] == 503
    node.journal.acknowledge(job.id, "unknown", 140)
    assert not node.journal.pending()
    assert node.db.execute("SELECT body FROM receipts").fetchone()[0] is None
    assert not node.journal.claim(job.id, 150)


def test_lease_change_rolls_back_if_receipt_is_not_pending(node):
    job = assignment(node)
    sid = uid()
    created = httpx.Response(201, json={"id": sid, "prewarmed": True})
    with pytest.raises(ReplayError, match="pending local intent"):
        node.journal.complete(job, created, 100)
    assert not node.journal.mobile()
    node.journal.claim(job.id, 101)
    assert node.journal.complete(job, created, 102) == (True, None)
    assert node.journal.mobile()
    assert node.owns(sid, "ios") and not node.owns(sid, "android")
    delete = assignment(node, "sessions/" + sid, "DELETE")
    with pytest.raises(ReplayError, match="pending local intent"):
        node.journal.complete(delete, httpx.Response(200), 103)
    assert node.owns(sid, "ios")
    node.journal.claim(delete.id, 104)
    assert node.journal.complete(delete, httpx.Response(404), 105) == (False, sid)
    assert not node.journal.mobile()


@pytest.mark.asyncio
async def test_live_job_resends_only_the_blocked_receipt(node):
    sid = uid()
    job = assignment(node)
    node.runtime.perform.return_value = httpx.Response(201, json={"id": sid, "prewarmed": True})
    node.call = AsyncMock(
        side_effect=[
            httpx.Response(200, content=b"{}"),
            httpx.ReadError("ack lost"),
            httpx.Response(200, json={"state": "done"}),
        ]
    )
    await node.execute(job)
    assert node.owns(sid, "ios") and node.refresh.is_set()
    await node.execute(job)
    await node.execute(job)
    node.runtime.perform.assert_awaited_once_with(job, b"{}")
    assert [c.args[0] for c in node.call.await_args_list] == ["POST", "PUT", "PUT"]
    assert not node.journal.pending()


@pytest.mark.asyncio
async def test_lost_begin_reports_unknown_without_executing_again(node):
    job = assignment(node)
    node.call = AsyncMock(side_effect=[httpx.ReadError("begin lost"), httpx.ReadError("lost ack")])
    await node.execute(job)
    receipt = node.journal.receipt(job.id)
    assert receipt["status"] == 503
    assert receipt["body"] == failure()
    node.call.side_effect = [httpx.Response(200, json={"state": "unknown"})]
    await node.execute(job)
    node.runtime.perform.assert_not_awaited()
    assert [c.args[0] for c in node.call.await_args_list] == ["POST", "PUT", "PUT"]
    assert not node.journal.pending()


@pytest.mark.asyncio
async def test_prewarm_inventory_is_visible_before_receipt(node):
    job = assignment(node, "prewarm")
    node.runtime.perform.return_value = httpx.Response(200, json={})
    node.call = AsyncMock(
        side_effect=[
            httpx.Response(200, content=b"{}"),
            httpx.Response(200, json={"state": "done"}),
        ]
    )

    async def inventory():
        assert node.journal.receipt(job.id) is None
        assert node.call.await_count == 1

    node.heartbeat = AsyncMock(side_effect=inventory)
    await node.execute(job)
    node.heartbeat.assert_awaited_once()
    assert node.call.await_args.kwargs["params"]["status"] == 200
    assert not node.journal.pending()


@pytest.mark.asyncio
async def test_stop_during_publication_releases_durable_receipt(node):
    job = assignment(node)
    started = asyncio.Event()

    async def upload():
        started.set()
        await asyncio.Event().wait()

    node.publisher.pending.return_value = 1
    node.publisher.flush = upload
    node.runtime.perform.return_value = httpx.Response(201, json={"id": uid()})
    node.call = AsyncMock(
        side_effect=[
            httpx.Response(200, content=b"{}"),
            httpx.Response(200, json={"state": "done"}),
        ]
    )
    task = asyncio.create_task(node.execute(job))
    try:
        await asyncio.wait_for(started.wait(), 2)
        assert node.publishing == {job.id}
        assert node.journal.pending() == [job.id]
        await node.flush_receipts()
        assert node.call.await_count == 1
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert not node.publishing and node.refresh.is_set()
    await node.execute(job)
    node.runtime.perform.assert_awaited_once_with(job, b"{}")
    assert [c.args[0] for c in node.call.await_args_list] == ["POST", "PUT"]
    assert not node.journal.pending()
