"""Managed worker tests with a local journal, mocked inventory and private owner marker."""

import asyncio
import os
import subprocess
import sys
import time
from contextlib import closing
from random import Random
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import httpx
import pytest

from ios_replay._native import backend
from ios_replay.cloud import _leases, budget, setup
from ios_replay.cloud.autopilot import compiler
from ios_replay.cloud.budget import Budget, OwnerGuard, lease_lock
from ios_replay.cloud.protocol import Capacity, Work, digest, uid
from ios_replay.cloud.worker import Worker, open_journal
from ios_replay.common import MIB, ReplayError


@pytest.mark.skipif(backend is None, reason="optional native extension")
def test_worker_reservations_match_portable_kits():
    rng = Random(31)
    native = backend.WorkerLeases()
    portable = _leases.WorkerLeases()
    limit = (8, 16384, 8192)
    for i in range(250):
        request = (rng.randrange(1, 5), rng.choice([1024, 4096]), 1024)
        host = (8, 16384, rng.randrange(1024, 12288), rng.randrange(512, 8192))
        args = f"job{i % 6}", request, 4, limit, host
        assert native.reserve(*args) == portable.reserve(*args)
        if i % 2 and portable.pending:
            jid = next(iter(portable.pending))
            sid = f"session{i}" if i % 5 else None
            native.finish(jid, sid)
            portable.finish(jid, sid)
        if i % 3 == 0:
            sessions = sorted(portable.live)
            snapshot = set(sessions[:2])
            actual = set(sessions[1:])
            if i % 13 == 0:
                actual.add("unreported")
            portable.reconcile(actual, snapshot, limit)
            native.reconcile(actual, snapshot, limit)
        if i % 4 == 0 and portable.live:
            sid = next(iter(portable.live))
            native.release(sid)
            portable.release(sid)
        assert native.pending == portable.pending and native.live == portable.live
        assert native.snapshot() == portable.snapshot()
        assert native.busy() == portable.busy()
        assert native.starting() == portable.starting()
        usage = [*native.pending.values(), *native.live.values(), request]
        assert backend.worker_fits(4, limit, usage) == _leases.worker_fits(4, limit, usage)


@pytest.mark.parametrize("kind", ["symlink", "links", "mode", "directory", "fifo"])
def test_worker_lock_rejects_foreign_markers(tmp_path, kind):
    marker = tmp_path / "owner.json"
    if kind == "symlink":
        target = tmp_path / "target"
        target.touch(mode=0o600)
        marker.symlink_to(target)
    elif kind == "links":
        marker.touch(mode=0o600)
        (tmp_path / "other").hardlink_to(marker)
    elif kind == "mode":
        marker.touch()
        marker.chmod(0o644)
    elif kind == "fifo":
        os.mkfifo(marker, 0o600)
    else:
        marker.mkdir(mode=0o700)
    for stopping in (False, True):
        with pytest.raises(ReplayError) as exc, lease_lock(tmp_path, stopping=stopping):
            pytest.fail()
        assert exc.value.code == "foreign_home"


@pytest.fixture
def worker(tmp_path, monkeypatch):
    setup.check_home(tmp_path, init=True)
    monkeypatch.setattr("psutil.sensors_battery", lambda: None)
    monkeypatch.setattr("os.cpu_count", lambda: 4)
    memory = SimpleNamespace(available=4096 * MIB, total=8192 * MIB)
    monkeypatch.setattr("psutil.virtual_memory", lambda: memory)
    monkeypatch.setattr(budget.shutil, "disk_usage", lambda _: SimpleNamespace(free=8192 * MIB))
    node = Worker(tmp_path, SimpleNamespace())
    node.config = {"organization": uid(), "id": uid()}
    node.publisher = Mock()
    node.publisher.pending.return_value = 0
    with (
        closing(open_journal(tmp_path, node.config)) as node.db,
        closing(OwnerGuard(tmp_path, Budget(), node.db)) as node.guard,
    ):
        yield node


@pytest.mark.asyncio
async def test_reservation_before_await_and_cancel_releases_process_lock(worker):
    entered = asyncio.Event()

    async def hold(*_):
        entered.set()
        await asyncio.Event().wait()

    worker.runtime.perform = hold
    body = b'{"provider":"vm"}'

    def job():
        return Work(
            id=uid(),
            org=worker.config["organization"],
            provider="vm",
            method="POST",
            path="sessions",
            params={},
            media_type="application/json",
            size=len(body),
            sha256=digest(body),
        )

    task = asyncio.create_task(worker.perform(job(), body))
    try:
        await asyncio.wait_for(entered.wait(), 2)
        assert worker.guard.starting() == 1
        refused = await asyncio.wait_for(worker.perform(job(), body), 2)
        assert refused.json()["error"]["code"] == "owner_budget"
        # A Python-only installer must also see a lock acquired by the extension.
        with pytest.raises(BlockingIOError), _leases.marker_lock(worker.root, True):
            pytest.fail()
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert not worker.guard.pending and not worker.guard.live
    with _leases.marker_lock(worker.root, True):
        refused = await asyncio.wait_for(worker.perform(job(), body), 2)
        assert "stopping" in refused.json()["error"]["message"]
    assert not worker.guard.pending
    worker.runtime.perform = AsyncMock(return_value=httpx.Response(201, json={"id": []}))
    with pytest.raises(ReplayError, match="Unexpected lease ID"):
        await worker.perform(job(), body)
    assert not worker.guard.pending and not worker.guard.live


@pytest.mark.asyncio
async def test_inventory_blocks_unknown_sessions_and_releases_only_confirmed_owned(worker):
    org = worker.config["organization"]
    own, foreign = uid(), uid()
    worker.db.execute("INSERT INTO owned VALUES (?,?,?,?)", (own, "vm", org, 0))
    inventory = Capacity(
        system="Linux",
        arch="x86_64",
        cores=4,
        cpu_percent=1,
        memory_mib=8192,
        available_mib=4096,
        disk_mib=32768,
        free_mib=8192,
        virtualization=[],
        xcode=[],
        providers=[],
        devices={},
        version="test",
        health="healthy",
        inventory={
            "capacity": 2,
            "queued": 0,
            "sessions": [
                {
                    "id": sid,
                    "provider": "vm",
                    "state": "ready",
                    "created": 0,
                    "recording": None,
                    "bundle": None,
                }
                for sid in (own, foreign)
            ],
        },
    )
    worker.runtime.inventory = AsyncMock(return_value=inventory)
    worker.runtime.release = AsyncMock(side_effect=[httpx.Response(503), httpx.Response(404)])
    worker.call = AsyncMock(
        return_value=httpx.Response(
            200,
            json={
                "extensions": ["owner_budget"],
                "release": [own, foreign],
                "draining": False,
            },
        )
    )
    await worker.heartbeat()
    assert worker.guard.snapshot() == {own, foreign} and worker.owns(own, "vm")
    await worker.heartbeat()
    assert worker.guard.snapshot() == {foreign} and not worker.owns(own, "vm")
    assert worker.runtime.release.await_count == 2
    assert all(call.args == (own, "vm", org) for call in worker.runtime.release.await_args_list)
    with pytest.raises(ReplayError, match="limit"):
        worker.guard.reserve("new", (1, 1024, 1024))
    with pytest.raises(ReplayError, match="active"), lease_lock(worker.root, stopping=True):
        pytest.fail()
    inventory.inventory.sessions.clear()
    await worker.heartbeat()
    with lease_lock(worker.root, stopping=True):
        assert not worker.guard.live


@pytest.mark.parametrize("capture", [False, True])
def test_silent_build_timeout_reaps_only_the_spawned_group(monkeypatch, tmp_path, capture):
    seen = []
    killpg = os.killpg

    def stop_group(pid, sig):
        assert pid != os.getpgrp() and pid == os.getpgid(pid) == os.getsid(pid)
        seen.append(pid)
        killpg(pid, sig)

    monkeypatch.setattr(os, "killpg", stop_group)
    with pytest.raises(subprocess.TimeoutExpired):
        compiler.run(
            [sys.executable, "-IB", "-c", "import time; time.sleep(10)"],
            tmp_path,
            {},
            time.time() + 0.3,
            {"a.kt": "val a = 0"} if capture else None,
        )
    assert len(seen) == 1
    with pytest.raises(ChildProcessError):
        os.waitpid(seen[0], os.WNOHANG)


def test_build_discards_older_diagnostic_and_inherited_secrets(monkeypatch, tmp_path):
    monkeypatch.setenv("IOS_REPLAY_TOKEN", "test-secret")
    code = (
        "import os,sys\n"
        "assert 'IOS_REPLAY_TOKEN' not in os.environ\n"
        "print(os.getcwd() + '/a.swift:1:1: error: expected old')\n"
        "print('x' * 1048576)\n"
        "sys.stdout.flush()\n"
        "print(os.getcwd() + '/a.swift:2:1: error: cannot find symbol', file=sys.stderr)\n"
        "sys.exit(1)\n"
    )
    with pytest.raises(compiler.BuildFailure) as error:
        compiler.run(
            [sys.executable, "-IB", "-c", code],
            tmp_path.resolve(),
            {},
            time.time() + 10,
            {"a.swift": "a\nb\n"},
        )
    assert (error.value.location, error.value.category) == ("0:2:1", "unknown_symbol")
