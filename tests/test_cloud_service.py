"""Worker supervision with isolated unit files. No system service is touched here."""

import plistlib
from argparse import Namespace

import pytest

from ios_replay.cloud.service import installed, label, manifest, unit_path
from ios_replay.common import ReplayError


@pytest.mark.parametrize("mac", [True, False])
def test_unit_keeps_credentials_out_of_commands(tmp_path, monkeypatch, mac):
    monkeypatch.setenv("IOS_REPLAY_TOKEN", "a-secret-that-must-not-leak")
    monkeypatch.setenv("IOS_REPLAY_TOKEN_FILE", "/private/owner.key")
    monkeypatch.setenv("ANDROID_HOME", "/SDK/Android")
    monkeypatch.setenv("TAPIRUN_IOS_SIMSLIM", "/Host tools/simslim")
    monkeypatch.setenv("TAPIRUN_IOS_CLONE", "1")
    monkeypatch.setenv("TAPIRUN_ANDROID_RAM_MIB", "1536")
    monkeypatch.setenv("TAPIRUN_ANDROID_VULKAN", "off")
    args = Namespace(image=tmp_path / "boot with spaces", sha256="a" * 64, no_mobile=False)
    data = manifest(tmp_path, args, mac)
    assert b"a-secret" not in data and b"owner.key" not in data
    assert b"/SDK/Android" in data
    for name in (b"IOS_SIMSLIM", b"IOS_CLONE", b"ANDROID_RAM_MIB", b"ANDROID_VULKAN"):
        assert b"TAPIRUN_" + name in data
    if mac:
        config = plistlib.loads(data)
        assert config["Label"] == label(tmp_path)
        assert config["Umask"] == 0o077
        assert config["ProgramArguments"][-3] == str(args.image)
    else:
        assert b"UMask=0077" in data and b"Restart=on-failure" in data
        assert b" -- " not in data and b"boot with spaces" in data


def test_foreign_service_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("TAPIRUN_LAUNCH_AGENTS", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    path = unit_path(tmp_path)
    assert path.is_relative_to(tmp_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("foreign")
    with pytest.raises(ReplayError, match="Unrecognized"):
        installed(tmp_path)
    assert path.read_text() == "foreign"
    assert label(tmp_path) != label(tmp_path / "other")


@pytest.mark.asyncio
async def test_heartbeat_wakes_disconnected_poll(tmp_path, monkeypatch):
    import asyncio

    import httpx

    from ios_replay.cloud.worker import Worker

    w = Worker(tmp_path, None)
    attempts = 0

    async def poll():
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            httpx.Response(
                409, request=httpx.Request("POST", "http://test/pull")
            ).raise_for_status()

    # Make the independent delay too long for the test to pass by chance.
    monkeypatch.setattr("ios_replay.cloud.worker.random.uniform", lambda *_: 100)
    retry = asyncio.create_task(w.retry(poll, once=True, wake=w.online))
    try:
        await asyncio.wait_for(w.refresh.wait(), 1)
        assert not retry.done()
        w.online.set()
        await asyncio.wait_for(retry, 1)
        assert attempts == 2
    finally:
        retry.cancel()


@pytest.mark.asyncio
async def test_slow_catalog_keeps_fresh_lease_inventory_and_limits_admission(tmp_path):
    import asyncio

    import httpx

    from ios_replay.cloud.runtime import CATALOG_MAX_AGE, Runtime

    wait = asyncio.Event()
    entered = asyncio.Event()
    sessions = []
    worker = Runtime(tmp_path, mobile=False)

    async def dispatch(request):
        if request.url.path == "/providers":
            entered.set()
            await wait.wait()
            return httpx.Response(
                200,
                json={
                    "providers": [
                        {"id": "vm", "kind": "vm", "status": "enabled", "capabilities": ["exec"]}
                    ]
                },
            )
        if request.url.path == "/devices":
            return httpx.Response(
                200,
                json={
                    "runtimes": [
                        {"id": "boot", "version": "13", "models": [{"id": "test", "name": "test"}]}
                    ]
                },
            )
        assert request.url.path == "/sessions"
        return httpx.Response(200, json={"sessions": sessions, "capacity": 3, "queued": 0})

    async with httpx.AsyncClient(
        base_url="http://lab", transport=httpx.MockTransport(dispatch)
    ) as client:
        worker.clients["vm"] = client
        wait.set()
        assert (await worker.inventory()).health == "healthy"
        wait.clear()
        entered.clear()
        probe = asyncio.create_task(worker.refresh_catalog())
        await asyncio.wait_for(entered.wait(), 1)
        try:
            sessions.append(
                {
                    "provider": "vm",
                    "id": "a" * 32,
                    "state": "ready",
                    "created": 1.0,
                    "bundle": None,
                    "recording": None,
                }
            )
            update = await asyncio.wait_for(worker.inventory(), 1)
            assert update.inventory.sessions[0].id == "a" * 32
            assert update.health == "healthy"
            t, providers, devices = worker.capabilities
            worker.capabilities = t - CATALOG_MAX_AGE - 1, providers, devices
            sessions.clear()
            update = await asyncio.wait_for(worker.inventory(), 1)
            assert not update.inventory.sessions and update.health == "degraded"
            assert any("overdue" in line for line in update.diagnostics)
        finally:
            wait.set()
            await asyncio.wait_for(probe, 2)
        assert (await worker.inventory()).health == "healthy"


def test_registration_recovers_after_lost_response(tmp_path, monkeypatch):
    import json

    import httpx

    from ios_replay.cloud import cli
    from ios_replay.cloud.identity import enroll, enrollment_code, organization, principal, worker
    from ios_replay.cloud.protocol import Enroll, digest
    from ios_replay.cloud.store import Store, private

    db = Store(tmp_path / "control")
    root = private(tmp_path / "worker")
    args = Namespace(name="New Mac", code_file=None, url=None)
    url = "http://127.0.0.1:8770"
    try:
        with db.write():
            org, secret = organization(db, "Studio", "Owner")
        invitation = enrollment_code(db, principal(db, "hash", digest(secret)))["code"]
        cli.write_json(root / "enrollment.json", {"url": url, "code": invitation})
        sent = []

        def interrupted(path, *, json, trust_env):
            assert not trust_env and path == url + "/v1/worker/register"
            sent.append(enroll(db, Enroll.model_validate(json)))
            raise httpx.ReadTimeout("Lost response")

        def lookup(path, *, headers, trust_env):
            assert not trust_env and path == url + "/v1/worker/identity"
            token = headers["Authorization"].split()[1]
            record = worker(db, digest(token))
            return httpx.Response(
                200, json={"id": record["id"], "organization": record["org"], "token": token}
            )

        monkeypatch.setattr(cli.httpx, "post", interrupted)
        monkeypatch.setattr(cli.httpx, "get", lookup)
        with pytest.raises(ReplayError, match="interrupted"):
            cli.register_worker(root, args)
        candidate = root / "registration.json"
        value = json.loads(candidate.read_bytes())["token"]
        assert not candidate.stat().st_mode & 0o077
        assert not (root / "identity.json").exists()
        result = cli.register_worker(root, args)
        assert result["organization"] == org and sent == [result] and value not in str(result)
        assert not candidate.exists() and not (root / "enrollment.json").exists()
        identity = cli.private_json(root / "identity.json")
        assert identity["token"] == value and identity["id"] == result["id"]
        assert not db.all("SELECT 1 FROM codes") and len(db.all("SELECT id FROM workers")) == 1
    finally:
        db.db.close()


def test_journal_migration_binds_worker_and_tenant(tmp_path):
    import time
    from contextlib import closing

    from ios_replay.cloud.protocol import uid
    from ios_replay.cloud.store import connect
    from ios_replay.cloud.worker import JOURNAL, open_journal

    identity = {"id": uid(), "organization": uid()}
    with closing(connect(tmp_path / "receipts.sqlite", JOURNAL[:3])) as old:
        old.execute(
            "INSERT INTO owned VALUES(?,?,?,?)",
            (uid(), "vm", identity["organization"], time.time()),
        )
    with pytest.raises(ReplayError, match="different organization"):
        open_journal(tmp_path, identity | {"organization": uid()})
    with closing(open_journal(tmp_path, identity)) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == len(JOURNAL)
        assert db.execute("SELECT COUNT(*) FROM owned").fetchone()[0] == 1
    with pytest.raises(ReplayError, match="original identity"):
        open_journal(tmp_path, identity | {"id": uid()})
    with closing(open_journal(tmp_path, identity | {"token": "rotated"})) as db:
        assert db.execute("SELECT COUNT(*) FROM binding").fetchone()[0] == 1


@pytest.mark.asyncio
async def test_scan_skips_unclaimed_devices_and_retires_only_old_extra_links(tmp_path):
    import time
    from contextlib import closing

    import httpx

    from ios_replay.cloud.protocol import uid
    from ios_replay.cloud.publisher import Publisher
    from ios_replay.cloud.worker import open_journal

    identity = {"id": uid(), "organization": uid()}
    prepared, leased = uid(), uid()
    sent = []

    async def unavailable(method, path, **options):
        assert method == "POST" and path == "uploads"
        sent.append(options["json"]["session"])
        response = httpx.Response(
            404,
            json={"error": {"code": "not_found"}},
            request=httpx.Request(method, "http://local/" + path),
        )
        response.raise_for_status()

    with closing(open_journal(tmp_path, identity)) as db:
        publisher = Publisher(tmp_path, db, unavailable, 3600)
        for sid in (prepared, leased):
            files = publisher.sessions / sid / "files"
            files.mkdir(parents=True)
            (files / "timeline.json").write_text("[]")
        db.execute(
            "INSERT INTO owned VALUES(?,?,?,?)",
            (leased, "android", identity["organization"], time.time()),
        )
        await publisher.flush(scan=True)
        assert sent == [leased] and publisher.pending() == 1
        publisher.scan(prepared)  # reproduce an outbox entry from a pre-upgrade scan
        assert publisher.pending() == 2
        await publisher.flush()
        assert sent == [leased, prepared] and publisher.pending() == 1
        assert (publisher.sessions / prepared / "files/timeline.json").read_text() == "[]"
        assert (
            db.execute("SELECT sid FROM publications WHERE uploaded IS NULL").fetchone()[0]
            == leased
        )
        db.execute("UPDATE publications SET retry=0")
        publisher.next_scan = 0
        await publisher.flush(scan=True)
        assert sent == [leased, prepared, leased]


@pytest.mark.asyncio
async def test_local_claim_requires_lease_receipt_before_transfer(tmp_path):
    from contextlib import closing

    import httpx

    from ios_replay.cloud.protocol import Work, digest, uid
    from ios_replay.cloud.worker import Worker, open_journal

    worker = Worker(tmp_path, None)
    worker.config = {"id": uid(), "organization": uid()}
    calls = []

    async def report(method, path, **kwargs):
        calls.append((method, path))
        return httpx.Response(200, json={"state": "cancelled"})

    worker.call = report
    with closing(open_journal(tmp_path, worker.config)) as worker.db:
        job = Work(
            id=uid(),
            org=worker.config["organization"],
            provider="ios",
            method="GET",
            path=f"sessions/{uid()}/preview",
            params={},
            media_type="application/json",
            size=0,
            sha256=digest(b""),
        )
        await worker.execute(job)
        assert calls == [("PUT", f"jobs/{job.id}/result")]
