"""Protocol tests with explicit synthetic inventories. Hardware tests live in test_cloud_vz."""

import json
import time

import pytest

from ios_replay.cloud.broker import Broker
from ios_replay.cloud.identity import enroll, enrollment_code, organization, principal, worker
from ios_replay.cloud.protocol import (
    Capacity,
    Enroll,
    Heartbeat,
    Placement,
    digest,
    key,
    uid,
    valid_operation,
)
from ios_replay.cloud.store import Store
from ios_replay.common import ReplayError


@pytest.fixture
def registry(tmp_path):
    store = Store(tmp_path / "control")
    with store.write():
        _, value = organization(store, "North", "Owner")
    try:
        yield store, principal(store, "hash", digest(value))
    finally:
        store.db.close()


def simulated(db, owner, name="host", boot=None):
    token = key()
    body = Enroll(
        code=enrollment_code(db, owner)["code"], fingerprint=digest(token), name=name, protocol=1
    )
    enroll(db, body)
    w = worker(db, digest(token))
    cap = Capacity(
        system="Darwin",
        arch="arm64",
        cores=8,
        cpu_percent=14,
        memory_mib=16384,
        available_mib=8192,
        disk_mib=480000,
        free_mib=20000,
        virtualization=["vz"],
        xcode=[],
        providers=[{"id": "vm", "kind": "vm", "status": "enabled", "capabilities": ["exec"]}],
        devices={
            "vm": {
                "runtimes": [
                    {"id": "boot", "version": "13", "models": [{"id": "test", "name": "test"}]}
                ]
            }
        },
        inventory={"capacity": 1, "sessions": [], "queued": 0},
        version="test",
        health="healthy",
    )
    msg = Heartbeat(capacity=cap, protocol=1, boot=boot or uid())
    Broker(db).heartbeat(w, msg)
    return worker(db, digest(token)), msg


def test_protocol_and_one_time_codes(registry):
    db, owner = registry
    code = enrollment_code(db, owner)["code"]
    body = Enroll(code=code, name="host", protocol=2, fingerprint=digest(key()))
    with pytest.raises(ReplayError, match="protocol"):
        enroll(db, body)
    body.protocol = 1
    enroll(db, body)
    with pytest.raises(ReplayError, match="already used"):
        enroll(db, body)
    body.code = enrollment_code(db, owner)["code"]
    db.run("UPDATE codes SET expires=?", time.time() - 1)
    with pytest.raises(ReplayError, match="expired"):
        enroll(db, body)
    assert db.one("SELECT count(*) FROM workers")[0] == 1


def reserve(broker, owner, idem=None, **options):
    spec = Placement(provider="vm", **options)
    return broker.submit(
        owner,
        "POST",
        "sessions",
        {},
        "application/json",
        spec.model_dump_json().encode(),
        idem,
        spec,
    )


def test_atomic_reservation_and_scope(registry):
    db, owner = registry
    w, _ = simulated(db, owner)
    broker = Broker(db)
    job = reserve(broker, owner, "request")
    assert reserve(broker, owner, "request") == job
    with pytest.raises(ReplayError, match="another request"):
        reserve(broker, owner, "request", priority=2)
    with pytest.raises(ReplayError, match="resources"):
        reserve(broker, owner)
    assert db.one("SELECT count(*) FROM leases")[0] == 1
    db.run("UPDATE workers SET seen=0 WHERE id=?", w["id"])
    with pytest.raises(ReplayError, match="healthy"):
        reserve(broker, owner)


@pytest.mark.parametrize(
    ("method", "path", "provider"),
    [
        ("POST", "sessions/../prewarm", "ios"),
        ("POST", "sessions/" + uid() + "/install-product", "ios"),
        ("GET", "sessions/" + uid() + "/vm", "ios"),
        ("GET", "sessions/" + uid() + "/inspect", "vm"),
        ("POST", "https://example.com", "vm"),
        ("DELETE", "sessions/" + uid() + "/actions", "android"),
    ],
)
def test_allowlist(method, path, provider):
    assert not valid_operation(method, path, provider)


def test_uncertain_operation_is_not_replayed(registry):
    db, owner = registry
    w, body = simulated(db, owner)
    broker = Broker(db)
    job = reserve(broker, owner, "neverrepeat")
    db.run("UPDATE jobs SET state='running',started=? WHERE id=?", time.time(), job)
    body.boot = uid()
    broker.heartbeat(w, body)
    assert reserve(broker, owner, "neverrepeat") == job
    result = db.one("SELECT * FROM jobs WHERE id=?", job)
    assert result["state"] == "unknown"
    assert json.loads(result["output"])["error"]["code"] == "outcome_unknown"
    assert db.one("SELECT count(*) FROM jobs")[0] == 1


def test_priority_deadline_quota_and_drain(registry):
    db, owner = registry
    w, _body = simulated(db, owner)
    b = Broker(db)
    first = reserve(b, owner)
    low = reserve(b, owner, wait_seconds=30, priority=1)
    high = reserve(b, owner, wait_seconds=30, priority=8)
    db.run("UPDATE jobs SET expires=0 WHERE id=?", first)
    b.maintain()
    assert db.one("SELECT state FROM jobs WHERE id=?", first)[0] == "cancelled"
    assert db.one("SELECT state FROM jobs WHERE id=?", high)[0] == "pending"
    assert db.one("SELECT state FROM jobs WHERE id=?", low)[0] == "queued"
    db.run("UPDATE workers SET draining=1 WHERE id=?", w["id"])
    db.run("UPDATE jobs SET expires=0 WHERE id=?", high)
    b.maintain()
    assert db.one("SELECT state FROM jobs WHERE id=?", low)[0] == "queued"
    db.run("UPDATE workers SET draining=0 WHERE id=?", w["id"])
    b.maintain()
    assert db.one("SELECT state FROM jobs WHERE id=?", low)[0] == "pending"
    db.run("UPDATE organizations SET capacity=1")
    with pytest.raises(ReplayError, match="limit reached"):
        reserve(b, owner)


def test_matching_explicit_and_ranked(registry):
    db, owner = registry
    w1, msg = simulated(db, owner, "one")
    w2, _ = simulated(db, owner, "two")
    b = Broker(db)
    msg.capacity.cpu_percent = 95
    b.heartbeat(w1, msg)
    with pytest.raises(ReplayError, match="Qualified"):
        reserve(b, owner, memory_mib=4096)
    with pytest.raises(ReplayError, match="matching image"):
        reserve(b, owner, arch="x86_64")
    with pytest.raises(ReplayError, match="matching image"):
        reserve(b, owner, image="unknown")
    first = reserve(b, owner, arch="aarch64")
    assert db.one("SELECT worker FROM jobs WHERE id=?", first)[0] == w2["id"]
    second = reserve(b, owner, host=w1["id"], image="test")
    assert db.one("SELECT worker FROM jobs WHERE id=?", second)[0] == w1["id"]
    with pytest.raises(ReplayError, match="No matching resources"):
        reserve(b, owner)


def test_interrupted_offer_expires_without_side_effect(registry):
    db, owner = registry
    w, msg = simulated(db, owner)
    b = Broker(db)
    job = reserve(b, owner)
    db.run("UPDATE jobs SET state='offered',expires=0")
    with pytest.raises(ReplayError, match="Offer"):
        b.begin(w, msg.boot, job)
    b.maintain()
    assert db.one("SELECT state FROM leases WHERE id=?", job)[0] == "cancelled"
    next_job = reserve(b, owner)
    db.run("UPDATE jobs SET state='offered' WHERE id=?", next_job)
    assert json.loads(b.begin(w, msg.boot, next_job))["provider"] == "vm"
    with pytest.raises(ReplayError, match="Offer"):
        b.begin(w, msg.boot, next_job)


def test_heartbeat_timeout_and_restart(registry):
    db, owner = registry
    w, _msg = simulated(db, owner)
    b = Broker(db)
    job = reserve(b, owner, "immutable")
    db.run("UPDATE workers SET seen=0")
    b.maintain()
    assert db.one("SELECT connected FROM workers")[0] == 0
    assert db.one("SELECT worker FROM leases WHERE id=?", job)[0] == w["id"]
    assert db.one("SELECT COUNT(*) FROM events WHERE event='worker.timeout'")[0] == 1
    second = reserve(b, owner, wait_seconds=30)
    reopened = Store(db.folder)
    try:
        assert reopened.one("PRAGMA integrity_check")[0] == "ok"
        assert reserve(Broker(reopened), owner, "immutable") == job
        assert reopened.one("SELECT state FROM jobs WHERE id=?", second)[0] == "queued"
    finally:
        reopened.db.close()


@pytest.mark.asyncio
async def test_lost_claim_and_receipt_expiry(registry):
    db, owner = registry
    w, body = simulated(db, owner)
    broker = Broker(db)
    job = reserve(broker, owner, "operation-1")
    db.run("UPDATE jobs SET state='offered' WHERE id=?", job)
    assert broker.begin(w, body.boot, job)
    assert db.one("SELECT input FROM jobs WHERE id=?", job)[0] is None
    with pytest.raises(ReplayError, match="Offer"):
        broker.begin(w, body.boot, job)
    db.run("UPDATE jobs SET started=0 WHERE id=?", job)
    broker.maintain()
    assert (await broker.wait(owner, job))["state"] == "unknown"
    assert broker.complete(w, job, 201, b"{}")["state"] == "unknown"
    assert reserve(broker, owner, "operation-1") == job
    db.run("UPDATE jobs SET ended=1")
    db.run("UPDATE leases SET ended=1")
    broker.purge()
    with pytest.raises(ReplayError, match="expired"):
        await broker.wait(owner, job)
    assert reserve(broker, owner, "operation-1") == job
    assert db.one("SELECT count(*) FROM jobs")[0] == 1
    assert db.one("SELECT state FROM leases")[0] == "unknown"


@pytest.mark.parametrize("conclusion", ["success", "failure", "restart", "deadline"])
def test_missing_device_while_delete_receipt_is_in_flight(registry, conclusion):
    db, owner = registry
    w, body = simulated(db, owner)
    broker = Broker(db)
    sid = uid()
    lease = reserve(broker, owner)
    db.run(
        "UPDATE leases SET state='active',ready=?,sid=?,deadline=? WHERE id=?",
        time.time() - 50,
        sid,
        time.time() + 200,
        lease,
    )
    db.run("UPDATE jobs SET state='done',ended=? WHERE id=?", time.time() - 50, lease)
    path = "sessions/" + sid
    jid = broker.submit(owner, "DELETE", path, {}, "application/json", b"", "destroy")
    db.run("UPDATE jobs SET state='offered' WHERE id=?", jid)
    broker.begin(w, body.boot, jid)
    for _ in range(2):
        broker.heartbeat(w, body)
        assert db.one("SELECT state FROM leases")[0] == "active"
    if conclusion == "restart":
        body.boot = uid()
        broker.heartbeat(w, body)
    elif conclusion == "deadline":
        db.run("UPDATE leases SET deadline=?", time.time() - 1)
        broker.maintain()
    else:
        broker.complete(w, jid, 200 if conclusion == "success" else 503, b"{}")
        broker.heartbeat(w, body)
    expected = "destroyed" if conclusion == "success" else "expired"
    assert db.one("SELECT state FROM leases")[0] == expected
    assert len(db.all("SELECT 1 FROM events WHERE event='lease.expired'")) == int(
        expected == "expired"
    )


def test_reconcile_only_after_creation_resolves(registry):
    from ios_replay.responses import Lease

    db, owner = registry
    w, body = simulated(db, owner)
    broker = Broker(db)
    sid = uid()
    job = reserve(broker, owner)
    body.capacity.inventory.sessions.append(
        Lease(
            provider="vm", id=sid, state="ready", created=time.time(), bundle=None, recording=None
        )
    )
    assert broker.heartbeat(w, body)["release"] == []
    db.run(
        "UPDATE leases SET state='active',ready=?,sid=?,deadline=? WHERE id=?",
        time.time() - 50,
        sid,
        time.time() - 1,
        job,
    )
    db.run("UPDATE jobs SET state='done',ended=? WHERE id=?", time.time() - 50, job)
    assert broker.heartbeat(w, body)["release"] == []
    broker.maintain()
    assert db.one("SELECT state FROM leases WHERE id=?", job)["state"] == "expired"
    assert broker.heartbeat(w, body)["release"] == [sid]


def test_size_routing_and_capacity_quota(registry):
    from ios_replay.cloud.discovery import capacity
    from ios_replay.compute import supported_sizes

    db, owner = registry
    legacy, _ = simulated(db, owner, "old")
    new, message = simulated(db, owner, "current")
    message.capacity.vm_sizes = supported_sizes()
    broker = Broker(db)
    broker.heartbeat(new, message)
    db.run("UPDATE organizations SET capacity=1")
    assert capacity(db, owner.org)["by_provider"]["vm"] == 1
    with pytest.raises(ReplayError, match="Qualified"):
        reserve(broker, owner, host=legacy["id"], memory_mib=4096)
    with pytest.raises(ReplayError, match="advertised"):
        reserve(broker, owner, cpu=3)
    with pytest.raises(ReplayError, match="advertised"):
        reserve(broker, owner, disk_mib=2048)
    jid = reserve(broker, owner, cpu=4, memory_mib=4096)
    job = db.one("SELECT * FROM jobs WHERE id=?", jid)
    assert job["worker"] == new["id"]
    assert json.loads(job["input"])["memory_mib"] == 4096
    assert capacity(db, owner.org)["by_provider"]["vm"] == 0


def test_default_payload_for_older_workers():
    spec = Placement(provider="vm", cpu=2, memory_mib=1024)
    assert "cpu" not in spec.local().model_dump(exclude_none=True)
    assert "memory_mib" not in spec.local().model_dump(exclude_none=True)


def test_image_digest_is_checked_at_admission_and_claim(registry):
    db, owner = registry
    broker = Broker(db)
    selected, info = simulated(db, owner, "one")
    simulated(db, owner, "two")
    expected = digest("approved image")
    info.capacity.devices["vm"].runtimes[0].id = expected
    info.capacity.cpu_percent = 99
    broker.heartbeat(selected, info)
    with pytest.raises(ReplayError, match="matching image"):
        reserve(broker, owner, image=digest("not available"))
    jid = reserve(broker, owner, image=expected)
    row = db.one("SELECT worker,input FROM jobs WHERE id=?", jid)
    assert row["worker"] == selected["id"]
    assert "model" not in json.loads(row["input"])
    db.run("UPDATE jobs SET state='offered' WHERE id=?", jid)
    info.capacity.devices["vm"].runtimes[0].id = digest("replacement")
    broker.heartbeat(selected, info)
    current = db.one("SELECT * FROM workers WHERE id=?", selected["id"])
    with pytest.raises(ReplayError, match="image or profile"):
        broker.begin(current, info.boot, jid)
    assert db.one("SELECT started FROM jobs WHERE id=?", jid)[0] is None


def test_warm_device_changes_placement_and_is_not_counted_twice(registry):
    from ios_replay.catalog import Descriptor
    from ios_replay.cloud.discovery import capacity, history
    from ios_replay.cloud.scheduler import select
    from ios_replay.responses import Catalog, WarmProfile

    db, owner = registry
    broker = Broker(db)
    mobile = Placement(provider="ios", model="Fresh phone", ios="26.2")
    first, msg = simulated(db, owner, "one")
    second, other = simulated(db, owner, "two")
    for row, body in ((first, msg), (second, other)):
        body.capacity.providers.append(Descriptor(id="ios", kind="simulator", status="enabled"))
        body.capacity.devices["ios"] = Catalog(
            runtimes=[
                {"version": "26.2", "id": "os", "models": [{"name": "Fresh phone", "id": "phone"}]}
            ]
        )
        broker.heartbeat(row, body)
    with pytest.raises(ReplayError, match="compatible"):
        select(db, owner.org, mobile, prepare=True)
    msg.capacity.supports_prewarm = True
    msg.capacity.cpu_percent = 95
    broker.heartbeat(first, msg)
    assert select(db, owner.org, mobile) == second["id"]
    job = broker.submit(owner, "POST", "prewarm", {}, "application/json", b"{}", "first", mobile)
    db.run("UPDATE jobs SET state='offered' WHERE id=?", job)
    assert broker.begin(first, msg.boot, job)
    msg.capacity.inventory.reserved = 1
    msg.capacity.inventory.warm_profiles = [
        WarmProfile(provider="ios", model=mobile.model, ios=mobile.ios)
    ]
    broker.heartbeat(first, msg)
    assert broker.complete(
        first, job, 200, b'{"provider":"ios","model":"Fresh phone","ios":"26.2","ready_ms":123}'
    ) == {"state": "done"}
    assert history(db, owner.org, 20) == []
    assert select(db, owner.org, mobile) == first["id"]
    assert capacity(db, owner.org)["by_provider"] == {"vm": 1, "ios": 2, "android": 0}
    with pytest.raises(ReplayError, match="free"):
        select(db, owner.org, mobile, prepare=True)
    broker.submit(owner, "POST", "sessions", {}, "application/json", b"{}", None, mobile)
    assert select(db, owner.org, mobile) == second["id"]


def test_vm_disk_reserve_uses_actual_hypervisor_limits(registry):
    from ios_replay.cloud.scheduler import select

    db, owner = registry
    first, msg = simulated(db, owner)
    msg.capacity.free_mib = 7167
    Broker(db).heartbeat(first, msg)
    with pytest.raises(ReplayError, match="resources"):
        select(db, owner.org, Placement(provider="vm"))
    msg.capacity.free_mib = 7168
    Broker(db).heartbeat(first, msg)
    assert select(db, owner.org, Placement(provider="vm")) == first["id"]


def test_receipt_commits_once_with_lease_and_audit(registry):
    import sqlite3

    db, owner = registry
    w, body = simulated(db, owner)
    broker = Broker(db)
    job = reserve(broker, owner, "one-receipt")
    db.run("UPDATE jobs SET state='offered' WHERE id=?", job)
    broker.begin(w, body.boot, job)
    sid = uid()
    result = json.dumps(
        {
            "id": sid,
            "created": time.time(),
            "provider": "vm",
            "state": "ready",
            "queue_ms": 0,
            "recording": None,
            "bundle": None,
        }
    ).encode()
    db.run(
        """CREATE TRIGGER refuse_audit BEFORE INSERT ON events
           WHEN NEW.event='job.completed' BEGIN SELECT RAISE(ABORT,'audit rejected'); END"""
    )
    with pytest.raises(sqlite3.IntegrityError):
        broker.complete(w, job, 201, result)
    assert db.one("SELECT sid FROM leases WHERE id=?", job)[0] is None
    assert tuple(db.one("SELECT state,output FROM jobs WHERE id=?", job)) == ("running", None)
    db.run("DROP TRIGGER refuse_audit")
    assert broker.complete(w, job, 201, result)["state"] == "done"
    assert broker.complete(w, job, 503, b"late")["state"] == "done"
    assert db.one("SELECT output FROM jobs WHERE id=?", job)[0] == result
    assert db.one("SELECT sid FROM leases WHERE id=?", job)[0] == sid
    assert (
        db.one("SELECT count(*) FROM events WHERE correlation=? AND event='job.completed'", job)[0]
        == 1
    )


def test_wrong_boot_cannot_offer_a_waiting_payload(registry):
    from ios_replay._native import backend

    if backend is None:
        pytest.skip("optional native broker")
    db, owner = registry
    worker, body = simulated(db, owner)
    job = reserve(Broker(db), owner)
    blob = db.one("SELECT input FROM jobs WHERE id=?", job)[0]
    with pytest.raises(ReplayError, match="Offer"), db.write():
        backend.offer_job(db.db, worker["id"], owner.org, uid(), job, time.time())
    assert db.one("SELECT state FROM jobs WHERE id=?", job)[0] == "pending"
    with db.write():
        assert backend.offer_job(db.db, worker["id"], owner.org, body.boot, job, time.time()) == (
            len(blob),
            digest(blob),
        )
    assert db.one("SELECT state FROM jobs WHERE id=?", job)[0] == "offered"
