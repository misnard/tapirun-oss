"""Loss of contact is not proof of sleep, and is never a request to reschedule."""

import json
import time

import pytest
import test_cloud_protocol as protocol
import test_hardware as hardware

from ios_replay.catalog import Descriptor
from ios_replay.cloud.availability import intervals, render
from ios_replay.cloud.beta.status import engines
from ios_replay.cloud.broker import Broker
from ios_replay.cloud.budget import Budget
from ios_replay.cloud.discovery import capacity, fleet, job_summary
from ios_replay.cloud.identity import worker
from ios_replay.cloud.protocol import OFFLINE, Placement, uid
from ios_replay.cloud.scheduler import select
from ios_replay.common import ReplayError

registry = protocol.registry
controller = hardware.controller


def ios(body):
    cap = body.capacity
    cap.providers = [Descriptor(id="ios", kind="simulator", status="enabled")]
    cap.devices = {"ios": cap.devices["vm"]}
    cap.devices["ios"].runtimes[0].version = "26.2"
    body.graphical_session = True
    return body


def test_loss_keeps_affinity_without_charging_a_refusal(registry):
    db, owner = registry
    mac, body = protocol.simulated(db, owner, "mac")
    linux, other = protocol.simulated(db, owner, "linux")
    b = Broker(db)
    ios(body)
    body.capacity.pending_uploads = 2
    b.heartbeat(mac, body)
    other.capacity.system = "Linux"
    other.capacity.inventory.capacity = 2
    other.capacity.providers.append(Descriptor(id="android", kind="emulator", status="enabled"))
    other.capacity.devices["android"] = other.capacity.devices["vm"]
    b.heartbeat(linux, other)
    slots = capacity(db, owner.org)
    assert slots["available"] == 3 and slots["by_provider"] == {"ios": 1, "android": 2, "vm": 2}
    assert capacity(db, owner.org, barrier="maintenance")["available"] == 0
    spec = Placement(provider="ios")
    jid = b.submit(owner, "POST", "sessions", {}, "application/json", b"{}", "onlyonce", spec)
    db.run("UPDATE jobs SET state='running',started=? WHERE id=?", time.time(), jid)
    db.run("UPDATE workers SET seen=? WHERE id=?", time.time() - OFFLINE - 1, mac["id"])
    b.maintain()
    b.maintain()
    with pytest.raises(ReplayError, match="iOS worker offline"):
        b.submit(owner, "POST", "sessions", {}, "application/json", b"{}", "new_request", spec)
    assert db.one("SELECT count(*) FROM jobs")[0] == 1
    assert db.one("SELECT count(*) FROM leases")[0] == 1
    lease = db.one("SELECT * FROM leases")
    assert lease["worker"] == mac["id"] and lease["ended"] is None
    assert capacity(db, owner.org)["available"] == 2
    assert select(db, owner.org, Placement(provider="android")) == linux["id"]
    (outage,) = intervals(db, owner.org)
    assert outage["active"] == 1 and outage["requests"] == [jid]
    assert outage["reason"] == "offline" and outage["ended"] is None
    assert outage["providers"] == ["ios"] and outage["pending_uploads"] == 2
    assert intervals(db, owner.org, linux["id"]) == intervals(db, uid(), mac["id"]) == []
    body.boot = uid()
    b.heartbeat(worker(db, mac["hash"]), body)
    (outage,) = intervals(db, owner.org)
    assert outage["seconds"] >= 0 and outage["ended"] >= outage["started"]
    assert outage["outcome_unknown"] == 1
    assert job_summary(db.one("SELECT * FROM jobs"))["outcome"] == "outcome_unknown"
    assert (
        b.submit(owner, "POST", "sessions", {}, "application/json", b"{}", "onlyonce", spec) == jid
    )
    assert capacity(db, owner.org)["available"] == 3


def test_gui_loss_invalidates_a_stale_offer(registry):
    db, owner = registry
    mac, body = protocol.simulated(db, owner)
    b = Broker(db)
    b.heartbeat(mac, ios(body))
    original = worker(db, mac["hash"])
    spec = Placement(provider="ios")
    jid = b.submit(owner, "POST", "sessions", {}, "application/json", b"{}", None, spec)
    db.run("UPDATE jobs SET state='offered'")
    closed = body.model_copy(deep=True)
    closed.graphical_session = False
    b.heartbeat(original, closed)
    with pytest.raises(ReplayError, match="no longer qualified"):
        b.begin(original, body.boot, jid)
    (host,) = fleet(db, owner.org)[2]
    assert host["graphical_session"] is False
    assert host["reason"] == "graphical_session" and not host["qualified"]
    assert host["connected_since"] and host["last_ios_command"] is None
    assert engines(db, owner.org, "open")[0].reason == "graphical_session"
    assert "graphical_session" not in json.loads(worker(db, mac["hash"])["info"])
    b.heartbeat(original, body)
    assert capacity(db, owner.org)["by_provider"]["ios"] == 1
    assert intervals(db, owner.org)[0]["ended"]
    body.boot = uid()
    body.graphical_session = None  # Older worker without this extension.
    b.heartbeat(original, body)
    assert fleet(db, owner.org)[2][0]["graphical_session"] is None


def test_resource_pause_reconnection_and_revocation(controller):
    db, owner = controller
    row, body = hardware.heartbeat(db, owner, Budget())
    b = Broker(db)
    cap = body.capacity
    cap.free_mib = 6100
    b.heartbeat(row, body)
    (host,) = fleet(db, owner.org)[2]
    assert host["reason"] == "disk" and not host["available"]
    cap.free_mib = 40000
    cap.owner.paused = True
    b.heartbeat(row, body)
    b.heartbeat(row, body)
    assert fleet(db, owner.org)[2][0]["reason"] == "paused"
    body.offline = True
    b.heartbeat(row, body)
    body.offline = False
    b.heartbeat(worker(db, row["hash"]), body)
    assert not capacity(db, owner.org)["available"]
    cap.owner.paused = False
    b.heartbeat(row, body)
    assert capacity(db, owner.org)["available"] == 1
    db.run("UPDATE workers SET revoked=?", time.time())
    from ios_replay.cloud.availability import observe

    observe(db, row["id"])
    assert [i["reason"] for i in intervals(db, owner.org)] == [
        "revoked",
        "paused",
        "offline",
        "paused",
        "disk",
    ]
    with pytest.raises(ReplayError):
        worker(db, row["hash"])
    assert not fleet(db, owner.org)[2]


@pytest.mark.parametrize(
    ("budget", "free"),
    [(Budget(cpu=2, sessions=2), 24000), (Budget(cpu=4, sessions=2), 9500)],
)
def test_second_slot_requires_another_admissible_profile(controller, budget, free):
    db, owner = controller
    row, body = hardware.heartbeat(db, owner, budget)
    body.capacity.free_mib = free
    Broker(db).heartbeat(row, body)
    host = fleet(db, owner.org)[2][0]
    assert host["capacity"] == 2 and host["available"] == 1
    assert capacity(db, owner.org)["by_provider"]["vm"] == 1
    assert capacity(db, owner.org)["available"] == 1
    # Estimating free slots must never issue an order or start a reservation.
    assert db.one("SELECT count(*) FROM leases")[0] == 0
    assert db.one("SELECT count(*) FROM jobs")[0] == 0
    hardware.reserve(db, owner)
    assert capacity(db, owner.org)["available"] == 0


def test_free_count_can_include_a_mix_of_default_profiles(controller):
    db, owner = controller
    budget = Budget(cpu=4, sessions=2, memory_mib=4096, disk_mib=5120)
    row, body = hardware.heartbeat(db, owner, budget)
    cap = body.capacity
    cap.free_mib = 9500
    cap.providers.append(Descriptor(id="android", kind="emulator", status="enabled"))
    cap.devices["android"] = cap.devices["vm"]
    Broker(db).heartbeat(row, body)
    summary = capacity(db, owner.org)
    assert summary["by_provider"] == {"vm": 1, "android": 1, "ios": 0}
    assert summary["available"] == 2
    view = render({"hosts": fleet(db, owner.org)[2]})
    assert "Places libres 2/2" in view and "android · 1 place" in view and "vm · 1 place" in view
    hardware.reserve(db, owner)
    assert capacity(db, owner.org)["by_provider"] == {"vm": 0, "android": 1, "ios": 0}
