"""Private iOS templates, cold build overlap, and cross-provider startup."""

import json
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, call

import pytest

from ios_replay import simctl, simslim, xcui
from ios_replay.android.session import AndroidSession
from ios_replay.common import ReplayError
from ios_replay.config import Limits
from ios_replay.ios_template import IOSTemplate
from ios_replay.models import Create
from ios_replay.provider import Provider
from ios_replay.session import Session


@pytest.fixture
def devices(monkeypatch):
    inventory = {}
    events = []

    def sim(verb, *args, **kwargs):
        events.append((verb, *args))
        if verb in ("create", "clone"):
            if verb == "clone":
                assert inventory[args[0]]["state"] == "Shutdown"
            udid = str(uuid.uuid4()).upper()
            name = args[0] if verb == "create" else args[1]
            inventory[udid] = {"name": name, "udid": udid, "state": "Shutdown"}
            return udid
        if verb == "delete":
            inventory.pop(args[0])
        else:
            assert verb in ("shutdown", "bootstatus")
            inventory[args[0]]["state"] = "Shutdown" if verb == "shutdown" else "Booted"
        return ""

    monkeypatch.setattr(simctl, "sim", sim)
    monkeypatch.setattr(simctl, "inventory", lambda: list(inventory.values()))
    monkeypatch.delenv("TAPIRUN_IOS_SIMSLIM", raising=False)
    monkeypatch.setenv("TAPIRUN_PROVIDERS", "ios")
    monkeypatch.setenv("TAPIRUN_IOS_CLONE", "1")
    monkeypatch.setattr("ios_replay.catalog.ios_available", lambda: True)
    monkeypatch.setattr(
        "ios_replay.provider.catalog",
        lambda: [
            {
                "id": "runtime",
                "version": "26.2",
                "models": [{"name": "iPhone 17 Pro", "id": "phone"}],
            }
        ],
    )
    monkeypatch.setattr(xcui, "build", Mock(return_value="built"))
    monkeypatch.setattr("ios_replay.session.Driver", lambda *args: Mock(running=True))
    return inventory, events


def test_template_never_leased_or_shared_after_claim(tmp_path, devices):
    inventory, events = devices
    p = Provider(tmp_path, Limits(capacity=1))
    p.start()
    try:
        # A regular cold creation does not pay the initial template preparation.
        p.destroy(p.create(Create())["id"])
        assert not inventory
        for _ in range(2):
            p.create(Create(), reserve=True)
            assert p.list()["reserved"] == 1 and not p.list()["sessions"]
            seed = p.ios_template.seed
            assert seed.device.require_owned()["state"] == "Shutdown"
            with pytest.raises(ReplayError, match="not found"):
                p.get(seed.id)
            result = p.create(Create())
            assert result["prewarmed"]
            with p.use(result["id"]) as session:
                assert session.device != seed.device
                assert session.journal.events[0]["cloned"]
            p.destroy(result["id"])
            assert list(inventory) == [seed.device.udid]
        clones = [e for e in events if e[0] == "clone"]
        assert len(clones) == 2 and clones[0][1] == clones[1][1] and clones[0][2] != clones[1][2]
        assert p.cool() == {"released": 0}
        assert not inventory
    finally:
        p.close()


def test_template_disabled_by_default(tmp_path, devices, monkeypatch):
    monkeypatch.delenv("TAPIRUN_IOS_CLONE")
    p = Provider(tmp_path, Limits())
    p.start()
    try:
        p.create(Create(), reserve=True)
        assert p.ios_template.seed is None
        assert p.cool() == {"released": 1}
        monkeypatch.setenv("TAPIRUN_IOS_CLONE", "invalid")
        with pytest.raises(ReplayError, match="0 or 1"):
            p.create(Create(), reserve=True)
        assert p.list()["reserved"] == 0 and not devices[0]
    finally:
        p.close()


def test_serialized_seed_replaced_by_model_and_runtime(tmp_path, devices):
    inventory, events = devices
    cache = IOSTemplate(tmp_path)
    with ThreadPoolExecutor(2) as pool:
        copies = list(pool.map(lambda sid: cache.clone(sid, "phone", "ios"), ["1" * 32, "2" * 32]))
    assert len({c.udid for c in copies}) == 2
    assert sum(e[0] == "create" for e in events) == 1
    for new_model, new_runtime in (("tablet", "ios"), ("tablet", "next")):
        old = cache.seed.device
        copies.append(cache.clone(uuid.uuid4().hex, new_model, new_runtime))
        assert old.udid not in inventory
    cache.clear(idle=60)
    assert cache.seed
    cache.seed.last_use -= 61
    cache.clear(idle=60)
    assert cache.seed is None and len(inventory) == 4
    for device in copies:
        device.delete()


def test_renamed_seed_is_never_cloned_or_deleted(tmp_path, devices):
    inventory, events = devices
    cache = IOSTemplate(tmp_path)
    copy = cache.clone("1" * 32, "phone", "ios")
    copy.delete()
    seed = cache.seed.device
    inventory[seed.udid]["name"] = "Personal"
    count = len(events)
    with pytest.raises(ReplayError, match="name changed"):
        cache.clone("2" * 32, "phone", "ios")
    with pytest.raises(ReplayError, match="name changed"):
        cache.clear()
    assert len(events) == count and list(inventory) == [seed.udid]


def test_crash_recovery_discards_old_template_without_adopting_it(tmp_path, devices):
    inventory, _ = devices
    cache = IOSTemplate(tmp_path)
    cache.clone("3" * 32, "phone", "ios").delete()
    st = cache.seed.folder / "state.json"
    assert json.loads(st.read_text())["state"] == "shutdown"
    p = Provider(tmp_path, Limits())
    p.recover()
    assert not inventory and p.ios_template.seed is None
    assert json.loads(st.read_text())["recovered"]


def test_seed_failure_releases_its_owned_device(tmp_path, devices, monkeypatch):
    cache = IOSTemplate(tmp_path)
    monkeypatch.setattr(simctl.Device, "boot", Mock(side_effect=ReplayError("failure", "No boot")))
    with pytest.raises(ReplayError, match="No boot"):
        cache.clone("4" * 32, "phone", "ios")
    assert not devices[0] and cache.seed is None
    assert not list(tmp_path.glob("sessions/*/work"))


def test_simslim_and_xctest_build_overlap_and_reboot_does_not_reapply(
    tmp_path, devices, monkeypatch
):
    started = threading.Event()
    booted = threading.Event()

    def build(cache):
        started.set()
        assert booted.wait(2)
        return cache / "target"

    def slim(device, work):
        assert started.wait(2)
        assert (work.parent / "state.json").exists()
        booted.set()
        return True

    monkeypatch.setattr(xcui, "build", build)
    monkeypatch.setattr(simslim, "activate", Mock(side_effect=slim))
    monkeypatch.setattr(simslim, "restore", Mock())
    s = Session(tmp_path, "a" * 32)
    s.provision({"id": "runtime", "version": "26.2"}, {"name": "phone", "id": "model"})
    assert [e[0] for e in devices[1]] == ["create"]
    s.shutdown()
    s.boot()
    assert simslim.activate.call_count == 1
    assert s.driver.start.call_args_list == [call(target=s.cache / "target"), call()]
    s.destroy()
    simslim.restore.assert_called_once_with(s.device, s.work)


def test_failed_build_cleans_both_lease_and_template(tmp_path, devices, monkeypatch):
    monkeypatch.setattr(xcui, "build", Mock(side_effect=ReplayError("build", "Bad build")))
    p = Provider(tmp_path, Limits(capacity=1))
    p.start()
    try:
        with pytest.raises(ReplayError, match="Bad build"):
            p.create(Create(), reserve=True)
        assert p.list()["reserved"] == 0 and not p.sessions
    finally:
        p.close()
    assert not devices[0]


def test_android_never_starts_xctest_or_simslim(tmp_path, monkeypatch):
    monkeypatch.setattr(xcui, "build", Mock(side_effect=AssertionError))
    monkeypatch.setattr(simslim, "activate", Mock(side_effect=AssertionError))
    monkeypatch.setattr(simslim, "restore", Mock(side_effect=AssertionError))
    s = AndroidSession(tmp_path, "c" * 32)
    s.device = Mock(udid="tapirun-" + s.id)
    s.driver = Mock()
    s.boot()
    s.driver.start.assert_called_once_with()
    s.device.boot.assert_called_once_with()
    s.destroy()


def test_failed_template_cleanup_does_not_block_retention(tmp_path, devices):
    import os

    p = Provider(tmp_path, Limits(idle=1, retention=1))
    session = Session(tmp_path, "d" * 32)
    session.destroy()
    os.utime(session.folder / "state.json", (1, 1))
    p.ios_template.clone("b" * 32, "model", "runtime").delete()
    seed = p.ios_template.seed
    seed.last_use -= 5
    devices[0][seed.device.udid]["name"] = "renamed"
    p.sweep()
    assert not session.folder.exists()
    assert list(devices[0]) == [seed.device.udid]


def test_pending_slim_restoration_prevents_overbooking_and_releases_lock(
    tmp_path, devices, monkeypatch
):
    s = Session(tmp_path, "b" * 32)
    s.device = simctl.Device.create(s.id, "phone", "ios")
    s.save()
    marker = s.work / "simslim.json"
    marker.write_text(json.dumps({"udid": s.device.udid, "pending": False}))
    with pytest.raises(ReplayError, match="TAPIRUN_IOS_SIMSLIM"):
        Provider(tmp_path, Limits()).start()
    assert s.device.owned() and marker.exists()
    monkeypatch.setattr(simslim, "restore", Mock())
    p = Provider(tmp_path, Limits())
    p.start()
    p.close()
    assert not s.device.owned()
