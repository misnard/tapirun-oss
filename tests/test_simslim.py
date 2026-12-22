import json
import plistlib
from unittest.mock import Mock, call

import pytest

from ios_replay import catalog, simctl, simslim
from ios_replay.common import ReplayError, write_json
from ios_replay.config import Limits
from ios_replay.provider import Provider

DEVICE = simctl.Device("a" * 32, "00000000-AAAA-0000-BBBB-000000000001")
ENV = "TAPIRUN_IOS_SIMSLIM"


@pytest.fixture
def host(tmp_path, monkeypatch):
    work = tmp_path / "sessions" / DEVICE.session / "work"
    work.mkdir(parents=True)
    cli = tmp_path / "host tools" / "simslim"
    cli.parent.mkdir()
    cli.touch(mode=0o700)
    monkeypatch.setenv(ENV, str(cli))
    monkeypatch.setattr(simslim, "_STORE_ROOT", tmp_path)
    item = {"udid": DEVICE.udid, "name": DEVICE.name, "state": "Shutdown"}
    monkeypatch.setattr(simctl, "inventory", lambda: [item])
    command = Mock()
    monkeypatch.setattr(simctl, "run", command)
    return work, cli, item, command


def status(count):
    return json.dumps(
        {"booted": True, "persistent": True, "managedTotal": 173, "managedDisabled": count}
    )


def test_stock_is_default_and_never_uses_simslim(host, monkeypatch):
    work, _, _, command = host
    monkeypatch.delenv(ENV)
    assert simslim.executable("17.0") is None
    assert not simslim.activate(DEVICE, work)
    monkeypatch.setenv(ENV, "invalid")
    simslim.restore(DEVICE, work)
    command.assert_not_called()
    assert not list(work.iterdir())


def test_host_configuration(host, monkeypatch):
    _, cli, _, _ = host
    for version in ("18.5", "18.5.1", "26.2"):
        assert simslim.executable(version) == cli
    for version in ("17.6", "18.4.1", "unknown"):
        with pytest.raises(ReplayError, match=r"18\.5"):
            simslim.executable(version)
    cli.chmod(0o600)
    for invalid in ("simslim", str(cli), str(cli.parent), str(cli.with_name("missing"))):
        monkeypatch.setenv(ENV, invalid)
        with pytest.raises(ReplayError, match="absolute executable"):
            simslim.executable()


def runtimes(*versions):
    return json.dumps(
        {
            "runtimes": [
                {
                    "isAvailable": True,
                    "version": version,
                    "identifier": "x.iOS-" + version.replace(".", "-"),
                    "supportedDeviceTypes": [
                        {"productFamily": "iPhone", "name": "iPhone Air", "identifier": "id"}
                    ],
                }
                for version in versions
            ]
        }
    )


def test_catalog_only_advertises_supported_runtimes(host, monkeypatch):
    *_, command = host
    command.return_value = runtimes("16.3", "17.0", "18.4.1", "18.5", "26.2")
    assert [r["version"] for r in simctl.catalog()] == ["26.2", "18.5"]
    monkeypatch.delenv(ENV)
    assert [r["version"] for r in simctl.catalog()] == ["26.2", "18.5", "18.4.1", "17.0"]
    assert (
        command.call_args_list
        == [call("xcrun", "simctl", "list", "runtimes", "--json", timeout=30)] * 2
    )


def test_host_probe_rejects_unusable_slim_profile(host, monkeypatch):
    _, cli, _, command = host
    monkeypatch.setattr(catalog.platform, "system", lambda: "Darwin")
    command.return_value = runtimes("18.4")
    assert not catalog.ios_available()
    command.return_value = runtimes("18.5")
    assert catalog.ios_available()
    cli.unlink()
    with pytest.raises(ReplayError) as err:
        simctl.catalog()
    assert err.value.code == "simslim_unavailable"
    assert not catalog.ios_available()
    assert command.call_count == 2


def test_exact_target_timeout_and_repeated_restoration(host):
    work, cli, item, command = host
    command.side_effect = ["", status(173), "", status(0)]
    assert simslim.activate(DEVICE, work)
    item["state"] = "Booted"
    simslim.restore(DEVICE, work)
    simslim.restore(DEVICE, work)
    assert command.call_args_list == [
        call(cli, "on", DEVICE.udid, "--boot-timeout", "180s", timeout=195),
        call(cli, "status", DEVICE.udid, "--dropped", "--json", timeout=20),
        call(cli, "off", DEVICE.udid, "--boot-timeout", "180s", timeout=195),
        call(cli, "status", DEVICE.udid, "--json", timeout=60),
    ]
    assert not list(work.iterdir())


@pytest.mark.parametrize("change", [{"name": "Personal"}, {"state": "Booted"}, {"udid": "other"}])
def test_only_new_owned_simulators(host, change):
    work, _, item, command = host
    item.update(change)
    with pytest.raises(ReplayError):
        simslim.activate(DEVICE, work)
    assert not list(work.iterdir())
    command.assert_not_called()


def test_name_checked_again_before_status_and_restore(host):
    work, _, item, command = host
    command.side_effect = lambda *a, **kw: item.update(name="Personal")
    with pytest.raises(ReplayError, match="Refusing"):
        simslim.activate(DEVICE, work)
    with pytest.raises(ReplayError, match="Refusing"):
        simslim.restore(DEVICE, work)
    assert command.call_count == 1


@pytest.mark.parametrize("stock_store", [False, True])
def test_failed_launch_without_mutation_skips_restore(host, tmp_path, stock_store):
    work, _, _, command = host
    if stock_store:
        store = tmp_path / f"com.apple.CoreSimulator.SimDevice.{DEVICE.udid}"
        store.mkdir()
        (store / "disabled.plist").touch()
    command.side_effect = OSError("private host path")
    with pytest.raises(ReplayError, match=r"^SimSlim on failed") as err:
        simslim.activate(DEVICE, work)
    assert "private" not in str(err.value)
    simslim.restore(DEVICE, work)
    assert command.call_count == 1
    assert not list(work.iterdir())


def test_provider_recovers_profile_before_delete(host, tmp_path):
    work, _, item, command = host
    state = work.parent / "state.json"
    write_json(state, {"id": DEVICE.session, "udid": DEVICE.udid, "state": "creating"})
    command.side_effect = ["", status(173), "", status(0), ""]
    simslim.activate(DEVICE, work)
    item["state"] = "Booted"
    provider = Provider(tmp_path, Limits())
    provider.recover()
    provider.recover()
    assert [c.args[1] for c in command.call_args_list] == [
        "on",
        "status",
        "off",
        "status",
        "simctl",
    ]
    assert command.call_args.args == ("xcrun", "simctl", "delete", DEVICE.udid)
    assert json.loads(state.read_text())["recovered"]
    assert not work.exists()


def test_crash_after_offline_write_and_retry_failed_restoration(host, tmp_path, monkeypatch):
    work, cli, _, command = host
    command.side_effect = KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        simslim.activate(DEVICE, work)
    store = tmp_path / f"com.apple.CoreSimulator.SimDevice.{DEVICE.udid}"
    store.mkdir()
    (store / "disabled.plist").touch()
    recovered = simctl.Device(DEVICE.session, DEVICE.udid)
    monkeypatch.delenv(ENV)
    with pytest.raises(ReplayError, match="TAPIRUN_IOS_SIMSLIM"):
        simslim.restore(recovered, work)
    monkeypatch.setenv(ENV, str(cli))
    command.side_effect = [ReplayError("tool_timeout", "private"), "", status(1), "", status(0)]
    with pytest.raises(ReplayError, match="off timed out") as err:
        simslim.restore(recovered, work)
    assert err.value.status == 504
    with pytest.raises(ReplayError, match="verify"):
        simslim.restore(recovered, work)
    simslim.restore(recovered, work)
    assert not list(work.iterdir())


@pytest.mark.parametrize("reply", ["", "{}", status(172), status(0)])
def test_never_accept_unverified_activation(host, reply):
    work, _, item, command = host
    command.side_effect = ["", reply, "", status(0)]
    with pytest.raises(ReplayError, match="verify"):
        simslim.activate(DEVICE, work)
    item["state"] = "Booted"
    simslim.restore(DEVICE, work)
    assert command.call_count == 4


def test_reject_foreign_receipt_and_symlinked_paths(host, tmp_path):
    work, _, _, command = host
    store = tmp_path / f"com.apple.CoreSimulator.SimDevice.{DEVICE.udid}"
    store.symlink_to(work)
    with pytest.raises(ReplayError, match="override store"):
        simslim.activate(DEVICE, work)
    receipt = work / "simslim.json"
    receipt.write_text(json.dumps({"udid": "other"}))
    with pytest.raises(ReplayError, match="device changed"):
        simslim.restore(DEVICE, work)
    receipt.unlink()
    receipt.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(ReplayError, match="session directory"):
        simslim.restore(DEVICE, work)
    command.assert_not_called()


def fresh_profile(host, tmp_path):
    work, _, item, command = host
    directory = tmp_path / f"com.apple.CoreSimulator.SimDevice.{DEVICE.udid}"
    store = directory / "disabled.plist"
    labels = ["app.one", "app.two"]

    def invoke(*args, **kwargs):
        if args[1] == "on":
            directory.mkdir(mode=0o700)
            store.write_bytes(plistlib.dumps({"os": False, **dict.fromkeys(labels, True)}))
            item["state"] = "Booted"
        elif args[1] == "status":
            return json.dumps(
                {
                    "booted": True,
                    "persistent": True,
                    "managedTotal": 2,
                    "managedDisabled": 2,
                    "dropped": [{"labels": labels}],
                }
            )
        elif args[:3] == ("xcrun", "simctl", "shutdown"):
            item["state"] = "Shutdown"
        else:
            raise AssertionError(args)
        return ""

    command.side_effect = invoke
    assert simslim.activate(DEVICE, work)
    return store


def test_fresh_profile_restored_offline_without_reboot(host, tmp_path):
    work, _, item, command = host
    store = fresh_profile(host, tmp_path)
    simslim.restore(DEVICE, work)
    assert item["state"] == "Shutdown"
    assert command.call_args.args == ("xcrun", "simctl", "shutdown", DEVICE.udid)
    assert plistlib.loads(store.read_bytes()) == {"os": False, "app.one": False, "app.two": False}
    assert list(store.parent.iterdir()) == [store]
    assert not list(work.iterdir())


@pytest.mark.parametrize(
    "foreign", [plistlib.dumps({"app.one": True, "other": True}), b"<plist><dict>"]
)
def test_changed_labels_require_cli_and_verification(host, tmp_path, foreign):
    work, cli, item, command = host
    store = fresh_profile(host, tmp_path)
    item["state"] = "Shutdown"
    store.write_bytes(foreign)
    command.side_effect = ["", status(1)]
    with pytest.raises(ReplayError, match="verify"):
        simslim.restore(DEVICE, work)
    assert command.call_args_list[-2].args[:3] == (cli, "off", DEVICE.udid)
    assert store.read_bytes() == foreign
    assert (work / "simslim.json").is_file()


def test_existing_overrides_require_cli_even_with_complete_status(host, tmp_path):
    work, cli, _, command = host
    directory = tmp_path / f"com.apple.CoreSimulator.SimDevice.{DEVICE.udid}"
    directory.mkdir(mode=0o700)
    store = directory / "disabled.plist"
    store.write_bytes(plistlib.dumps({"first": True}))
    report = {"booted": True, "persistent": True, "managedTotal": 1, "managedDisabled": 1}
    command.side_effect = [
        "",
        json.dumps(dict(report, dropped=[{"labels": ["first"]}])),
        "",
        status(0),
    ]
    simslim.activate(DEVICE, work)
    simslim.restore(DEVICE, work)
    assert command.call_args_list[-2].args[:3] == (cli, "off", DEVICE.udid)
    assert plistlib.loads(store.read_bytes()) == {"first": True}


def test_failed_replace_preserves_profile_for_retry(host, tmp_path, monkeypatch):
    work, _, _, _ = host
    store = fresh_profile(host, tmp_path)
    prior = store.read_bytes()
    with monkeypatch.context() as patch:
        patch.setattr(simslim.os, "replace", Mock(side_effect=OSError("private host path")))
        with pytest.raises(ReplayError, match="Could not restore") as err:
            simslim.restore(DEVICE, work)
    assert "private" not in str(err.value)
    assert (work / "simslim.json").is_file()
    assert store.read_bytes() == prior and list(store.parent.iterdir()) == [store]
    simslim.restore(DEVICE, work)
    assert not any(plistlib.loads(store.read_bytes()).values())
    assert not list(work.iterdir())


@pytest.mark.parametrize("change", ["rename", "reboot", "substitute", "hardlink", "directory"])
def test_offline_restore_refuses_target_change(host, tmp_path, monkeypatch, change):
    work, _, item, command = host
    store = fresh_profile(host, tmp_path)
    prior = store.read_bytes()
    item["state"] = "Shutdown"
    if change == "hardlink":
        (tmp_path / "other").hardlink_to(store)
    if change == "directory":
        store.parent.rename(tmp_path / "original")
        store.parent.mkdir(mode=0o700)
        store.write_bytes(prior)
    read = simslim._read_store

    def race(fd):
        values = read(fd)
        if change == "rename":
            item["name"] = "Personal"
        elif change == "reboot":
            item["state"] = "Booted"
        elif change == "substitute":
            store.rename(tmp_path / "first.plist")
            store.write_bytes(prior)
        return values

    monkeypatch.setattr(simslim, "_read_store", race)
    with pytest.raises(ReplayError):
        simslim.restore(DEVICE, work)
    assert store.read_bytes() == prior
    assert (work / "simslim.json").is_file()
    assert list(store.parent.iterdir()) == [store]
    assert command.call_count == 2
