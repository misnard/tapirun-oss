import json
from unittest.mock import Mock, patch

import pytest
from pydantic import ValidationError

from ios_replay import simctl
from ios_replay.accessibility import UI, compact, find, normalize
from ios_replay.common import ReplayError
from ios_replay.models import Selector, action_adapter

SID = "a" * 32
UDID = "00000000-AAAA-0000-BBBB-000000000001"
DEVICE = simctl.Device(SID, UDID)


def raw(role=2, label="", x=0, y=0, w=402, h=874, **attrs):
    return {
        "label": label,
        "elementType": role,
        "frame": {"X": x, "Y": y, "Width": w, "Height": h},
        **attrs,
    }


def test_deletion_must_match_both_id_and_name():
    with patch.object(simctl, "sim") as sim, patch.object(simctl, "inventory") as items:
        items.return_value = [{"name": "Personal", "udid": UDID}]
        for method in (DEVICE.delete, DEVICE.shutdown, DEVICE.boot):
            with pytest.raises(ReplayError, match="Refusing"):
                method()
        items.return_value = [{"name": DEVICE.name, "udid": "unrelated"}]
        DEVICE.delete()
        sim.assert_not_called()
        items.return_value = [{"name": DEVICE.name, "udid": UDID}]
        DEVICE.delete()
        sim.assert_called_once_with("delete", UDID, timeout=90)


@pytest.mark.parametrize("bad", ["all", "unavailable", "booted", "", UDID + "\n"])
def test_never_special_simctl_selector(bad):
    with pytest.raises(ReplayError):
        simctl.Device(SID, bad)


def test_device_catalog():
    runtimes = [
        {
            "isAvailable": True,
            "version": "26.2",
            "identifier": "x.iOS-26-2",
            "supportedDeviceTypes": [
                {"productFamily": "iPhone", "name": "iPhone Air", "identifier": "id"}
            ],
        },
        {"isAvailable": True, "identifier": "x.iOS-16-3", "version": "16.3"},
        {"isAvailable": True, "identifier": "x.watchOS-26-2"},
        {"isAvailable": False, "identifier": "x.iOS-26-0"},
    ]
    with patch.object(simctl, "sim", return_value=json.dumps({"runtimes": runtimes})):
        devices = simctl.catalog()
    assert len(devices) == 1
    assert simctl.choose(devices)[1]["name"] == "iPhone Air"
    assert simctl.choose(devices, "id", "26.2") == simctl.choose(devices, "iPhone Air")
    with pytest.raises(ReplayError):
        simctl.choose(devices, "iPhone X")


def test_transition_retries_only_the_accessibility_read():
    driver = Mock()
    tree = {"root": raw(children=[raw(9, "Next", y=112, h=48)])}
    ui = UI(driver, "sample.App")
    step = action_adapter.validate_python({"op": "tap", "target": {"text": "Next"}})
    driver.call.side_effect = [
        ReplayError("empty_screen", "Transition"),
        tree,
        ReplayError("ui_failed", "Gesture unconfirmed"),
    ]
    with (
        patch("ios_replay.accessibility.time.sleep"),
        pytest.raises(ReplayError, match="unconfirmed"),
    ):
        ui.perform(step)
    assert [call.args[1] for call in driver.call.call_args_list] == ["inspect", "inspect", "tap"]


def test_compact_and_full_selectors():
    tree = normalize(
        raw(
            children=[
                raw(9, "Été", y=112, h=48, identifier="summer", children=[raw(48, "Été")]),
                raw(9, "Été", y=1000),
                raw(49, "", placeholderValue="Prénom", value="Maya"),
                raw(50, "Password", value="private"),
            ]
        )
    )
    assert find(tree, Selector(text="e\u0301te\u0301"))["id"] == "summer"
    assert find(tree, Selector(identifier="summer"))["label"] == "Été"
    assert find(tree, Selector(text="Prénom"))["value"] == "Maya"
    assert find(tree, Selector(text="may", contains=True))["placeholder"] == "Prénom"
    assert "private" not in str(tree)
    result = compact(tree)
    assert len(result["nodes"]) == 3
    assert result["nodes"][0]["at"] == [201, 136]
    assert compact(tree, 1)["truncated"]


def test_duplicate_controls_require_disambiguation():
    tree = normalize(raw(children=[raw(9, "Go", y=20, h=35), raw(9, "Go", y=80, h=35)]))
    with pytest.raises(ReplayError, match="index"):
        find(tree, Selector(text="Go"))
    assert find(tree, Selector(text="Go", index=1))["frame"][1] == 80
    with pytest.raises(ReplayError, match="No matching"):
        find(tree, Selector(identifier="absent"))


def test_actions_validate_and_do_not_tap_disabled_elements():
    driver = Mock()
    driver.call.return_value = {"root": raw(children=[raw(9, "Go", enabled=False)])}
    ui = UI(driver, "com.example")
    with pytest.raises(ReplayError, match="disabled"):
        ui.perform(action_adapter.validate_python({"op": "tap", "target": {"text": "Go"}}))
    with pytest.raises(ReplayError, match="outside"):
        ui.perform(action_adapter.validate_python({"op": "tap", "target": {"x": 402, "y": 1}}))
    assert all(c.args[1] == "inspect" for c in driver.call.call_args_list)


@pytest.mark.parametrize(
    "action",
    [
        {"op": "tap", "target": {"text": "a", "x": 0, "y": 1}},
        {"op": "tap", "target": {"text": "a", "identifier": "b"}},
        {"op": "tap", "target": {"x": float("nan"), "y": 10}},
        {"op": "swipe", "start": {"x": 1, "y": 2}},
        {"op": "scroll", "direction": "east"},
        {"op": "hold", "target": {"identifier": "foo"}},
        {"op": "key", "key": "unknown"},
        {"op": "screenshot", "width": 10},
    ],
)
def test_bad_commands(action):
    with pytest.raises(ValidationError):
        action_adapter.validate_python(action)
