"""Public replay payloads must be both synchronized and safe to share."""

import json

import pytest

from ios_replay import video
from ios_replay._native import backend
from ios_replay.cloud import _replay_events as replay

SHA = "af" * 32


@pytest.fixture(params=["portable", "native"], autouse=True)
def implementation(request, monkeypatch):
    if request.param == "portable":
        monkeypatch.setattr(replay, "backend", None)
    elif not hasattr(backend, "replay_events"):
        pytest.skip("optional native extension")


def metadata(**changes):
    payload = {
        "sha256": SHA,
        "duration": 3.6,
        "width": 400,
        "height": 800,
        "touches": False,
        "events": [],
        **changes,
    }
    return json.dumps(payload).encode()


def test_edited_timeline_uses_gesture_time_without_subtracting_idle_cuts_again():
    # A slow capture followed by a selector wait, as in test_video.
    journal = [
        {
            "op": "screenshot",
            "step": {"op": "screenshot"},
            "file": "private.png",
            "at_ms": 298,
            "duration_ms": 5098,
        },
        {
            "op": "tap",
            "step": {"op": "tap", "target": {"text": "private"}},
            "at_ms": 5984,
            "duration_ms": 1956,
            "input_delay_ms": 916,
            "touch": {"x": 20, "y": 40, "size": [400, 800]},
        },
    ]
    _, marks, cuts = video.timeline(journal, 0, 9.0, True)
    assert cuts == [(1.25, 6.65)]
    raw = metadata(events=marks, cuts=cuts, actions={"path": "private.json"})
    assert replay.project(raw, SHA) == {
        "duration": 3.6,
        "width": 400,
        "height": 800,
        "touches": False,
        "events": [
            {"op": "screenshot", "time": 0.298},
            {"op": "tap", "time": 1.5, "x": 0.05, "y": 0.05},
        ],
    }


def test_only_known_ops_and_public_fields_survive_in_stable_time_order():
    ops = ("type", "key", "location", "permission", "rotate", "appearance", "wait")
    events = [
        {"op": "tap", "video_time": 3.62},
        {"op": "<private>"},
        {"op": "log", "video_time": 0, "data": "private"},
    ]
    events.extend(
        {
            "op": op,
            "video_time": 1.123385453422551,
            "gesture_time": 2,
            "text": "private",
            "key": "private",
            "location": [1.01, 2.02],
            "target": {"text": "private"},
            "touch": {"x": 1, "y": 2, "size": [10, 10]},
        }
        for op in ops
    )
    raw = metadata(events=events, bundle="private", logs=["private"])
    assert replay.project(raw, SHA)["events"] == [
        *({"op": op, "time": 1.123} for op in ops),
        {"op": "tap", "time": 3.6},
    ]


@pytest.mark.parametrize(
    "canvas,width,height,x,y",
    [
        ("native", 400, 800, 0, 0.25),
        ("story", 1080, 1920, 0.055556, 0.25),
        ("square", 1080, 1080, 0.25, 0.25),
        ("wide", 1920, 1080, 0.359375, 0.25),
    ],
)
def test_points_follow_canvas_padding_and_are_omitted_when_already_burned_in(
    canvas, width, height, x, y
):
    touch = {"x": 0, "y": 200, "x2": 150, "y2": 550, "size": [400, 800]}
    ops = ("tap", "long_press", "scroll", "swipe")
    events = [{"op": op, "video_time": 1, "touch": touch} for op in ops]
    fields = {"canvas": canvas, "width": width, "height": height, "events": events}
    assert replay.project(metadata(**fields), SHA)["events"] == [
        {"op": op, "time": 1, "x": x, "y": y} for op in ops
    ]
    assert replay.project(metadata(**fields, touches=True), SHA)["events"] == [
        {"op": op, "time": 1} for op in ops
    ]


def test_bounds_apply_before_filtering():
    raw = metadata(events=[{"op": "wait", "video_time": 0}] * replay.MAX_EVENTS)
    padded = raw.ljust(replay.MAX_METADATA)
    assert len(replay.project(padded, SHA)["events"]) == replay.MAX_EVENTS
    with pytest.raises(ValueError):
        replay.project(padded + b" ", SHA)
    with pytest.raises(ValueError):
        replay.project(metadata(events=[{"op": "private"}] * (replay.MAX_EVENTS + 1)), SHA)


@pytest.mark.parametrize("sha", ["ab" * 32, SHA.upper(), "f" * 63, "g" * 64])
def test_sha_must_match_the_exact_mp4(sha):
    with pytest.raises(ValueError):
        replay.project(metadata(), sha)
    with pytest.raises(ValueError):
        replay.project(metadata(sha256=sha), SHA)


@pytest.mark.parametrize(
    "raw",
    [
        b"private",
        b"\xff",
        b"{}",
        b"[]",
        metadata(width=0),
        metadata(height=True),
        metadata(touches="false"),
        metadata(canvas="private"),
        metadata(duration=0),
        metadata(duration=float("nan")),
        metadata(duration=float("inf")),
        metadata(events=None),
        metadata(events=[None]),
        metadata(events=[{"op": True}]),
        metadata(events=[{"op": "tap", "time": 1}]),
        metadata(events=[{"op": "tap", "video_time": False}]),
        metadata(events=[{"op": "wait", "video_time": 3.64}]),
        metadata(events=[{"op": "tap", "gesture_time": -1}]),
        metadata(
            events=[{"op": "tap", "video_time": 1, "touch": {"x": 11, "y": 0, "size": [10, 20]}}]
        ),
        metadata(
            events=[{"op": "tap", "video_time": 1, "touch": {"x": 1, "y": 0, "size": [10, 0]}}]
        ),
    ],
)
def test_invalid_metadata_fails_without_exposing_input(raw):
    with pytest.raises(ValueError, match=r"^Invalid replay metadata$"):
        replay.project(raw, SHA)
