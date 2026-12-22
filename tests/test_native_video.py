"""Compare the actual FFmpeg expressions and metadata on both editing backends."""

from random import Random

import pytest

from ios_replay import video
from ios_replay._native import backend

pytestmark = pytest.mark.skipif(backend is None, reason="optional native extension")


@pytest.mark.parametrize("trim", [True, False])
def test_native_matches_portable_edits_and_overlays(monkeypatch, trim):
    monkeypatch.setattr(video, "backend", None)
    rng = Random(1701)
    events = [{"op": "record_start"}]
    at = 0
    for _ in range(200):
        op = rng.choice(["wait", "tap", "swipe", "screenshot"])
        duration = rng.randrange(1, 2200)
        event = {"op": op, "step": {"op": op}, "at_ms": at, "duration_ms": duration}
        if op in {"tap", "swipe"}:
            event["input_delay_ms"] = rng.randrange(duration)
            event["touch"] = {"x": rng.randrange(320), "y": rng.randrange(480), "size": [320, 480]}
            if op == "swipe":
                event["touch"].update(x2=rng.randrange(320), y2=rng.randrange(480), duration=0.15)
        if op == "screenshot":
            event["file"] = "capture.png"
        events.append(event)
        at += duration + rng.randrange(8000)
    duration = at / 1000 + 0.5
    result = backend.video_timeline(events, 120, duration, trim)
    assert result == video.timeline(events, 120, duration, trim)
    actions, marks, cuts = result
    assert backend.video_replayable("demo.app", events, actions)
    assert not backend.video_replayable("demo.app", [*events, {"op": "reset"}], actions)
    assert not backend.video_replayable("demo.app", events, [{"sensitive": True}])
    for rotation, canvas in enumerate(["native", "square", "story", "wide"]):
        args = duration, cuts, marks, canvas, rotation
        assert backend.video_filter_graph(*args) == video.filter_graph(*args)


def test_native_clamps_pauses_and_does_not_mutate_steps():
    step = {"op": "wait", "pause_ms": 32}
    event = {"op": "wait", "at_ms": 3_700_000, "step": step, "duration_ms": 90}
    actions, _, cuts = backend.video_timeline([event], 0, 4000, False)
    assert actions == [{"op": "wait", "pause_ms": 3_600_000}]
    assert not cuts and step["pause_ms"] == 32
