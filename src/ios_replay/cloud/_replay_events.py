"""Public replay metadata, independent of private action payloads and selectors."""

from __future__ import annotations

import json
import re

from .._native import backend

MAX_METADATA = 256 * 1024
MAX_EVENTS = 200
_GESTURES = {"tap", "long_press", "swipe", "scroll"}
_ACTIONS = _GESTURES | {
    "type",
    "key",
    "wait",
    "screenshot",
    "appearance",
    "rotate",
    "location",
    "permission",
}


def _number(value, limit):
    if type(value) not in (int, float) or not 0 <= value <= limit:
        raise ValueError
    return float(value)


def _seconds(value, limit):
    return round(_number(value, limit) * 1000) / 1000


def _point(touch, canvas, width, height):
    size = touch["size"]
    if not isinstance(size, list) or len(size) != 2:
        raise ValueError
    w, h = (_number(value, 65536) for value in size)
    if w < 1 or h < 1:
        raise ValueError
    x, y = _number(touch["x"], w), _number(touch["y"], h)
    if canvas == "native":
        x, y = x / w, y / h
    else:
        scale = min(width / w, height / h)
        x, y = 0.5 + (x - w * 0.5) * scale / width, 0.5 + (y - h * 0.5) * scale / height
    return {
        axis: round(max(0, min(1, value)) * 1_000_000) / 1_000_000
        for axis, value in (("x", x), ("y", y))
    }


def _reject(_value):
    raise ValueError


def _portable(raw, sha256):
    data = json.loads(raw.decode("utf-8"), parse_constant=_reject)
    if data["sha256"] != sha256:
        raise ValueError
    duration = _seconds(data["duration"], 3600)
    width, height = data["width"], data["height"]
    touches = data["touches"]
    canvas = data.get("canvas", "native")
    if (
        duration <= 0
        or type(touches) is not bool
        or canvas not in ("native", "story", "square", "wide")
    ):
        raise ValueError
    if any(type(n) is not int or not 1 <= n <= 16384 for n in (width, height)):
        raise ValueError
    source = data["events"]
    if not isinstance(source, list) or len(source) > MAX_EVENTS:
        raise ValueError
    events = []
    for event in source:
        op = event["op"]
        if not isinstance(op, str):
            raise ValueError
        if op not in _ACTIONS:
            continue
        gesture = op in _GESTURES
        key = "gesture_time" if gesture and "gesture_time" in event else "video_time"
        timestamp = min(duration, _seconds(event[key], duration + 1 / 30))
        visible = {"time": timestamp, "op": op}
        if gesture and not touches and "touch" in event:
            visible.update(_point(event["touch"], canvas, width, height))
        events.append(visible)
    events.sort(key=lambda event: event["time"])
    return {
        "duration": duration,
        "width": width,
        "height": height,
        "touches": touches,
        "events": events,
    }


def project(raw: bytes, sha256: str) -> dict:
    """Return only the public fields for the exact MP4, or fail closed."""
    if (
        not isinstance(raw, bytes)
        or len(raw) > MAX_METADATA
        or not isinstance(sha256, str)
        or not re.fullmatch("[0-9a-f]{64}", sha256)
    ):
        raise ValueError("Invalid replay metadata")
    if backend is not None and hasattr(backend, "replay_events"):
        return json.loads(backend.replay_events(raw, sha256))
    try:
        return _portable(raw, sha256)
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
        raise ValueError("Invalid replay metadata") from None
