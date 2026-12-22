"""Android can report a matching accessibility node before the new frame is drawn."""

import base64
import io
from unittest.mock import Mock

import pytest
from PIL import Image

from ios_replay.android.session import AndroidSession
from ios_replay.common import ReplayError
from ios_replay.models import Capture, Selector, Wait

WAIT = Wait(op="wait", target=Selector(text="Favorite"), timeout=0)
PNG = Capture(op="screenshot")
JPEG = Capture(op="screenshot", format="jpeg", width=402)


@pytest.fixture
def clock(monkeypatch):
    clock = Mock()
    clock.monotonic.return_value = 10.0
    monkeypatch.setattr("ios_replay.android.session.time", clock)
    return clock


def ready_session(tmp_path, sid="a" * 32):
    session = AndroidSession(tmp_path, sid)
    session.state = "ready"
    session.driver = Mock(running=True)
    session.driver.call.return_value = {
        "root": {"role": "button", "label": "Favorite", "frame": [0, 0, 200, 300]}
    }
    session.device = Mock()
    return session


def image_bytes(fmt):
    buf = io.BytesIO()
    Image.new("RGB", (200, 300), "blue").save(buf, fmt)
    return buf.getvalue()


@pytest.mark.parametrize("capture", [JPEG, PNG])
@pytest.mark.parametrize("elapsed", [0.0, 0.020, 0.050, 0.100])
def test_capture_waits_only_for_remaining_frames(tmp_path, clock, capture, elapsed):
    session = ready_session(tmp_path)
    assert session.action(WAIT)["match"]["label"] == "Favorite"
    clock.sleep.assert_not_called()
    clock.monotonic.return_value += elapsed

    def read_frame(*args, **kwargs):
        if elapsed < 0.050:
            clock.sleep.assert_called_once_with(pytest.approx(0.050 - elapsed))
        else:
            clock.sleep.assert_not_called()
        if capture.format == "jpeg":
            return {"jpeg": base64.b64encode(image_bytes("JPEG")).decode()}
        return image_bytes("PNG")

    session.driver.call.side_effect = read_frame
    session.device.adb.side_effect = read_frame
    for _ in range(2):
        assert session.action(capture)["artifact"]["type"] == f"image/{capture.format}"
    assert [event["op"] for event in session.journal.events] == ["wait", "screenshot", "screenshot"]


def test_latest_match_replaces_the_pending_deadline(tmp_path, clock):
    session = ready_session(tmp_path)
    session.action(WAIT)
    clock.monotonic.return_value += 0.025
    session.action(WAIT)
    clock.sleep.assert_not_called()
    session.device.adb.return_value = image_bytes("PNG")
    session.action(PNG)
    clock.sleep.assert_called_once_with(pytest.approx(0.050))


def test_failed_wait_and_other_session_do_not_delay_capture(tmp_path, clock):
    waiting = ready_session(tmp_path)
    other = ready_session(tmp_path, "b" * 32)
    waiting.action(WAIT)
    other.device.adb.return_value = image_bytes("PNG")
    other.action(PNG)
    with pytest.raises(ReplayError, match="No matching element"):
        other.action(Wait(op="wait", target=Selector(text="Missing"), timeout=0))
    other.action(PNG)
    clock.sleep.assert_not_called()
