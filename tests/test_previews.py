"""Small JPEGs prefer the runner. Full-size and fallback screenshots use simctl."""

from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
from PIL import Image

from ios_replay.common import ReplayError
from ios_replay.models import Capture
from ios_replay.report import caption
from ios_replay.session import Session


def test_preview_selection_and_fallback(tmp_path):
    s = Session(tmp_path, "1" * 32)
    s.state = "ready"
    s.active = SimpleNamespace(bundle="org.example")
    s.driver = Mock(running=True)
    s.device = SimpleNamespace(udid="example")

    def capture(*args):
        path = args[-1]
        Image.new("RGB", (440, 960), "green").save(path)

    def preview(bundle, width, path):
        Image.new("RGB", (width, 800), "blue").save(path)
        return width, 800

    with patch("ios_replay.session.sim", side_effect=capture) as sim:
        s.driver.preview.side_effect = preview
        step = Capture(op="screenshot", width=402, format="jpeg")
        data = s.screenshot(step)
        sim.assert_not_called()
        assert (data["width"], data["height"]) == (402, 800)
        s.driver.preview.side_effect = ReplayError("ui_failed", "Unavailable")
        assert s.screenshot(step)["height"] == 877
        assert "--type=bmp" in sim.call_args.args
        assert s.screenshot(Capture(op="screenshot"))["width"] == 440
        assert "--type=png" in sim.call_args.args
        assert s.screenshot(Capture(op="screenshot", width=1600, format="jpeg"))["width"] == 440
        assert s.driver.preview.call_count == 2
        s.driver.preview.side_effect = ReplayError("ui_timeout", "Unknown state")
        with pytest.raises(ReplayError, match="Unknown state"):
            s.screenshot(step)
        assert not list(s.work.iterdir())
        assert len(list(s.files.iterdir())) == 4


@pytest.mark.parametrize("fmt", ["png", "jpeg"])
def test_report_uses_actual_width_but_replay_keeps_requested_width(tmp_path, fmt):
    s = Session(tmp_path, "2" * 32)
    s.state = "ready"
    s.device = SimpleNamespace(udid="example")

    def capture(*args):
        Image.new("RGB", (750, 1334), "green").save(args[-1])

    with patch("ios_replay.session.sim", side_effect=capture):
        result = s.action(Capture(op="screenshot", width=804, format=fmt))
    event = s.journal.events[-1]
    assert event["step"]["width"] == 804
    assert (result["width"], result["height"]) == (750, 1334)
    assert "750 px" in caption(event)[1]
    assert "804 px" not in caption(event)[1]
    assert (event["width"], event["height"]) == (750, 1334)
