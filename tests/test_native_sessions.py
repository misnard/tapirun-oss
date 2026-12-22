"""Simulated mobile session lifecycle, no SDK, device or interactive UI."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from ios_replay import provider, session
from ios_replay._native import backend
from ios_replay.android import session as android_session
from ios_replay.android.session import AndroidSession
from ios_replay.common import ReplayError
from ios_replay.config import Limits
from ios_replay.models import Replay, Scenario
from ios_replay.provider import Provider
from ios_replay.session import Session


@pytest.fixture(params=[False, True], ids=["portable", "native"])
def engine(request, monkeypatch):
    if request.param and backend is None:
        pytest.skip("optional extension")
    for module in (provider, session, android_session):
        monkeypatch.setattr(module, "backend", backend if request.param else None)


def test_quota_counts_external_streams_and_pins_once(tmp_path, engine):
    item = AndroidSession(tmp_path, "a" * 32)
    baseline = item.usage()
    item.machine_home.mkdir()
    with (item.machine_home / "userdata").open("wb") as disk:
        disk.seek(512 * 1024**2)
        disk.write(b"!")
    assert item.disk_usage() == (item.machine_home / "userdata").stat().st_blocks * 512
    assert item.usage() == baseline
    original = item.files / "frame.png"
    original.write_bytes(b"frame")
    (item.work / "pin").hardlink_to(original)
    (item.work / "alias").symlink_to(original)
    (item.work / "outside").symlink_to(tmp_path)
    stream = tmp_path / "stderr"
    stream.write_bytes(b"oops")
    item.streams.extend([stream, tmp_path / "gone"])
    assert item.usage() == baseline + 9


@pytest.fixture
def ready(tmp_path, engine, monkeypatch):
    item = Session(tmp_path, "a" * 32)
    item.state = "ready"
    item.active = SimpleNamespace(bundle="demo.app")
    item.check_space = Mock()
    item.perform = Mock(return_value={})
    item.recorder = SimpleNamespace(elapsed=0, event_index=0)
    item.start_recording = Mock()
    item.stop_recording = Mock(return_value={"video": "recorded"})
    clock = SimpleNamespace(sleep=Mock(), monotonic=lambda: 1, time=lambda: 0)
    monkeypatch.setattr(session, "time", clock)
    return item, clock.sleep


@pytest.mark.parametrize("preserve", [True, False])
def test_replay_honors_wait_pacing_and_redaction(ready, preserve):
    item, sleep = ready
    plan = Replay(
        scenario=Scenario(
            bundle="demo.app",
            steps=[
                {"op": "wait", "target": {"text": "Hello"}, "pause_ms": 120_000},
                {"op": "type", "text": "private", "sensitive": True, "pause_ms": 55},
            ],
        ),
        pace_ms=120,
        preserve_delays=preserve,
    )
    assert item.replay(plan) == {"video": "recorded"}
    assert [c.args[0] for c in sleep.call_args_list] == (
        [30.0, 0.055, 0.9] if preserve else [0.0, 0.12, 0.9]
    )
    assert item.perform.call_count == item.check_space.call_count == 2
    assert "private" not in item.journal.history.read_text()
    item.stop_recording.assert_called_once()


def test_replay_stops_on_first_uncertain_action_and_keeps_original_error(ready):
    item, _ = ready
    step = {"op": "key", "key": "home"}
    plan = Replay(scenario=Scenario(steps=[step] * 3))
    item.perform.side_effect = [{}, ReplayError("lost", "Response lost", 503)]
    item.stop_recording.side_effect = RuntimeError("secondary failure")
    with pytest.raises(ReplayError, match="Step 2: Response lost") as error:
        item.replay(plan)
    assert error.value.code == "lost" and error.value.status == 503
    assert item.perform.call_count == 2
    assert item.journal.events[-1]["op"] == "replay_failed"
    assert item.journal.events[-1]["step_number"] == 2
    item.stop_recording.assert_called_once()


def test_replay_limits_before_effects(ready):
    item, sleep = ready
    plan = Replay(scenario=Scenario(steps=[{"op": "key", "key": "home"}]))
    plan.scenario.bundle = "other.app"
    with pytest.raises(ReplayError, match="Launch the scenario"):
        item.replay(plan)
    item.start_recording.assert_not_called()
    plan.scenario.bundle = None
    item.recorder.elapsed = item.record_limit - 0.1
    with pytest.raises(ReplayError, match="exceeds recording limit"):
        item.replay(plan)
    sleep.assert_not_called()
    item.recorder.elapsed = 0
    item.journal.events.extend([{"step": {}}] * 200)
    with pytest.raises(ReplayError, match="200 actions"):
        item.action(plan.scenario.steps[0])
    item.perform.assert_not_called()


def test_warm_android_admission_uses_snapshot_and_latest_healthy_candidate(tmp_path, engine):
    pool = Provider(tmp_path, Limits(capacity=3))
    candidates = []
    try:
        for i in range(3):
            candidate = pool._admit(0, reserve=True, android=True, snapshot=True)
            candidate.meta.update(model="Pixel", image="image", snapshot=True)
            candidate.state = "ready"
            candidate.driver = Mock(running=i != 2)
            candidate.created -= 3 - i
            candidate.lock.release()
            candidates.append(candidate)
        with pytest.raises(ReplayError, match="No free session"):
            pool._admit(0, android=True, match=("image", "Pixel"))
        chosen = pool._admit(0, android=True, match=("image", "Pixel"), snapshot=True)
        chosen.lock.release()
        assert chosen is candidates[1]
        assert chosen.id not in pool.reserved
        assert not pool.queue
    finally:
        pool.close()
