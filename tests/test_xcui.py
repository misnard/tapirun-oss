"""Only a confirmed pre-handshake XCTest exit is safe to retry."""

from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from ios_replay import xcui
from ios_replay.common import ReplayError


@pytest.fixture
def runner(tmp_path, monkeypatch):
    device = SimpleNamespace(udid="owned", require_owned=Mock())
    driver = xcui.Driver(device, tmp_path / "cache", tmp_path / "runner")
    box = tmp_path / "box"
    box.mkdir()
    target = tmp_path / "target"
    monkeypatch.setattr(xcui, "build", Mock(return_value=target))
    monkeypatch.setattr(driver, "_mailbox", lambda: box)
    monkeypatch.setattr(xcui, "tool_env", lambda: {})
    clock = [0.0]

    def advance(seconds):
        clock[0] += seconds

    monkeypatch.setattr(xcui, "time", SimpleNamespace(monotonic=lambda: clock[0], sleep=advance))
    statuses = []
    calls = []

    def launch(argv, **kwargs):
        assert argv[0:2] == ["xcodebuild", "test-without-building"]
        assert argv[argv.index("-destination") + 1] == "id=owned"
        assert argv[argv.index("-xctestrun") + 1] == target
        assert kwargs["stdout"] == kwargs["stderr"] == xcui.sp.DEVNULL
        assert not (box / "request.json").exists()
        calls.append(argv[-1])
        status, ready = statuses.pop(0)
        if ready:
            (box / "ready").touch()
        return Mock(poll=Mock(return_value=status))

    monkeypatch.setattr(xcui, "sp", SimpleNamespace(Popen=launch, DEVNULL=-3))
    return SimpleNamespace(
        driver=driver, device=device, statuses=statuses, calls=calls, clock=clock, box=box
    )


def test_confirmed_early_exit_rechecks_ownership_and_starts_once(runner):
    runner.statuses.extend([(65, False), (None, True)])
    runner.driver.start()
    runner.driver.start()
    assert runner.driver.running and len(set(runner.calls)) == 2
    assert runner.device.require_owned.call_args_list == [call(), call()]
    assert runner.clock == [1.0]
    assert not (runner.box / "request.json").exists()


@pytest.mark.parametrize(
    ("status", "ready", "attempts"),
    [(65, False, 2), (0, False, 1), (-15, False, 1), (65, True, 1)],
)
def test_failed_retry_signal_or_ready_marker_stays_failed(runner, status, ready, attempts):
    runner.statuses.extend([(status, ready)] * attempts)
    with pytest.raises(ReplayError) as error:
        runner.driver.start()
    assert error.value.code == "runner_failed" and len(runner.calls) == attempts
    assert not runner.driver.running and not runner.driver.work.exists()


def test_timeout_budget_is_shared_across_start_attempts(runner):
    runner.statuses.append((65, False))
    with pytest.raises(ReplayError) as error:
        runner.driver.start(timeout=0.25)
    assert error.value.code == "runner_timeout" and len(runner.calls) == 1
    assert runner.clock == [0.25]


def test_renamed_device_cancels_the_restart(runner):
    runner.statuses.append((65, False))
    runner.device.require_owned.side_effect = [None, ReplayError("ownership_mismatch", "Changed")]
    with pytest.raises(ReplayError) as error:
        runner.driver.start()
    assert error.value.code == "ownership_mismatch" and len(runner.calls) == 1
    assert not runner.driver.running


def test_lost_action_response_never_restarts_or_replays(runner):
    runner.statuses.append((None, True))
    runner.driver.start()
    runner.driver.process.poll.side_effect = [None, 65]
    with pytest.raises(ReplayError) as error:
        runner.driver.call("org.sample", "tap")
    assert error.value.code == "runner_failed" and len(runner.calls) == 1
    assert (runner.box / "request.json").exists()
