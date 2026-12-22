import os
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import pytest

from ios_replay.common import ReplayError, write_json
from ios_replay.config import Limits, endpoint, token
from ios_replay.provider import Provider


@pytest.fixture
def provider(tmp_path):
    p = Provider(tmp_path, Limits(capacity=1, queue=2, idle=5, retention=30, sweep_interval=600))
    p.start()
    try:
        yield p
    finally:
        p.close()


def reserve(p, timeout=0):
    s = p._admit(timeout)
    s.state = "ready"
    s.lock.release()
    return s


@pytest.mark.parametrize("android", [False, True])
def test_managed_driver_builds_are_scoped_to_session(tmp_path, android):
    existing = tmp_path / "cache" / "personal"
    existing.parent.mkdir()
    existing.write_bytes(b"untouched")
    provider = Provider(tmp_path, Limits(), session_builds=True)
    provider.start()
    try:
        session = provider._admit(0, android=android)
        try:
            assert session.cache.parent == session.work
            session.cache.mkdir()
            (session.cache / "driver").write_bytes(b"owned")
        finally:
            session.lock.release()
    finally:
        provider.close()
    assert not session.cache.exists()
    assert existing.read_bytes() == b"untouched"


def until(test):
    deadline = time.monotonic() + 3
    while not test():
        assert time.monotonic() < deadline
        time.sleep(0.005)


def test_fifo_and_timeout(provider):
    a = reserve(provider)
    with pytest.raises(ReplayError, match="deadline"):
        reserve(provider, 0.02)
    assert provider.list()["queued"] == 0
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(reserve, provider, 2)
        until(lambda: provider.list()["queued"] == 1)
        second = pool.submit(reserve, provider, 2)
        until(lambda: provider.list()["queued"] == 2)
        with pytest.raises(ReplayError, match="No free"):
            reserve(provider, 1)
        provider.destroy(a.id)
        b = first.result(timeout=1)
        assert not second.done()
        provider.destroy(b.id)
        c = second.result(timeout=1)
        assert len({a.id, b.id, c.id}) == 3


def test_lock_and_cleanup(provider):
    s = reserve(provider)
    with pytest.raises(ReplayError, match="already manages"):
        Provider(provider.base, Limits()).start()
    with provider.use(s.id):
        s.last_use -= 60
        provider.sweep()
        assert provider.get(s.id) is s
    s.last_use -= 60
    provider.sweep()
    assert provider.list()["sessions"] == []
    assert provider.files(s.id).is_dir()
    os.utime(s.folder / "state.json", (1, 1))
    provider.sweep()
    assert not s.folder.exists()


def test_stale_recovery_and_guard(tmp_path):
    p = Provider(tmp_path, Limits())
    sid = "a" * 32
    folder = tmp_path / "sessions" / sid
    folder.mkdir(parents=True)
    state = {"id": sid, "udid": "0" * 8 + "-1111-2222-3333-" + "0" * 12, "state": "ready"}
    write_json(folder / "state.json", state)
    with (
        patch(
            "ios_replay.simctl.inventory",
            return_value=[{"name": "Personal", "udid": state["udid"]}],
        ),
        patch("ios_replay.simctl.sim") as command,
    ):
        p.recover()
        command.assert_not_called()
        assert '"ready"' in (folder / "state.json").read_text()
    with (
        patch(
            "ios_replay.simctl.inventory",
            return_value=[{"name": "ios-replay-" + sid, "udid": state["udid"]}],
        ),
        patch("ios_replay.simctl.sim") as command,
    ):
        p.recover()
        command.assert_called_once_with("delete", state["udid"], timeout=90)
        p.recover()
        assert command.call_count == 1


@pytest.mark.parametrize(
    "url",
    [
        "http://example.org",
        "file:///tmp",
        "http://127.0.0.1@attacker.com",
        "https://example.org/path",
        "https://example.org?token=test",
    ],
)
def test_origin_guard(url):
    with pytest.raises(ReplayError):
        endpoint(url)


def test_token_permissions(tmp_path, monkeypatch):
    monkeypatch.delenv("IOS_REPLAY_TOKEN", raising=False)
    monkeypatch.setenv("IOS_REPLAY_TOKEN_FILE", str(tmp_path / "secret"))
    value = token(create=True)
    assert token() == value and len(value) >= 32
    (tmp_path / "secret").chmod(0o644)
    with pytest.raises(ReplayError, match="chmod"):
        token()


def test_boot_slot_independent_of_active_capacity(tmp_path, monkeypatch):
    monkeypatch.setattr("ios_replay.catalog.ios_available", lambda: True)
    import threading

    from ios_replay.models import Create
    from ios_replay.session import Session

    provider = Provider(tmp_path, Limits(capacity=2, boots=1))
    provider.start()
    first = threading.Event()
    release = threading.Event()
    starts = []

    def provision(session, _runtime, _model):
        starts.append(session.id)
        first.set()
        assert release.wait(timeout=5)
        session.state = "ready"
        return session.info()

    try:
        with (
            patch("ios_replay.provider.catalog", return_value=[]),
            patch(
                "ios_replay.provider.choose",
                return_value=({"version": "26.2"}, {"name": "iPhone 17 Pro"}),
            ),
            patch.object(Session, "provision", provision),
            ThreadPoolExecutor(2) as pool,
        ):
            a = pool.submit(provider.create, Create())
            assert first.wait(timeout=3)
            b = pool.submit(provider.create, Create())
            until(lambda: len(provider.list()["sessions"]) == 2)
            assert len(starts) == 1
            release.set()
            assert a.result()["id"] == starts[0]
            assert b.result()["id"] == starts[1]
            assert len(provider.list()["sessions"]) == 2
    finally:
        release.set()
        provider.close()


def test_reserved_single_use_and_capacity(provider, monkeypatch):
    monkeypatch.setattr("ios_replay.catalog.ios_available", lambda: True)
    from unittest.mock import Mock

    from ios_replay.models import Create

    match = ("26.2", "iPhone 17 Pro")
    item = provider._admit(0, reserve=True)
    item.meta = {"model": match[1], "ios": match[0]}
    item.state = "ready"
    item.driver = Mock(running=True)
    item.lock.release()
    assert provider.list()["reserved"] == 1
    assert provider.list()["sessions"] == []
    with pytest.raises(ReplayError, match="not found"):
        provider.get(item.id)
    with pytest.raises(ReplayError, match="free session"):
        provider._admit(0, match=("26.2", "iPhone SE"))
    with patch(
        "ios_replay.provider.catalog",
        return_value=[{"version": match[0], "models": [{"name": match[1]}]}],
    ):
        result = provider.create(Create())
    assert result["prewarmed"] and result["id"] == item.id
    assert provider.cool() == {"released": 0}
    assert provider.get(item.id) == item
    with pytest.raises(ReplayError, match="free session"):
        provider._admit(0, match=match)
    provider.destroy(item.id)


def test_cool_never_touches_claimed(provider):
    item = provider._admit(0, reserve=True)
    item.state = "ready"
    item.lock.release()
    assert provider.cool() == {"released": 1}
    assert item.state == "destroyed"
    assert provider.list()["reserved"] == 0


def test_reservation_expires(provider):
    item = provider._admit(0, reserve=True)
    item.last_use -= 10
    item.lock.release()
    provider.sweep()
    assert provider.list()["reserved"] == 0
    assert item.state == "destroyed"


def test_one_exit_does_not_count_twice_as_the_same_request_error(provider):
    session = reserve(provider)
    with pytest.raises(ReplayError, match="Startup"), provider.use(session.id):
        session.exit_event = session.journal.record(
            "exit", error={"code": "crashed", "message": "Probe failure"}
        )
        raise ReplayError("crashed", "Startup crash.", 409)
    assert [event["op"] for event in session.journal.events] == ["exit"]
    # Later failures still count, even if they report the same machine code.
    with pytest.raises(ReplayError), provider.use(session.id):
        raise ReplayError("crashed", "App is no longer running.", 409)
    with pytest.raises(ReplayError), provider.use(session.id):
        session.exit_event = session.journal.record(
            "exit", error={"code": "anr", "message": "Another failure"}
        )
        raise ReplayError("not_found", "Missing element.", 404)
    assert [e["error"]["code"] for e in session.journal.events] == [
        "crashed",
        "crashed",
        "anr",
        "not_found",
    ]
