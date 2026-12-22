"""Cross-check mission decisions independently of providers and network I/O."""

import json
from random import Random
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from ios_replay._native import backend
from ios_replay.cloud.autopilot import engine, orders, records
from ios_replay.common import ReplayError

pytestmark = pytest.mark.skipif(backend is None, reason="optional native extension")


def test_minute_reservations_match_serial_and_parallel_portable_cases(monkeypatch):
    rng = Random(31)
    db = Mock()
    monkeypatch.setattr(orders, "backend", None)
    for _ in range(150):
        budget = rng.randrange(1, 20)
        now = 1000
        deadline = rng.randrange(970, 1600)
        peers = [
            {
                "closed": None,
                "ready": rng.choice([None, 780, 940, 999]),
                "ended": rng.choice([None, None, 1000]),
                "deadline": rng.choice([None, 1030, 1180]),
            }
            for _ in range(rng.randrange(1, 8))
        ]
        db.one.return_value = {
            "id": "m",
            "limits_json": json.dumps({"minutes": budget}),
            "deadline": deadline,
        }
        db.all.return_value = peers
        assert backend.mission_deadline(peers, budget, deadline, now, 1500) == orders.deadline(
            db, "lease", now, 1500
        )
        rows = [{"ready": p["ready"], "returned": p["ended"]} for p in peers]
        assert backend.mission_spent(rows, now) == sum(records.minutes(r, now) for r in rows)


def test_return_checks_exact_job_scope_and_only_permits_release():
    row = {
        "credential": "c",
        "org": "o",
        "lease": "l",
        "step": orders.RETURN,
        "sid": "s",
        "provider": "ios",
    }
    job = row | {"method": "DELETE", "path": "sessions/s"}
    who = SimpleNamespace(id="c", org="o")
    backend.mission_bind(row, who, orders.RETURN, "j", "l", ("DELETE", "sessions/s", "ios"))
    assert backend.mission_cleanup(row, job)
    for key in ["credential", "org", "lease", "method", "path"]:
        with pytest.raises(ReplayError) as error:
            backend.mission_cleanup(row, job | {key: "other"})
        assert error.value.code == "mission_order"
    with pytest.raises(ReplayError):
        backend.mission_bind(row, who, orders.RETURN, "j", "l", ("DELETE", "sessions/other", "ios"))


@pytest.mark.parametrize("reason", ["network_error", "Operation FAILED", "a" * 49])
def test_failure_codes_do_not_echo_receipt_data(reason, monkeypatch):
    job = {
        "state": "done",
        "status": 409,
        "output": json.dumps({"error": {"code": reason}}).encode(),
    }
    monkeypatch.setattr(engine, "backend", None)
    with pytest.raises(ReplayError) as native:
        backend.mission_receipt(job)
    with pytest.raises(ReplayError) as portable:
        engine.ensure_success(job)
    assert native.value.payload() == portable.value.payload()


def test_wait_records_changes_without_resetting_bounded_time():
    ctx = {}
    assert backend.mission_wait(ctx, "capacity", True, 10)
    assert not backend.mission_wait(ctx, "capacity", True, 12)
    assert backend.mission_wait(ctx, "quota", True, 14)
    assert ctx["since"] == 10
    assert backend.mission_wait(ctx, "quota", False, 20)
    assert "since" not in ctx
