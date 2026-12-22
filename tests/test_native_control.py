"""Parity of the production controller's native and portable decisions."""

import hashlib
import itertools
import sqlite3
from random import Random
from types import SimpleNamespace

import pytest

from ios_replay._native import backend
from ios_replay.cloud import _admission, ingress, protocol, scheduler
from ios_replay.cloud.budget import PROFILES, Budget
from ios_replay.common import ReplayError

pytestmark = pytest.mark.skipif(backend is None, reason="requires the native controller")
ID = "abc12345" * 4


def test_native_worker_routing():
    for method, route, query in itertools.product(
        ["GET", "PUT", "POST", "DELETE"],
        [
            "identity",
            "live",
            "pull",
            "register",
            "preview",
            "rotate",
            "retire",
            "heartbeat",
            "uploads",
            f"uploads/{ID}",
            f"live/{ID}",
            f"jobs/{ID}/begin",
            f"jobs/{ID}/result",
            "jobs/0/begin",
            "live/../identity",
            "live%2F",
            "uploads/" + ID.upper(),
            "open",
            "live/",
        ],
        [
            "",
            "offset=0",
            "offset=123456789012",
            "offset=1234567890123",
            "status=500",
            "status=099",
            "status=204&foo",
            f"boot={ID}",
            f"boot={ID}&ticket={ID}",
            "boot=1",
        ],
    ):
        pattern = ingress.WORKER.get(method)
        expected = bool(
            pattern
            and pattern.fullmatch(route.encode())
            and ingress.valid_query(route.encode(), query.encode())
        )
        assert (
            backend.worker_route(method, ingress.PREFIX + route.encode(), query.encode())
            == expected
        )


def test_native_session_operations():
    operations = [
        "inspect",
        "preview",
        "logs",
        "boot",
        "shutdown",
        "install",
        "uninstall",
        "launch",
        "stop",
        "reset",
        "actions",
        "record/start",
        "record/stop",
        "replay",
        "report",
        "vm",
        "vm/files",
        "vm/commands",
        "vm/commands/" + ID,
        "vm/snapshots",
        "vm/snapshots/" + ID + "/restore",
        "vm/commands/short",
        "vm/commands/" + ID.upper(),
        "vm/snapshots/../restore",
        "vm/files/",
        "/launch",
        "install-product",
        "",
    ]
    paths = [
        "prewarm",
        "sessions",
        "sessions/" + ID,
        "sessions/../actions",
        "sessions/0",
        "/sessions",
    ]
    paths += [f"sessions/{ID}/{op}" for op in operations]
    for params in itertools.product(["POST", "GET", "PUT", "DELETE"], paths, PROFILES):
        assert backend.valid_operation(*params) == protocol._portable_operation(*params), params


def test_native_auth_header():
    for key in [
        b"x" * 32,
        b"a_b-" * 32,
        b"x" * 31,
        b"x" * 129,
        b"\xff" * 48,
        b"x " * 30,
        b"a" * 33 + b"\n",
    ]:
        header = b"Bearer " + key
        expected = hashlib.sha256(key).hexdigest() if key in (b"x" * 32, b"a_b-" * 32) else ""
        assert backend.bearer_fingerprint(header) == expected
        assert backend.bearer_fingerprint(header.lower()) == ""


def test_reservations_match_across_telemetry_and_warm_inventory(monkeypatch):
    rng = Random(71)
    engines = list(PROFILES)

    def decide(which, *args):
        monkeypatch.setattr(scheduler, "backend", which)
        return scheduler.resource_limit(*args)

    for _ in range(1500):
        kind = rng.choice(engines)
        hot = rng.choices(engines, k=rng.randrange(4))
        leases = []
        for i in range(rng.randrange(6)):
            provider = rng.choice(engines)
            cpu, memory, disk = PROFILES[provider]
            leases.append(
                {"sid": str(i), "provider": provider, "cpu": cpu, "memory": memory, "disk": disk}
            )
        inv = SimpleNamespace(
            sessions=[SimpleNamespace(id=str(i)) for i in range(rng.randrange(5))],
            warm_profiles=[SimpleNamespace(provider=k) for k in hot],
        )
        info = {
            "cores": rng.randrange(1, 21),
            "free_mib": rng.randrange(38000),
            "memory_mib": rng.randrange(32000),
            "available_mib": rng.randrange(24000),
        }
        if rng.randrange(2):
            info["owner"] = {
                "budget": Budget(cpu=12, memory_mib=16384, disk_mib=12288, sessions=4).model_dump()
            }
        args = (
            SimpleNamespace(inventory=inv),
            info,
            leases,
            kind,
            PROFILES[kind],
            kind in hot and bool(rng.randrange(2)),
            rng.randrange(-1, 6),
        )
        assert decide(backend, *args) == decide(None, *args)


@pytest.mark.parametrize("module", [_admission, backend])
def test_request_budgets_are_independent(module):
    state = module.Admission()
    state.throttle("a", 1, 1.0)
    with pytest.raises(ReplayError, match="minute"):
        state.throttle("a", 1, 60.9)
    state.throttle("a", 1, 61.0)
    state.reserve(False, 8, 8, 8)
    state.reserve(True, 8, 8, 8)
    with pytest.raises(ReplayError, match="budget"):
        state.reserve(False, 1, 8, 8)
    state.release(False, 8)
    state.reserve(False, 8, 8, 8)
    with pytest.raises(ReplayError, match="large"):
        state.reserve(True, 9, 8, 8)
    state.release(True, 8)
    with pytest.raises(RuntimeError, match="Unreserved"):
        state.release(True, 1)


def test_failed_commit_rolls_back_before_reuse():
    db = sqlite3.connect(":memory:", isolation_level=None)
    try:
        db.executescript("""
        PRAGMA foreign_keys=ON;
        CREATE TABLE parent(id INTEGER PRIMARY KEY);
        CREATE TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);
        """)
        with pytest.raises(sqlite3.IntegrityError), backend.Transaction(db):
            db.execute("INSERT INTO child VALUES(1)")
        assert not db.in_transaction
        with backend.Transaction(db):
            db.execute("INSERT INTO parent VALUES(1)")
        with pytest.raises(KeyboardInterrupt), backend.Transaction(db):
            db.execute("INSERT INTO child VALUES(1)")
            raise KeyboardInterrupt
        assert not db.in_transaction and not db.execute("SELECT * FROM child").fetchall()
    finally:
        db.close()
