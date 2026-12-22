"""Parity of read-only usage projections over the same journal and clock."""

import json
from types import SimpleNamespace

import pytest
from test_cloud_protocol import simulated

from ios_replay._native import backend
from ios_replay.cloud import meter
from ios_replay.cloud.identity import organization, principal
from ios_replay.cloud.protocol import digest, uid
from ios_replay.cloud.store import Store

NOW = 1776000000.125


@pytest.fixture
def journal(tmp_path, monkeypatch):
    db = Store(tmp_path / "catalog")
    with db.write():
        org, token = organization(db, "North", "Owner")
        empty, _ = organization(db, "South", "Owner")
        db.run("UPDATE organizations SET included=3 WHERE id=?", org)
    actor = principal(db, "hash", digest(token))
    host, _ = simulated(db, actor)
    monkeypatch.setattr(meter, "time", SimpleNamespace(time=lambda: NOW))
    try:
        yield db, actor, host["id"], empty
    finally:
        db.db.close()


def add(db, actor, wid, idx, duration, *, scheduled=True, pricing="dedicated"):
    sid = uid()
    start = NOW - 1800 + idx * 121
    db.run(
        """INSERT INTO leases(id,sid,org,worker,agent,provider,state,spec,project,
        cpu,memory,disk,priority,queued,scheduled,ready,ended,rate,pricing,placement_ms)
        VALUES(?,?,?,?,?,'ios',?,'{}',?,1,1024,0,0,?,?,?,?,7,?,?)""",
        uid(),
        sid,
        actor.org,
        wid,
        actor.id,
        "ready" if duration is None else "destroyed",
        "Projet " + str(idx % 2),
        start - 3,
        start - 1.00013 if scheduled else None,
        start,
        None if duration is None else start + duration,
        pricing,
        idx * 1.35,
    )
    return sid


def test_incomplete_legacy_timing_has_no_invented_startup_sample(journal):
    db, actor, wid, _ = journal
    add(db, actor, wid, 0, 0, scheduled=False)
    timings = meter.timings(db, actor.org)
    for k in ("startup", "queue"):
        assert timings[k] == {"p50_ms": None, "p95_ms": None, "samples": 0}
    assert timings["mean_startup_ms"] is None
    line = meter.usage(db, actor.org, statement=True)["lines"][0]
    assert line["reserved_at"] == line["ready_at"] and line["minutes"] == 1


@pytest.mark.skipif(backend is None, reason="requires Rust extension")
def test_meter_matches_portable_with_mixed_plans_transfers_and_partial_uploads(
    journal, monkeypatch
):
    db, actor, wid, other = journal
    for i, duration in enumerate([20.0, 60.0, 60.0001, 120.0, None]):
        sid = add(db, actor, wid, i, duration, pricing="personal" if i == 0 else "shared")
        for direction in ("upload", "download", "download"):
            db.run(
                "INSERT INTO transfers VALUES(?,?,?,?,?,?,?,?)",
                uid(),
                actor.org,
                sid,
                uid(),
                direction,
                11 + i,
                NOW - 0.123456 * i,
                NOW,
            )
        db.run(
            "INSERT INTO objects VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            uid(),
            actor.org,
            sid,
            wid,
            "proof",
            "file",
            "a" * 64,
            100,
            100 if i else 0,
            NOW,
            NOW if i else None,
            NOW + 3600,
        )

    def read(org):
        return [meter.usage(db, org), meter.usage(db, org, statement=True), meter.timings(db, org)]

    before = db.db.total_changes
    expected = [read(org) for org in (actor.org, other)]
    summary, statement, timings = expected[0]
    assert summary["storage_bytes"] == 400 and summary["storage_reserved"] == 500
    assert summary["active"] == 1 and summary["sessions"] == 5
    assert summary["upload_bytes"] == 65 and summary["download_bytes"] == 130
    assert [r["included"] for r in statement["lines"]] == [0, 1, 2, 0, 0]
    assert timings["transfers"]["samples"] == 15
    assert expected[1][0]["minutes"] == 0 and expected[1][1]["lines"] == []
    with monkeypatch.context() as legacy:
        legacy.setattr(meter, "backend", None)
        assert [read(org) for org in (actor.org, other)] == expected
    assert db.db.total_changes == before
    assert digest(json.dumps(read(actor.org), sort_keys=True)) == digest(
        json.dumps(expected[0], sort_keys=True)
    )


@pytest.mark.skipif(backend is None, reason="requires Rust extension")
def test_activity_and_incidents_preserve_event_order_and_team_boundaries(journal):
    db, actor, wid, other = journal
    db.event(actor.org, "host", "worker.timeout", wid, reason="lost")
    db.event(other, "host", "worker.timeout", wid, reason="other")
    db.event(actor.org, "client", "job.completed", wid, status=200)
    db.event(actor.org, "client", "job.completed", wid, status=503)
    db.event(actor.org, "client", "artifact.shared", wid, expires=60)
    db.event(actor.org, "client", "replay.shared", wid, expires=3600)
    activity = json.loads(backend.activity(db.db, actor.org, 3))
    assert [r["event"] for r in activity] == ["artifact.shared", "job.completed", "job.completed"]
    assert activity[0]["detail"] == {"expires": 60}
    failures = json.loads(backend.incidents(db.db, actor.org, wid))
    assert [r["event"] for r in failures] == ["job.completed", "worker.timeout"]
    assert [r["detail"] for r in failures] == [{"status": 503}, {"reason": "lost"}]
    assert json.loads(backend.incidents(db.db, actor.org, uid())) == []
    assert json.loads(backend.incidents(db.db, other, None))[0]["detail"] == {"reason": "other"}
