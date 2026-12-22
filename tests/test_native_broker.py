"""Parity of the authenticated Axum reads and durable broker transitions."""

import time

import httpx
import pytest

from ios_replay._native import backend
from ios_replay.cloud import api
from ios_replay.cloud.identity import issue, organization
from ios_replay.cloud.store import Store

pytestmark = pytest.mark.skipif(backend is None, reason="native database not installed")


@pytest.mark.asyncio
async def test_axum_and_portable_routes_agree(tmp_path, monkeypatch):
    app = api.create_control(tmp_path / "control")
    calls = []
    dispatch = backend.control_read

    def track(db, path, *args):
        calls.append(path)
        return dispatch(db, path, *args)

    monkeypatch.setattr(backend, "control_read", track)
    async with app.router.lifespan_context(app):
        db = app.state.db
        with db.write():
            org, token = organization(db, "Équipe un", "André")
            organization(db, "Private company", "Other owner")
            user = db.one("SELECT user FROM members WHERE org=?", org)[0]
            key_id, limited = issue(db, org, user, "agent", "service", {"read"}, time.time() + 600)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            for path in sorted(api.NATIVE_READS):
                for key in [token, limited]:
                    headers = {"Authorization": f"Bearer {key}"}
                    native = await client.get(path, headers=headers)
                    assert calls.pop() == path
                    with monkeypatch.context() as m:
                        m.setattr(api, "NATIVE_READS", frozenset())
                        portable = await client.get(path, headers=headers)
                    assert (native.status_code, native.json()) == (
                        portable.status_code,
                        portable.json(),
                    )
                    assert native.headers["cache-control"] == "private, no-store"
                    assert "Private company" not in native.text and "Other owner" not in native.text
                    assert key not in native.text
                assert (await client.get(path)).status_code == 401
            db.run("UPDATE credentials SET revoked=? WHERE id=?", time.time(), key_id)
            response = await client.get(
                "/v1/whoami", headers={"Authorization": f"Bearer {limited}"}
            )
            assert response.status_code == 401
            assert not calls


def test_broker_cannot_consume_or_purge_outside_transaction(tmp_path):
    store = Store(tmp_path / "control")
    try:
        for action, args in [
            (backend.claim_job, ("w", "o", "boot", "j", 10.0)),
            (backend.purge_jobs, (10.0,)),
            (backend.expire_jobs, (10.0, b"unknown", b"cancelled")),
            (backend.previous_job, ("org", "key", "request", "signature")),
        ]:
            with pytest.raises(RuntimeError, match="write transaction"):
                action(store.db, *args)
    finally:
        store.db.close()


def test_scoped_web_and_agent_route_parity(monkeypatch):
    from types import SimpleNamespace

    from ios_replay.cloud import google
    from ios_replay.common import ReplayError

    # Compare every method, with empty IDs, too-long segments, and real IDs.
    templates = (
        "whoami",
        "organization",
        "stats",
        "metrics",
        "hosts",
        "hosts/{}/drain",
        "hosts/{}/resume",
        "hosts/{}/retire",
        "jobs/{}",
        "timeline/{}",
        "usage",
        "usage/statement",
        "estimate",
        "deployment",
        "history",
        "activity",
        "capacity",
        "incidents",
        "images",
        "projects",
        "projects/{}/build-missions/android",
        "projects/{}/build-missions/ios/approval",
        "projects/{}/build-missions/vm",
        "missions",
        "missions/{}",
        "missions/{}/live/{}",
        "missions/{}/source",
        "missions/{}/proposals/2",
        "missions/{}/proposals/6",
        "missions/{}/repair",
        "missions/{}/cancel",
        "google/agents",
        "google/agents/{}",
        "google/agents/{}/kit",
        "google/agents/pair/{}",
        "google/library",
        "google/launch",
        "agent-links/{}",
        "artifacts",
        "artifacts/{}",
        "artifacts/{}/download",
        "invitations",
        "keys",
        "worker/identity",
        "members",
        "sessions",
        "sessions/{}",
        "google/logout",
    )
    paths = {
        "/v1/" + t.replace("{}", key) + suffix
        for t in templates
        for key in ["f" * 32, "1" * 33, "Z" * 32, ""]
        for suffix in ["", "/"]
    }
    monkeypatch.setattr(google, "backend", None)
    monkeypatch.setattr(google, "scoped", lambda db, who: True)
    for web, owner in [(True, True), (True, False), (False, False)]:
        who = SimpleNamespace(kind="web" if web else "agent", web_owner=owner)
        req = SimpleNamespace(
            state=SimpleNamespace(browser=web), app=SimpleNamespace(state=SimpleNamespace(db=None))
        )
        for method in ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]:
            req.method = method
            for path in paths:
                req.scope = {"path": path}
                try:
                    google.restrict(req, who)
                except ReplayError:
                    allowed = False
                else:
                    allowed = True
                assert backend.allowed_route(method, path, web, owner) == allowed, (
                    method,
                    path,
                    web,
                    owner,
                )
