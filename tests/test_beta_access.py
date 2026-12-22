"""A single control plane behind disjoint worker, tester and administration sockets."""

import json
import socket
import time

import httpx
import pytest
import pytest_asyncio

from ios_replay.cloud.api import create_control
from ios_replay.cloud.identity import organization
from ios_replay.cloud.ingress import Approved, Listeners
from ios_replay.cloud.protocol import digest, key, uid
from ios_replay.common import ReplayError

PORTS = Listeners(18001, 18002, 18003)
SCOPES = ["artifacts", "read", "run"]


def bearer(value):
    return {"Authorization": f"Bearer {value}"}


@pytest_asyncio.fixture
async def lab(tmp_path):
    app = create_control(tmp_path / "data", listeners=PORTS)
    async with app.router.lifespan_context(app):
        db = app.state.db
        with db.write():
            _, owner = organization(db, "Studio", "Admin")
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:

            async def call(port, method, path, token=None, **kw):
                h = kw.pop("headers", {})
                if token:
                    h.update(bearer(token))
                return await client.request(
                    method, f"http://127.0.0.1:{port}/v1/{path}", headers=h, **kw
                )

            async def admin(method, path, **kw):
                return (
                    (await call(PORTS.owner, method, path, owner, **kw)).raise_for_status().json()
                )

            async def agent(**extra):
                data = {
                    "kind": "service",
                    "name": "Agent",
                    "permissions": SCOPES,
                    "expires_in": 600,
                }
                return await admin("POST", "keys", json=data | extra)

            worker = key()
            code = await admin("POST", "hosts/codes")
            body = {
                "code": code["code"],
                "fingerprint": digest(worker),
                "name": "Mac",
                "protocol": 1,
            }
            wid = (
                (await call(PORTS.worker, "POST", "worker/register", json=body))
                .raise_for_status()
                .json()["id"]
            )

            class Lab:
                pass

            lab = Lab()
            lab.db, lab.worker, lab.owner, lab.wid = db, worker, owner, wid
            lab.agent, lab.admin, lab.call = agent, admin, call
            yield lab


@pytest.mark.asyncio
async def test_offline_engine_in_an_otherwise_connected_fleet(lab):
    org = lab.db.one("SELECT org FROM workers WHERE id=?", lab.wid)[0]
    mac = {"providers": [{"id": "ios", "status": "enabled"}], "devices": {"ios": {}}}
    lab.db.run("UPDATE workers SET info=?,connected=0 WHERE id=?", json.dumps(mac), lab.wid)
    other = {"health": "degraded", "providers": [], "devices": {}}
    lab.db.run(
        """INSERT INTO workers(id,org,name,hash,created,seen,connected,info)
        VALUES(?,?,?,?,?,?,1,?)""",
        uid(),
        org,
        "Linux",
        digest(key()),
        time.time(),
        time.time(),
        json.dumps(other),
    )
    engines = (await lab.admin("GET", "deployment"))["engines"]
    ios, android, vm = engines
    assert ios["registered"] == 2 and ios["online"] == 1
    assert ios["reason"] == "offline" and ios["qualified"] == ios["available"] == 0
    assert android["reason"] == vm["reason"] == "unqualified"
    lab.db.run("UPDATE workers SET revoked=? WHERE id=?", time.time(), lab.wid)
    updated = (await lab.admin("GET", "deployment"))["engines"][0]
    assert updated["registered"] == 1 and updated["reason"] == "unqualified"


@pytest.mark.asyncio
async def test_worker_listener_closed_by_default(lab):
    client = (await lab.agent())["token"]
    for token in (client, lab.owner, lab.worker, None):
        for method, path in (
            ("GET", "organization"),
            ("POST", "sessions"),
            ("POST", "invitations/accept"),
            ("GET", "whoami"),
            ("POST", "hosts/pairing"),
            ("POST", "worker/identity"),
            ("GET", "worker/%69dentity"),
            ("GET", "worker/other"),
        ):
            r = await lab.call(
                PORTS.worker,
                method,
                path,
                token,
                headers={"Host": "127.0.0.1:18001", "X-Forwarded-Port": "18001"},
            )
            assert r.status_code == 403
    for p in (PORTS.owner, PORTS.client, 65535):
        assert (await lab.call(p, "GET", "worker/identity", lab.worker)).status_code == 403
    assert (await lab.call(65535, "GET", "whoami", client)).status_code == 403
    assert (await lab.call(PORTS.worker, "GET", "worker/identity", client)).status_code == 401
    assert (await lab.call(PORTS.client, "GET", "whoami", lab.worker)).status_code == 401
    assert (await lab.call(PORTS.client, "GET", "whoami", lab.owner)).status_code == 403
    long = await lab.agent(expires_in=86401)
    assert (await lab.call(PORTS.client, "GET", "whoami", long["token"])).status_code == 403
    assert (await lab.call(PORTS.client, "GET", "keys", client)).status_code == 403
    assert (await lab.call(PORTS.client, "GET", "whoami", client)).status_code == 200
    assert (await lab.call(PORTS.worker, "GET", "worker/identity", lab.worker)).json()[
        "id"
    ] == lab.wid


@pytest.mark.asyncio
async def test_independent_credentials_and_zero_admission(lab):
    agent = await lab.agent()
    expired = await lab.agent()
    lab.db.run("UPDATE credentials SET expires=? WHERE id=?", time.time() - 10, expired["id"])
    viewer = await lab.agent(permissions=["read"])
    new = key()

    async def identify(worker):
        assert (await lab.call(PORTS.worker, "GET", "worker/identity", worker)).json()[
            "id"
        ] == lab.wid

    await identify(lab.worker)
    assert (
        await lab.call(
            PORTS.worker, "POST", "worker/rotate", lab.worker, json={"fingerprint": digest(new)}
        )
    ).status_code == 200
    assert (await lab.call(PORTS.worker, "GET", "worker/identity", lab.worker)).status_code == 401
    assert (await lab.call(PORTS.client, "GET", "whoami", agent["token"])).json()[
        "permissions"
    ] == SCOPES
    await lab.admin("DELETE", "keys/" + agent["id"])
    await identify(new)
    for token, status in (
        (None, 401),
        (new, 401),
        (agent["token"], 401),
        (expired["token"], 401),
        (viewer["token"], 403),
    ):
        for path in ("sessions", "reservations", "prewarm", f"sessions/{uid()}/vm/commands"):
            r = await lab.call(PORTS.client, "POST", path, token, json={})
            assert r.status_code == status
            assert lab.db.one("SELECT count(*) FROM jobs")[0] == 0
            assert lab.db.one("SELECT count(*) FROM leases")[0] == 0


@pytest.mark.asyncio
async def test_pilot_key_follows_member_and_never_grants_administration(lab):
    async def join(role, port=PORTS.client):
        code = await lab.admin("POST", "invitations", json={"name": "Test", "role": role})
        return await lab.call(port, "POST", "invitations/accept", json={"code": code["code"]})

    assert (await join("admin")).status_code == 403
    member = (await join("developer")).raise_for_status().json()
    viewer = (await join("viewer")).raise_for_status().json()
    for data in (
        {"member": viewer["user"]},
        {"expires_in": 86401},
        {"kind": "api"},
        {"permissions": ["fleet"]},
    ):
        with pytest.raises(httpx.HTTPStatusError) as err:
            await lab.agent(**({"member": member["user"]} | data))
        assert err.value.response.status_code == 403
    linked = (await lab.agent(member=member["user"]))["token"]

    async def who():
        return await lab.call(PORTS.client, "GET", "whoami", linked)

    assert (await who()).json()["user"] == member["user"]
    path = "members/" + member["user"]
    await lab.admin("PATCH", path, json={"role": "viewer"})
    assert (await who()).json()["permissions"] == ["artifacts", "read"]
    await lab.admin("DELETE", path)
    assert (await who()).status_code == 401


def test_admission_checks_every_mobile_target():
    app = {"bundle": "fr.sentiers.carnet", "sha256": digest(b"zip")}
    allow = Approved(ios=[app])
    allow.check("ios", "sessions/id/install", b"zip", "application/zip")
    allow.check("ios", "sessions/id/launch", b'{"bundle":"fr.sentiers.carnet"}', "application/json")
    for provider, op, body in (
        ("android", "install", b"zip"),
        ("ios", "install", b"modified"),
        ("ios", "launch", b'{"bundle":"other"}'),
        (
            "ios",
            "replay",
            b'{"scenario":{"steps":[{"op":"permission","action":"grant","service":"camera","bundle":"other"}]}}',
        ),
        (
            "ios",
            "actions",
            b'{"op":"permission","action":"grant","service":"camera","bundle":"other"}',
        ),
    ):
        with pytest.raises(ReplayError) as err:
            allow.check(
                provider,
                "sessions/id/" + op,
                body,
                "application/zip" if op == "install" else "application/json",
            )
        assert err.value.status == 403


def test_all_listeners_must_bind_before_startup():
    for invalid in ((1, 1, 2), (0, 1, 2), (1, None, 2), (1, 2, 65536)):
        with pytest.raises(ReplayError):
            Listeners(*invalid)
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        ports = Listeners(18001, 18002, busy.getsockname()[1])
        with pytest.raises(ReplayError, match="unavailable"), ports.bind():
            pytest.fail("No unfiltered fallback")
