"""Exercise tenant boundaries through the same HTTP handlers as the console and agents."""

import json
import sqlite3
import time

import httpx
import pytest
import pytest_asyncio

from ios_replay.cloud.api import create_control
from ios_replay.cloud.identity import organization
from ios_replay.cloud.protocol import digest, key, uid


def headers(token):
    return {"Authorization": "Bearer " + token}


@pytest_asyncio.fixture
async def api(tmp_path):
    app = create_control(tmp_path / "control")
    async with app.router.lifespan_context(app):
        with app.state.db.write():
            org, token = organization(app.state.db, "North", "Sam")
        async with httpx.AsyncClient(
            base_url="http://test/v1/",
            transport=httpx.ASGITransport(app=app),
            headers=headers(token),
        ) as client:
            client.db = app.state.db
            client.app = app
            client.org = org
            yield client


async def member(api, role):
    invitation = (
        (await api.post("invitations", json={"name": "Test", "role": role}))
        .raise_for_status()
        .json()
    )
    response = (
        (
            await api.post(
                "invitations/accept",
                json=invitation_without_expiry(invitation),
                headers={"Authorization": ""},
            )
        )
        .raise_for_status()
        .json()
    )
    assert (
        await api.post("invitations/accept", json=invitation_without_expiry(invitation))
    ).status_code == 401
    return response["user"], headers(response["token"])


def invitation_without_expiry(invitation):
    return {"code": invitation["code"]}


async def add_host(api, extra=None):
    code = (await api.post("hosts/codes", headers=extra)).raise_for_status().json()["code"]
    value = key()
    body = {"code": code, "name": "Alpha", "protocol": 1, "fingerprint": digest(value)}
    response = await api.post("worker/register", headers={"Authorization": ""}, json=body)
    return response.raise_for_status().json()["id"], headers(value)


pytestmark = pytest.mark.asyncio


@pytest.mark.parametrize(
    ("role", "fleet", "manage", "settings", "run"),
    [
        ("owner", True, True, True, True),
        ("admin", True, True, False, True),
        ("developer", False, False, False, True),
        ("viewer", False, False, False, False),
    ],
)
async def test_matrix(api, role, fleet, manage, settings, run):
    _, h = await member(api, role)
    who = (await api.get("whoami", headers=h)).json()
    assert who["role"] == role
    for target in ("members", "keys", "audit"):
        assert (await api.get(target, headers=h)).status_code == (200 if manage else 403)
    for target in ("providers", "organization", "sessions", "hosts"):
        assert (await api.get(target, headers=h)).status_code == 200
    assert (await api.patch("organization", json={"queue": 1}, headers=h)).status_code == (
        200 if settings else 403
    )
    assert (await api.post("hosts/codes", headers=h)).status_code == (200 if fleet else 403)
    assert (await api.post("sessions", json={"provider": "ios"}, headers=h)).status_code == (
        409 if run else 403
    )
    for assign in ("admin", "owner", "developer", "viewer"):
        allowed = settings or (manage and assign not in ("admin", "owner"))
        result = await api.post("invitations", json={"name": "Invite", "role": assign}, headers=h)
        assert result.status_code == (201 if allowed else 403)


async def test_member_lifecycle(api):
    user, h = await member(api, "admin")
    primary = (await api.get("whoami")).json()["user"]
    assert (
        await api.patch("members/" + primary, headers=h, json={"role": "viewer"})
    ).status_code == 403
    assert (await api.delete("members/" + primary, headers=h)).status_code == 403
    assert (await api.delete("members/" + user, headers=h)).status_code == 409
    assert (await api.delete("account")).status_code == 409
    assert (await api.patch("members/" + user, json={"role": "viewer"})).status_code == 200
    assert (await api.get("members", headers=h)).status_code == 403
    assert (await api.delete("account", headers=h)).status_code == 200
    assert (await api.get("whoami", headers=h)).status_code == 401
    assert not api.db.one("SELECT 1 FROM users WHERE id=?", user)
    assert not api.db.one("SELECT 1 FROM credentials WHERE user=?", user)


async def test_key_scope_rotation_expiry_and_revocation(api):
    _, admin = await member(api, "admin")
    for scope in ("members", "keys", "settings"):
        assert (
            await api.post("keys", json={"name": "bad", "permissions": [scope]}, headers=admin)
        ).status_code == 403
    for kind in ("service", "api"):
        issued = (
            (await api.post("keys", json={"kind": kind, "name": "CI", "permissions": ["read"]}))
            .raise_for_status()
            .json()
        )
        h = headers(issued["token"])
        assert (await api.get("hosts", headers=h)).status_code == 200
        assert (await api.post("sessions", json={}, headers=h)).status_code == 403
        assert (await api.post("account/rotate", headers=h)).status_code == 403
        assert (await api.delete("account", headers=h)).status_code == 403
        assert issued["token"] not in (await api.get("keys")).text + (await api.get("audit")).text
        if kind == "api":
            api.db.run("UPDATE credentials SET expires=? WHERE id=?", time.time() - 1, issued["id"])
        else:
            assert (await api.delete("keys/" + issued["id"])).status_code == 200
        assert (await api.get("whoami", headers=h)).status_code == 401
    fresh = (await api.post("account/rotate")).raise_for_status().json()
    assert (await api.get("whoami")).status_code == 401
    assert (await api.get("whoami", headers=headers(fresh["token"]))).status_code == 200


async def test_worker_key_isolation_and_revocation(api):
    wid, h = await add_host(api)
    assert (await api.get("sessions", headers=h)).status_code == 401
    assert (await api.get("worker/identity")).status_code == 401
    assert (await api.get("worker/identity", headers=h)).json()["id"] == wid
    value = key()
    result = await api.post("worker/rotate", headers=h, json={"fingerprint": digest(value)})
    assert result.status_code == 200
    assert (await api.get("worker/identity", headers=h)).status_code == 401
    assert (await api.get("worker/identity", headers=headers(value))).status_code == 200
    for action in ("drain", "resume", "revoke"):
        assert (await api.post(f"hosts/{wid}/{action}")).status_code == 200
    assert (await api.get("worker/identity", headers=headers(value))).status_code == 401
    assert not (await api.get("hosts")).json()["hosts"]


async def test_two_organizations(api):
    south = (
        (await api.post("organizations", json={"owner": "Kim", "name": "South"}))
        .raise_for_status()
        .json()
    )
    h = headers(south["token"])
    wid, _ = await add_host(api)
    user = (await api.get("whoami")).json()["user"]
    kid = (await api.post("keys", json={"name": "test", "permissions": ["read"]})).json()["id"]
    assert (await api.get("hosts", headers=h)).json() == {"hosts": []}
    assert (await api.get("hosts/" + wid, headers=h)).status_code == 404
    assert (await api.post("hosts/" + wid + "/revoke", headers=h)).status_code == 404
    assert (await api.delete("members/" + user, headers=h)).status_code == 404
    assert (await api.delete("keys/" + kid, headers=h)).status_code == 404
    assert (await api.post("sessions", headers=h, json={"host": wid})).status_code == 404
    assert wid not in (await api.get("audit", headers=h)).text


async def test_bad_input_and_no_credential_reflection(api):
    value = key()
    for path in ("worker/register", "invitations/accept"):
        reply = await api.post(path, json={"code": value + "***"})
        assert reply.status_code == 422 and value not in reply.text
    for path in ("hosts", "whoami", "sessions", "organization", "keys", "audit"):
        assert (await api.get(path, headers=headers(value))).status_code == 401
    assert (
        await api.post("worker/pull", headers=headers(value), params={"boot": uid()})
    ).status_code == 401
    assert (await api.post("sessions", json={"provider": "ios", "org": uid()})).status_code == 422
    assert value not in json.dumps((await api.get("audit")).json())


async def test_limit(api):
    await api.patch("organization", json={"rpm": 2})
    assert (await api.get("providers")).status_code == 200
    assert (await api.get("providers")).status_code == 429
    assert (await api.get("providers")).headers["retry-after"]


async def test_key_cannot_outlive_admin_rights(api):
    user, admin = await member(api, "admin")
    credential = (
        await api.post(
            "keys",
            headers=admin,
            json={"name": "ops", "kind": "service", "permissions": ["fleet", "read"]},
        )
    ).json()
    h = headers(credential["token"])
    pending = (await api.post("hosts/codes", headers=h)).json()
    await api.patch("members/" + user, json={"role": "viewer"})
    assert (await api.post("hosts/codes", headers=h)).status_code == 403
    assert (await api.get("hosts", headers=h)).status_code == 200
    reply = await api.post(
        "worker/register",
        json={"code": pending["code"], "name": "test", "protocol": 1, "fingerprint": digest(key())},
    )
    assert reply.status_code == 403
    assert (await api.delete("members/" + user)).status_code == 200
    assert (await api.get("hosts", headers=h)).status_code == 401


async def file_session(api):
    wid, wh = await add_host(api)
    sid = uid()
    db = api.db
    db.run(
        """INSERT INTO leases(id,sid,org,worker,provider,state,spec,project,agent,cpu,memory,disk,
        priority,queued,ready,ended,rate,pricing) VALUES(?,?,?,?,'ios','destroyed','{}','demo','agent',2,1024,1024,
        0,?,?,?,0,'personal')""",
        uid(),
        sid,
        api.org,
        wid,
        *([time.time()] * 3),
    )
    return sid, wh


async def test_download_receipt_reuses_identity_only_on_full_disk(api, monkeypatch):
    library = api.app.state.library
    library.protect_downloads()
    row = {"org": api.org, "sid": uid(), "id": uid()}
    insert = api.db.run
    attempts = []
    code = sqlite3.SQLITE_IOERR

    def interrupt(sql, *values):
        if sql.startswith("INSERT INTO transfers"):
            attempts.append(values)
            if len(attempts) <= 2:
                error = sqlite3.OperationalError("storage failure")
                error.sqlite_errorcode = code
                raise error
        return insert(sql, *values)

    monkeypatch.setattr(api.db, "run", interrupt)
    with pytest.raises(sqlite3.OperationalError):
        library.record_download(row, 10, time.time())
    assert len(attempts) == 1 and library.reserve is not None
    code = sqlite3.SQLITE_FULL
    library.record_download(row, 12, time.time())
    assert library.reserve is None
    assert len(attempts) == 3 and attempts[1] == attempts[2]
    assert [r["bytes"] for r in api.db.all("SELECT * FROM transfers")] == [12]
    library.protect_downloads()
    assert library.reserve is not None


async def test_resumable_artifact_and_signed_access(api):
    sid, wh = await file_session(api)
    data = b"abcdef"
    spec = {
        "session": sid,
        "name": "report.html",
        "kind": "report",
        "bytes": 6,
        "sha256": digest(data),
    }
    _, other_worker = await add_host(api)
    assert (await api.post("worker/uploads", headers=other_worker, json=spec)).status_code == 404
    first = (await api.post("worker/uploads", headers=wh, json=spec)).raise_for_status().json()
    path = "worker/uploads/" + first["id"]

    async def put(offset, body, sha=None, headers=wh):
        return await api.put(
            path,
            params={"offset": offset},
            headers={**headers, "X-SHA256": sha or digest(body)},
            content=body,
        )

    assert (await put(0, b"abc", headers=other_worker)).status_code == 404
    assert (await put(1, b"abc")).status_code == 409
    assert (await put(0, b"abc", digest(b"bad"))).status_code == 422
    assert (await put(0, b"abc")).json()["offset"] == 3
    assert (await api.get("artifacts")).json()["artifacts"] == []
    resumed = (await api.post("worker/uploads", headers=wh, json=spec)).json()
    assert resumed["offset"] == 3 and resumed["id"] == first["id"]
    assert (await put(3, b"def")).json()["completed"] is not None
    assert (await put(3, b"def")).is_success
    assert api.db.one("SELECT count(*) FROM transfers WHERE direction='upload'")[0] == 1
    item = (await api.get("artifacts?q=REPORT&kind=report")).json()["artifacts"][0]
    assert item["sha256"] == digest(data)
    obj = "artifacts/" + item["id"]
    other = (await api.post("organizations", json={"name": "Test", "owner": "Other"})).json()
    h = headers(other["token"])
    for route in (
        obj,
        obj + "/download",
        f"sessions/{sid}/artifacts",
        f"sessions/{sid}/artifacts/report.html",
    ):
        assert (await api.get(route, headers=h)).status_code == 404
    assert (await api.post(obj + "/share", headers=h, json={})).status_code == 404
    assert (await api.get("artifacts", headers=h)).json()["artifacts"] == []
    viewer = (await member(api, "viewer"))[1]
    assert (await api.post(obj + "/share", headers=viewer, json={})).status_code == 403
    assert (await api.get(obj + "/download", headers=viewer)).content == data
    assert (
        await api.get(f"sessions/{sid}/artifacts/report.html", headers={"Range": "bytes=2-4"})
    ).content == b"cde"
    for byte_range, status in (
        ("bytes=20-", 416),
        ("bytes=0-1,4-5", 416),
        ("invalid", 400),
    ):
        result = await api.get(obj + "/download", headers={"Range": byte_range})
        assert result.status_code == status
    assert (await api.get("usage")).json()["download_bytes"] == 9
    assert api.db.one("SELECT count(*) FROM transfers WHERE direction='download'")[0] == 2
    signed = (await api.post(obj + "/share", json={"expires": 15})).raise_for_status().json()["url"]
    anon = {"Authorization": ""}
    assert (await api.get("http://test" + signed, headers=anon)).content == data
    assert (await api.get("http://test" + signed[:-2] + "XY", headers=anon)).status_code in (
        403,
        422,
    )
    api.db.run("UPDATE objects SET expires=0")
    assert (await api.get("http://test" + signed, headers=anon)).status_code == 403
    assert (await api.get(obj + "/download")).status_code == 404
    api.app.state.library.expire()
    assert not list((api.db.folder / "objects").iterdir())


async def test_hash_failure_and_storage_saturation(api, monkeypatch):
    from types import SimpleNamespace

    sid, h = await file_session(api)
    spec = {
        "session": sid,
        "name": "test.bin",
        "kind": "file",
        "bytes": 4,
        "sha256": digest(b"pass"),
    }
    await api.patch("organization", json={"storage": 3})
    assert (await api.post("worker/uploads", headers=h, json=spec)).status_code == 507
    await api.patch("organization", json={"storage": 4})
    with monkeypatch.context() as m:
        m.setattr("ios_replay.cloud.artifacts.shutil.disk_usage", lambda _: SimpleNamespace(free=0))
        assert (await api.post("worker/uploads", headers=h, json=spec)).status_code == 507
    started = (await api.post("worker/uploads", headers=h, json=spec)).raise_for_status().json()
    assert (
        await api.post("worker/uploads", headers=h, json=spec | {"name": "overflow"})
    ).status_code == 507
    path = "worker/uploads/" + started["id"] + "?offset=0"
    assert (
        await api.put(path, headers=h | {"X-SHA256": digest(b"fail")}, content=b"fail")
    ).status_code == 422
    assert (await api.post("worker/uploads", headers=h, json=spec)).json()["offset"] == 0
    assert (
        await api.put(path, headers=h | {"X-SHA256": digest(b"pass")}, content=b"pass")
    ).is_success
    assert (await api.get("artifacts")).json()["artifacts"][0]["bytes"] == 4


async def test_simultaneous_uploads_reserve_only_outstanding_bytes(api, monkeypatch):
    from types import SimpleNamespace

    from ios_replay.common import MIB

    sid, wh = await file_session(api)
    spec = {"session": sid, "name": "one", "kind": "file", "bytes": 6, "sha256": digest(b"abcdef")}
    usage = SimpleNamespace(free=128 * MIB + 9)
    monkeypatch.setattr("ios_replay.cloud.artifacts.shutil.disk_usage", lambda _: usage)
    first = (await api.post("worker/uploads", headers=wh, json=spec)).raise_for_status().json()
    path = "worker/uploads/" + first["id"]
    other = spec | {"name": "two"}
    assert (await api.post("worker/uploads", headers=wh, json=other)).status_code == 507
    block = {"X-SHA256": digest(b"abc")}
    assert (await api.put(path + "?offset=0", headers=wh | block, content=b"abc")).is_success
    assert (await api.post("worker/uploads", headers=wh, json=other)).is_success
    api.db.run("UPDATE objects SET expires=0 WHERE id=?", first["id"])
    expired = await api.put(path + "?offset=3", headers=wh | block, content=b"abc")
    assert expired.status_code == 409 and expired.json()["error"]["code"] == "upload_expired"
    assert (await api.get("usage")).json()["upload_bytes"] == 0
    assert not (await api.get("artifacts")).json()["artifacts"]
    assert (await api.post("worker/uploads", headers=wh, json=spec)).status_code == 409
    api.app.state.library.expire()
    usage.free += 3
    renewed = (await api.post("worker/uploads", headers=wh, json=spec)).raise_for_status().json()
    assert renewed["id"] != first["id"] and renewed["offset"] == 0


async def test_private_s3_uses_only_local_emulator(api, monkeypatch):
    from ios_replay.storage import S3

    moto = pytest.importorskip("moto.server")
    server = moto.ThreadedMotoServer(ip_address="127.0.0.1", port=0, verbose=False)
    server.start()
    try:
        addr, port = server.get_host_and_port()
        for var in ("AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN"):
            monkeypatch.delenv(var, raising=False)
        for k, v in {
            "IOS_REPLAY_S3_ENDPOINT": f"http://{addr}:{port}",
            "IOS_REPLAY_S3_BUCKET": "cloud-local",
            "IOS_REPLAY_S3_ACCESS_KEY_ID": key(),
            "IOS_REPLAY_S3_SECRET_ACCESS_KEY": key(),
            "IOS_REPLAY_S3_REGION": "us-east-1",
            "AWS_EC2_METADATA_DISABLED": "true",
            "IOS_REPLAY_STORAGE": "local",
        }.items():
            monkeypatch.setenv(k, v)
        store = S3()
        store.s3.create_bucket(Bucket=store.bucket)
        sid, h = await file_session(api)
        spec = {
            "session": sid,
            "name": "trail-time",
            "kind": "file",
            "bytes": 4,
            "sha256": digest(b"pass"),
        }
        aid = (await api.post("worker/uploads", headers=h, json=spec)).json()["id"]
        assert (
            await api.put(
                "worker/uploads/" + aid + "?offset=0",
                headers=h | {"X-SHA256": digest(b"pass")},
                content=b"pass",
            )
        ).is_success
        target = "artifacts/" + aid + "/share"
        assert (await api.post(target, json={"target": "s3"})).status_code == 403
        monkeypatch.setenv("IOS_REPLAY_STORAGE", "s3")
        response = (await api.post(target, json={"target": "s3"})).raise_for_status().json()
        assert response["url"].startswith(f"http://{addr}:{port}/")
        assert httpx.get(response["url"], trust_env=False).content == b"pass"
    finally:
        server.stop()


@pytest.mark.parametrize("plan", ["personal", "dedicated", "shared", "metered"])
async def test_usage_receipts_and_metrics(api, plan):
    db = api.db
    now = time.time()
    policy = {"pricing": plan, "included": 1, "rates": {"ios": 7, "android": 5, "vm": 2}}
    assert (await api.patch("organization", json=policy)).status_code == 200
    actor = (await api.get("whoami")).json()["key"]
    sid, _ = await file_session(api)
    db.run(
        """UPDATE leases SET queued=?,scheduled=?,ready=?,ended=?,pricing=?,rate=7,agent=?,placement_ms=0.678
        WHERE sid=?""",
        now - 110,
        now - 108,
        now - 95,
        now,
        plan,
        actor,
        sid,
    )
    for direction, size in (("upload", 30), ("download", 20)):
        db.run(
            "INSERT INTO transfers VALUES(?,?,?,?,?,?,?,?)",
            uid(),
            api.org,
            sid,
            uid(),
            direction,
            size,
            now - 1,
            now,
        )
    summary = (await api.get("usage")).raise_for_status().json()
    assert summary["mode"] == "test" and summary["sessions"] == 1 and summary["active"] == 0
    assert summary["minutes"] == 2
    assert summary["by_project"] == {"demo": 2}
    assert summary["by_provider"] == {"ios": 2}
    assert summary["by_agent"] == {actor: 2}
    assert summary["estimated_cents"] == (0 if plan == "personal" else 7)
    assert summary["upload_bytes"] == 30 and summary["download_bytes"] == 20
    # Reading an estimate twice or changing the published rates must never re-price the lease.
    policy["rates"]["ios"] = 25
    assert (await api.patch("organization", json=policy)).is_success
    line = (await api.get("usage/statement")).raise_for_status().json()["lines"][0]
    assert (
        line["queue_ms"] == 2000 and line["placement_ms"] == 0.678 and line["startup_ms"] == 13000
    )
    assert line["reserved_seconds"] == 108 and line["used_seconds"] == 95
    assert line["cpu"] == 2 and line["memory_mib"] == 1024
    assert line["estimated_cents"] == summary["estimated_cents"]
    assert line["billable_minutes"] == (0 if plan == "personal" else 1)
    assert line["cents_per_minute"] == 7
    metrics = (await api.get("metrics")).raise_for_status().json()
    assert metrics["scheduler"]["p50_ms"] == 0.678
    assert metrics["startup"]["p95_ms"] == 13000
    assert metrics["transfers"] == {"samples": 2, "p50_ms": 1000, "p95_ms": 1000}
    assert metrics["actions"]["p95_ms"] is None
    other = (await api.post("organizations", json={"name": "Test", "owner": "Other"})).json()
    h = headers(other["token"])
    assert not (await api.get("usage/statement", headers=h)).json()["lines"]
    assert not (await api.get("metrics", headers=h)).json()["transfers"]["samples"]
    for path in ("incidents", "stats", "activity", "usage", "metrics"):
        assert (await api.get(path, headers={"Authorization": ""})).status_code == 401


async def test_correlation_and_redaction(api, caplog):
    import logging

    caplog.set_level(logging.INFO, logger="tapirun")
    value = key()
    response = await api.get("artifacts", params={"q": value})
    assert response.headers["X-Request-ID"] in caplog.text
    r = await api.post("reservations", json={"provider": "ios", "wait_seconds": 60})
    assert r.headers["X-Job-ID"] == r.json()["id"]
    assert r.json()["id"] in caplog.text
    assert (await api.delete("jobs/" + r.json()["id"])).is_success
    assert (await api.get("hosts", headers=headers(value))).status_code == 401
    assert value not in caplog.text
    assert api.headers["Authorization"].split()[-1] not in caplog.text
    assert "/v1/jobs/{jid}" in caplog.text


async def test_scope_and_revocation_while_queued(api):
    service = (
        await api.post(
            "keys", json={"permissions": ["read", "run"], "name": "test", "kind": "service"}
        )
    ).json()
    h = headers(service["token"])
    job = (
        await api.post("reservations", json={"provider": "vm", "wait_seconds": 60}, headers=h)
    ).json()
    assert job["state"] == "queued"
    assert (await api.get("artifacts", headers=h)).status_code == 403
    assert (await api.delete("keys/" + service["id"])).is_success
    api.app.state.broker.maintain()
    assert (await api.get("jobs/" + job["id"])).json()["state"] == "cancelled"
    assert (await api.get("jobs/" + job["id"], headers=h)).status_code == 401
    assert not (await api.get("capacity")).json()["queued"]
    assert not (await api.get("usage/statement")).json()["lines"]


async def test_invite_withdrawal_and_owner_removal(api):
    invite = (await api.post("invitations", json={"name": "Beta", "role": "admin"})).json()
    item = (await api.get("invitations")).json()["invitations"][0]
    assert invite["code"] not in str(item)
    admin = (await member(api, "admin"))[1]
    ref = "invitations/" + item["id"]
    assert (await api.delete(ref, headers=admin)).status_code == 403
    assert (await api.delete(ref)).is_success
    assert not (await api.get("invitations")).json()["invitations"]
    assert (await api.post("invitations/accept", json={"code": invite["code"]})).status_code == 401
    sid, w = await file_session(api)
    spec = {
        "session": sid,
        "name": "private.log",
        "kind": "logs",
        "bytes": 6,
        "sha256": digest(b"secret"),
    }
    oid = (await api.post("worker/uploads", headers=w, json=spec)).json()["id"]
    assert (
        await api.put(
            f"worker/uploads/{oid}?offset=0",
            headers={**w, "X-SHA256": spec["sha256"]},
            content=b"secret",
        )
    ).is_success
    path = "artifacts/" + oid
    link = (await api.post(path + "/share", json={})).json()["url"]
    assert (await api.delete(path, headers=admin)).status_code == 403
    assert (await api.delete(path)).is_success
    assert (await api.get(path)).status_code == 404
    assert (await api.get("http://test" + link, headers={"Authorization": ""})).status_code == 403
    assert (await api.post("worker/uploads", headers=w, json=spec)).status_code == 410
    assert not (api.db.folder / "objects" / oid).exists()


async def test_static_allowlist(tmp_path):
    site = tmp_path / "site"
    (site / "assets").mkdir(parents=True)
    (site / "assets/app.js").write_text("ok")
    (site / "index.html").write_text("<html></html>")
    (site / "secret.key").write_text("private")
    app = create_control(tmp_path / "data", site)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(base_url="http://test", transport=httpx.ASGITransport(app=app)) as c,
    ):
        _, token = organization(app.state.db, "North", "Owner")
        assert "frame-ancestors" in (await c.get("/")).headers["content-security-policy"]
        assert (await c.get("/assets/app.js")).text == "ok"
        assert (await c.head("/")).is_success
        assert (await c.get("/v1/sessions")).status_code == 401
        assert (await c.get("/secret.key")).status_code == 401
        assert (await c.get("/secret.key", headers=headers(token))).status_code == 404


async def test_bound_request_bytes_before_receiving_or_authorizing_large_upload(api, monkeypatch):
    import asyncio

    from ios_replay.cloud import api as control

    _, viewer = await member(api, "viewer")
    _, worker = await add_host(api)
    fake = "sessions/" + uid()
    assert (await api.request("DELETE", fake, content=b"bad")).status_code == 400
    assert (await api.request("GET", fake, content=b"bad")).status_code == 400
    assert (
        await api.post("sessions", headers={"Content-Length": "0", "Transfer-Encoding": "chunked"})
    ).status_code == 411

    async def unread():
        raise AssertionError("Rejected request should not be buffered")
        yield b""

    for target, headers, expected in [
        (fake + "/install", viewer, 403),
        ("invalid/install", {}, 413),
        ("sessions", {}, 413),
    ]:
        response = await api.post(
            target, headers={**headers, "Content-Length": str(2 * 1024**2)}, content=unread()
        )
        assert response.status_code == expected

    hold = asyncio.Event()
    entered = asyncio.Event()

    async def slow():
        entered.set()
        await hold.wait()
        yield b"{}"

    monkeypatch.setattr(control, "REQUEST_BUDGET", 2)
    slow_request = asyncio.create_task(
        api.post(
            "estimate",
            headers={"Content-Length": "2", "Content-Type": "application/json"},
            content=slow(),
        )
    )
    try:
        await asyncio.wait_for(entered.wait(), 2)
        response = await api.post("estimate", json={})
        assert response.status_code == 429 and response.json()["error"]["code"] == "body_capacity"
        assert (await api.get("capacity")).status_code == 200
        assert (await api.post("worker/heartbeat", json={}, headers=worker)).status_code == 422
    finally:
        hold.set()
        await asyncio.wait_for(slow_request, 2)
    assert (await api.post("estimate", json={})).status_code == 409


async def test_prewarm_is_restricted_to_mobile_fleet_operators(api):
    for role in ("viewer", "developer"):
        _, h = await member(api, role)
        assert (await api.post("prewarm", json={"provider": "ios"}, headers=h)).status_code == 403
        assert (await api.delete("prewarm", headers=h)).status_code == 403
    assert (await api.post("prewarm", json={"provider": "vm"})).status_code == 422
    assert (
        await api.post("prewarm", json={"provider": "ios", "wait_seconds": 60})
    ).status_code == 409
    assert (await api.delete("prewarm")).json() == {"released": 0}
    assert (await api.get("history")).json()["sessions"] == []
    assert (await api.get("usage")).json()["minutes"] == 0


@pytest.mark.parametrize("reason", ["key", "role", "expiry"])
async def test_loss_of_client_access_between_offer_and_begin_spares_worker(api, tmp_path, reason):
    """The service still has a valid identity and may be running other authorized jobs."""
    from contextlib import AsyncExitStack, closing

    from ios_replay.cloud.protocol import Work
    from ios_replay.cloud.worker import Worker, open_journal

    wid, auth = await add_host(api)
    user, issuer = await member(api, "admin")
    issued = (
        (
            await api.post(
                "keys", headers=issuer, json={"name": "short-lived", "permissions": ["read", "run"]}
            )
        )
        .raise_for_status()
        .json()
    )
    worker = Worker(tmp_path, None)
    worker.config = {"id": wid, "organization": api.org}
    inventory = {
        "protocol": 1,
        "boot": worker.boot,
        "capacity": {
            "system": "test",
            "arch": "arm64",
            "version": "fixture",
            "health": "healthy",
            "cores": 8,
            "cpu_percent": 5,
            "memory_mib": 16000,
            "available_mib": 10000,
            "disk_mib": 90000,
            "free_mib": 50000,
            "virtualization": ["vz"],
            "xcode": [],
            "providers": [
                {"id": "vm", "kind": "vm", "status": "enabled", "capabilities": ["exec"]}
            ],
            "devices": {
                "vm": {
                    "runtimes": [
                        {
                            "id": "approved",
                            "version": "13",
                            "models": [{"id": "test", "name": "test"}],
                        }
                    ]
                }
            },
            "inventory": {"capacity": 2, "sessions": [], "queued": 0},
        },
    }

    class UnexpectedRuntime:
        called = False

        async def perform(self, *_args):
            self.called = True
            raise AssertionError("A revoked client must never reach the provider")

    worker.runtime = UnexpectedRuntime()
    async with (
        httpx.AsyncClient(
            base_url="http://test/v1/worker/",
            headers=auth,
            transport=httpx.ASGITransport(app=api.app),
        ) as worker.http,
        AsyncExitStack() as stack,
    ):
        worker.db = stack.enter_context(closing(open_journal(tmp_path, worker.config)))
        await worker.call("POST", "heartbeat", json=inventory)
        jid = (
            (
                await api.post(
                    "reservations", headers=headers(issued["token"]), json={"provider": "vm"}
                )
            )
            .raise_for_status()
            .json()["id"]
        )
        offer = (await worker.call("POST", "pull", params={"boot": worker.boot})).json()
        assert offer["id"] == jid
        if reason == "key":
            (await api.delete("keys/" + issued["id"])).raise_for_status()
        elif reason == "role":
            (await api.patch("members/" + user, json={"role": "viewer"})).raise_for_status()
        else:
            api.db.run("UPDATE credentials SET expires=0 WHERE id=?", issued["id"])
        await worker.execute(Work.model_validate(offer))
        assert not worker.runtime.called
        assert not worker.fatal and not worker.stop.is_set()
        assert worker.db.execute("SELECT acknowledged FROM receipts WHERE id=?", (jid,)).fetchone()[
            0
        ]
        record = (await api.get("jobs/" + jid)).json()
        assert record["state"] == "cancelled" and record["started"] is None
        assert record["status"] == (403 if reason == "role" else 401)
        assert not (await api.get("capacity")).json()["active"]
        assert api.db.one("SELECT input FROM jobs WHERE id=?", jid)[0] is None
        next_id = (
            (await api.post("reservations", json={"provider": "vm"}))
            .raise_for_status()
            .json()["id"]
        )
        next_job = (await worker.call("POST", "pull", params={"boot": worker.boot})).json()
        assert next_job["id"] == next_id
        (await api.delete("jobs/" + next_id)).raise_for_status()
        (await api.post("hosts/" + wid + "/revoke")).raise_for_status()
        from ios_replay.common import ReplayError

        with pytest.raises(ReplayError, match="Worker credentials"):
            await worker.call("POST", "heartbeat", json=inventory)
        assert worker.fatal and worker.stop.is_set()


@pytest.mark.asyncio
async def test_hardware_pairing_and_idempotent_revocation(api):
    for role in ("developer", "viewer"):
        _, h = await member(api, role)
        assert (await api.post("hosts/pairing", headers=h)).status_code == 403
    code = (await api.post("hosts/pairing")).json()["code"]
    public = {"Authorization": ""}
    invitation = (
        (await api.post("worker/preview", json={"code": code}, headers=public))
        .raise_for_status()
        .json()
    )
    assert (
        invitation["organization"] == api.org
        and invitation["name"] == "North"
        and code not in str(invitation)
    )
    value = key()
    device = digest(uid())
    data = {"name": "Test", "code": code, "protocol": 1, "fingerprint": digest(value)}
    assert (await api.post("worker/register", headers=public, json=data)).status_code == 426
    data["hardware"] = {"organization": api.org, "device": device, "budget": {}}
    assert (await api.post("worker/register", headers=public, json=data)).status_code == 422
    data["hardware"]["policy_sha256"] = invitation["policy_sha256"]
    wid = (
        (await api.post("worker/register", headers=public, json=data))
        .raise_for_status()
        .json()["id"]
    )
    assert (
        await api.post("worker/preview", json={"code": code}, headers=public)
    ).status_code == 401
    assert (await api.post("worker/retire")).status_code == 401
    assert (await api.post("worker/retire", headers=public)).status_code == 401
    for route in ["hosts", "hosts/" + wid, "audit"]:
        text = (await api.get(route)).text
        assert not any(token in text for token in (device, value, code, invitation["scope"]))
    for _ in range(2):
        assert (await api.post("worker/retire", headers=headers(value))).json() == {
            "retired": True,
            "id": wid,
        }
    assert (await api.get("worker/identity", headers=headers(value))).status_code == 401
    assert api.db.one("SELECT count(*) FROM events WHERE event='worker.retired'")[0] == 1
