import hashlib
import json
import time
from unittest.mock import patch

import httpx
import pytest

from ios_replay.catalog import describe
from ios_replay.common import ReplayError
from ios_replay.fleet import Config, Ledger, Node, Organization, create_fleet, keygen


@pytest.fixture
def config(tmp_path):
    files = {name: tmp_path / name for name in ("alpha", "beta", "red", "blue")}
    for file in files.values():
        keygen(file)
    return Config(
        nodes={
            key: Node(port=18000 + i, token_file=files[key])
            for i, key in enumerate(["alpha", "beta"])
        },
        organizations={
            key: Organization(
                keys=[files[key]], nodes=["alpha", "beta"], capacity=2, cents_per_minute=7
            )
            for key in ["red", "blue"]
        },
    )


def test_credentials(config, tmp_path):
    config.organizations["red"].keys = config.organizations["blue"].keys
    with pytest.raises(ReplayError, match="separate credentials"):
        create_fleet(config, tmp_path)


def test_rounding(tmp_path):
    ledger = Ledger(tmp_path / "meter")
    try:
        with patch.object(time, "time", return_value=100):
            ledger.start("abc", "red", "alpha")
        with patch.object(time, "time", return_value=161):
            ledger.finish("abc")
        ledger.finish("abc")
        assert ledger.usage("red", 12)["estimated_cents"] == 24
        assert ledger.usage("blue", 12)["minutes"] == 0
    finally:
        ledger.db.close()


@pytest.mark.asyncio
async def test_gateway(config, tmp_path, monkeypatch):
    calls = []
    sessions = {18000: [], 18001: []}

    offline = set()
    config.organizations["blue"].nodes = ["alpha"]
    # A client can keep the secret local and give the gateway a fingerprint.
    config.organizations["red"].keys = []
    config.organizations["red"].key_sha256 = [
        hashlib.sha256((tmp_path / "red").read_bytes().strip()).hexdigest()
    ]

    def route(request):
        port = request.url.port
        assert (
            request.headers["authorization"]
            == "Bearer " + (tmp_path / ("alpha" if port == 18000 else "beta")).read_text().strip()
        )
        calls.append((port, request.method, request.url.path))
        if port in offline:
            raise httpx.ConnectError("disconnected")
        kind = "ios" if port == 18000 else "android"
        if request.url.path == "/v1/providers":
            return httpx.Response(200, json=describe({kind}).model_dump())
        if request.url.path == "/v1/devices":
            assert request.url.params["provider"] == kind
            runtime = {"id": "ios-26", "version": "26", "models": [{"name": "iPhone", "id": "one"}]}
            if kind == "android":
                runtime = {
                    "id": "sdk-35",
                    "version": "15",
                    "api": 35,
                    "models": [{"name": "Pixel 8", "id": "pixel_8"}],
                }
            return httpx.Response(200, json={"runtimes": [runtime]})
        if request.method == "GET" and request.url.path == "/v1/sessions":
            return httpx.Response(
                200, json={"capacity": 1, "queued": 0, "sessions": sessions[port]}
            )
        if request.method == "POST":
            assert json.loads(request.content).get("provider", "ios") == kind
            item = {
                "id": str(port).zfill(32),
                "provider": kind,
                "created": time.time(),
                "state": "ready",
                "recording": None,
                "bundle": None,
            }
            sessions[port].append(item)
            return httpx.Response(201, json={**item, "queue_ms": 1})
        if request.method == "DELETE":
            return httpx.Response(200, json=sessions[port].pop())
        return httpx.Response(200, content=b"evidence")

    def headers(name):
        return {"authorization": "Bearer " + (tmp_path / name).read_text().strip()}

    app = create_fleet(config, tmp_path)
    real = httpx.AsyncClient

    def transport(**kwargs):
        return real(transport=httpx.MockTransport(route), **kwargs)

    client = real(transport=httpx.ASGITransport(app=app), base_url="http://testserver")
    monkeypatch.setattr("ios_replay.fleet.httpx.AsyncClient", transport)
    async with app.router.lifespan_context(app), client as c:
        red = headers("red")
        blue = headers("blue")
        path = "/v1/sessions"
        assert (await c.get(path)).status_code == 401
        assert (await c.get("/v1/providers", headers=red)).json()["providers"][0]["id"] == "ios"
        assert (await c.post(path, headers=red, json={"provider": "vm"})).status_code == 409
        assert not any(method == "POST" for _, method, _ in calls)
        red_catalog = (await c.get("/v1/providers", headers=red)).json()["providers"]
        blue_catalog = (await c.get("/v1/providers", headers=blue)).json()["providers"]
        assert red_catalog[1]["status"] == "enabled"
        assert blue_catalog[1]["status"] == "unavailable"
        assert (await c.get("/v1/devices?provider=android", headers=blue)).status_code == 409
        devices = await c.get("/v1/devices?provider=android", headers=red)
        assert devices.json()["runtimes"][0]["api"] == 35
        assert (
            await c.post(path, headers=red, json={"provider": "android", "model": "iPhone"})
        ).status_code == 422
        config.organizations["red"].queue = 0
        sid = (await c.post(path, headers=red, json={"wait_seconds": 90})).json()["id"]
        denied = await c.post(path, headers=red, json={"wait_seconds": 90})
        assert denied.status_code == 429 and denied.json()["error"]["code"] == "queue_full"
        assert (await c.get("/v1/usage", headers=red)).json()["queued"] == 0
        config.organizations["red"].queue = 8
        android = {"provider": "android", "model": "Pixel 8", "android": "35"}
        other = (await c.post(path, headers=red, json=android)).json()["id"]
        offline.add(18001)
        assert (await c.get("/v1/usage", headers=red)).json()["active"] == 2
        assert (await c.get("/v1/stats", headers=red)).json()["offline"] == 1
        assert (await c.get(path + "/" + other, headers=red)).status_code == 503
        offline.clear()
        queued = await c.post(path, headers=red, json={**android, "wait_seconds": 0.1})
        assert queued.status_code == 429 and queued.json()["error"]["code"] == "queue_timeout"
        assert sid != other
        assert (await c.post(path, headers=red, json={})).status_code == 429
        assert not (await c.get(path, headers=blue)).json()["sessions"]
        result = f"{path}/{sid}/artifacts/report.html"
        assert (await c.get(result, headers=blue)).status_code == 404
        assert (await c.post(result + "/share", headers=red)).status_code == 404
        assert (await c.delete(path + "/" + sid, headers=blue)).status_code == 404
        assert (await c.delete(path + "/" + sid, headers=red)).status_code == 200
        assert (await c.get(result, headers=red)).content == b"evidence"
        assert (await c.get("/v1/usage", headers=red)).json()["estimated_cents"] == 14
        assert (await c.get("/v1/usage", headers=blue)).json()["estimated_cents"] == 0
        sessions[18001].clear()
        assert (await c.get("/v1/usage", headers=red)).json()["active"] == 0
        offline.add(18001)
        assert (await c.post(path, headers=red, json=android)).status_code == 503
