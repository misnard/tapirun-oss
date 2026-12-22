"""Check public schemas against the actual routed operations and served private application."""

import json
import os
import re
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import pytest

from ios_replay.client import Client
from ios_replay.cloud.api import create_control
from ios_replay.cloud.identity import organization
from ios_replay.cloud.protocol import uid, valid_operation

DOCS = Path(__file__).resolve().parents[1] / "docs"


def test_cloud_openapi(tmp_path):
    app = create_control(tmp_path / "server")
    document = app.openapi()
    assert not (tmp_path / "server").exists()
    assert json.loads((DOCS / "openapi-cloud.json").read_bytes()) == document
    assert app.openapi() is document
    assert document["openapi"].startswith("3.1")
    paths = document["paths"]
    public = {
        "/v1/invitations/accept",
        "/v1/agent-invitations/accept",
        "/v1/worker/register",
        "/v1/worker/preview",
        "/v1/shared/{aid}",
    }
    for path, methods in paths.items():
        for op in methods.values():
            scheme = "WorkerKey" if path.startswith("/v1/worker/") else "ClientKey"
            if path.startswith("/v1/builder/"):
                scheme = "BuilderKey"
            if path.startswith("/v1/replays/"):
                scheme = "ReplayVideo" if path.endswith("/video") else "ReplayKey"
            assert op["security"] == ([] if path in public else [{scheme: []}])
            for status, response in op["responses"].items():
                assert "X-Request-ID" in response["headers"]
                if status in ("200", "201", "202"):
                    assert all(media["schema"] for media in response["content"].values()), path
            assert op["responses"]["422"]["content"]["application/json"]["schema"] == {
                "$ref": "#/components/schemas/Failure"
            }
    for kind, filename in (("ios", "openapi.json"), ("vm", "openapi-compute.json")):
        direct = json.loads((DOCS / filename).read_bytes())
        for path, methods in direct["paths"].items():
            if not path.startswith("/v1/sessions/{sid}") or "/artifacts" in path:
                continue
            concrete = re.sub(r"\{\w+\}", "1" * 32, path[4:])
            for method in methods:
                assert (method in paths.get(path, {})) == valid_operation(
                    method.upper(), concrete, kind
                )
    for path in ("/v1/sessions", "/v1/reservations", "/v1/sessions/{sid}/vm/commands"):
        assert "Idempotency-Key" in {p["name"] for p in paths[path]["post"]["parameters"]}
    assert "206" in paths["/v1/artifacts/{aid}/download"]["get"]["responses"]
    assert "204" in paths["/v1/sessions/{sid}/preview"]["get"]["responses"]
    pytest.importorskip("openapi_spec_validator").validate(document)


@asynccontextmanager
async def connect(app):
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://control"
        ) as client,
    ):
        yield client


@pytest.mark.asyncio
async def test_console_static_and_authenticated_contract(tmp_path):
    site = tmp_path / "dist"
    site.mkdir()
    (site / "assets").mkdir()
    (site / "index.html").write_text("<html>Tapirun</html>")
    for doc in ("openapi-cloud", "openapi-mobile", "openapi-compute"):
        (site / f"{doc}.json").write_text("{}")
    (site / "owner.key").write_text("private")
    app = create_control(tmp_path / "server", site)
    async with connect(app) as c:
        with app.state.db.write():
            _, secret = organization(app.state.db, "North", "Studio")
        assert (await c.get("/openapi.json")).status_code == 401
        assert (await c.get("/owner.key")).status_code == 401
        assert (await c.head("/")).status_code == 200
        assert "frame-ancestors 'none'" in (await c.get("/")).headers["content-security-policy"]
        assert (await c.get("/openapi-cloud.json")).json() == {}
        assert (await c.head("/openapi-mobile.json")).status_code == 200
        c.headers.update({"Authorization": "Bearer " + secret})
        assert (await c.get("/owner.key")).status_code == 404
        assert (await c.get("/openapi.json")).json() == json.loads(
            (DOCS / "openapi-cloud.json").read_bytes()
        )


@pytest.mark.asyncio
async def test_empty_fleet_responses(tmp_path):
    validate = pytest.importorskip("jsonschema").Draft202012Validator
    app = create_control(tmp_path / "server")
    async with connect(app) as c:
        with app.state.db.write():
            _, secret = organization(app.state.db, "North", "Studio")
        c.headers.update({"Authorization": "Bearer " + secret})
        doc = app.openapi()
        for path, methods in doc["paths"].items():
            if (
                "get" not in methods
                or "{" in path
                or path.startswith("/v1/worker/")
                or path == "/v1/devices"
            ):
                continue
            response = await c.get(path)
            assert response.status_code == 200, path
            schema = methods["get"]["responses"]["200"]["content"]["application/json"]["schema"]
            validate({"components": doc["components"], **schema}).validate(response.json())


@pytest.mark.skipif(
    os.getenv("TAPIRUN_TEST_CONTRACT") != "1", reason="requires populated local control plane"
)
def test_populated_fleet_read_contract():
    """Only exercise GET on a dedicated tenant containing past leases and results."""
    validate = pytest.importorskip("jsonschema").Draft202012Validator
    doc = json.loads((DOCS / "openapi-cloud.json").read_bytes())
    assert os.environ["IOS_REPLAY_URL"].startswith("http://127.0.0.1:")
    with Client() as c:
        hosts = c.request("GET", "hosts")["hosts"]
        artifacts = c.request("GET", "artifacts")["artifacts"]
        history = c.request("GET", "history")["sessions"]
        assert hosts, "Register a worker on the private test controller before this read-only test."
        assert artifacts and history, (
            "Prepare a retained result and a past lease on the test controller. "
            "See docs/hardware-validation.md."
        )
        host = hosts[0]["id"]
        receipt = artifacts[0]
        job = history[0]["request_id"]
        # A populated fleet may only have ordinary leases, or retained results
        # from projects which were retired after the run. Never create a test job.
        missions = c.missions()["missions"]
        sources = {
            p["id"]: {"provider": provider, "path": names[0], "context": 0}
            for p in c.projects()["projects"]
            for provider, names in p["editable"].items()
            if names
        }
        source = next((m for m in missions if m["project"] in sources), None)
        revised = next((m for m in missions if m["attempt"] > 1), None)
        mid = missions[0]["id"] if missions else uid()
        count = 0
        for path, ops in doc["paths"].items():
            if "get" not in ops or path.startswith(("/v1/worker/", "/v1/shared/")):
                continue
            if path.startswith("/v1/sessions/") and not path.endswith("/artifacts"):
                continue
            payload = ops["get"]["responses"]["200"]["content"].get("application/json")
            if not payload:
                continue
            if path == "/v1/agent-links/{ref}":
                # The owner must not be able to recover a guest's link.
                assert c.http.get(f"agent-links/{uid()}").status_code == 403
                continue
            params = {}
            if path == "/v1/missions/{mid}/proposals/{number}":
                if not revised:
                    assert c.http.get(f"missions/{uid()}/proposals/2").status_code == 404
                    continue
                target = f"missions/{revised['id']}/proposals/{revised['attempt']}"
            elif path == "/v1/missions/{mid}/source":
                if not source:
                    response = c.http.get(
                        f"missions/{uid()}/source", params={"provider": "vm", "path": "main.c"}
                    )
                    assert response.status_code == 404
                    continue
                target = f"missions/{source['id']}/source"
                params = sources[source["project"]]
            else:
                target = path[4:].format(
                    wid=host, aid=receipt["id"], sid=receipt["sid"], jid=job, mid=mid
                )
            if path == "/v1/missions/{mid}" and not missions:
                assert c.http.get(target).status_code == 404
                continue
            if path == "/v1/missions/{mid}":
                value = c.mission(mid)
                assert value["id"] == mid and value["runs"]
            elif path == "/v1/missions/{mid}/proposals/{number}":
                value = c.proposal(revised["id"], revised["attempt"])
                assert value["revision"] == revised["revision"]
            else:
                value = c.request("GET", target, params=params)
            if path == "/v1/missions/{mid}/source":
                assert value["provider"] == params["provider"] and value["path"] == params["path"]
            schema = {"components": doc["components"], **payload["schema"]}
            validate(schema).validate(value)
            count += 1
        assert count >= 27
