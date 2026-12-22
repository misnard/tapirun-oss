"""Local transport fixtures only. Real provider checks are in test_cloud_vz."""

import hashlib
import json
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest

from ios_replay.cloud.protocol import uid
from ios_replay.mcp_server import create_server
from ios_replay.sdk import Client, Placement, ReplayError


@contextmanager
def connection(monkeypatch, fn):
    monkeypatch.setenv("IOS_REPLAY_TOKEN", uid())
    with Client("http://127.0.0.1:8765") as client:
        client.http.close()
        client.http = httpx.Client(transport=httpx.MockTransport(fn), base_url="http://test/v1/")
        yield client


@pytest.mark.asyncio
async def test_guest_discovery_explains_the_remote_workspace_without_loading_customer_data():
    import re

    from mcp.server.fastmcp.exceptions import ResourceError

    from ios_replay.cloud.autopilot.tools import GUEST_TOOLS, GUIDE_URI

    server = create_server(None, name="tapirun", guest=True)
    (guide,) = await server.list_resources()
    assert str(guide.uri) == GUIDE_URI
    assert "tapirun_projects" in guide.description and "tapirun_missions" in guide.description
    assert not await server.list_resource_templates()
    (page,) = await server.read_resource(guide.uri)
    assert page.mime_type == "text/plain"
    assert set(re.findall(r"tapirun_\w+", page.content)) == GUEST_TOOLS
    assert "private copy" in page.content
    assert 'tapirun_results {"operation":"review"}' in page.content
    assert 'tapirun_mission {"mission":"ID","compact":true,"wait_seconds":0}' in page.content
    assert "up to 100 recent missions" in page.content
    assert "check_only=true" in page.content
    for uri in (
        GUIDE_URI + "?key=private-data",
        "file:///private-data",
        GUIDE_URI + "/private-data",
    ):
        with pytest.raises(ResourceError) as error:
            await server.read_resource(uri)
        assert "private-data" not in str(error.value)
    assert not await create_server(None).list_resources()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "event", ["ok", "expired", "empty", "wrong", "busy", "unclean", "corrupt", "ambiguous"]
)
async def test_guest_mcp_collects_one_returned_mission_only(tmp_path, monkeypatch, event):
    mid, sid = uid(), uid()
    monkeypatch.setenv("IOS_REPLAY_OUTPUT_DIR", str(tmp_path))
    payload = b"private synthetic evidence"
    files = [
        {
            "id": uid(),
            "sid": sid,
            "name": name,
            "kind": kind,
            "bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }
        for name, kind in (
            ("before.mp4", "video"),
            ("assertions.json", "test"),
            ("changes.diff", "file"),
            ("frame.png", "image"),
        )
    ]
    run = {
        "id": uid(),
        "session": sid,
        "provider": "ios",
        "attempt": 2,
        "artifacts": files if event != "empty" else [],
    }
    detail = {
        "id": uid() if event == "wrong" else mid,
        "state": {"busy": "running", "expired": "expired"}.get(event, "succeeded"),
        "clean": event != "unclean",
        "minutes": 2,
        "runs": [run],
    }
    bodies = []

    def respond(request):
        assert request.method == "GET"
        if request.url.path == "/v1/missions/" + mid:
            return httpx.Response(200, json=detail)
        obj = next(f for f in files if f["id"] in request.url.path)
        if request.url.path.endswith("/download"):
            bodies.append(obj["name"])
            invalid = event == "corrupt" and obj == files[-1]
            return httpx.Response(200, content=b"!" * len(payload) if invalid else payload)
        return httpx.Response(200, json=obj)

    with connection(monkeypatch, respond) as client:
        server = create_server(client, name="tapirun", guest=True)
        query = {"operation": "collect", "mission": mid}
        if event == "ambiguous":
            query["artifact"] = files[0]["id"]
        answer = await server.call_tool("tapirun_results", query)
        if event not in ("ok", "expired"):
            assert answer.isError
            assert answer.structuredContent["error"]["code"] != "invalid_arguments"
            assert not list(tmp_path.rglob("manifest-*.json"))
            assert not list(tmp_path.rglob("review-*.html"))
            if event != "corrupt":
                assert not bodies
            return
        assert not answer.isError and payload.decode() not in answer.model_dump_json()
        data = answer.structuredContent
        assert data["id"] == mid and data["state"] == detail["state"]
        assert data["verified"] == len(files) and data["clean"]
        manifest = Path(data["manifest"])
        assert manifest.parent == tmp_path / mid
        assert data["manifest_sha256"] == hashlib.sha256(manifest.read_bytes()).hexdigest()
        assert json.loads(manifest.read_bytes())["mission"] == detail
        review = Path(data["review"])
        assert review.parent == manifest.parent and not review.stat().st_mode & 0o077
        assert manifest.name in review.read_text() and data["manifest_sha256"] in review.read_text()
        assert ("Budget atteint" if event == "expired" else "Réussie") in review.read_text()
        assert review.name == f"review-{hashlib.sha256(review.read_bytes()).hexdigest()[:12]}.html"
        assert [f["id"] for f in data["artifacts"]] == [f["id"] for f in files[:3]]
        for item in data["artifacts"]:
            assert item["provider"] == "ios" and item["attempt"] == 2
            assert (manifest.parent / item["path"]).read_bytes() == payload
            assert item["sha256"] == hashlib.sha256(payload).hexdigest()
        again = await server.call_tool("tapirun_results", query)
        assert again.structuredContent == data
        assert bodies == [f["name"] for f in files]


@pytest.mark.parametrize("linked", [True, False])
def test_offline_review_escapes_app_text_and_embeds_only_the_reported_video(linked):
    from ios_replay.cloud.autopilot.review import render_review

    raw = '<script>alert("$manifest")</script>'
    clip = {"id": uid(), "name": "one.mp4", "sha256": "1" * 64, "kind": "video"}
    report = {"id": uid(), "name": "app.html", "sha256": "2" * 64, "kind": "report"}
    run = {
        "id": uid(),
        "attempt": 1,
        "provider": "android",
        "state": "tested_failed",
        "artifacts": [clip, report],
        "video": {"name": clip["name"], "sha256": clip["sha256"] if linked else "0" * 64},
        "assertions": [
            {
                "label": raw,
                "expected": {"target": {"text": raw}, "present": True, "selected": False},
                "actual": raw,
                "passed": False,
            }
        ],
    }
    files = [
        {"artifact": item["id"], "path": f"{run['id']}/{item['id']}/{item['name']}"}
        for item in run["artifacts"]
    ]
    detail = {
        "id": uid(),
        "name": raw,
        "state": "stopping",
        "minutes": 2,
        "clean": False,
        "runs": [run],
        "events": [{"reason": "private event"}],
    }
    html = render_review(detail, files, "manifest-123.json", "3" * 64).decode()
    assert "<script" not in html and "private event" not in html
    assert "&lt;script&gt;" in html and "$manifest" in html
    assert "non sélectionné" in html and "Restitution à confirmer" in html
    assert "default-src 'none'" in html and "0/1" in html
    assert ('src="' + files[0]["path"] + '"' in html) is linked
    assert ("<video" in html) is linked
    assert files[1]["path"] in html and 'href="' + files[1]["path"] + '"' not in html


def test_vm_text_result_is_visible_even_when_stored_as_a_log():
    from ios_replay.cloud.autopilot.review import downloads

    notes = {"id": uid(), "name": "logs.json", "sha256": "a" * 64, "kind": "logs"}
    effect = {"id": uid(), "name": "effect.txt", "sha256": "b" * 64, "kind": "logs"}
    run = {"artifacts": [notes, effect]}
    _, html = downloads(run, {item["id"]: item["name"] for item in run["artifacts"]})
    visible, _, extra = html.partition("<details>")
    assert "effect.txt" in visible and "logs.json" in extra


def test_offline_review_distinguishes_matching_and_different_hashes():
    from ios_replay.cloud.autopilot.review import assertions

    expected = "a" * 64
    check = {"label": "effect.txt", "expected": expected, "actual": expected, "passed": True}
    markup = assertions([check])
    assert "SHA-256 conforme" in markup and expected not in markup
    observed = "c" * 64
    mismatch = assertions([{**check, "actual": observed, "passed": False}])
    assert expected in mismatch and observed in mismatch and "SHA-256 conforme" not in mismatch


@pytest.mark.asyncio
async def test_guest_mcp_list_distinguishes_mission_and_session(monkeypatch):
    mid, missing = uid(), uid()
    runs = []
    for number, engine in enumerate(("ios", "android", "ios", "android")):
        sid = uid()
        runs.append(
            {
                "provider": engine,
                "attempt": 1 + number // 2,
                "session": sid,
                "artifacts": [
                    {
                        "sid": sid,
                        "name": name,
                        "kind": kind,
                        "id": uid(),
                        "completed": number + offset / 10,
                        "sha256": "1" * 64,
                        "bytes": 200,
                    }
                    for offset, (name, kind) in enumerate(
                        [("video-001.mp4", "video"), ("assertions.json", "test")]
                    )
                ],
            }
        )

    def respond(request):
        assert request.method == "GET"
        if request.url.path == "/v1/missions/" + mid:
            return httpx.Response(
                200, json={"id": mid, "runs": runs, "state": "succeeded", "clean": True}
            )
        if request.url.path == "/v1/missions/" + missing:
            return httpx.Response(404, json={"error": {"code": "not_found", "message": "Missing"}})
        assert request.url.path == "/v1/artifacts" and request.url.params["session"] == mid
        return httpx.Response(200, json={"artifacts": []})

    with connection(monkeypatch, respond) as client:
        server = create_server(client, name="tapirun", guest=True)

        async def listing(**args):
            return await server.call_tool("tapirun_results", {"operation": "list", **args})

        empty = (await listing(session=mid)).structuredContent
        assert empty["artifacts"] == [] and "mission" in empty["hint"]
        response = await listing(mission=mid, kind="video", search=".MP4", limit=3)
        assert not response.isError
        data = response.structuredContent
        assert data["state"] == "succeeded" and data["clean"] is True
        assert data["total"] == 4 and data["truncated"] is True
        assert [(obj["provider"], obj["attempt"], obj["sid"]) for obj in data["artifacts"]] == [
            (r["provider"], r["attempt"], r["session"]) for r in reversed(runs[1:])
        ]
        assert all(obj["name"] == "video-001.mp4" for obj in data["artifacts"])
        everything = (await listing(mission=mid)).structuredContent
        assert everything["total"] == len(everything["artifacts"]) == 8
        assert not everything["truncated"]
        assert (await listing(mission=missing)).isError
        assert (await listing(mission=mid, session=mid)).isError
        runs[0]["artifacts"][0]["sid"] = uid()
        assert (await listing(mission=mid)).isError


def test_read_mission_and_host_after_restart(monkeypatch):
    mid, wid = uid(), uid()
    seen = []

    def respond(request):
        assert request.method == "GET"
        seen.append((request.url.path, dict(request.url.params)))
        return httpx.Response(200, json={"result": len(seen)})

    with connection(monkeypatch, respond) as client:
        assert client.projects() == {"result": 1}
        assert client.missions(mine=True) == {"result": 2}
        assert client.mission(mid) == {"result": 3}
        assert client.incidents(wid) == {"result": 4}
        assert client.missions() == {"result": 5}
        for read in (client.mission, client.incidents):
            with pytest.raises(ReplayError):
                read("../sessions")
    assert seen == [
        ("/v1/projects", {}),
        ("/v1/missions", {"mine": "true"}),
        (f"/v1/missions/{mid}", {}),
        ("/v1/incidents", {"worker": wid}),
        ("/v1/missions", {}),
    ]


@pytest.mark.parametrize("event", ["ok", "other", "attempt", "size", "corrupt"])
def test_private_proposal_download(tmp_path, monkeypatch, event):
    from ios_replay.cloud.autopilot.cli import export_proposal

    mid = uid()
    body = "--- a/main.c\n+++ b/main.c\n@@ -1 +1 @@\n-1\n+2 // durée\n"
    expected = hashlib.sha256(body.encode()).hexdigest()

    def respond(request):
        assert request.method == "GET" and request.url.path == f"/v1/missions/{mid}/proposals/2"
        return httpx.Response(
            200,
            json={
                "mission": uid() if event == "other" else mid,
                "attempt": 3 if event == "attempt" else 2,
                "revision": "c" * 64,
                "status": "unverified",
                "diff": body,
                "bytes": len(body) if event == "size" else len(body.encode()),
                "sha256": "0" * 64 if event == "corrupt" else expected,
            },
        )

    dest = tmp_path / "patches"
    with connection(monkeypatch, respond) as client:
        for n in (1, 6, "2", 2.0):
            with pytest.raises(ReplayError):
                client.proposal(mid, n)
        if event != "ok":
            with pytest.raises(ReplayError):
                export_proposal(client, mid, 2, dest)
            assert not dest.exists()
            return
        saved = export_proposal(client, mid, 2, dest)
        assert saved == export_proposal(client, mid, 2, dest)
        assert saved["status"] == "unverified" and saved["sha256"] == expected
        assert "diff" not in saved
        (path,) = dest.iterdir()
        assert str(path) == saved["local"] and not path.stat().st_mode & 0o077
        assert path.read_bytes() == body.encode()
        path.write_text("changed")
        with pytest.raises(ReplayError):
            export_proposal(client, mid, 2, dest)
        assert path.read_text() == "changed"


@pytest.mark.parametrize(
    "event", ["ok", "id", "sid", "name", "kind", "bytes", "sha256", "duplicate", "folder", "link"]
)
def test_collect_pins_metadata_and_files_to_each_run(tmp_path, monkeypatch, event):
    from ios_replay.cloud.autopilot.cli import collect

    mid, run, sid, aid = uid(), uid(), uid(), uid()
    body = b"first result\n"
    item = {
        "id": aid,
        "name": "result.txt",
        "kind": "file",
        "sid": sid,
        "bytes": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
    }
    recorded = dict(item)
    if event in item:
        recorded[event] = {
            "id": uid(),
            "sid": uid(),
            "name": "other.txt",
            "kind": "build",
            "bytes": 1,
            "sha256": "e" * 64,
        }[event]
    detail = {
        "id": mid,
        "state": "succeeded",
        "minutes": 1,
        "clean": True,
        "runs": [
            {
                "id": run,
                "session": sid,
                "provider": "vm",
                "attempt": 1,
                "artifacts": [recorded] * (2 if event == "duplicate" else 1),
            }
        ],
    }
    downloads = []

    def respond(request):
        assert request.method == "GET"
        if request.url.path.endswith("/download"):
            downloads.append(request.url.path)
            return httpx.Response(200, content=body)
        return httpx.Response(200, json=item)

    dest = tmp_path / "collection"
    path = dest / run / aid / "result.txt"
    dest.mkdir(mode=0o700)
    if event == "folder":
        path.mkdir(mode=0o700, parents=True)
    elif event == "link":
        (dest / "other").mkdir()
        (dest / run).symlink_to(dest / "other", target_is_directory=True)
    with connection(monkeypatch, respond) as client:
        if event != "ok":
            with pytest.raises(ReplayError):
                collect(client, detail, dest)
            assert not list(dest.glob("manifest-*.json"))
            assert not list(dest.glob("review-*.html"))
            if event != "duplicate":
                assert not downloads
            return
        result = collect(client, detail, dest)
        assert result["verified"] == 1
        assert collect(client, detail, dest) == result
        assert path.read_bytes() == body
        assert downloads == [f"/v1/artifacts/{aid}/download"]
        (manifest,) = dest.glob("manifest-*.json")
        assert json.loads(manifest.read_bytes()) == {"mission": detail, "files": result["files"]}
        assert not manifest.stat().st_mode & 0o077
        review = Path(result["review"])
        assert str(path.relative_to(dest)) in review.read_text()
        assert str(dest) not in review.read_text()
        original = review.read_bytes()
        review.write_bytes(b"edited")
        with pytest.raises(ReplayError, match="fresh destination"):
            collect(client, detail, dest)
        assert review.read_bytes() == b"edited"
        review.write_bytes(original)
        manifest.write_text("changed")
        with pytest.raises(ReplayError):
            collect(client, detail, dest)
        assert manifest.read_text() == "changed"


def test_resume_integrity_and_collision(tmp_path, monkeypatch):
    aid = uid()
    body = b"source bytes"
    complete = True
    item = {
        "name": "clip.mp4",
        "sid": uid(),
        "bytes": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
    }
    calls = []

    def respond(request):
        if request.url.path.endswith("/download"):
            calls.append(request.headers.get("Range"))
            if not complete:
                return httpx.Response(200, content=body[:4])
            return httpx.Response(206, content=body[4:], headers={"Content-Range": "bytes 4-11/12"})
        return httpx.Response(200, json=item)

    part = tmp_path / (".tapirun-" + aid + ".part")
    dest = tmp_path / "proof"
    with connection(monkeypatch, respond) as client:
        complete = False
        with pytest.raises(ReplayError, match="continue"):
            client.download_artifact(aid, dest)
        assert not dest.exists() and part.read_bytes() == body[:4]
        complete = True
        assert client.download_artifact(aid, dest).read_bytes() == body
        assert client.download_artifact(aid, dest) == dest
        assert calls == [None, "bytes=4-"]
        dest.write_text("protected")
        with pytest.raises(ReplayError, match="new output"):
            client.download_artifact(aid, dest)
        part.symlink_to(dest)
        with pytest.raises(OSError):
            client.download_artifact(aid, tmp_path / "other")
        assert dest.read_text() == "protected"
        part.unlink()
        part.write_bytes(b"oops")
        part.chmod(0o600)
        with pytest.raises(ReplayError, match="verification"):
            client.download_artifact(aid, tmp_path / "other")
        assert not part.exists() and not (tmp_path / "other").exists()


@pytest.mark.asyncio
async def test_compact_cloud_mcp_and_legacy_payload(monkeypatch):
    requests = []

    def respond(request):
        requests.append(request)
        return httpx.Response(
            200,
            json={
                "id": uid(),
                "hosts": [
                    {"id": uid(), "name": "worker", "providers": [], "devices": {"ios": "large"}}
                ],
            },
        )

    with connection(monkeypatch, respond) as client:
        tools = create_server(client, name="tapirun")
        result = await tools.call_tool("tapirun_hosts", {})
        assert "devices" not in str(result)
        await tools.call_tool("tapirun_create", {"provider": "vm"})
        assert "project" not in json.loads(requests[-1].content)
        await tools.call_tool(
            "tapirun_create",
            {"provider": "vm", "enqueue": True, "project": "sample", "idempotency_key": "work"},
        )
        assert requests[-1].url.path == "/v1/reservations"
        assert requests[-1].headers["Idempotency-Key"] == "work"
        assert json.loads(requests[-1].content)["wait_seconds"] == 300
        client.create(Placement(provider="ios", project="App"))
        assert "Idempotency-Key" not in requests[-1].headers
        assert requests[-1].url.path == "/v1/sessions"


@pytest.mark.asyncio
async def test_mcp_binary_receipts_and_legacy_inline(tmp_path, monkeypatch):
    import base64
    from pathlib import Path

    monkeypatch.setenv("IOS_REPLAY_OUTPUT_DIR", str(tmp_path))
    sid, other = uid(), uid()
    data = b"\x00\xff" * 32768
    sha = hashlib.sha256(data).hexdigest()

    def respond(request):
        assert request.url.path == f"/v1/sessions/{sid}/vm/files"
        good = request.url.params["path"] != "/work/bad"
        return httpx.Response(200, content=data, headers={"X-SHA256": sha if good else "0" * 64})

    with connection(monkeypatch, respond) as client:
        tools = create_server(client, name="tapirun")

        async def read(**options):
            result = await tools.call_tool(
                "tapirun_vm_download", {"path": "/work/out/test.bin", "session": sid, **options}
            )
            return result.structuredContent

        legacy = await read()
        assert base64.b64decode(legacy["data_b64"], validate=True) == data
        assert not (tmp_path / sid).exists()
        first = await read(inline=False)
        assert set(first) == {"local_path", "size", "sha256", "path"}
        assert first["size"] == len(data) and first["sha256"] == sha
        dest = Path(first["local_path"])
        assert dest.read_bytes() == data and dest.stat().st_mode & 0o077 == 0
        assert dest.name == "test.bin" and dest.parent.parent == tmp_path / sid
        second = await read(inline=False)
        assert second["local_path"] != first["local_path"] and dest.read_bytes() == data
        hidden = await read(inline=False, path="/work/.hidden")
        assert Path(hidden["local_path"]).name == "download.bin"
        before = set(tmp_path.rglob("*"))
        assert (await read(inline=False, path="/work/bad"))["error"]["code"] == "checksum_mismatch"
        assert set(tmp_path.rglob("*")) == before
        (tmp_path / other).symlink_to(tmp_path / sid)
        assert (await read(inline=False, session=other))["error"]["code"] == "private_file"
        assert set(tmp_path.rglob("*")) == before | {tmp_path / other}
