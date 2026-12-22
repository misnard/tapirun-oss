"""Loopback HTTP integration, including broken sockets. No simulator required."""

import contextlib
import json
import secrets
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import httpx
import pytest
import uvicorn

from ios_replay.api import create_app
from ios_replay.cli import main
from ios_replay.client import Client
from ios_replay.common import ReplayError
from ios_replay.config import Limits
from ios_replay.provider import Provider


@pytest.fixture
def local_api(tmp_path, monkeypatch):
    monkeypatch.setenv("TAPIRUN_PROVIDERS", "ios")
    monkeypatch.setattr("ios_replay.catalog.ios_available", lambda: True)
    secret = secrets.token_urlsafe(34)
    p = Provider(tmp_path, Limits(upload=1))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        url = "http://127.0.0.1:" + str(sock.getsockname()[1])
        for k, v in {
            "IOS_REPLAY_HOME": str(tmp_path),
            "IOS_REPLAY_URL": url,
            "IOS_REPLAY_TOKEN": secret,
        }.items():
            monkeypatch.setenv(k, v)
        app = create_app(p, secret)
        server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="error", ws="none"))
        t = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        t.start()
        deadline = time.monotonic() + 10
        while not server.started:
            assert t.is_alive() and time.monotonic() < deadline
            time.sleep(0.01)
        s = p._admit(0)
        s.lock.release()
        try:
            yield url, s, secret
        finally:
            server.should_exit = True
            t.join(timeout=10)
            assert not t.is_alive()


def test_auth_schema_and_validation(local_api):
    url, s, secret = local_api
    with httpx.Client(base_url=url, trust_env=False) as c:
        assert c.get("/openapi.json").status_code == 401
        assert c.get("/v1/sessions", headers={"Authorization": "Bearer wrong"}).status_code == 401
        c.headers["Authorization"] = "Bearer " + secret
        assert c.get("/v1/sessions").json()["sessions"][0]["id"] == s.id
        paths = c.get("/openapi.json").json()["paths"]
        assert paths["/v1/sessions/{sid}/actions"]["post"]["security"] == [{"HTTPBearer": []}]
        r = c.post(f"/v1/sessions/{s.id}/actions", json={"op": "type", "text": "private" * 500})
        assert r.status_code == 422 and "private" not in r.text
        assert c.post(f"/v1/sessions/{s.id}/install", content=b"not a zip").status_code == 415
        assert c.post("/v1/sessions", content=b"1" * (1024**2 + 1)).status_code == 413


def test_download_no_overwrite_and_retention(local_api, tmp_path):
    _url, s, _secret = local_api
    (s.files / "trace.txt").write_text("test data")
    dest = tmp_path / "result.txt"
    with Client() as c:
        assert c.download(s.id, "trace.txt", dest).read_text() == "test data"
        assert c.download(s.id, "trace.txt", dest) == dest
        dest.write_text("keep me")
        with pytest.raises(ReplayError, match="exists"):
            c.download(s.id, "trace.txt", dest)
        assert dest.read_text() == "keep me"
        with pytest.raises(ReplayError, match="path"):
            c.download(s.id, "../state.json", dest)
        with pytest.raises(ReplayError, match="SHA-256"):
            c.download(s.id, "trace.txt", tmp_path / "rejected.txt", sha256="0" * 64)
        c.destroy(s.id)
        assert c.get(s.id, "artifacts")["artifacts"]
        assert (
            c.http.get(
                f"sessions/{s.id}/artifacts/trace.txt", headers={"Range": "bytes=0-3"}
            ).content
            == b"test"
        )


def test_incomplete_upload_is_not_installed(local_api):
    url, s, secret = local_api
    with socket.create_connection(("127.0.0.1", int(url.rsplit(":", 1)[1]))) as sock:
        sock.sendall(
            (
                f"POST /v1/sessions/{s.id}/install HTTP/1.1\r\nHost: localhost\r\n"
                f"Authorization: Bearer {secret}\r\nContent-Type: application/zip\r\nContent-Length: 4096\r\n\r\nPARTIAL"
            ).encode()
        )
    with Client() as c:
        assert c.get(s.id)["id"] == s.id
    assert not list(s.work.iterdir())


def test_cli_json(local_api, capsys):
    _, s, _ = local_api
    assert main(["--json", "session", "list"]) == 0
    assert json.loads(capsys.readouterr().out)["sessions"][0]["id"] == s.id
    assert main(["session", "show", "--session", s.id, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["id"] == s.id
    assert main(["tap", "--id", "x", "--at", "2", "4", "--json", "--session", s.id]) == 2
    assert "error" in json.loads(capsys.readouterr().out)
    assert main(["invalid", "--json"]) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "usage"


def test_search_retained_results_with_empty_session(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("IOS_REPLAY_TOKEN", secrets.token_urlsafe(34))
    monkeypatch.setenv("IOS_REPLAY_HOME", str(tmp_path))
    monkeypatch.setenv("IOS_REPLAY_URL", "http://127.0.0.1:8770")
    monkeypatch.setenv("IOS_REPLAY_SESSION", "")
    with patch.object(Client, "request", return_value={"artifacts": []}) as get:
        assert main(["artifacts", "list", "--search", "architecture.txt", "--json"]) == 0
        get.assert_called_once_with(
            "GET", "artifacts", params={"q": "architecture.txt", "limit": 200}
        )
    assert json.loads(capsys.readouterr().out) == {"artifacts": []}


class Broken(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.endswith("slow"):
            time.sleep(0.25)
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            self.send_response(200)
            self.send_header("Content-Length", "1000")
            self.end_headers()
            self.wfile.write(b"x")

    def log_message(self, *args):
        pass


def test_network_failure_does_not_leave_partial_files(tmp_path, monkeypatch):
    monkeypatch.setenv("IOS_REPLAY_TOKEN", secrets.token_urlsafe(36))
    with ThreadingHTTPServer(("127.0.0.1", 0), Broken) as server:
        url = f"http://127.0.0.1:{server.server_port}"
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        with Client(url, timeout=0.1) as c:
            with pytest.raises(ReplayError) as err:
                c.download("a" * 32, "broken.mp4", tmp_path / "movie.mp4")
            assert err.value.code == "connection_interrupted"
            assert not list(tmp_path.iterdir())
            with pytest.raises(ReplayError) as err:
                c.request("GET", "slow")
            assert err.value.code == "network_timeout"
        server.shutdown()
        t.join()
    with Client(url, timeout=0.1) as c, pytest.raises(ReplayError) as err:
        c.request("GET", "doctor")
    assert err.value.code == "connection_failed"


def test_mcp_clean_exit_on_eof(tmp_path):
    """The stdio transport owns stdout. At EOF it may already have closed it."""
    import os
    import subprocess
    import sys
    from pathlib import Path

    env = {
        "PATH": os.defpath,
        "HOME": str(tmp_path),
        "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
        "IOS_REPLAY_URL": "http://127.0.0.1:8765",
        "IOS_REPLAY_TOKEN": secrets.token_hex(32),
    }
    result = subprocess.run(
        [sys.executable, "-B", "-m", "ios_replay", "mcp"],
        env=env,
        cwd=tmp_path,
        input=b"",
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert not result.stdout
    assert b"local_error" not in result.stderr


@pytest.mark.asyncio
async def test_stdio_client(local_api, tmp_path):
    import sys
    from pathlib import Path

    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    url, s, secret = local_api
    env = {
        "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
        "IOS_REPLAY_URL": url,
        "IOS_REPLAY_TOKEN": secret,
        "IOS_REPLAY_OUTPUT_DIR": str(tmp_path / "client"),
    }
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "ios_replay", "mcp"], env=env
    )
    async with stdio_client(params) as streams, ClientSession(*streams) as client:
        hello = await client.initialize()
        assert hello.serverInfo.name == "ios-replay"
        entries = (await client.call_tool("tapirun_providers", {})).structuredContent["providers"]
        assert [p["id"] for p in entries if p["status"] == "enabled"] == ["ios"]
        rejected = await client.call_tool("tapirun_create", {"provider": "android"})
        assert (
            rejected.isError
            and rejected.structuredContent["error"]["code"] == "provider_unavailable"
        )
        rejected = await client.call_tool("tapirun_prewarm", {"provider": "android"})
        assert (
            rejected.isError
            and rejected.structuredContent["error"]["code"] == "provider_unavailable"
        )
        cooled = await client.call_tool("tapirun_cool", {})
        assert not cooled.isError and cooled.structuredContent == {"released": 0}
        tools = {t.name: t for t in (await client.list_tools()).tools}
        assert {
            "ios_app",
            "ios_session",
            "ios_install",
            "ios_screenshot",
            "ios_record",
            "ios_tap",
            "ios_wait",
            "ios_replay",
        } <= tools.keys()
        assert "text" in tools["ios_tap"].inputSchema["properties"]
        assert {
            "tapirun_" + name
            for name in (
                "providers",
                "prewarm",
                "cool",
                "create",
                "install",
                "launch",
                "inspect",
                "tap",
                "swipe",
                "type",
                "screenshot",
                "record",
                "logs",
                "replay",
                "destroy",
                "wait",
                "key",
                "report",
                "devices",
            )
        } <= tools.keys()
        assert "android" in tools["tapirun_create"].inputSchema["properties"]
        result = await client.call_tool("ios_session", {"operation": "list"})
        assert not result.isError and result.structuredContent["sessions"][0]["id"] == s.id
        result = await client.call_tool("ios_inspect", {})
        assert result.isError and result.structuredContent["error"]["code"] == "session_required"
        (s.files / "trace.txt").write_text("ok")
        result = await client.call_tool(
            "ios_artifacts", {"operation": "download", "session": s.id, "name": "trace.txt"}
        )
        assert not result.isError
        assert (tmp_path / "client" / s.id / "trace.txt").read_text() == "ok"


def test_private_links(local_api, monkeypatch, capsys):
    from ios_replay.models import Share

    url, s, secret = local_api
    monkeypatch.delenv("IOS_REPLAY_STORAGE", raising=False)
    report = s.files / "report.html"
    report.write_text("test data")
    with Client() as c, httpx.Client(trust_env=False) as reader:
        assert reader.get(f"{url}/v1/sessions/{s.id}/artifacts/report.html").status_code == 401
        with pytest.raises(ReplayError) as err:
            c.share(s.id, report.name, Share(target="s3"))
        assert err.value.code == "storage_disabled"
        assert main(["artifacts", "share", report.name, "--session", s.id, "--json"]) == 0
        data = json.loads(capsys.readouterr().out)
        link = data["url"]
        assert link.startswith(url + "/share/") and secret not in link
        response = reader.get(link)
        assert response.text == "test data"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert response.headers["content-disposition"].startswith("inline")
        assert reader.get(link, headers={"Range": "bytes=0-3"}).content == b"test"
        assert reader.get(link.replace("report.html", "other.html")).status_code == 403
        assert reader.get(link + "changed").status_code == 403
        assert reader.get(link.replace("expires=", "expires=1")).status_code == 403
        assert reader.get(link.replace("signature=", "signature=é")).status_code == 403
        with patch("ios_replay.storage.time.time", return_value=data["expires_at"]):
            assert reader.get(link).status_code == 403
        report.write_text("new data should remain private")
        assert reader.get(link).status_code == 410
        fresh = c.share(s.id, report.name, Share())
        c.destroy(s.id)
        assert reader.get(fresh["url"]).text == report.read_text()


@pytest.mark.parametrize(
    ("part", "mime", "code"),
    [
        ("install", "application/zip", "upload_timeout"),
        ("actions", "application/json", "request_timeout"),
    ],
)
def test_stalled_body_times_out(local_api, part, mime, code):
    from http.client import HTTPConnection

    url, s, secret = local_api
    conn = HTTPConnection("127.0.0.1", int(url.rsplit(":", 1)[1]), timeout=6)
    try:
        conn.request(
            "POST",
            f"/v1/sessions/{s.id}/{part}",
            body=b"partial",
            headers={
                "Content-Type": mime,
                "Content-Length": "4096",
                "Authorization": "Bearer " + secret,
            },
        )
        result = conn.getresponse()
        assert result.status == 408 and json.loads(result.read())["error"]["code"] == code
    finally:
        conn.close()
    with Client() as c:
        assert c.get(s.id)["id"] == s.id
        assert not s.lock.locked()
        assert not list(s.work.iterdir())


def test_upload_session_quota(local_api):
    _, s, _ = local_api
    s.byte_limit = 32
    with Client() as c:
        response = c.http.post(
            f"sessions/{s.id}/install",
            content=b"a" * 256,
            headers={"Content-Type": "application/zip"},
        )
        assert response.status_code == 507
        assert response.json()["error"]["code"] == "storage_limit"
    assert not list(s.work.iterdir())


def test_remote_build_selection(local_api, monkeypatch, capsys):
    monkeypatch.delenv("IOS_REPLAY_APPS_DIR", raising=False)
    _, s, _ = local_api
    assert main(["products", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"products": []}
    assert main(["install", "--session", s.id, "--product", "Demo.app", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "unknown_product"
    assert main(["install", "--session", s.id, "bad.app", "--product", "Demo.app", "--json"]) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "usage"


def test_default_report_revisions(local_api, tmp_path, monkeypatch):
    _, s, _ = local_api
    monkeypatch.setenv("IOS_REPLAY_OUTPUT_DIR", str(tmp_path / "downloads"))
    report = s.files / "report.html"
    report.write_text("first")
    with Client() as client:
        earlier = client.download(s.id, report.name)
        report.write_text("updated")
        latest = client.download(s.id, report.name)
        assert earlier.read_text() == "first"
        assert latest.name.startswith("report-") and latest.read_text() == "updated"
        assert client.download(s.id, report.name) == latest
        with pytest.raises(ReplayError, match="already exists"):
            client.download(s.id, report.name, earlier)


def test_link_stays_on_signed_report_during_regeneration(local_api, monkeypatch):
    """Replace the report after signature validation but before the first byte."""
    from fastapi.responses import FileResponse

    from ios_replay.models import Share

    _, s, _ = local_api
    report = s.files / "report.html"
    report.write_text("first edition")
    original = FileResponse.__call__

    async def regenerate(response, scope, receive, send):
        assert s.usage() == usage
        pending = s.folder / "next.html"
        pending.write_text("different edition")
        pending.replace(report)
        await original(response, scope, receive, send)

    with Client() as c, httpx.Client(trust_env=False) as reader:
        url = c.share(s.id, report.name, Share())["url"]
        usage = s.usage()
        monkeypatch.setattr(FileResponse, "__call__", regenerate)
        result = reader.get(url)
        assert result.status_code == 200 and result.text == "first edition"
        assert reader.get(url).status_code == 410
        assert list(s.files.iterdir()) == [report]


def test_daemon_json_ready_and_private_bind(tmp_path, monkeypatch):
    import signal
    import subprocess
    import sys
    from selectors import EVENT_READ, DefaultSelector

    from ios_replay.api import serve

    monkeypatch.setenv("IOS_REPLAY_HOME", str(tmp_path))
    monkeypatch.delenv("IOS_REPLAY_TOKEN", raising=False)
    monkeypatch.delenv("IOS_REPLAY_TOKEN_FILE", raising=False)
    with pytest.raises(ReplayError, match="Bind to"):
        serve("0.0.0.0", 8765, json_events=True)
    assert not (tmp_path / "token").exists()
    proc = subprocess.Popen(
        [
            sys.executable,
            "-c",
            'from ios_replay.api import serve; serve("127.0.0.1", 0, json_events=True)',
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        with proc.stdout as ready, DefaultSelector() as selector:
            selector.register(ready, EVENT_READ)
            assert selector.select(25), "No daemon readiness notification"
            message = json.loads(ready.readline())
        assert set(message) == {"event", "url"} and message["event"] == "ready"
        assert message["url"].startswith("http://127.0.0.1:")
        with Client(message["url"]) as c:
            assert c.request("GET", "sessions")["sessions"] == []
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
        proc.wait(timeout=20)
    assert proc.returncode == 0
