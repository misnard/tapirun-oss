"""Rust MCP stdio contracts. Run this file with --write-schema after API changes."""

import asyncio
import json
import os
import sys
from pathlib import Path

import pytest

from ios_replay.mcp_server import create_server

CLI = os.getenv("TAPIRUN_TEST_CLI")
pytestmark = pytest.mark.skipif(not CLI, reason="set TAPIRUN_TEST_CLI to the native binary")
SCHEMA = Path(__file__).parents[1] / "native/cli/src/mcp/tools.json"
MISSION_TOOLS = {
    "tapirun_first_result",
    "tapirun_results",
    "tapirun_projects",
    "tapirun_missions",
    "tapirun_start_mission",
    "tapirun_mission",
    "tapirun_source",
    "tapirun_repair",
    "tapirun_cancel_mission",
}


async def contracts():
    catalog = await create_server(None).list_tools()
    return [tool.model_dump(mode="json", exclude_none=True) for tool in catalog]


if __name__ == "__main__" and sys.argv[1:] == ["--write-schema"]:
    entries = [
        json.dumps(tool, ensure_ascii=False, separators=(",", ":"))
        for tool in asyncio.run(contracts())
    ]
    SCHEMA.write_text("[\n" + ",\n".join(entries) + "\n]\n")


@pytest.fixture
def api(tmp_path, monkeypatch):
    import hashlib
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs, urlsplit

    calls = []
    secret = "T" * 48

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def handle_request(self):
            assert self.headers["authorization"] == "Bearer " + secret
            url = urlsplit(self.path)
            query = parse_qs(url.query, keep_blank_values=True)
            payload = self.rfile.read(int(self.headers.get("content-length", 0)))
            if self.headers.get("content-type") == "application/json":
                payload = json.loads(payload)
            calls.append(
                (self.command, url.path, query, payload, self.headers.get("Idempotency-Key"))
            )
            answers = {
                "devices": {"runtimes": [{"version": "18", "models": [{"name": "Demo"}]}]},
                "incidents": {"workers": list(range(41))},
                "hosts": {"hosts": [{"id": SID, "providers": [{"id": "ios"}], "internal": True}]},
                "history": {
                    "sessions": [
                        dict.fromkeys(
                            ["id", "provider", "project", "worker", "state", "request_id"], SID
                        )
                    ]
                },
                "images": {
                    "images": {"vm": [{"id": "demo", "version": "1", "models": [{"id": "a"}]}]},
                    "profiles": [],
                },
                "usage": {"by_agent": [1], "credits": 42},
                "share": {"target": "local", "url": "/share/test"},
                "actions": {"artifact": {"name": "screen.jpeg", "type": "image/jpeg", "bytes": 3}},
                "screen.jpeg": b"img",
                "report": {"artifact": {"name": "report.html"}},
                "report.html": b"<html>sample</html>",
                "commands": {"id": JOB},
                JOB: {
                    "command": {
                        "id": JOB,
                        "code": 0,
                        "status": "exited",
                        "timed_out": False,
                        "cancelled": False,
                        "truncated": False,
                    },
                    "stdout_b64": "b2s=",
                    "stdout_next": 2,
                    "stderr_b64": "/w==",
                    "stderr_next": 1,
                    "done": True,
                },
                "files": b"abc"
                if self.command == "GET"
                else {"path": "/work/abc", "size": 3, "sha256": hashlib.sha256(b"abc").hexdigest()},
            }
            if url.path.endswith("/shutdown"):
                self.close_connection = True
                return
            data = answers.get(url.path.rsplit("/", 1)[-1], {"id": SID, "label": "été"})
            body = data if isinstance(data, bytes) else json.dumps(data).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Sha256", hashlib.sha256(body).hexdigest())
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = do_DELETE = handle_request

    for key in list(os.environ):
        if key.startswith("IOS_REPLAY_"):
            monkeypatch.delenv(key)
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        origin = f"http://127.0.0.1:{server.server_port}"
        env = {
            "IOS_REPLAY_URL": origin,
            "IOS_REPLAY_HOME": str(tmp_path),
            "IOS_REPLAY_TOKEN": secret,
            "IOS_REPLAY_OUTPUT_DIR": str(tmp_path / "out"),
        }
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        pointer = tmp_path / f"session-{hashlib.sha256(origin.encode()).hexdigest()[:16]}.json"
        pointer.write_text(json.dumps({"id": "c" * 32}))
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        try:
            yield env, calls
        finally:
            server.shutdown()
            thread.join()
    assert json.loads(pointer.read_text()) == {"id": "c" * 32}


SID = "a" * 32
JOB = "b" * 32


def arguments(name):
    kind = name.split("_", 1)[1]
    return {
        "create": {
            "provider": "android",
            "device": "Demo",
            "android": "35",
            "snapshot": True,
            "idempotency_key": "example",
        },
        "prewarm": {"provider": "ios"},
        "session": {"operation": "show"},
        "launch": {"bundle": "fr.demo"},
        "uninstall": {"bundle": "fr.demo"},
        "system": {"step": {"op": "appearance", "mode": "dark"}},
        "install": {"product": "Demo.app"},
        "app": {"operation": "stop"},
        "tap": {"text": "été", "long_press": 1.2, "timeout": 5},
        "swipe": {"start": {"x": 1, "y": 2}, "end": {"x": 3, "y": 4}, "scroll": True},
        "type": {"text": "sample", "sensitive": True},
        "key": {"key": "return"},
        "wait": {"identifier": "start"},
        "screenshot": {"inline": True},
        "record": {"operation": "start", "canvas": "wide"},
        "replay": {"path": str(Path("examples/Sentiers/scenario.json").resolve())},
        "artifacts": {"operation": "download", "name": "report.html"},
        "share": {"name": "report.html"},
        "job": {"job": JOB},
        "vm_exec": {"argv": ["/usr/bin/test", "-n", "x"], "env": {"X": "a=b"}, "stdin": "été"},
        "vm_output": {"command": JOB},
        "vm_cancel": {"command": JOB},
        "vm_upload": {"path": "/work/abc", "text": "abc"},
        "vm_download": {"path": "/work/abc"},
        "vm_restore": {"checkpoint": JOB},
    }.get(kind, {})


@pytest.mark.asyncio
async def test_stdio_compatible_requests_and_results(api, tmp_path):
    import shutil

    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    from ios_replay.client import Client

    env, calls = api
    binary = shutil.copy2(CLI, tmp_path / "tapirun")
    params = StdioServerParameters(command=str(binary), args=["mcp"], env=env)
    async with stdio_client(params) as streams, ClientSession(*streams) as mcp:
        assert (await mcp.initialize()).serverInfo.name == "tapirun"
        listed = [
            t.model_dump(mode="json", exclude_none=True) for t in (await mcp.list_tools()).tools
        ]
        assert listed == await contracts() == json.loads(SCHEMA.read_text())
        absent = await mcp.call_tool("tapirun_inspect", {})
        assert absent.isError and absent.structuredContent["error"]["code"] == "session_required"
        assert not calls
        with Client() as client:
            reference = create_server(client)

            async def compare(name, args):
                calls.clear()
                baseline = await reference.call_tool(name, args)
                assert not baseline.isError, (name, baseline)
                expected = calls.copy()
                calls.clear()
                actual = await mcp.call_tool(name, args)
                assert not actual.isError, (name, actual)
                assert calls == expected, name
                assert actual.structuredContent == baseline.structuredContent, name
                assert json.loads(actual.content[0].text) == actual.structuredContent
                assert actual.content[1:] == baseline.content[1:]

            await compare("ios_session", {"operation": "create", "model": "Demo"})
            await compare(
                "tapirun_create", {"provider": "vm", "enqueue": True, "memory_mib": 1024}
            )
            names = [tool["name"] for tool in listed if tool["name"] not in MISSION_TOOLS]
            for name in sorted(names, key=lambda n: n == "tapirun_destroy"):
                await compare(name, arguments(name))
            assert (await mcp.call_tool("ios_inspect", {})).isError

        result = await mcp.call_tool(
            "tapirun_vm_download", {"session": SID, "path": "/work/abc", "inline": False}
        )
        path = Path(result.structuredContent["local_path"])
        assert path.read_bytes() == b"abc" and path.stat().st_mode & 0o777 == 0o600
        assert path.parent.stat().st_mode & 0o777 == 0o700
        calls.clear()
        failed = await mcp.call_tool("tapirun_session", {"operation": "shutdown", "session": SID})
        assert (
            failed.isError and failed.structuredContent["error"]["code"] == "connection_interrupted"
        )
        assert len(calls) == 1


def test_preinitialize_and_invalid_inputs_do_not_dispatch(api, tmp_path):
    import shutil
    import subprocess

    env, calls = api
    binary = shutil.copy2(CLI, tmp_path / "ios-replay")

    def request(method, params=None):
        return {"jsonrpc": "2.0", "method": method, "id": 1, "params": params or {}}

    def tool(name, **args):
        return request("tools/call", {"name": name, "arguments": {"session": SID, **args}})

    ready = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    notification = tool("ios_tap", text="private-input")
    notification.pop("id")
    frames = [
        tool("tapirun_destroy"),
        request("initialize", {"protocolVersion": "2025-03-26"}),
        ready,
        notification,
        tool("tapirun_destroy", extra="private-input"),
        tool("tapirun_system", step={"op": "type", "text": "private-input"}),
        tool("tapirun_swipe", direction="up", start={"x": 0, "y": 0}),
        tool("ios_tap", x=1, y=5, text="private-input"),
        tool("tapirun_app", operation="../private-input"),
        tool("tapirun_vm_upload", path="/work/../x", text="private-input"),
        tool("tapirun_vm_download", path="/etc/passwd"),
        tool("tapirun_vm_exec", argv=["cmd"], env={"bad=arg": "private-input"}),
        tool("tapirun_vm_exec", argv=["cmd"], stdin=False),
        tool("private-input"),
    ]
    text = "".join(json.dumps(frame) + "\n" for frame in frames)
    answer = subprocess.run(
        [binary, "mcp", "--native"],
        env=env,
        input=text,
        text=True,
        capture_output=True,
        check=True,
        timeout=10,
    )
    assert "private-input" not in answer.stdout + answer.stderr
    replies = [json.loads(line) for line in answer.stdout.splitlines()]
    assert len(replies) == len(frames) - 2
    assert replies[0]["error"]["code"] == -32600
    assert replies[1]["result"]["serverInfo"]["name"] == "ios-replay"
    assert all(row["result"]["isError"] for row in replies[2:])
    assert not calls


def test_installed_server_defaults_and_guest_policy(api, tmp_path):
    import shutil
    import subprocess

    env, calls = api
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    binary = shutil.copy2(CLI, bin_dir / "tapirun")
    (tmp_path / "pyvenv.cfg").touch()
    delegated = bin_dir / "python"
    delegated.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
    delegated.chmod(0o700)

    def invoke(*args):
        return (
            subprocess.check_output([binary, *args], input=b"", env=env, timeout=5)
            .decode()
            .splitlines()
        )

    assert invoke("mcp") == []
    assert invoke("mcp", "--mission-wait", "12") == []
    assert invoke("mcp", "--native") == []
    for command in ["mcp", "providers"]:
        failed = subprocess.run(
            [binary, "--guest", tmp_path / "absent", command, "--json"],
            input=b"",
            env=env,
            capture_output=True,
            timeout=5,
        )
        assert failed.returncode == 2
        assert json.loads(failed.stdout)["error"]["code"] == "private_directory"
    assert not calls
