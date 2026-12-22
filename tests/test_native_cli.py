"""Compare the standalone binary with the Python CLI on loopback, without a host."""

import hashlib
import io
import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import threading
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from ios_replay import __version__, cli

CLI = os.getenv("TAPIRUN_TEST_CLI")
pytestmark = pytest.mark.skipif(not CLI, reason="set TAPIRUN_TEST_CLI to the native binary")
SID = "a" * 32
JOB = "b" * 32
SECRET = "T" * 48


@pytest.fixture
def lab(tmp_path, monkeypatch):
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def handle_request(self):
            path = urlsplit(self.path)
            params = parse_qs(path.query, keep_blank_values=True)
            data = self.rfile.read(int(self.headers.get("content-length", "0")))
            media = self.headers.get("content-type")
            body = json.loads(data) if media == "application/json" else data
            calls.append(
                (
                    self.command,
                    path.path,
                    params,
                    body,
                    self.headers.get("Idempotency-Key"),
                    media,
                    self.headers.get("authorization"),
                )
            )
            if path.path.endswith("/shutdown"):
                self.close_connection = True
                return
            status = 200
            reply = {"id": SID, "label": "été"}
            if path.path.endswith("/health"):
                status = 307
            if path.path.endswith("/stats"):
                status = 422
                reply = {"error": {"code": "invalid_call", "message": "Test refusal."}}
            if "/proposals/" in path.path:
                body = "+++ b/vm/main.c\n+// étape\n".encode()
                reply = {
                    "mission": SID,
                    "attempt": 2,
                    "revision": "c" * 64,
                    "status": "unverified",
                    "bytes": len(body),
                    "sha256": hashlib.sha256(body).hexdigest(),
                    "diff": body.decode(),
                }
            if path.path.endswith("/vm/commands"):
                reply = {"id": JOB}
            if path.path.endswith("/vm/commands/" + JOB):
                reply = {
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
                }
            if path.path.endswith("/vm/files"):
                reply = {
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "path": params["path"][0],
                }
            self.send_response(status)
            if status == 307:
                self.send_header("Location", "/v1/redirected")
            self.end_headers()
            self.wfile.write(json.dumps(reply).encode())

        do_GET = do_POST = do_DELETE = handle_request

    for key in list(os.environ):
        if key.startswith("IOS_REPLAY_"):
            monkeypatch.delenv(key)
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        monkeypatch.setenv("IOS_REPLAY_URL", f"http://127.0.0.1:{server.server_port}")
        monkeypatch.setenv("IOS_REPLAY_HOME", str(tmp_path))
        monkeypatch.setenv("IOS_REPLAY_TOKEN", SECRET)
        monkeypatch.setattr(sys, "argv", ["tapirun"])
        try:
            yield calls
        finally:
            server.shutdown()
            thread.join()


def run(*args, code=0, stdin=b"", binary=CLI):
    flags = [] if "--json" in args else ["--json"]
    result = subprocess.run([binary, *args, *flags], input=stdin, capture_output=True, timeout=10)
    assert SECRET.encode() not in result.stdout + result.stderr
    assert result.returncode == code, (args, result.stdout, result.stderr)
    return json.loads(result.stdout)


def test_native_matches_python_requests_and_receipts(lab, tmp_path):
    upload = tmp_path / "test.apk"
    upload.write_bytes(b"test")
    for args in [
        ["providers"],
        ["devices", "--provider", "android"],
        ["usage", "--statement"],
        ["incidents", "--worker", SID],
        ["hosts", "describe", SID],
        ["cancel", JOB],
        ["project", "list"],
        ["mission", "show", SID],
        ["mission", "start", SID, "--provider", "ios", "--provider", "android", "--reason", "été"],
        ["mission", "source", SID, "ios", "Main.swift", "--search", "é +/?"],
        ["mission", "cancel", SID],
        ["session", "prewarm", "--model", "Phone"],
        ["session", "cool"],
        ["session", "create", "--provider", "android", "--android", "35", "--snapshot"],
        ["create", "vm", "--cpu", "2", "--memory", "1GB", "--enqueue", "--project", "A"],
        ["create", "ios", "--idempotency-key", "one", "--device", "Phone"],
        ["session", "show"],
        ["session", "boot"],
        ["inspect", "--full"],
        ["logs", "--lines", "50"],
        ["install", str(upload)],
        ["install", "--product", "App.app"],
        ["launch", "fr.carnet"],
        ["tap", "été", "--contains"],
        ["long-press", "--at", "20", "50", "--duration", "2"],
        ["wait", "--id", "go"],
        ["swipe", "up"],
        ["scroll", "--from", "1", "2", "--to", "3", "4"],
        ["type", "demo", "--sensitive"],
        ["key", "return"],
        ["home"],
        ["appearance", "light"],
        ["location", "12.5", "-36"],
        ["location", "clear"],
        ["permission", "grant", "camera", "fr.carnet"],
        ["rotate", "left"],
        ["screenshot", "--format", "jpeg", "--width", "250", "--no-download"],
        ["record", "start", "--touches"],
        ["record", "stop"],
        ["report"],
        ["reset"],
        ["stop"],
        ["artifacts", "list"],
        ["vm", "status"],
        ["vm", "snapshot"],
        ["vm", "restore", JOB],
        ["vm", "upload", str(upload), "/work/file"],
        ["vm", "output", JOB],
        ["vm", "cancel", JOB],
        ["exec", SID, "echo OK"],
        ["destroy", SID],
    ]:
        lab.clear()
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            assert cli.main([*args, "--json"]) == 0, args
        expected = lab.copy()
        lab.clear()
        assert run(*args) == json.loads(stdout.getvalue()), args
        assert lab == expected, args
        assert lab[0][-1] == "Bearer " + SECRET
        if args[:2] == ["destroy", SID]:
            assert not list(tmp_path.glob("session-*.json"))


def test_vm_invocation_and_binary_pages(lab):
    result = run(
        "--session",
        SID,
        "--json",
        "vm",
        "exec",
        "--stdin",
        "--env",
        "X=1",
        "--",
        "echo",
        "--foo",
        stdin=b"\xff",
    )
    assert result["stdout"] == "ok" and result["stderr_b64"] == "/w=="
    assert lab[0][3]["stdin"] == "_w==" and lab[0][3]["env"] == {"X": "1"}
    assert lab[0][3]["argv"] == ["echo", "--foo"]
    assert lab[1][2] == {"out": ["0"], "err": ["0"], "wait": ["1"]}


def test_native_repair_is_bounded_and_proposal_receipt_is_verified(lab, tmp_path):
    repair = tmp_path / "edit.json"
    edit = {"provider": "vm", "path": "main.c", "before": "été", "after": "hiver"}
    proposal = {"attempt": 1, "reason": "season", "edits": [edit]}
    repair.write_text(json.dumps({**proposal, "other": "unexpected"}))
    assert run("mission", "repair", SID, repair, code=2)["error"]["code"] == "invalid_arguments"
    assert not lab
    repair.write_text(json.dumps(proposal))
    run("mission", "repair", SID, repair)
    assert lab[0][:4] == ("POST", f"/v1/missions/{SID}/repair", {}, proposal)
    dest = tmp_path / "result"
    args = ["mission", "proposal", SID, "--output", dest, "--attempt"]
    assert run(*args, "3", code=1)["error"]["code"] == "checksum_mismatch"
    assert not dest.exists()
    receipt = run(*args, "2")
    assert "diff" not in receipt
    path = Path(receipt["local"])
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert hashlib.sha256(path.read_bytes()).hexdigest() == receipt["sha256"]
    assert run(*args, "2") == receipt
    path.write_text("changed")
    assert run(*args, "2", code=1)["error"]["code"] == "file_exists"
    assert path.read_text() == "changed"


def test_no_retry_redirect_or_origin_leak(lab, tmp_path):
    assert run("health", code=1)["error"]["code"] == "http_error"
    assert run("stats", code=2)["error"]["code"] == "invalid_call"
    assert (
        run("session", "shutdown", "--session", SID, code=1)["error"]["code"]
        == "connection_interrupted"
    )
    assert len(lab) == 3
    for url in ["http://10.0.0.1", "http://127.0.0.1/..", "https://user@localhost", "http://127.1"]:
        assert run("--url", url, "providers", code=2)["error"]["code"] == "invalid_url"
    assert (
        run("vm", "upload", "x", "/work/../x", "--session", SID, code=2)["error"]["code"]
        == "invalid_arguments"
    )
    binary = tmp_path / "ios-replay"
    shutil.copyfile(CLI, binary)
    binary.chmod(0o700)
    python = tmp_path / "python"
    python.write_text("#!/bin/sh\nexit 99\n")
    python.chmod(0o700)
    tmp_path.chmod(0o700)
    assert (
        run("providers", "--guest", tmp_path, code=2, binary=binary)["error"]["code"]
        == "private_file"
    )
    assert (
        subprocess.check_output([binary, "--version"]).decode().strip()
        == f"ios-replay {__version__}"
    )
    assert len(lab) == 3


def test_only_the_installed_pair_delegates_before_http(lab, tmp_path, monkeypatch):
    folder = tmp_path / "bin"
    folder.mkdir()
    binary = folder / "ios-replay"
    shutil.copyfile(CLI, binary)
    binary.chmod(0o700)
    marker = tmp_path / "called"
    python = folder / "python"
    python.write_text(
        f"#!/bin/sh\necho called >> {shlex.quote(str(marker))}\n"
        f'exec {shlex.quote(sys.executable)} "$@"\n'
    )
    python.chmod(0o700)
    tmp_path.chmod(0o700)
    assert (
        run("providers", "--guest", tmp_path, code=2, binary=binary)["error"]["code"]
        == "private_file"
    )
    assert not marker.exists() and not lab
    (tmp_path / "pyvenv.cfg").touch()
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    (tmp_path / "ios_replay.py").write_text("raise RuntimeError('untrusted path')")
    assert b"usage: ios-replay" in subprocess.check_output([binary, "--help"])
    assert marker.read_text().splitlines() == ["called"]
    assert (
        run("session", "shutdown", "--session", SID, code=1, binary=binary)["error"]["code"]
        == "connection_interrupted"
    )
    assert marker.read_text().splitlines() == ["called"]
    assert len(lab) == 1


def test_private_profile_round_trip(lab, tmp_path, monkeypatch):
    monkeypatch.delenv("IOS_REPLAY_TOKEN")
    secret = tmp_path / "key"
    secret.write_text(SECRET)
    secret.chmod(0o644)
    assert run("login", "--token-file", secret, code=2)["error"]["code"] == "private_file"
    secret.chmod(0o600)
    assert run("login", "--token-file", secret)["id"] == SID
    profile = tmp_path / "cloud-login.json"
    assert stat.S_IMODE(profile.stat().st_mode) == 0o600
    monkeypatch.delenv("IOS_REPLAY_URL")
    assert run("whoami")["id"] == SID
    assert (
        run("--url", "https://example.invalid", "providers", code=2)["error"]["code"]
        == "profile_mismatch"
    )
    assert len(lab) == 2
    assert run("logout") == {"logged_out": True}
    assert not profile.exists()


@pytest.mark.parametrize("event", ["success", "invalid", "interrupt"])
def test_login_hidden_tty(lab, tmp_path, event):
    """The CLI must restore the user's terminal on every prompt exit."""
    import pty
    import select
    import signal
    import termios

    master, slave = pty.openpty()
    try:
        initial = termios.tcgetattr(slave)
        with subprocess.Popen(
            [CLI, "--json", "login"], stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        ) as process:
            try:
                assert select.select([process.stderr], [], [], 5)[0]
                assert os.read(process.stderr.fileno(), 64) == b"Client key: "
                assert not termios.tcgetattr(slave)[3] & termios.ECHO
                if event == "interrupt":
                    os.write(master, SECRET.encode())
                    process.send_signal(signal.SIGINT)
                else:
                    token = SECRET if event == "success" else "invalid-credential"
                    os.write(master, token.encode() + b"\n")
                stdout, stderr = process.communicate(timeout=5)
            finally:
                if process.poll() is None:
                    process.kill()
        assert termios.tcgetattr(slave) == initial
        assert not select.select([master], [], [], 0.05)[0]
        assert SECRET.encode() not in stdout + stderr
        profile = tmp_path / "cloud-login.json"
        if event == "success":
            assert process.returncode == 0
            assert json.loads(profile.read_bytes())["token"] == SECRET
            assert profile.stat().st_mode & 0o777 == 0o600
            assert [call[1] for call in lab] == ["/v1/whoami"]
        else:
            assert process.returncode == 2
            reason = "invalid_arguments" if event == "invalid" else "interrupted"
            assert json.loads(stdout)["error"]["code"] == reason
            assert not profile.exists() and not lab
    finally:
        os.close(slave)
        os.close(master)
