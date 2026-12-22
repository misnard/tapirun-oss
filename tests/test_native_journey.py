"""Mobile run/replay against a loopback host, with no simulator or Python fallback."""

import hashlib
import io
import json
import os
import plistlib
import shutil
import signal
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from ios_replay.apps import extract
from ios_replay.models import Create, Replay, Scenario

CLI = os.getenv("TAPIRUN_TEST_CLI")
pytestmark = pytest.mark.skipif(not CLI, reason="set TAPIRUN_TEST_CLI to the native binary")
SID = "a" * 32
BASE = f"/v1/sessions/{SID}"
CREATE = "POST /v1/sessions"
DELETE = f"DELETE {BASE}"
PRODUCT = ["--product", "Sentiers.app"]
BUNDLE = "fr.sentiers.carnet"
VIDEO = b"recorded frames"
HASH = hashlib.sha256(VIDEO).hexdigest()
SCENARIO = Path("examples/Sentiers/scenario.json")


@pytest.fixture(scope="module")
def standalone(tmp_path_factory):
    # No adjacent pyvenv.cfg or interpreter, even when testing the installed client.
    return shutil.copy2(CLI, tmp_path_factory.mktemp("bin") / "tapirun")


@pytest.fixture
def lab(standalone, tmp_path, monkeypatch):
    destination = tmp_path / "output" / "demo.mp4"
    report = destination.with_suffix(".html")
    lab = SimpleNamespace(
        video=destination,
        report=report,
        run=[standalone, "--json", "run", "--video", destination],
        replay=[standalone, "--json", "replay", "--session", SID],
        calls=[],
        body={},
        failures={},
        installed=threading.Event(),
        responses={
            CREATE: {"id": SID},
            DELETE: {"id": SID},
            f"POST {BASE}/install": {"bundle": BUNDLE},
            f"POST {BASE}/install-product": {"bundle": BUNDLE},
            f"POST {BASE}/launch": {},
            f"POST {BASE}/replay": {
                "video": {"name": "movie.mp4"},
                "thumbnail": {"name": "thumbnail.png"},
                "actions": {"name": "actions.json"},
                "metadata": {"name": "metadata.json"},
                "duration": 12.5,
                "steps": 24,
                "sha256": HASH,
            },
            f"POST {BASE}/report": {"artifact": {"name": "report.html"}, "errors": 0},
            f"GET {BASE}/artifacts/movie.mp4": VIDEO,
            f"GET {BASE}/artifacts/thumbnail.png": b"picture",
            f"GET {BASE}/artifacts/actions.json": b"[]",
            f"GET {BASE}/artifacts/metadata.json": b"{}",
            f"GET {BASE}/artifacts/report.html": b"<html>report</html>",
        },
    )

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def handle_request(self):
            route = f"{self.command} {self.path}"
            lab.calls.append(route)
            # The Cloud controller requires one explicit length even for a
            # bodyless POST. A missing header must not look like a zero here.
            if self.command == "POST" and (
                "transfer-encoding" in self.headers
                or len(self.headers.get_all("content-length", [])) != 1
                or not self.headers["content-length"].isdecimal()
            ):
                self.send_error(411)
                return
            payload = self.rfile.read(int(self.headers.get("content-length", 0)))
            mime = self.headers.get("content-type")
            lab.body[route] = json.loads(payload) if mime == "application/json" else (mime, payload)
            fault = lab.failures.get(route)
            if fault == "drop":
                self.close_connection = True
                return
            if fault:
                reply = {"error": {"code": fault, "message": "Test refusal."}}
                self.send_response(404 if fault == "not_found" else 409)
            else:
                reply = lab.responses[route]
                self.send_response(200)
            body = reply if isinstance(reply, bytes) else json.dumps(reply).encode()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            if self.path.endswith("/install-product"):
                lab.installed.set()

        do_GET = do_POST = do_DELETE = handle_request

    for key in list(os.environ):
        if key.startswith("IOS_REPLAY_"):
            monkeypatch.delenv(key)
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        origin = f"http://127.0.0.1:{server.server_port}"
        pointer = hashlib.sha256(origin.encode()).hexdigest()[:16]
        lab.pointer = tmp_path / f"session-{pointer}.json"
        lab.pointer.write_text(json.dumps({"id": "b" * 32}))
        monkeypatch.setenv("IOS_REPLAY_URL", origin)
        monkeypatch.setenv("IOS_REPLAY_HOME", str(tmp_path))
        monkeypatch.setenv("IOS_REPLAY_TOKEN", "T" * 48)
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        try:
            yield lab
        finally:
            server.shutdown()
            thread.join()
    assert json.loads(lab.pointer.read_text()) == {"id": "b" * 32}


def invoke(*argv, code=0):
    result = subprocess.run(argv, capture_output=True, timeout=10)
    assert b"T" * 48 not in result.stdout + result.stderr
    assert b"secret-input" not in result.stdout + result.stderr
    assert result.returncode == code, (result.stdout, result.stderr)
    return json.loads(result.stdout)


@pytest.mark.parametrize("source", ["product", "zip", "APK"])
def test_disposable_run(lab, tmp_path, source):
    install = f"POST {BASE}/install"
    provider = "android" if source == "APK" else "ios"
    device = {"provider": provider, "model": "Test", "wait_seconds": 90}
    args = ["--provider", provider, "--device", "Test"]
    if source == "product":
        args += PRODUCT
        install += "-product"
        expected = {"name": "Sentiers.app"}
    else:
        archive = tmp_path / f"test.{source}"
        archive.write_bytes(b"synthetic build")
        args += ["--app", archive]
        mime = "application/zip"
        if provider == "android":
            args += ["--android", "35", "--snapshot"]
            device.update(android="35", snapshot=True)
            mime = "application/vnd.android.package-archive"
        expected = (mime, archive.read_bytes())
    result = invoke(*lab.run, *args, "--scenario", SCENARIO, "--canvas", "story", "--touches")
    assert result == {
        "session": SID,
        "bundle": BUNDLE,
        "steps": 24,
        "duration": 12.5,
        "sha256": HASH,
        "video": str(lab.video),
        "report": str(lab.report),
    }
    assert lab.calls == [
        CREATE,
        install,
        f"POST {BASE}/launch",
        f"POST {BASE}/replay",
        f"GET {BASE}/artifacts/movie.mp4",
        f"POST {BASE}/report",
        f"GET {BASE}/artifacts/report.html",
        DELETE,
    ]
    assert lab.body[CREATE] == Create(**device).model_dump(exclude_none=True)
    assert lab.body[install] == expected
    assert lab.body[f"POST {BASE}/launch"] == {"bundle": BUNDLE}
    assert lab.body[f"POST {BASE}/replay"] == Replay(
        scenario=Scenario.model_validate_json(SCENARIO.read_bytes()), canvas="story", touches=True
    ).model_dump(exclude_none=True)
    assert lab.video.read_bytes() == VIDEO
    assert lab.report.read_bytes() == b"<html>report</html>"


def make_app(tmp_path, fmt=plistlib.FMT_BINARY, platform="iPhoneSimulator"):
    app = tmp_path / "Demo.app"
    app.mkdir()
    props = {
        "CFBundleIdentifier": BUNDLE,
        "CFBundleSupportedPlatforms": [platform],
        "CFBundleExecutable": "Demo",
    }
    (app / "Info.plist").write_bytes(plistlib.dumps(props, fmt=fmt))
    (app / "Demo").write_bytes(b"synthetic executable")
    (app / "Demo").chmod(0o755)
    return app


@pytest.mark.parametrize("fmt", [plistlib.FMT_BINARY, plistlib.FMT_XML])
def test_simulator_app_round_trip(lab, tmp_path, fmt):
    app = make_app(tmp_path, fmt)
    resources = app / "Resources"
    resources.mkdir()
    (resources / "été").write_bytes(b"asset")
    helper = resources / "helper"
    helper.write_bytes(b"executable")
    helper.chmod(0o700)
    if fmt == plistlib.FMT_BINARY:
        invoke(*lab.run, "--app", app, "--scenario", SCENARIO)
    else:
        invoke(lab.run[0], "--json", "--session", SID, "install", app)
    mime, data = lab.body[f"POST {BASE}/install"]
    assert mime == "application/zip"
    dest = tmp_path / "extracted"
    dest.mkdir()
    result, identifier = extract(io.BytesIO(data), dest)
    assert identifier == BUNDLE and result.name == app.name
    assert (result / "Resources" / "été").read_bytes() == b"asset"
    assert (result / "Resources" / "helper").stat().st_mode & 0o111
    assert (result / "Demo").read_bytes() == (app / "Demo").read_bytes()


@pytest.mark.parametrize("issue", ["device", "missing", "link", "fifo", "size", "plist"])
def test_unsafe_simulator_app_rejected_before_creation(lab, tmp_path, issue):
    app = make_app(tmp_path, platform="iPhoneOS" if issue == "device" else "iPhoneSimulator")
    expected = "invalid_app"
    if issue == "device":
        expected = "wrong_platform"
    elif issue == "missing":
        (app / "Demo").unlink()
    elif issue == "link":
        (app / "link").symlink_to(tmp_path)
    elif issue == "fifo":
        os.mkfifo(app / "fifo")
    elif issue == "size":
        with (app / "large").open("wb") as stream:
            stream.truncate(1024**3 + 1)
        expected = "product_too_large"
    elif issue == "plist":
        (app / "Info.plist").write_bytes(b"corrupt")
    code = 1 if issue == "size" else 2
    result = invoke(*lab.run, "--app", app, "--scenario", SCENARIO, code=code)
    assert result["error"]["code"] == expected
    assert not lab.calls


def test_replay_existing_session_all_actions(lab, tmp_path):
    path = tmp_path / "scenario.json"
    steps = [
        {"op": "tap", "target": {"x": 0, "y": "2.5"}, "pause_ms": 3_600_000},
        {"op": "long_press", "target": {"identifier": "Go", "index": "0"}, "duration": 5},
        {"op": "wait", "timeout": 30, "target": {"text": "é", "contains": True, "role": None}},
        {"op": "swipe", "direction": "up", "velocity": 5000},
        {"op": "scroll", "start": {"x": 0, "y": 2}, "end": {"x": 10000, "y": 3}},
        {"op": "type", "sensitive": "true", "text": "secret-input"},
        {"op": "key", "key": "recents"},
        {"op": "screenshot", "width": "4_096.0"},
        {"op": "appearance", "mode": "dark"},
        {"op": "rotate", "orientation": "portrait"},
        {"op": "location", "latitude": -90, "longitude": 180},
        {"op": "location", "longitude": None},
        {"op": "permission", "bundle": BUNDLE, "action": "reset", "service": "location-always"},
    ]
    path.write_text(json.dumps({"bundle": None, "steps": steps}))
    result = invoke(
        *lab.replay, path, "--preserve-delays", "--trim-idle", "--pace-ms", "0", "-o", lab.video
    )
    assert lab.body[f"POST {BASE}/replay"] == Replay(
        scenario=Scenario.model_validate_json(path.read_bytes()),
        preserve_delays=True,
        trim_idle=True,
        pace_ms=0,
    ).model_dump(exclude_none=True)
    assert lab.calls == [f"POST {BASE}/replay"] + [
        f"GET {BASE}/artifacts/{name}"
        for name in ["movie.mp4", "thumbnail.png", "actions.json", "metadata.json"]
    ]
    assert Path(result["local"]["video"]) == lab.video
    assert lab.video.read_bytes() == VIDEO
    for key, name in (
        ("thumbnail", "thumbnail.png"),
        ("actions", "actions.json"),
        ("metadata", "metadata.json"),
    ):
        assert (
            Path(result["local"][key]).read_bytes() == lab.responses[f"GET {BASE}/artifacts/{name}"]
        )
    lab.calls.clear()
    invoke(*lab.replay, path, "--no-download")
    assert lab.calls == [f"POST {BASE}/replay"]


def test_scenario_rejected_before_effects(lab, tmp_path):
    path = tmp_path / "bad.json"
    ok = {"op": "screenshot"}
    point = {"x": 1, "y": 2}
    scenarios = [
        {"steps": []},
        {"steps": [ok] * 201},
        {"steps": [ok], "bundle": "bad/bundle"},
        {"steps": [ok], "version": 2},
        {"steps": [ok], "extra": None},
    ]
    for step in [
        {"op": "missing"},
        {"op": "tap", "target": {"x": 1}},
        {"op": "tap", "target": {"x": -1, "y": 2}},
        {"op": "tap", "target": {"text": "a", "identifier": "b"}},
        {"op": "tap", "target": {"identifier": "a", "contains": True}},
        {"op": "tap", "target": point, "duration": 0.09},
        {"op": "long_press", "target": {"text": "x", "index": 10_001}},
        {"op": "wait", "target": point},
        {"op": "wait", "target": {"text": "abc", "extra": 0}},
        {"op": "wait", "target": {"text": "abc"}, "timeout": 31},
        {"op": "swipe", "start": point, "end": point},
        {"op": "swipe", "direction": "up", "start": point},
        {"op": "scroll", "direction": "up", "velocity": 199},
        {"op": "type", "text": "secret-input", "sensitive": None},
        {"op": "type", "text": "x" * 1025},
        {"op": "key", "key": "enter"},
        {"op": "screenshot", "width": 127},
        {"op": "screenshot", "pause_ms": 3_600_001},
        {"op": "screenshot", "pause_ms": "1."},
        {"op": "appearance", "mode": "night"},
        {"op": "rotate", "orientation": "down"},
        {"op": "location", "latitude": 23},
        {"op": "location", "latitude": 91, "longitude": 42},
        {"op": "permission", "bundle": BUNDLE, "action": "grant", "service": "network"},
    ]:
        scenarios.append({"steps": [ok, step]})
    for scenario in scenarios:
        path.write_text(json.dumps(scenario))
        with pytest.raises(ValueError):
            Scenario.model_validate_json(path.read_bytes())
        result = invoke(*lab.run, *PRODUCT, "--scenario", path, code=2)
        assert result["error"]["code"] == "invalid_arguments", scenario
    path.write_text('{"steps": ["secret-input"')
    assert invoke(*lab.replay, path, code=2)["error"]["code"] == "invalid_arguments"
    assert not lab.calls
    assert not lab.video.parent.exists()


def test_source_and_destination_preflight(lab, tmp_path):
    base = [*lab.run, "--scenario", SCENARIO]
    empty = tmp_path / "empty.apk"
    empty.touch()
    for args, reason in [
        ([*PRODUCT, "--session", SID], "usage"),
        ([*PRODUCT, "--no-download"], "usage"),
        ([*PRODUCT, "--provider", "android"], "usage"),
        ([*PRODUCT, "--scheme", "X"], "usage"),
        ([*PRODUCT, "--settle-seconds", "121"], "usage"),
        ([*PRODUCT, "--pace-ms", "5001"], "invalid_arguments"),
        ([*PRODUCT, "--android", "35"], "invalid_arguments"),
        (["--app", tmp_path / "missing.zip"], "invalid_app"),
        (["--app", empty], "invalid_apk"),
        (["--app", tmp_path / "Demo.app"], "invalid_app"),
        (["--project", tmp_path, "--build-host", "bad alias"], "usage"),
    ]:
        assert invoke(*base, *args, code=2)["error"]["code"] == reason
    lab.video.parent.mkdir()
    lab.report.symlink_to(tmp_path / "missing")
    assert invoke(*base, *PRODUCT, code=1)["error"]["code"] == "file_exists"
    lab.report.unlink()
    lab.video.write_bytes(b"old")
    assert invoke(*base, *PRODUCT, code=1)["error"]["code"] == "file_exists"
    assert lab.video.read_bytes() == b"old"
    assert not lab.calls


@pytest.mark.parametrize(
    ("fault", "reason", "keep_video", "keep_report"),
    [
        ("wrong_bundle", "wrong_application", False, True),
        ("install-product", "refused", False, True),
        ("launch", "refused", False, True),
        ("replay", "refused", False, True),
        ("hash", "hash_mismatch", False, True),
        ("movie", "invalid_response", False, True),
        ("report", "refused", True, False),
        ("errors", "run_errors", True, True),
        ("cleanup", "cleanup_failed", True, True),
        ("combined", "missing_element", False, True),
    ],
)
def test_cleanup_and_diagnostics(lab, fault, reason, keep_video, keep_report):
    if fault == "wrong_bundle":
        lab.responses[f"POST {BASE}/install-product"]["bundle"] = "other.app"
    elif fault == "hash":
        lab.responses[f"POST {BASE}/replay"]["sha256"] = "f" * 64
    elif fault == "movie":
        lab.responses[f"POST {BASE}/replay"] = {}
    elif fault == "errors":
        lab.responses[f"POST {BASE}/report"]["errors"] = 1
    elif fault == "cleanup":
        lab.failures[DELETE] = "offline"
    elif fault == "combined":
        lab.failures[f"POST {BASE}/replay"] = "missing_element"
        lab.failures[DELETE] = "offline"
    else:
        lab.failures[f"POST {BASE}/{fault}"] = "refused"
    failure = invoke(*lab.run, *PRODUCT, "--scenario", SCENARIO, code=1)["error"]
    assert failure["code"] == reason and SID in failure["message"]
    if fault == "combined":
        assert "Could not release" in failure["message"]
    if fault == "wrong_bundle":
        assert f"POST {BASE}/launch" not in lab.calls
    assert lab.calls.count(DELETE) == 1 and lab.calls[-1] == DELETE
    assert lab.calls.count(f"POST {BASE}/report") == 1
    assert lab.video.exists() == keep_video
    assert lab.report.exists() == keep_report
    if keep_video:
        assert lab.video.read_bytes() == VIDEO
    if keep_report and fault != "cleanup":
        assert str(lab.report) in failure["message"]


@pytest.mark.parametrize("route", [CREATE, f"POST {BASE}/replay", f"POST {BASE}/report", DELETE])
def test_lost_receipt_never_reissues_action(lab, route):
    lab.failures[route] = "drop"
    error = invoke(*lab.run, *PRODUCT, "--scenario", SCENARIO, code=1)["error"]
    assert error["code"] == ("cleanup_failed" if route == DELETE else "connection_interrupted")
    assert lab.calls.count(route) == 1
    if route == CREATE:
        assert lab.calls == [CREATE]
    else:
        assert lab.calls[-1] == DELETE
        assert SID in error["message"]


def test_invalid_create_receipt_cannot_target_another_session(lab):
    lab.responses[CREATE] = {"id": "../other"}
    error = invoke(*lab.run, *PRODUCT, "--scenario", SCENARIO, code=1)["error"]
    assert error["code"] == "invalid_response"
    assert lab.calls == [CREATE]


def test_lost_replay_receipt_leaves_selected_session_alone(lab):
    route = f"POST {BASE}/replay"
    lab.failures[route] = "drop"
    error = invoke(*lab.replay, SCENARIO, code=1)["error"]
    assert error["code"] == "connection_interrupted"
    assert lab.calls == [route]


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_interrupt_during_settle_still_releases(lab, sig):
    args = [*lab.run, *PRODUCT, "--scenario", SCENARIO, "--settle-seconds", "120"]
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            assert lab.installed.wait(5)
            child.send_signal(sig)
            out, err = child.communicate(timeout=5)
        finally:
            if child.poll() is None:
                child.kill()
    assert child.returncode == 2, (out, err)
    assert json.loads(out)["error"]["code"] == "interrupted"
    assert f"POST {BASE}/launch" not in lab.calls
    assert lab.report.exists()
    assert lab.calls[-1] == DELETE and lab.calls.count(DELETE) == 1
