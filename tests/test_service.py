import os
import plistlib
import signal
import sys
import time

import httpx
import pytest

from ios_replay.service import LABEL, manifest, service


def test_manifest(tmp_path, monkeypatch):
    monkeypatch.setenv("IOS_REPLAY_HOME", str(tmp_path))
    monkeypatch.setenv("IOS_REPLAY_TOKEN", "example-secret")
    monkeypatch.setenv("IOS_REPLAY_MAX_SESSIONS", "3")
    monkeypatch.setenv("ANDROID_HOME", str(tmp_path / "sdk"))
    monkeypatch.setenv("TAPIRUN_PROVIDERS", "android")
    monkeypatch.setenv("TAPIRUN_ANDROID_RAM_MIB", "1280")
    monkeypatch.setenv("TAPIRUN_ANDROID_VULKAN", "off")
    data = manifest(18766)
    assert data["EnvironmentVariables"]["ANDROID_HOME"] == str(tmp_path / "sdk")
    assert data["EnvironmentVariables"]["TAPIRUN_PROVIDERS"] == "android"
    assert data["EnvironmentVariables"]["TAPIRUN_ANDROID_RAM_MIB"] == "1280"
    assert data["EnvironmentVariables"]["TAPIRUN_ANDROID_VULKAN"] == "off"
    assert b"example-secret" not in plistlib.dumps(data)
    assert data["EnvironmentVariables"]["IOS_REPLAY_MAX_SESSIONS"] == "3"
    assert data["KeepAlive"] and data["RunAtLoad"] and data["Umask"] == 0o077
    assert data["ProgramArguments"][-2:] == ["--port", "18766"]


@pytest.mark.skipif(
    sys.platform != "darwin" or os.getenv("IOS_REPLAY_LAUNCH_TEST") != "1",
    reason="explicit local launchd test",
)
def test_restart(tmp_path, monkeypatch):
    monkeypatch.setenv("IOS_REPLAY_HOME", str(tmp_path))
    # This isolated daemon must generate its own key even during the live Cloud contract suite.
    monkeypatch.delenv("IOS_REPLAY_TOKEN", raising=False)
    monkeypatch.delenv("IOS_REPLAY_TOKEN_FILE", raising=False)

    def ready(previous=None):
        for _ in range(150):
            try:
                pid = int((tmp_path / "daemon.lock").read_text())
                token = (tmp_path / "token").read_text().strip()
                if (
                    pid != previous
                    and httpx.get(
                        "http://127.0.0.1:18766/v1/sessions",
                        headers={"Authorization": "Bearer " + token},
                    ).status_code
                    == 200
                ):
                    return pid
            except (OSError, ValueError, httpx.HTTPError):
                pass
            time.sleep(1)
        pytest.fail("No authenticated response from launchd service")

    assert not service("status", directory=tmp_path)["loaded"]
    try:
        assert service("install", 18766, tmp_path)["loaded"]
        first = ready()
        os.kill(first, signal.SIGTERM)
        assert ready(first) != first
    finally:
        if (tmp_path / (LABEL + ".plist")).exists():
            assert not service("uninstall", directory=tmp_path)["installed"]
