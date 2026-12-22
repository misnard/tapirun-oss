import io
import shlex
import subprocess
from types import SimpleNamespace

import pytest

from ios_replay import android_build_worker
from ios_replay.build import compiled
from ios_replay.build_worker import select
from ios_replay.common import ReplayError


def test_project_selection(tmp_path):
    with pytest.raises(ValueError):
        select(tmp_path)
    project = tmp_path / "My App.xcodeproj"
    project.mkdir()
    assert select(tmp_path) == project.resolve()
    workspace = tmp_path / "My App.xcworkspace"
    workspace.mkdir()
    assert select(tmp_path) == workspace.resolve()
    (tmp_path / "Other.xcworkspace").mkdir()
    with pytest.raises(ValueError):
        select(tmp_path)
    assert select(project) == project.resolve()


def test_remote_build_arguments(tmp_path, monkeypatch):
    project = tmp_path / "My app's workspace"
    scheme = "Example Debug"

    def build(args, *, stdout, **kwargs):
        assert args[0] == "ssh"
        assert shlex.split(args[-1]) == ["/usr/bin/python3", "-", str(project), scheme]
        stdout.write(b"output")

    monkeypatch.setattr(subprocess, "run", build)
    log = tmp_path / "build.log"
    with compiled(project, scheme, "mac", log) as archive:
        assert archive.read_bytes() == b"output"
        assert log.stat().st_mode & 0o777 == 0o600
    assert not archive.exists()


def test_refuse_ssh_options(tmp_path):
    with (
        pytest.raises(ReplayError, match="SSH host"),
        compiled(tmp_path, None, "-v", tmp_path / "log"),
    ):
        pytest.fail()


@pytest.mark.parametrize(
    ("settings", "wrapper", "module"),
    [("settings.gradle", False, ""), ("settings.gradle.kts", True, "mobile")],
)
def test_trusted_gradle_command(tmp_path, monkeypatch, settings, wrapper, module):
    """Check worker arguments and stream separation without running a Gradle build."""
    root = tmp_path / "source tree"
    root.mkdir()
    (root / settings).touch()
    target = module or "app"
    if wrapper:
        (root / "gradlew").touch(mode=0o600)
    monkeypatch.setenv("IOS_REPLAY_TOKEN", "test-token")
    monkeypatch.setenv("TAPIRUN_PROVIDERS", "android")
    sink = io.BytesIO()
    streams = SimpleNamespace(stdout=SimpleNamespace(buffer=sink), stderr=object())
    monkeypatch.setattr(android_build_worker, "sys", streams)

    def verify(args, **opts):
        invocation = ["/bin/sh", str(root / "gradlew")] if wrapper else ["gradle"]
        assert args == [*invocation, "--no-daemon", "--console=plain", f":{target}:assembleDebug"]
        assert opts["cwd"] == root
        assert opts["stdout"] is streams.stderr and opts["stderr"] is streams.stderr
        assert opts["stdin"] == subprocess.DEVNULL and opts["timeout"] == 900
        assert not any(key.startswith(("IOS_REPLAY_", "TAPIRUN_")) for key in opts["env"])
        folder = root / target / "build/outputs/apk/debug"
        folder.mkdir(parents=True)
        (folder / "app-debug.apk").write_bytes(b"worker output")

    monkeypatch.setattr(android_build_worker.subprocess, "run", verify)
    android_build_worker.build(root, module)
    assert sink.getvalue() == b"worker output"


def test_reject_ambiguous_or_external_android_output(tmp_path, monkeypatch):
    (tmp_path / "settings.gradle").touch()
    monkeypatch.setattr(android_build_worker.subprocess, "run", lambda *a, **k: None)
    output = tmp_path / "app/build/outputs/apk/debug"
    output.mkdir(parents=True)
    for module in ("../outside", ":app:other", "--init-script", "app --info"):
        with pytest.raises(ValueError, match="single Gradle module"):
            android_build_worker.build(tmp_path, module)
    (output / "linked.apk").symlink_to(tmp_path / "settings.gradle")
    with pytest.raises(ValueError, match="one standalone"):
        android_build_worker.build(tmp_path, "app")
    (output / "other.apk").touch()
    with pytest.raises(ValueError, match="one standalone"):
        android_build_worker.build(tmp_path, "app")
    (tmp_path / "gradlew").symlink_to(tmp_path / "settings.gradle")
    with pytest.raises(ValueError, match="Invalid Gradle wrapper"):
        android_build_worker.build(tmp_path, "app")
