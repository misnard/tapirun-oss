"""Trusted project builds with private fixture tools and a loopback API."""

import io
import signal
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import pytest
import test_native_journey as journey
from test_native_journey import BASE, CREATE, DELETE, SCENARIO, invoke, make_app

pytestmark = journey.pytestmark
standalone = journey.standalone
lab = journey.lab

BUILD_SCRIPT = """#!/bin/sh
set -eu
[ -z "${IOS_REPLAY_TOKEN+x}" ]
[ -z "${IOS_REPLAY_URL+x}" ]
[ -z "${TAPIRUN_TEST_SECRET+x}" ]
[ -z "${TAPIRUN_TEST_CLI+x}" ]
if read -r line; then exit 31; fi
printf '%s\\n' "$@" > arguments
echo "private stdout"
echo "private stderr" >&2
"""


@pytest.fixture
def project(tmp_path, monkeypatch, lab):
    root = tmp_path / "Test project"
    root.mkdir()
    monkeypatch.setenv("TAPIRUN_TEST_SECRET", "secret-input")
    monkeypatch.setenv("PATH", str(tmp_path) + ":/bin:/usr/bin")
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    (root / "settings.gradle.kts").touch()
    lab.run += ["--scenario", SCENARIO, "--project", root]
    lab.log = lab.video.with_suffix(".build.log")
    return root


def android(lab, *args, code=0):
    return invoke(*lab.run, "--provider", "android", *args, code=code)


@pytest.mark.parametrize("wrapper", ["executable", "script", "system"])
def test_gradle(project, tmp_path, lab, wrapper):
    tool = tmp_path / "gradle" if wrapper == "system" else project / "gradlew"
    tool.write_text(
        BUILD_SCRIPT
        + """
module=$(echo "$3" | cut -d: -f2)
dir="$module/build/outputs/apk/debug"
mkdir -p "$dir"
printf 'sample APK' > "$dir/demo.apk"
"""
    )
    if wrapper != "script":
        tool.chmod(0o700)
    if wrapper == "system":
        android(lab)
        module = "app"
    else:
        module = "app-debug_2"
        android(lab, "--module", module)
    assert (project / "arguments").read_text().splitlines() == [
        "--no-daemon",
        "--console=plain",
        f":{module}:assembleDebug",
    ]
    assert lab.log.stat().st_mode & 0o777 == 0o600
    assert lab.log.read_text().splitlines() == ["private stdout", "private stderr"]
    assert lab.calls[0] == CREATE and lab.calls[-1] == DELETE
    assert lab.body[f"POST {BASE}/install"] == (
        "application/vnd.android.package-archive",
        b"sample APK",
    )


@pytest.mark.skipif(sys.platform != "darwin", reason="local Xcode builds require macOS")
@pytest.mark.parametrize("workspace", [True, False])
def test_xcode(project, tmp_path, lab, workspace):
    tool = tmp_path / "xcrun"
    tool.write_text(
        BUILD_SCRIPT
        + """
printf '%s' "${11}" > derived
dir="${11}/Build/Products/Debug-iphonesimulator"
mkdir -p "$dir"
cp -R Demo.app "$dir/"
"""
    )
    tool.chmod(0o700)
    make_app(project)
    selected = project / "My project.xcodeproj"
    selected.mkdir()
    if workspace:
        selected = project / "QA.xcworkspace"
        selected.mkdir()
        scheme = "Scheme with spaces; exit 32"
        invoke(*lab.run, "--scheme", scheme)
    else:
        scheme = "My project"
        invoke(*lab.run)
    derived = (project / "derived").read_text()
    assert not Path(derived).exists()
    assert (project / "arguments").read_text().splitlines() == [
        "xcodebuild",
        "-workspace" if workspace else "-project",
        str(selected.resolve()),
        "-scheme",
        scheme,
        "-configuration",
        "Debug",
        "-destination",
        "generic/platform=iOS Simulator",
        "-derivedDataPath",
        derived,
        "CODE_SIGNING_ALLOWED=NO",
        "build",
    ]
    mime, data = lab.body[f"POST {BASE}/install"]
    assert mime == "application/zip"
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        assert archive.read("Demo.app/Demo") == b"synthetic executable"


@pytest.mark.parametrize(
    "issue",
    ["exit", "module", "settings", "link", "missing", "ambiguous", "outside", "symlink"],
)
def test_build_failure_before_allocation(issue, project, tmp_path, lab):
    wrapper = project / "gradlew"
    wrapper.write_text(BUILD_SCRIPT)
    args = []
    if issue == "exit":
        wrapper.write_text(BUILD_SCRIPT + "echo secret-input; exit 1")
    elif issue == "module":
        args += ["--module", "../escape"]
    elif issue == "settings":
        (project / "settings.gradle.kts").unlink()
    elif issue == "link":
        wrapper.unlink()
        wrapper.symlink_to("/usr/bin/true")
    else:
        output = project / "app/build/outputs/apk/debug"
        if issue == "outside":
            (project / "app").symlink_to(tmp_path)
        output.mkdir(parents=True)
        if issue in {"ambiguous", "outside"}:
            (output / "test.apk").write_bytes(b"test")
        if issue == "ambiguous":
            (output / "other.apk").write_bytes(b"other")
        if issue == "symlink":
            (output / "test.apk").symlink_to(wrapper)
    result = android(lab, *args, code=2)
    assert result["error"]["code"] == "build_failed"
    assert lab.log.stat().st_mode & 0o777 == 0o600
    assert not lab.calls


@pytest.mark.parametrize("destination", ["html", "mp4", "build.log"])
def test_destination_conflict_before_build(project, lab, destination):
    (project / "gradlew").write_text(BUILD_SCRIPT)
    existing = lab.video.with_suffix("." + destination)
    existing.parent.mkdir()
    existing.write_text("untouched")
    android(lab, code=2)
    assert existing.read_text() == "untouched"
    assert not (project / "arguments").exists() and not lab.calls


def test_interrupted_build_releases_process_group(project, lab):
    (project / "gradlew").write_text(BUILD_SCRIPT + "sleep 20")
    child = subprocess.Popen(
        [*lab.run, "--provider", "android"], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    try:
        for _ in range(250):
            if (project / "arguments").exists():
                break
            time.sleep(0.01)
        assert (project / "arguments").exists()
        child.send_signal(signal.SIGTERM)
        stdout, _ = child.communicate(timeout=3)
        assert b'"code":"interrupted"' in stdout
        assert not lab.calls
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
