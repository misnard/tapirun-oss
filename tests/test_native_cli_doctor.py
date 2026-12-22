"""Probe only the test SDK and Xcode fixtures. No AVD or CoreSimulator operation."""

import json
import os
import platform
import shutil
import subprocess
import sys

import pytest

from ios_replay.catalog import host_doctor
from ios_replay.cli import main

CLI = os.getenv("TAPIRUN_TEST_CLI")
pytestmark = pytest.mark.skipif(not CLI, reason="set TAPIRUN_TEST_CLI to the native binary")
MAC = pytest.mark.skipif(sys.platform != "darwin", reason="macOS runtime discovery")


def executable(path, commands="exit 90"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nset -eu\n" + commands + "\n")
    path.chmod(0o700)


@pytest.fixture
def local(tmp_path, monkeypatch, capsys):
    binary = shutil.copy2(CLI, tmp_path / "tapirun")
    for key in list(os.environ):
        if key.startswith(("TAPIRUN_", "IOS_REPLAY_")):
            monkeypatch.delenv(key)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("ANDROID_HOME", str(tmp_path / "sdk"))
    monkeypatch.setenv("JAVA_HOME", str(tmp_path / "java"))
    monkeypatch.setenv("IMAGEIO_FFMPEG_EXE", str(tmp_path / "ffmpeg"))
    # doctor --local must not load a client or try to authenticate.
    monkeypatch.setenv("IOS_REPLAY_URL", "not-an-endpoint")

    def check(*args, status=0):
        argv = ["doctor", "--json", *(args or ("--local",))]
        result = subprocess.run([binary, *argv], capture_output=True, timeout=5)
        assert result.returncode == status
        info = json.loads(result.stdout)
        if not args:
            assert info == host_doctor()
        else:
            assert main(argv) == status
            python_info = json.loads(capsys.readouterr().out)
            if status == 2:
                assert info["error"]["code"] == python_info["error"]["code"] == "usage"
            else:
                assert info == python_info
        return info

    return check


@pytest.mark.parametrize("provider", ["ios", "android"])
def test_targeted_checks_require_local_and_fail_without_tools(local, provider):
    local("--provider", provider, status=2)
    error = local("--local", "--provider", provider, status=1)["error"]
    assert error["code"] == "provider_unavailable"
    assert error["message"].startswith(provider + ": ")


def test_doctor_rejects_non_mobile_provider(local):
    local("--local", "--provider", "vm", status=2)


@pytest.mark.parametrize(
    "setting", ["", "TAPIRUN_ANDROID_RAM_MIB", "TAPIRUN_ANDROID_GPU", "TAPIRUN_ANDROID_VULKAN"]
)
def test_missing_sdk_or_invalid_settings(local, setting, monkeypatch):
    if setting:
        monkeypatch.setenv(setting, "bad value")
    result = local()
    assert not result["ok"] and not result["android"]["ok"]
    if setting:
        assert setting in result["android"]["reason"]


@MAC
@pytest.mark.parametrize("slim", [False, True])
def test_local_runtime_inventory(local, tmp_path, monkeypatch, slim):
    if slim:
        executable(tmp_path / "slim")
        monkeypatch.setenv("TAPIRUN_IOS_SIMSLIM", str(tmp_path / "slim"))
    catalog = {
        "runtimes": [
            {
                "identifier": "com.apple.CoreSimulator.SimRuntime.iOS-" + release,
                "version": release,
                "isAvailable": release != "26.5",
                "supportedDeviceTypes": [
                    {"productFamily": "iPhone", "name": "Test", "identifier": "phone"}
                ],
            }
            for release in ["17.5", "16.2", "18.5", "18.4", "26.5", "18.10"]
        ]
    }
    executable(tmp_path / "sw_vers", f"echo {platform.mac_ver()[0]}")
    executable(tmp_path / "xcodebuild", 'printf "Xcode 16\\nBuild 42\\n"')
    executable(tmp_path / "ffmpeg", 'printf "ffmpeg QA\\ndetails\\n"')
    executable(
        tmp_path / "xcrun",
        f"""
case "$*" in
    "--find simctl") echo /test/simctl ;;
    "simctl list runtimes --json") echo '{json.dumps(catalog)}' ;;
    *) exit 91 ;;
esac
""",
    )
    info = local()
    assert info["ok"] and not info["android"]["ok"]
    assert info["runtimes"] == ["18.10", "18.5"] + ([] if slim else ["18.4", "17.5"])
    local("--local", "--provider", "android", status=1)
    info.pop("android")
    assert local("--local", "--provider", "ios") == {"provider": "ios", **info}
    executable(tmp_path / "xcrun", """echo '{"runtimes":[]}'""")
    error = local("--local", "--provider", "ios", status=1)["error"]
    assert "iOS 17+" in error["message"]


@MAC
@pytest.mark.parametrize("issue", ["", "accel", "jdk", "image", "tool"])
def test_local_android_inventory(local, tmp_path, monkeypatch, issue):
    sdk = tmp_path / "sdk"
    java = tmp_path / "java/bin"
    for path in [sdk / "platform-tools/adb", java / "java", java / "keytool"]:
        executable(path)
    if issue == "tool":
        (java / "keytool").unlink()
    executable(
        java / "javac", 'test "$1" = -version; echo javac ' + ("16" if issue == "jdk" else "21")
    )
    executable(
        sdk / "emulator/emulator",
        'test "$1" = -accel-check; echo Hypervisor.framework; echo '
        + ("1" if issue == "accel" else "0"),
    )
    for folder in ["emulator", "platform-tools"]:
        (sdk / folder / "source.properties").write_text("Pkg.Revision=42.2\n")
    for revision in ["35.0.2", "35.0.10", "33"]:
        for name in ["aapt2", "d8", "zipalign", "apksigner"]:
            executable(sdk / "build-tools" / revision / name)
    platform_dir = sdk / "platforms/android-35"
    platform_dir.mkdir(parents=True)
    (platform_dir / "android.jar").touch()
    abi = "x86_64" if platform.machine() == "x86_64" else "arm64-v8a"
    if issue != "image":
        for tag in [
            "android-29/default",
            "android-34/google_apis",
            "android-34/default",
            "android-35/aosp_atd",
        ]:
            directory = sdk / "system-images" / tag / abi
            directory.mkdir(parents=True)
            for name in ["system.img", "ramdisk.img", "kernel-ranchu"]:
                (directory / name).touch()
    monkeypatch.setenv("TAPIRUN_ANDROID_RAM_MIB", "1280")
    monkeypatch.setenv("TAPIRUN_ANDROID_VULKAN", "off")
    result = local()
    assert result["ok"] == (not issue)
    targeted = local("--local", "--provider", "android", status=int(bool(issue)))
    if not issue:
        assert targeted == {"provider": "android", "arch": result["arch"], **result["android"]}
        assert result["android"]["build_tools"] == "35.0.10"
        assert len(result["android"]["images"]) == 3
