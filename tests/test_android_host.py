"""Ownership & discovery contracts. No connected device or system SDK is needed."""

import io
import json
from unittest.mock import Mock, patch

import pytest
from PIL import Image

from ios_replay.android.apps import Launch, launch, startup_failure
from ios_replay.android.capture import AndroidRecorder
from ios_replay.android.emulator import Emulator, allocate, owned_process, profile_pending, recover
from ios_replay.android.sdk import SDK, doctor, gpu_mode
from ios_replay.android.session import AndroidSession
from ios_replay.common import ReplayError
from ios_replay.journal import Journal
from ios_replay.models import Capture, Permission, Recording

SID = "a" * 32


@pytest.fixture
def emulator(tmp_path):
    sdk = SDK(tmp_path / "sdk", tmp_path / "java", tmp_path / "tools", tmp_path / "android.jar")
    work = tmp_path / SID / "work"
    work.mkdir(parents=True)
    return Emulator(sdk, work, SID)


def test_recording_uses_emulator_time_limit(emulator, monkeypatch):
    """Android Emulator 36.5.11 rejects limits outside 1..1800 before writing a frame."""
    recorder = AndroidRecorder(emulator, Journal(emulator.work.parent), None, Recording(), 1)

    def console(*args):
        if args[:2] == ("screenrecord", "start"):
            seconds = int(args[args.index("--time-limit") + 1])
            if not 1 <= seconds <= 1800:
                return f"Time limit {seconds}s outside acceptable range [1,1800]"
            assert args[-1] == str(recorder.raw)
            recorder.raw.write_bytes(b"webm")
            return "OK"
        assert args == ("screenrecord", "stop")
        return "OK: recording is already stopped.\r\nOK"

    monkeypatch.setattr(emulator, "console", console)
    publish = Mock(return_value={"frames": 35})
    monkeypatch.setattr(recorder, "publish", publish)
    assert recorder.start()["recording"] == "001"
    assert recorder.finish() == {"frames": 35}
    publish.assert_called_once()
    assert not recorder.raw.exists()


def test_gpu_mode_is_an_operator_setting(monkeypatch):
    monkeypatch.delenv("TAPIRUN_ANDROID_GPU", raising=False)
    monkeypatch.setattr("platform.system", lambda: "Linux")
    assert gpu_mode() == "swiftshader"
    monkeypatch.setattr("platform.system", lambda: "Darwin")
    monkeypatch.setattr("platform.machine", lambda: "arm64")
    assert gpu_mode() == "host"
    monkeypatch.setenv("TAPIRUN_ANDROID_GPU", "swiftshader")
    assert gpu_mode() == "swiftshader"
    monkeypatch.setenv("TAPIRUN_ANDROID_GPU", "host")
    assert gpu_mode() == "host"
    monkeypatch.setenv("TAPIRUN_ANDROID_GPU", "auto -port")
    with pytest.raises(ReplayError, match="TAPIRUN_ANDROID_GPU"):
        gpu_mode()


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("TAPIRUN_ANDROID_RAM_MIB", ""),
        ("TAPIRUN_ANDROID_RAM_MIB", "512"),
        ("TAPIRUN_ANDROID_RAM_MIB", "2048 -port 5556"),
        ("TAPIRUN_ANDROID_VULKAN", "off -port 5556"),
        ("TAPIRUN_ANDROID_VULKAN", "false"),
    ],
)
def test_invalid_emulator_settings_prevent_android_admission(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ReplayError, match=name) as error:
        SDK.detect()
    assert error.value.code == "invalid_config"
    info = doctor()
    assert not info["ok"] and name in info["reason"]


@pytest.mark.parametrize(
    ("ram", "vulkan", "snapshot"),
    [
        (None, None, False),
        (None, "off", True),
        (1024, "auto", True),
        (1280, None, False),
        (1536, "off", True),
        (2048, "off", False),
    ],
)
def test_private_avd_keeps_host_settings_across_boots(tmp_path, monkeypatch, ram, vulkan, snapshot):
    for key, value in (("RAM_MIB", ram), ("VULKAN", vulkan)):
        if value is None:
            monkeypatch.delenv(f"TAPIRUN_ANDROID_{key}", raising=False)
        else:
            monkeypatch.setenv(f"TAPIRUN_ANDROID_{key}", str(value))
    monkeypatch.setenv("TAPIRUN_ANDROID_GPU", "host")
    sdk = SDK(tmp_path, tmp_path, tmp_path, tmp_path)
    monkeypatch.setattr(SDK, "detect", lambda: sdk)
    monkeypatch.setattr(SDK, "acceleration", lambda self: "available")
    monkeypatch.setattr("platform.machine", lambda: "arm64")
    image = sdk.root / "system-images/android-35/default/arm64-v8a"
    image.mkdir(parents=True)
    for file in ("system.img", "kernel-ranchu", "ramdisk.img"):
        (image / file).touch()
    info = doctor()
    assert info["ok"] and info["gpu"] == "host"
    assert info["ram_mib"] == (ram or 2048) and info["lowram"] is (ram is not None)
    assert info["vulkan"] == (vulkan or "auto")

    device = Emulator(sdk, tmp_path / SID / "work", SID, snapshot=snapshot)
    device.create(*sdk.choose("Pixel 8", "35"))
    config = device.home / ".android/avd" / (device.name + ".avd") / "config.ini"
    lines = config.read_text().splitlines()
    assert f"hw.ramSize={ram or 2048}" in lines
    assert {"hw.lcd.width=1080", "hw.lcd.height=2400", "hw.lcd.density=420"} <= set(lines)
    assert "fastboot.forceColdBoot=" + ("no" if snapshot else "yes") in lines
    assert not any(key.startswith("TAPIRUN_") for key in device.env)

    lock = Mock()
    lock.getsockname.return_value = ("127.0.0.1", 5556)
    with (
        patch("ios_replay.android.emulator.allocate", return_value=(lock, 5558)),
        patch("socket.create_connection"),
        patch.object(device, "_spawn") as spawn,
    ):
        device.jobs["server"] = Mock(poll=lambda: None)
        device._start()
        key, args = spawn.call_args.args
        assert key == "emulator" and args[args.index("-gpu") + 1] == "host"
        assert ("-lowram" in args) is (ram is not None)
        assert ("-no-snapshot" in args) is not snapshot
        if vulkan == "off":
            assert args[args.index("-feature") + 1] == "-Vulkan"
        else:
            assert "-feature" not in args and "-Vulkan" not in args
        monkeypatch.setenv("TAPIRUN_ANDROID_RAM_MIB", "1280")
        monkeypatch.setenv("TAPIRUN_ANDROID_VULKAN", "auto")
        device._start()
        assert spawn.call_args.args == (key, args)


def test_native_images_and_isolated_profile(emulator, monkeypatch):
    monkeypatch.setattr("platform.machine", lambda: "arm64")
    sdk = emulator.sdk
    for abi in ("arm64-v8a", "x86_64"):
        image = sdk.root / "system-images/android-35/default" / abi
        image.mkdir(parents=True)
        for file in ("system.img", "kernel-ranchu", "ramdisk.img"):
            (image / file).touch()
        (image / "build.prop").write_text("ro.build.version.release=15\n")
    assert len(sdk.inventory()) == 1
    runtime, model = sdk.choose("Pixel 8", "35")
    assert runtime["abi"] == "arm64-v8a"
    assert sdk.choose("pixel_8", runtime["id"]) == (runtime, model)
    with pytest.raises(ReplayError, match="compatible"):
        sdk.choose("iPhone", None)
    emulator.create(runtime, model)
    assert emulator.env["HOME"] == str(emulator.home)
    assert "IOS_REPLAY_TOKEN" not in emulator.env
    assert (emulator.home / ".android/avd" / (emulator.name + ".ini")).exists()
    with pytest.raises(FileExistsError):
        emulator.create(runtime, model)


@pytest.mark.parametrize(
    "tag", ["aosp_atd", "google_atd", "default", "google_apis", "google_apis_playstore"]
)
def test_only_atd_enables_drawing_on_boot_and_resume(emulator, monkeypatch, tag):
    monkeypatch.setattr("platform.machine", lambda: "arm64")
    image = emulator.sdk.root / "system-images/android-35" / tag / "arm64-v8a"
    image.mkdir(parents=True)
    for file in ("system.img", "kernel-ranchu", "ramdisk.img"):
        (image / file).touch()
    emulator.snapshot = True
    emulator.create(*emulator.sdk.choose("Pixel 8", "35"))
    emulator.record["port"] = 5556
    commands = []

    def adb(*args, **kwargs):
        if args == ("devices", "-l"):
            return b"List of devices attached\nemulator-5556 device transport_id:17\n"
        assert args[:3] == ("-t", "17", "shell")
        if args[3] == "getprop ro.serialno; getprop sys.boot_completed":
            return f"{emulator.serial}\n1\n".encode()
        if args[3:] == ("getprop", "ro.serialno"):
            return emulator.serial.encode()
        if "debug.hwui.drawing_enabled" in args[3]:
            commands.append(args[3])
            return b"1\n" if args[3].startswith("getprop") else b""
        return b""

    def start():
        emulator.jobs["emulator"] = Mock(poll=lambda: None)

    with (
        patch.object(emulator, "_start", start),
        patch.object(emulator, "_identity"),
        patch.object(emulator, "_adb", adb),
        patch("ios_replay.android.emulator.time.sleep"),
    ):
        for _ in range(2):
            emulator.boot()
            emulator.jobs.clear()
            emulator.transport = None
    expected = ["setprop debug.hwui.drawing_enabled 1", "getprop debug.hwui.drawing_enabled"]
    assert commands == (expected * 2 if tag in {"aosp_atd", "google_atd"} else [])


@pytest.mark.parametrize("reply", [["", "0"], [ReplayError("android_tool", "denied", 502)]])
def test_atd_drawing_must_be_verified(emulator, reply):
    emulator.atd = True
    with (
        patch.object(emulator, "shell", side_effect=reply),
        pytest.raises(ReplayError, match=r"debug\.hwui\.drawing_enabled") as failure,
    ):
        emulator._enable_atd_drawing()
    assert failure.value.code == "atd_rendering"


def test_atd_drawing_refuses_unknown_transport(emulator):
    emulator.atd = True
    with (
        patch.object(emulator, "_identity"),
        patch.object(emulator, "_adb") as adb,
        pytest.raises(ReplayError, match="ownership"),
    ):
        emulator._enable_atd_drawing()
    adb.assert_not_called()


@pytest.mark.parametrize(
    "reply", [{"jpeg": "AA=="}, {"jpeg": "?"}, ReplayError("ui_failed", "no bitmap")]
)
def test_invalid_preview_uses_verified_screencap(tmp_path, reply):
    session = AndroidSession(tmp_path, SID)
    session.state = "ready"
    session.device = Mock()
    session.driver = Mock(running=True)
    session.driver.call.side_effect = [reply]
    capture = io.BytesIO()
    Image.new("RGB", (2400, 1080), "blue").save(capture, "PNG")
    session.device.adb.return_value = capture.getvalue()
    result = session.screenshot(Capture(op="screenshot", format="jpeg", width=402))
    session.driver.call.assert_called_once_with("", "preview", width=402)
    session.device.adb.assert_called_once_with("exec-out", "screencap", "-p", timeout=30)
    assert (result["width"], result["height"]) == (402, 181)
    with Image.open(session.files / result["artifact"]["name"]) as image:
        assert image.format == "JPEG" and image.size == (402, 181)
        image.load()


def test_wait_only_for_matching_display_overlays():
    before = (
        "[ ] com.android.internal.emulation.pixel_8\n[ ] com.android.systemui.emulation.pixel_8"
    )
    assert profile_pending(before, "pixel_8")
    assert profile_pending(before.replace("[ ]", "[x]", 1), "pixel_8")
    assert not profile_pending(before.replace("[ ]", "[x]"), "pixel_8")
    assert not profile_pending(before.replace("pixel_8", "pixel_8_pro"), "pixel_8")
    assert not profile_pending(before, "pixel_tablet")
    assert not profile_pending("", "pixel_8")


def test_concurrent_reservations_cannot_take_same_port():
    a, _ = allocate()
    with a:
        b, _ = allocate()
        with b:
            assert a.getsockname() != b.getsockname()


def test_never_targets_unknown_transport(emulator):
    emulator.record.update(port=5554)
    emulator.transport = "14"
    with (
        patch("ios_replay.android.emulator.owned_process", return_value=Mock()),
        patch.object(emulator, "_adb", return_value=b"Personal\n") as adb,
    ):
        with pytest.raises(ReplayError, match="ownership"):
            emulator.shell("input", "tap", "1", "2")
        adb.assert_called_once_with("-s", "emulator-5554", "emu", "avd", "name", timeout=3)
    with (
        patch.object(emulator, "_identity"),
        patch.object(emulator, "_adb", return_value=b"wrong-serial") as adb,
    ):
        with pytest.raises(ReplayError, match="ownership"):
            emulator.adb("install", "unused")
        adb.assert_called_once_with("-t", "14", "shell", "getprop", "ro.serialno", timeout=5)


def test_recovery_requires_birth_binary_name_port_and_serial(emulator):
    record = {"session": SID, "emulator": {"pid": 3456, "created": 10}, "port": 5580}
    emulator.path.write_text(json.dumps(record))
    with patch("psutil.Process") as factory:
        process = factory.return_value
        process.exe.return_value = "/sdk/qemu-system-aarch64-headless"
        process.create_time.return_value = 11
        assert owned_process(record, "emulator") is None
        process.create_time.return_value = 10
        for args in (["-avd", "Personal"], ["-avd", emulator.name, "-port", "5580"]):
            process.cmdline.return_value = args
            with pytest.raises(ReplayError, match="ownership"):
                recover(emulator.work, SID)
        process.terminate.assert_not_called()
        process.cmdline.return_value = [
            "-avd",
            emulator.name,
            "-port",
            "5580",
            "-android-serialno",
            emulator.serial,
        ]
        recover(emulator.work, SID)
        process.terminate.assert_called_once()


@pytest.mark.parametrize(
    ("events", "state"),
    [
        ("am_kill : [0,42,demo.app,0,permissions revoked,12]", "stopped"),
        ("am_kill : [0,12,demo.app,0,permissions revoked,12]", "unexpected_exit"),
        ("am_kill : [0,42,demo2app,0,permissions revoked,12]", "unexpected_exit"),
        ("am_kill : [0,42,demo.app,0,low memory,12]", "unexpected_exit"),
        (
            "am_crash: [42,0,demo.app,0,IllegalStateException]\n"
            "am_kill : [0,42,demo.app,0,permissions revoked,12]",
            "crashed",
        ),
    ],
)
def test_android_permission_exit_evidence(emulator, events, state):
    with patch.object(emulator, "shell", side_effect=[events, ""]):
        data = Launch(emulator, "demo.app", 42, "2000.0").status()
    assert data["state"] == state
    assert (data.get("stop_reason") == "permission_revoked") == (state == "stopped")


def test_activity_first_frame_timeout_still_requires_a_process(emulator):
    start = ["demo.app/.Main", "1234.56789"]
    with patch.object(emulator, "shell", side_effect=[*start, "Status: timeout\nComplete", "789"]):
        assert launch(emulator, "demo.app").pid == 789
    for result in ("Error: missing component", "Status: timeout\nError: denied", ""):
        with (
            patch.object(emulator, "shell", side_effect=[*start, result, "789"]),
            pytest.raises(ReplayError, match="Activity manager"),
        ):
            launch(emulator, "demo.app")
    with (
        patch.object(emulator, "shell", side_effect=[*start, "Status: timeout", "", ""]),
        patch("ios_replay.android.apps.time.monotonic", side_effect=[0, 1, 7]),
        patch("ios_replay.android.apps.time.sleep"),
        pytest.raises(ReplayError, match="No live Android"),
    ):
        launch(emulator, "demo.app")


def test_confirm_failure_before_pidof(emulator):
    start = "am_proc_start: [0,1882,10149,demo.app,activity,{demo.app/.Startup}]"
    crash = "am_crash: [1882,0,demo.app,816332356,IllegalStateException,First frame]"
    events = start + "\n" + crash
    with patch.object(
        emulator, "shell", side_effect=["demo.app/.Startup", "1234.56789", "Status: ok", "", events]
    ) as shell:
        proc = launch(emulator, "demo.app")
    assert proc.pid == 1882 and proc.started == "1234.56789"
    assert proc.status()["state"] == "crashed"
    assert proc.crash["reason"].endswith("First frame")
    assert shell.call_args.args[4:6] == ("-T", "1234.56789")
    for unrelated in (
        crash,
        start,
        crash + "\n" + start,
        events + "\n" + start.replace("1882", "1919"),
        events.replace("demo.app", "demoXapp", 1),
        events.replace("1882", "417", 1),
        events.replace("demo.app,", "demo.app:child,"),
        events.replace("[0,1882", "[1,1882"),
    ):
        with patch.object(emulator, "shell", return_value=unrelated):
            assert startup_failure(emulator, "demo.app", "1234.56789") is None


def test_first_frame_timeout_recovers_pid_without_repeating_the_launch(emulator):
    start = ["demo.app/.Startup", "1234.56789"]
    timeout = ReplayError("tool_timeout", "No response", 504)
    events = (
        "am_proc_start: [0,1882,10149,demo.app,activity,{demo.app/.Startup}]\n"
        "am_crash: [1882,0,demo.app,816332356,IllegalStateException,First frame]"
    )
    for result, state in [(["", events], "crashed"), (["1882"], "running")]:
        with patch.object(emulator, "shell", side_effect=[*start, timeout, *result]) as shell:
            proc = launch(emulator, "demo.app")
            assert proc.pid == 1882
            assert bool(proc.crash) == (state == "crashed")
            assert sum(call.args[:2] == ("am", "start") for call in shell.call_args_list) == 1
    with (
        patch.object(
            emulator,
            "shell",
            side_effect=[*start, ReplayError("ownership_mismatch", "Wrong device", 409)],
        ),
        pytest.raises(ReplayError, match="Wrong device"),
    ):
        launch(emulator, "demo.app")


def test_permission_reset_on_legacy_pm_is_scoped_and_verifiable(tmp_path):
    session = AndroidSession(tmp_path, SID)
    session.names["demo.app"] = "Demo"
    device = session.device = Mock()
    step = Permission(op="permission", service="location", action="reset", bundle="demo.app")
    installed = (
        "android.permission.ACCESS_COARSE_LOCATION: granted=true, "
        "flags=[ USER_SENSITIVE_WHEN_GRANTED]\n"
        "android.permission.ACCESS_FINE_LOCATION: granted=true, flags=[ ]"
    )
    for flags in ["USER_SET", "USER_FIXED", "USER_SET|USER_FIXED"]:
        device.shell.reset_mock()
        device.shell.side_effect = ["grant revoke", installed.replace("[ ]", f"[ {flags}]")]
        with pytest.raises(ReplayError) as denied:
            session.perform(step)
        assert denied.value.code == "unsupported_action"
        assert [c.args[0:2] for c in device.shell.call_args_list] == [
            ("pm", "help"),
            ("dumpsys", "package"),
        ]
    device.shell.reset_mock()
    device.shell.side_effect = ["", installed, "", "", installed.replace("true", "false")]
    assert session.perform(step) == {}
    assert [c.args[0:3] for c in device.shell.call_args_list[2:4]] == [
        ("pm", "revoke", "demo.app")
    ] * 2
    device.shell.side_effect = ["", installed, "", "", installed]
    with pytest.raises(ReplayError, match="not revoked"):
        session.perform(step)
