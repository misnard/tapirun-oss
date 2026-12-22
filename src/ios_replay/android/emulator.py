"""One private AVD, ADB server and authenticated emulator console per lease."""

from __future__ import annotations

import contextlib
import json
import shlex
import socket
import subprocess as sp
import time
from pathlib import Path

import psutil

from ..common import SESSION_ID, ReplayError, write_json
from .sdk import PROFILES, SDK, EmulatorSettings

LOOPBACK = "127.0.0.1"


def mismatch() -> ReplayError:
    return ReplayError(
        "ownership_mismatch",
        "Cannot prove ownership of this emulator. Refusing the operation.",
        409,
    )


def allocate() -> tuple[socket.socket, int]:
    # The UDP reservation spans the handover to QEMU and works across daemons.
    # QEMU itself claims the two TCP ports atomically or fails to start.
    for number in reversed(range(5554, 5586, 2)):
        lock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            lock.bind((LOOPBACK, number))
            with socket.socket() as console, socket.socket() as adb, socket.socket() as server:
                console.bind((LOOPBACK, number))
                adb.bind((LOOPBACK, number + 1))
                server.bind((LOOPBACK, 0))
                return lock, server.getsockname()[1]
        except OSError:
            lock.close()
    raise ReplayError("android_ports", "No free emulator port pair.", 429)


def profile_pending(overlays: str, profile: str) -> bool:
    """AOSP can apply these optional resources after sys.boot_completed.

    Enabling device overlays recreates the foreground activity. Images without a
    matching overlay (including tablet profiles) need no additional wait.
    """
    pending = {
        f"[ ] com.android.internal.emulation.{profile}",
        f"[ ] com.android.systemui.emulation.{profile}",
    }
    return any(line.strip() in pending for line in overlays.splitlines())


def checked(
    args: list, env: dict, timeout: float = 15, *, data: bytes | None = None, check: bool = True
) -> bytes:
    try:
        job = sp.run(args, env=env, input=data, capture_output=True, timeout=timeout)
    except sp.TimeoutExpired as exc:
        raise ReplayError(
            "tool_timeout", f"{Path(args[0]).name} timed out after {timeout:g}s.", 504
        ) from exc
    except OSError as exc:
        raise ReplayError("missing_tool", f"Cannot run {Path(args[0]).name}.", 503) from exc
    if check and job.returncode:
        # Never echo command arguments (they may contain input or private paths).
        detail = (
            (job.stderr or job.stdout)
            .decode(errors="replace")
            .strip()
            .replace(str(Path.home()), "~")
        )
        raise ReplayError("android_tool", detail[-600:] or f"{Path(args[0]).name} failed.", 502)
    return job.stdout


def owned_process(record: dict, key: str) -> psutil.Process | None:
    if key not in record:
        return None
    sid = record["session"]
    if not SESSION_ID.fullmatch(sid):
        raise mismatch()
    info = record[key]
    try:
        proc = psutil.Process(info["pid"])
        if proc.create_time() != info["created"] or proc.status() == psutil.STATUS_ZOMBIE:
            return None
        args = proc.cmdline()
        if key == "emulator":
            expected = [
                "-avd",
                "tapirun-" + sid,
                "-port",
                str(record["port"]),
                "-android-serialno",
                "sb" + sid[:16],
            ]
            binary = Path(proc.exe()).name
            if not (binary == "emulator" or binary.startswith("qemu-system-")):
                raise mismatch()
        elif key == "server":
            expected = [
                "--one-device",
                "tapirun-" + sid,
                "-L",
                f"tcp:localhost:{record['server_port']}",
            ]
            if Path(proc.exe()).name != "adb":
                raise mismatch()
        else:
            raise mismatch()
        if any(
            not any(args[i : i + 2] == expected[n : n + 2] for i in range(len(args)))
            for n in range(0, len(expected), 2)
        ):
            raise mismatch()
        return proc
    except psutil.NoSuchProcess:
        return None
    except psutil.Error as exc:
        raise mismatch() from exc


def stop_process(proc: psutil.Process | None, timeout: float = 15) -> None:
    if proc:
        with contextlib.suppress(psutil.NoSuchProcess):
            proc.terminate()
            try:
                proc.wait(timeout)
            except psutil.TimeoutExpired:
                proc.kill()
                proc.wait(8)


def recover(work: Path, sid: str) -> None:
    """Stop only a matching PID, process birth, binary, session name and flags."""
    path = work / "android.json"
    if work.is_symlink() or path.is_symlink() or work.parent.name != sid:
        raise mismatch()
    if not path.exists():
        return
    record = json.loads(path.read_text())
    if record["session"] != sid:
        raise mismatch()
    emulator = owned_process(record, "emulator")
    server = owned_process(record, "server")
    stop_process(emulator)
    stop_process(server)


class Emulator:
    def __init__(self, sdk: SDK, work: Path, sid: str, *, snapshot: bool = False):
        if not SESSION_ID.fullmatch(sid) or work.parent.name != sid or work.is_symlink():
            raise mismatch()
        self.sdk = sdk
        self.work = work
        self.session = sid
        self.name = "tapirun-" + sid
        self.serial = "sb" + sid[:16]
        self.home = work / "android-home"
        self.env = sdk.env(self.home)
        # Keep identical graphics and memory options across Quick Boot restarts.
        self.settings = EmulatorSettings.from_env()
        self.profile = ""
        self.atd = False
        self.snapshot = snapshot
        self.path = work / "android.json"
        self.record = {"session": sid}
        self.lock = None
        self.jobs = {}
        self.transport = None

    @property
    def udid(self) -> str:
        return self.name

    @property
    def gpu(self) -> str:
        return self.settings.gpu

    def create(self, runtime: dict, model: dict) -> None:
        if runtime not in self.sdk.inventory() or model not in runtime["models"]:
            raise ReplayError("device_unavailable", "Image or profile no longer installed.", 422)
        avds = Path(self.env["ANDROID_AVD_HOME"])
        root = avds / (self.name + ".avd")
        root.mkdir(mode=0o700, parents=True, exist_ok=False)
        image = runtime["id"].replace(";", "/")
        device, width, height, density = PROFILES[model["name"]]
        self.profile = device
        self.atd = runtime["tag"] in {"aosp_atd", "google_atd"}
        (avds / (self.name + ".ini")).write_text(
            f"avd.ini.encoding=UTF-8\npath={root}\ntarget=android-{runtime['api']}\n"
        )
        values = {
            "AvdId": self.name,
            "avd.ini.displayname": self.name,
            "image.sysdir.1": image + "/",
            "abi.type": runtime["abi"],
            "hw.cpu.arch": "arm64" if runtime["abi"] == "arm64-v8a" else "x86_64",
            "tag.id": runtime["tag"],
            "tag.display": runtime["tag"],
            "hw.device.name": device,
            "PlayStore.enabled": "true" if runtime["tag"] == "google_apis_playstore" else "false",
            "hw.lcd.width": width,
            "hw.lcd.height": height,
            "hw.lcd.density": density,
            "hw.ramSize": self.settings.ram_mib,
            "hw.cpu.ncore": 2,
            "hw.gpu.enabled": "yes",
            "hw.gpu.mode": self.gpu,
            "hw.camera.front": "none",
            "hw.camera.back": "none",
            "hw.keyboard": "yes",
            "hw.gps": "yes",
            "hw.audioInput": "no",
            "hw.sdCard": "no",
            "disk.dataPartition.size": "3G",
            "showDeviceFrame": "no",
            "fastboot.forceColdBoot": "no" if self.snapshot else "yes",
        }
        (root / "config.ini").write_text("".join(f"{k}={v}\n" for k, v in values.items()))
        write_json(self.path, self.record)

    def _spawn(self, key: str, args: list) -> None:
        with (self.work / f"{key}.log").open("ab") as log:
            proc = sp.Popen(
                args,
                stdin=sp.DEVNULL,
                stdout=log,
                stderr=sp.STDOUT,
                start_new_session=True,
                env=self.env,
                cwd=self.home,
            )
        self.jobs[key] = proc
        try:
            self.record[key] = {"pid": proc.pid, "created": psutil.Process(proc.pid).create_time()}
            write_json(self.path, self.record)
        except BaseException:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)
            raise

    def _start(self) -> None:
        self.lock, server = allocate()
        port = self.lock.getsockname()[1]
        self.record.update(port=port, server_port=server)
        self.env.update(
            ANDROID_ADB_SERVER_PORT=str(server), ADB_SERVER_SOCKET=f"tcp:localhost:{server}"
        )
        self._spawn(
            "server",
            [
                self.sdk.adb,
                "-L",
                self.env["ADB_SERVER_SOCKET"],
                "--one-device",
                self.name,
                "server",
                "nodaemon",
            ],
        )
        for _ in range(80):
            if self.jobs["server"].poll() is not None:
                raise ReplayError("adb_start", "Could not start private ADB server.", 502)
            try:
                with socket.create_connection((LOOPBACK, server), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            raise ReplayError("adb_start", "Private ADB server unavailable.", 504)
        self._spawn(
            "emulator",
            [
                self.sdk.emulator,
                "-avd",
                self.name,
                "-port",
                str(port),
                "-android-serialno",
                self.serial,
                "-no-window",
                "-no-boot-anim",
                "-no-audio",
                "-no-metrics",
                "-gpu",
                self.gpu,
                "-accel",
                "on",
                "-no-sim",
                *(["-lowram"] if self.settings.lowram else []),
                *(["-feature", "-Vulkan"] if self.settings.vulkan == "off" else []),
                *([] if self.snapshot else ["-no-snapshot"]),
            ],
        )

    def _adb(self, *args, **kwargs) -> bytes:
        if not owned_process(self.record, "server"):
            raise ReplayError("adb_stopped", "Private ADB server stopped.", 410)
        return checked(
            [self.sdk.adb, "-P", str(self.record["server_port"]), *args], self.env, **kwargs
        )

    def _identity(self) -> None:
        if not owned_process(self.record, "emulator"):
            raise ReplayError("device_gone", "This session's emulator exited.", 410)
        # 'emu avd name' goes to the console, even before Android has booted.
        name = self._adb("-s", f"emulator-{self.record['port']}", "emu", "avd", "name", timeout=3)
        if name.decode(errors="replace").splitlines()[:1] != [self.name]:
            raise mismatch()

    def _enable_atd_drawing(self) -> None:
        # ATD images can expose an accessibility tree while returning black frames.
        # This nonpersistent property must be set before starting the app.
        if not self.atd:
            return
        prop = "debug.hwui.drawing_enabled"
        try:
            self.shell("setprop", prop, "1")
            if self.shell("getprop", prop) == "1":
                return
        except ReplayError as exc:
            if exc.code != "android_tool":
                raise
        raise ReplayError(
            "atd_rendering",
            f"Cannot enable ATD graphics ({prop}=1). Use a standard Android image for captures.",
            502,
        )

    def boot(self, timeout: float = 180) -> None:
        if self.jobs:
            # Restarting instrumentation must never lose the only references
            # to the leased ADB server and emulator.
            if self.transport and all(job.poll() is None for job in self.jobs.values()):
                self.require_owned()
                self._enable_atd_drawing()
                return
            self.shutdown()
        self._start()
        end = time.monotonic() + timeout
        serial = f"emulator-{self.record['port']}"
        while time.monotonic() < end:
            if self.jobs["emulator"].poll() is not None:
                raise ReplayError(
                    "emulator_start",
                    "Android Emulator exited during boot. Check emulator.log.",
                    502,
                )
            time.sleep(0.4)
            try:
                self._identity()
                devices = self._adb("devices", "-l", timeout=3).decode().splitlines()
                match = next(
                    (line for line in devices if line.split()[:2] == [serial, "device"]), None
                )
                if not match:
                    continue
                tid = match.split("transport_id:")[-1].strip()
                if not tid.isdigit():
                    continue
                values = (
                    self._adb(
                        "-t",
                        tid,
                        "shell",
                        "getprop ro.serialno; getprop sys.boot_completed",
                        timeout=4,
                    )
                    .decode()
                    .splitlines()
                )
                if values and values[0] and values[0] != self.serial:
                    raise mismatch()
                if values == [self.serial, "1"]:
                    overlays = self._adb(
                        "-t", tid, "shell", "cmd", "overlay", "list", "--user", "0", timeout=5
                    )
                    if profile_pending(overlays.decode(errors="replace"), self.profile):
                        continue
                    self.transport = tid
                    # System crash dialogs (e.g. Quickstep resuming a snapshot)
                    # block the input queue on unattended AVDs. am_crash and am_anr
                    # remain available in the event log for the launched process.
                    self.shell("settings", "put", "global", "hide_error_dialogs", "1")
                    self.shell("settings", "put", "system", "screen_off_timeout", "2147483647")
                    self.shell("input", "keyevent", "KEYCODE_WAKEUP")
                    self.shell("wm", "dismiss-keyguard")
                    self._enable_atd_drawing()
                    return
            except ReplayError as exc:
                if exc.code not in ("android_tool", "tool_timeout"):
                    raise
        raise ReplayError("boot_timeout", "Android did not become ready in time.", 504)

    def require_owned(self) -> None:
        self._identity()
        if (
            not self.transport
            or self._adb("-t", self.transport, "shell", "getprop", "ro.serialno", timeout=5).strip()
            != self.serial.encode()
        ):
            raise mismatch()

    def adb(self, *args, **kwargs) -> bytes:
        self.require_owned()
        return self._adb("-t", self.transport, *args, **kwargs)

    def console(self, *args) -> str:
        self.require_owned()
        return (
            self._adb("-s", f"emulator-{self.record['port']}", "emu", *args, timeout=30)
            .decode()
            .strip()
        )

    def shell(self, *args, **kwargs) -> str:
        return (
            self.adb("shell", shlex.join(map(str, args)), **kwargs).decode(errors="replace").strip()
        )

    def shutdown(self) -> None:
        if (
            self.jobs.get("emulator")
            and self.jobs["emulator"].poll() is None
            and self.snapshot
            and self.transport
        ):
            self.console("kill")
            with contextlib.suppress(sp.TimeoutExpired):
                self.jobs["emulator"].wait(timeout=45)
        for key in ("emulator", "server"):
            proc = self.jobs.get(key)
            if proc and proc.poll() is None:
                stop_process(owned_process(self.record, key))
                proc.wait(timeout=5)
            self.record.pop(key, None)
        self.jobs.clear()
        if self.lock:
            self.lock.close()
            self.lock = None
        self.transport = None
        write_json(self.path, self.record)

    def delete(self) -> None:
        self.snapshot = False
        self.shutdown()
