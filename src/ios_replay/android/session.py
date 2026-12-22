"""Android-specific device effects behind the shared session and replay contract."""

from __future__ import annotations

import base64
import contextlib
import io
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import BinaryIO

from PIL import Image

from .._native import backend
from ..common import MIB, ReplayError
from ..journal import describe
from ..models import Action, Appearance, Capture, Location, Permission, Recording, Rotate, Wait
from ..session import Session
from . import apps
from .capture import AndroidRecorder
from .driver import AndroidUI, Driver
from .emulator import Emulator
from .sdk import SDK

PERMISSIONS = {
    "camera": ("CAMERA",),
    "calendar": ("READ_CALENDAR",),
    "contacts": ("READ_CONTACTS",),
    "location": ("ACCESS_COARSE_LOCATION", "ACCESS_FINE_LOCATION"),
    "location-always": ("ACCESS_BACKGROUND_LOCATION",),
    "photos": ("READ_MEDIA_IMAGES",),
    "microphone": ("RECORD_AUDIO",),
    "motion": ("ACTIVITY_RECOGNITION",),
    "notifications": ("POST_NOTIFICATIONS",),
}


def check_resettable(package_dump: str, permissions: list[str], *, revoked: bool) -> None:
    """Older pm versions cannot clear a user's flags for just one permission."""
    for permission in permissions:
        state = re.search(
            rf"^\s*{re.escape(permission)}:\s+granted=(true|false),\s*flags=\[([^\]\n]*)\]",
            package_dump,
            re.MULTILINE,
        )
        if not state or re.search(r"\bUSER_(?:SET|FIXED)\b", state[2]):
            raise ReplayError(
                "unsupported_action",
                "This image cannot clear this permission's decision flags. Use a fresh session.",
                422,
            )
        if revoked and state[1] != "false":
            raise ReplayError("permission_failed", "Permission was not revoked.", 409)


class AndroidSession(Session):
    provider_name = "android"
    recorder_type = AndroidRecorder

    def __init__(self, *args, snapshot: bool = False, disk_limit: int = 6144 * MIB, **kwargs):
        self.snapshot = snapshot
        self.disk_limit = disk_limit
        self.names: dict[str, str] = {}
        self._rotation_command: str | None = None
        self._capture_after = 0.0
        super().__init__(*args, **kwargs)
        self.machine_home = self.work / "android-home"

    def provision(self, runtime: dict, model: dict) -> dict:
        start = time.monotonic()
        self.meta = {
            "model": model["name"],
            "android": runtime["version"],
            "image": runtime["id"],
            "snapshot": self.snapshot,
        }
        self.device = Emulator(SDK.detect(), self.work, self.id, snapshot=self.snapshot)
        self.save()
        self.device.create(runtime, model)
        self.journal.record("create", start, **self.meta)
        self.driver = Driver(self.device, self.cache)
        self.boot()
        self.meta["ready_ms"] = round((time.monotonic() - start) * 1000)
        self.save()
        return self.info()

    def disk_usage(self) -> int:
        # The userdata and RAM images are sparse. Count allocated blocks separately
        # from uploads, recordings and retained artifacts.
        if backend is not None:
            return backend.session_usage(self.machine_home, [], None, True)
        used = 0
        for path in self.machine_home.rglob("*"):
            with contextlib.suppress(FileNotFoundError):
                if not path.is_symlink() and path.is_file():
                    used += path.stat().st_blocks * 512
        return used

    def over_quota(self) -> bool:
        return (
            super().over_quota()
            or self.disk_usage() > self.disk_limit
            or shutil.disk_usage(self.folder).free < 1024 * MIB
        )

    def install(self, source: BinaryIO, *, reserve: int = 0) -> dict:
        self.require_ready()
        start = time.monotonic()
        self.check_space(reserve)
        with tempfile.NamedTemporaryFile(dir=self.work, suffix=".apk") as temp:
            shutil.copyfileobj(source, temp, length=MIB)
            temp.flush()
            self.check_space(reserve)
            file = Path(temp.name)
            bundle, name = apps.inspect_apk(self.device, file)
            if self.active and self.active.bundle == bundle:
                self._end_active()
            response = self.device.adb("install", "-r", "-t", file, timeout=120)
            if b"Success" not in response:
                raise ReplayError(
                    "install_failed", "Android Package Manager rejected the APK.", 422
                )
        self.names[bundle] = name
        self.journal.record("install", start, bundle=bundle)
        return {"bundle": bundle}

    def _end_active(self) -> None:
        if self.active:
            self.logs(100, False)
            self.device.shell("am", "force-stop", self.active.bundle)
            self.active.stopped = True
            self.active = None
            self.save()

    def launch(self, bundle: str) -> dict:
        self.require_ready()
        target = apps.package(bundle)
        start = time.monotonic()
        if self.active and self.active.bundle == target:
            self._end_active()
        self.active = apps.launch(self.device, target)
        self.meta["name"] = self.names.get(target, target)
        self.exit_event = None
        self.save()
        self.journal.record("launch", start, bundle=target, pid=self.active.pid)
        end = time.monotonic() + 30
        next_check = 0 if self.active.crash else time.monotonic() + 1
        while time.monotonic() < end:
            if time.monotonic() >= next_check:
                self._check_launch()
                next_check = time.monotonic() + 1
            screen = self.driver.call(target, "inspect")
            if screen.get("package") in {
                target,
                "com.android.permissioncontroller",
                "com.google.android.permissioncontroller",
            }:
                # The accessibility root can appear before the launch transition
                # starts accepting input. Wait only at application boundaries.
                self.driver.call(target, "idle")
                self._check_launch()
                return {"bundle": target, "pid": self.active.pid}
            time.sleep(0.2)
        self._check_launch()
        raise ReplayError(
            "foreground_timeout",
            "App did not acquire the foreground. Inspect the active window.",
            409,
        )

    def _check_launch(self) -> None:
        state = self.diagnostics()["state"]
        if state != "running":
            self.logs(100, False)
            raise ReplayError(
                state, "App stopped responding or exited during launch. See logs for details.", 409
            )

    def stop(self, bundle: str | None = None) -> dict:
        self.require_ready()
        target = apps.package(bundle) if bundle else self.current().bundle
        start = time.monotonic()
        if self.active and self.active.bundle == target:
            self._end_active()
        elif target in self.names:
            self.device.shell("am", "force-stop", target)
        else:
            raise ReplayError("not_installed", "Stop an uploaded or launched app.", 409)
        self.journal.record("stop", start, bundle=target)
        return {"bundle": target, "stopped": True}

    def _uploaded(self, bundle: str) -> str:
        target = apps.package(bundle)
        if target not in self.names:
            raise ReplayError(
                "not_installed", "This action requires an APK installed by this session.", 409
            )
        return target

    def reset(self, bundle: str | None = None) -> dict:
        self.require_ready()
        start = time.monotonic()
        target = self._uploaded(bundle or self.current().bundle)
        if self.active and self.active.bundle == target:
            self._end_active()
        if self.device.shell("pm", "clear", target, timeout=60) != "Success":
            raise ReplayError("reset_failed", "Package Manager could not clear app data.", 502)
        self.journal.record("reset", start, bundle=target)
        return self.launch(target)

    def uninstall(self, bundle: str) -> dict:
        self.require_ready()
        target = self._uploaded(bundle)
        start = time.monotonic()
        if self.active and self.active.bundle == target:
            self._end_active()
        if b"Success" not in self.device.adb("uninstall", target, timeout=60):
            raise ReplayError("uninstall_failed", "Package Manager could not remove this APK.", 502)
        del self.names[target]
        self.journal.record("uninstall", start, bundle=target)
        return {"bundle": target}

    def ui(self) -> AndroidUI:
        self.require_ready()
        return AndroidUI(self.driver, self.active.bundle if self.active else "")

    def start_recording(self, options: Recording) -> dict:
        self.require_ready()
        # The emulator exports its unrotated framebuffer, even when the app
        # forces landscape. Use the actual display at the start of the take.
        rotation = self.driver.call("", "rotation")["turn"]
        result = super().start_recording(options)
        self.recorder.rotation = rotation
        return result

    def _preview(self, width: int) -> bytes | None:
        try:
            response = self.driver.call("", "preview", width=width)
        except ReplayError as exc:
            if exc.code != "ui_failed":
                raise
            return None
        try:
            raw = base64.b64decode(response.get("jpeg", ""), validate=True)
            if len(raw) > 3 * MIB:
                return None
            with Image.open(io.BytesIO(raw), formats=["JPEG"]) as image:
                if image.width > width or image.height > 4096:
                    return None
                image.load()
            return raw
        except (ValueError, TypeError, OSError, Image.DecompressionBombError):
            return None

    def action(self, step: Action) -> dict:
        result = super().action(step)
        if isinstance(step, Wait):
            # Accessibility can report a match a few frames before Android draws it.
            self._capture_after = time.monotonic() + 0.050
        return result

    def screenshot(self, step: Capture) -> dict:
        self.require_ready()
        self.check_space(32 * MIB)
        if self._capture_after:
            remaining = self._capture_after - time.monotonic()
            if remaining > 0:
                time.sleep(remaining)
            self._capture_after = 0.0
        preview = None
        if (
            step.format == "jpeg"
            and step.width
            and step.width <= 1024
            and self.driver
            and self.driver.running
        ):
            preview = self._preview(step.width)
        raw = preview or self.device.adb("exec-out", "screencap", "-p", timeout=30)
        self.captures += 1
        ext = "jpg" if step.format == "jpeg" else "png"
        dest = self.files / f"screen-{self.captures:04d}.{ext}"
        with tempfile.NamedTemporaryFile(dir=self.work, suffix="." + ext, delete=False) as f:
            temp = Path(f.name)
        try:
            with Image.open(io.BytesIO(raw)) as source:
                image = source if preview else source.convert("RGB")
                if step.width and step.width < image.width:
                    image.thumbnail((step.width, image.height), Image.Resampling.LANCZOS)
                if preview:
                    temp.write_bytes(raw)
                elif step.format == "jpeg":
                    image.save(temp, quality=88)
                elif image.size == source.size:
                    temp.write_bytes(raw)
                else:
                    image.save(temp)
                width, height = image.size
            temp.replace(dest)
            return {"artifact": describe(dest), "width": width, "height": height}
        except OSError as exc:
            raise ReplayError("capture_failed", "Cannot read Android screenshot.", 502) from exc
        finally:
            temp.unlink(missing_ok=True)

    def perform(self, step: Action) -> dict:
        device = self.device
        if isinstance(step, Appearance):
            device.shell("cmd", "uimode", "night", "yes" if step.mode == "dark" else "no")
        elif isinstance(step, Rotate):
            turn = {"portrait": 0, "left": 1, "right": 3}[step.orientation]
            # Android 11 calls this set-user-rotation. Detect it once on the
            # leased image instead of assuming the CLI syntax from its API level.
            if self._rotation_command is None:
                help_text = device.shell("wm", "help", check=False)
                self._rotation_command = (
                    "set-user-rotation" if "set-user-rotation" in help_text else "user-rotation"
                )
            device.shell("wm", self._rotation_command, "lock", turn)
            self.orientation = step.orientation
        elif isinstance(step, Location):
            enabled = step.latitude is not None
            device.shell("cmd", "location", "set-location-enabled", str(enabled).lower())
            if enabled and not device.console(
                "geo", "fix", str(step.longitude), str(step.latitude)
            ).endswith("OK"):
                raise ReplayError("gps_failed", "Emulator rejected the location.", 502)
        elif isinstance(step, Permission):
            bundle = self._uploaded(step.bundle)
            if step.service not in PERMISSIONS:
                raise ReplayError(
                    "unsupported_action", "Unsupported Android runtime permission.", 422
                )
            permissions = ["android.permission." + name for name in PERMISSIONS[step.service]]
            reset = step.action == "reset"
            legacy = reset and "clear-permission-flags" not in device.shell(
                "pm", "help", check=False
            )
            if legacy:
                # A global reset would modify other applications. Preflight every
                # flag before changing any permission on this package.
                check_resettable(
                    device.shell("dumpsys", "package", bundle), permissions, revoked=False
                )
            for permission in permissions:
                device.shell("pm", "revoke" if reset else step.action, bundle, permission)
                if reset and not legacy:
                    device.shell(
                        "pm", "clear-permission-flags", bundle, permission, "user-set", "user-fixed"
                    )
            if legacy:
                check_resettable(
                    device.shell("dumpsys", "package", bundle), permissions, revoked=True
                )
        else:
            return super().perform(step)
        return {}
