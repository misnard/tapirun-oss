"""Small, explicit CoreSimulator boundary. Never operate on 'booted' or 'all'."""

from __future__ import annotations

import json
import os
import platform
import re
import subprocess as sp
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID

from .common import SESSION_ID, ReplayError

DEFAULT_XCODE = Path("/Applications/Xcode.app/Contents/Developer")
UDID = re.compile(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}")


def tool_env() -> dict[str, str]:
    # Keep provider credentials and SIMCTL_CHILD_* out of launched apps.
    keys = (
        "HOME",
        "USER",
        "LOGNAME",
        "PATH",
        "TMPDIR",
        "LANG",
        "DEVELOPER_DIR",
        "__CF_USER_TEXT_ENCODING",
    )
    env = {k: os.environ[k] for k in keys if k in os.environ}
    if DEFAULT_XCODE.is_dir():
        env.setdefault("DEVELOPER_DIR", str(DEFAULT_XCODE))
    return env


def run(*args: str | Path, timeout: float = 30) -> str:
    try:
        process = sp.run(
            args, env=tool_env(), stdin=sp.DEVNULL, capture_output=True, timeout=timeout
        )
    except FileNotFoundError as e:
        raise ReplayError(
            "missing_tool", f"Missing {args[0]}. Install and select Xcode on the Mac.", 503
        ) from e
    except sp.TimeoutExpired as e:
        raise ReplayError("tool_timeout", f"{args[0]} timed out after {timeout:g}s.", 504) from e
    if process.returncode:
        reason = (process.stderr or process.stdout).decode(errors="replace").strip()
        reason = reason.replace(str(Path.home()), "~")
        raise ReplayError("tool_failed", reason[-1800:] or f"{args[0]} failed.", 502)
    return process.stdout.decode(errors="replace").strip()


def sim(*args: str | Path, timeout: float = 30) -> str:
    return run("xcrun", "simctl", *args, timeout=timeout)


def inventory() -> list[dict]:
    devices = json.loads(sim("list", "devices", "--json"))["devices"]
    return [d for group in devices.values() for d in group]


def catalog() -> list[dict]:
    from . import simslim

    slim = simslim.executable() is not None
    runtimes = json.loads(sim("list", "runtimes", "--json"))["runtimes"]
    result = []
    for runtime in runtimes:
        if not runtime.get("isAvailable") or ".iOS-" not in runtime["identifier"]:
            continue
        # ReplayDriver.xcodeproj targets iOS 17. Older installed runtimes
        # cannot launch the test runner and must not be offered for admission.
        version = runtime["version"]
        if int(version.split(".", 1)[0]) < 17 or (slim and not simslim.supports(version)):
            continue
        models = [
            {"name": d["name"], "id": d["identifier"]}
            for d in runtime["supportedDeviceTypes"]
            if d.get("productFamily") in ("iPhone", "iPad")
        ]
        if models:
            result.append(
                {"version": runtime["version"], "id": runtime["identifier"], "models": models}
            )
    return sorted(result, key=lambda x: tuple(map(int, x["version"].split("."))), reverse=True)


def choose(
    runtimes: list[dict], model: str | None = None, ios: str | None = None
) -> tuple[dict, dict]:
    for runtime in runtimes:
        if ios and ios not in (runtime["version"], runtime["id"]):
            continue
        options = runtime["models"]
        if not model:
            for preferred in ("iPhone 17 Pro", "iPhone 16 Pro", "iPhone 15 Pro"):
                if match := next((d for d in options if d["name"] == preferred), None):
                    return runtime, match
            return runtime, next((d for d in options if d["name"].startswith("iPhone")), options[0])
        for device in options:
            if model in (device["name"], device["id"]):
                return runtime, device
    raise ReplayError(
        "device_unavailable", "No compatible iOS runtime/model. See 'ios-replay devices'.", 422
    )


def doctor() -> dict[str, Any]:
    import imageio_ffmpeg

    checks: dict[str, Any] = {"macOS": platform.mac_ver()[0], "arch": platform.machine()}
    checks["xcode"] = run("xcodebuild", "-version").replace("\n", " ")
    checks["simctl"] = run("xcrun", "--find", "simctl")
    checks["runtimes"] = [r["version"] for r in catalog()]
    checks["ffmpeg"] = run(imageio_ffmpeg.get_ffmpeg_exe(), "-version").splitlines()[0]
    checks["ok"] = bool(checks["runtimes"])
    return checks


@dataclass(frozen=True)
class Device:
    session: str
    udid: str

    def __post_init__(self):
        if not SESSION_ID.fullmatch(self.session) or not UDID.fullmatch(self.udid):
            raise ReplayError(
                "invalid_device", "Expected an owned session and a unique device ID.", 409
            )

    @property
    def name(self) -> str:
        return f"ios-replay-{self.session}"

    @classmethod
    def create(cls, sid: str, model_id: str, runtime_id: str) -> Device:
        if not SESSION_ID.fullmatch(sid):
            raise ReplayError("invalid_session", "Invalid session ID.")
        udid = sim("create", f"ios-replay-{sid}", model_id, runtime_id, timeout=60)
        return cls(sid, str(UUID(udid)).upper())

    def clone(self, sid: str) -> Device:
        if not SESSION_ID.fullmatch(sid) or sid == self.session:
            raise ReplayError("invalid_session", "Expected a new session ID.")
        if self.require_owned()["state"] != "Shutdown":
            raise ReplayError("template_busy", "The iOS template must be shut down.", 409)
        udid = sim("clone", self.udid, f"ios-replay-{sid}", timeout=90)
        return Device(sid, str(UUID(udid)).upper())

    def owned(self) -> dict | None:
        for device in inventory():
            if device["udid"] == self.udid:
                if device["name"] != self.name:
                    raise ReplayError(
                        "ownership_mismatch", "Simulator name changed. Refusing to manage it.", 409
                    )
                return device
        return None

    def require_owned(self) -> dict:
        if not (device := self.owned()):
            raise ReplayError("device_gone", "This temporary device no longer exists.", 410)
        return device

    def data_path(self) -> Path:
        path = Path(self.require_owned().get("dataPath", ""))
        if (
            not path.is_absolute()
            or path.name != "data"
            or path.parent.name.upper() != self.udid.upper()
            or path.is_symlink()
            or path.parent.is_symlink()
            or not path.is_dir()
        ):
            raise ReplayError("ownership_mismatch", "Invalid simulator data path.", 409)
        return path

    def boot(self, timeout: int = 180) -> None:
        self.require_owned()
        sim("bootstatus", self.udid, "-b", timeout=timeout)

    def shutdown(self) -> None:
        if self.require_owned()["state"] != "Shutdown":
            sim("shutdown", self.udid, timeout=60)

    def delete(self) -> None:
        if self.owned() is not None:
            sim("delete", self.udid, timeout=90)
