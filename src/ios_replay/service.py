"""A per-user launchd agent for a private interactive macOS login."""

import os
import plistlib
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

from .common import ReplayError, home
from .config import Limits

LABEL = "dev.iosreplay.provider"
MOBILE_ENV = (
    "ANDROID_HOME",
    "ANDROID_SDK_ROOT",
    "JAVA_HOME",
    "TAPIRUN_PROVIDERS",
    "TAPIRUN_ANDROID_GPU",
    "TAPIRUN_ANDROID_RAM_MIB",
    "TAPIRUN_ANDROID_VULKAN",
    "TAPIRUN_IOS_SIMSLIM",
    "TAPIRUN_IOS_CLONE",
)
OPTIONS = (
    "APPS_DIR",
    "MAX_SESSIONS",
    "MAX_BOOTS",
    "MAX_QUEUE",
    "IDLE_SECONDS",
    "LIFETIME_SECONDS",
    "RECORD_SECONDS",
    "UPLOAD_SECONDS",
    "SESSION_MIB",
    "ANDROID_DISK_MIB",
    "RETENTION_HOURS",
)


def manifest(port: int) -> dict:
    if not 1 <= port <= 65535:
        raise ReplayError("usage", "Invalid port.")
    Limits.from_env()
    env = {
        "IOS_REPLAY_HOME": str(home()),
        "DEVELOPER_DIR": os.environ.get(
            "DEVELOPER_DIR", "/Applications/Xcode.app/Contents/Developer"
        ),
    }
    for key in MOBILE_ENV:
        if key in os.environ:
            env[key] = os.environ[key]
    for option in OPTIONS:
        key = "IOS_REPLAY_" + option
        if key in os.environ:
            env[key] = os.environ[key]
    return {
        "Label": LABEL,
        "ProgramArguments": [sys.executable, "-m", "ios_replay.service", "--port", str(port)],
        "EnvironmentVariables": env,
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 15,
        "ExitTimeOut": 120,
        "Umask": 0o077,
        "StandardErrorPath": str(home() / "launchd.log"),
    }


def control(*args):
    return subprocess.run(["/bin/launchctl", *args], capture_output=True, text=True, timeout=135)


def service(action: str, port: int = 8765, directory: Path | None = None) -> dict:
    if sys.platform != "darwin":
        raise ReplayError("mac_required", "Run service management from your Mac login.")
    directory = directory or Path.home() / "Library/LaunchAgents"
    path = directory / (LABEL + ".plist")
    domain = f"gui/{os.getuid()}"
    target = domain + "/" + LABEL
    loaded = control("print", target).returncode == 0
    if action == "install":
        if loaded or path.exists() or path.is_symlink():
            raise ReplayError("exists", "Service already present. Check service status first.")
        if os.getenv("IOS_REPLAY_TOKEN") or os.getenv("IOS_REPLAY_TOKEN_FILE"):
            raise ReplayError("usage", "Service requires a token file in IOS_REPLAY_HOME.")
        data = plistlib.dumps(manifest(port))
        home().mkdir(mode=0o700, parents=True, exist_ok=True)
        directory.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(data)
        result = control("bootstrap", domain, str(path))
        if result.returncode:
            path.unlink()
            raise ReplayError("bootstrap_failed", result.stderr.strip())
        result = control("kickstart", target)
        if result.returncode:
            raise ReplayError(
                "start_failed", "Service registered. Check service status and launchd.log."
            )
    if action == "uninstall" and (path.exists() or loaded):
        if path.is_symlink() or not path.is_file():
            raise ReplayError("foreign_service", "Missing or unexpected launch agent.")
        data = plistlib.loads(path.read_bytes())
        if data.get("Label") != LABEL or data.get("ProgramArguments", [])[1:3] != [
            "-m",
            "ios_replay.service",
        ]:
            raise ReplayError("foreign_service", "Unrecognized launch agent.")
        if loaded:
            result = control("bootout", domain, str(path))
            if result.returncode:
                raise ReplayError("bootout_failed", result.stderr.strip())
        path.unlink()
    status = control("print", target)
    return {
        "path": str(path),
        "installed": path.exists(),
        "loaded": status.returncode == 0,
        "running": "state = running" in status.stdout,
    }


def supervise(port: int):
    """Restart the API worker even when macOS defers non-demand launches on battery."""
    stopping = threading.Event()
    child = None

    def stop(*_):
        stopping.set()
        if child is not None and child.poll() is None:
            child.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    delay = 2
    while not stopping.is_set():
        started = time.monotonic()
        child = subprocess.Popen([sys.executable, "-m", "ios_replay", "serve", "--port", str(port)])
        if stopping.is_set():
            child.terminate()
        code = child.wait()
        if stopping.is_set():
            return
        if time.monotonic() - started > 60:
            delay = 2
        print(f"Provider exited ({code}), retrying in {delay}s", file=sys.stderr, flush=True)
        stopping.wait(delay)
        delay = min(delay * 2, 60)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    supervise(parser.parse_args().port)
