"""User-level supervision. Only manage the unit installed for this worker directory."""

from __future__ import annotations

import contextlib
import json
import os
import plistlib
import subprocess
import sys
import time
from pathlib import Path

import psutil

from ..common import ReplayError
from ..config import Limits
from ..service import MOBILE_ENV, OPTIONS
from .budget import lease_lock
from .protocol import OFFLINE, digest


def label(root: Path):
    return "dev.stackbrd.worker." + digest(str(root))[:12]


def unit_path(root):
    if sys.platform == "darwin":
        directory = Path(
            os.environ.get("TAPIRUN_LAUNCH_AGENTS", "~/Library/LaunchAgents")
        ).expanduser()
        return directory / (label(root) + ".plist")
    if sys.platform.startswith("linux"):
        return (
            Path(os.environ.get("XDG_CONFIG_HOME", "~/.config")).expanduser()
            / "systemd/user"
            / (label(root) + ".service")
        )
    raise ReplayError("unsupported_platform", "Worker services require macOS or Linux.")


def manifest(root: Path, args, mac: bool):
    Limits.from_env()
    env = {"TAPIRUN_WORKER_HOME": str(root)}
    for name in (
        *MOBILE_ENV,
        "DEVELOPER_DIR",
        *("IOS_REPLAY_" + k for k in OPTIONS if k != "APPS_DIR"),
    ):
        if name in os.environ:
            env[name] = os.environ[name]
    argv = [sys.executable, "-B", "-m", "ios_replay", "worker", "start", "--foreground"]
    if args.image:
        if not args.sha256:
            raise ReplayError("missing_digest", "Supply the approved SHA-256.")
        argv.extend(["--image", str(args.image.resolve()), "--sha256", args.sha256])
    if args.no_mobile:
        argv.append("--no-mobile")
    if mac:
        env.setdefault("DEVELOPER_DIR", "/Applications/Xcode.app/Contents/Developer")
        return plistlib.dumps(
            {
                "Label": label(root),
                "ProgramArguments": argv,
                "EnvironmentVariables": env,
                "Umask": 0o077,
                "ExitTimeOut": 120,
                "ThrottleInterval": 15,
                "RunAtLoad": True,
                "KeepAlive": {"SuccessfulExit": False},
                "StandardErrorPath": str(root / "worker.log"),
            }
        )

    def quoted(value):
        if any(ord(c) < 32 for c in value):
            raise ReplayError("invalid_path", "Invalid service setting.")
        return json.dumps(value, ensure_ascii=False).replace("%", "%%")

    settings = "".join("Environment=" + quoted(k + "=" + v) + "\n" for k, v in env.items())
    command = " ".join(quoted(arg).replace("$", "$$") for arg in argv)
    return (
        f"[Unit]\nDescription=Tapirun outbound worker\nAfter=network.target\n\n"
        f"[Service]\nType=simple\nUMask=0077\n{settings}ExecStart={command}\n"
        "Restart=on-failure\nRestartSec=5\nTimeoutStopSec=120\n\n[Install]\nWantedBy=default.target\n"
    ).encode()


def manager(*args, check=True):
    command = ["/bin/launchctl"] if sys.platform == "darwin" else ["systemctl", "--user"]
    result = subprocess.run([*command, *args], capture_output=True, timeout=140)
    if check and result.returncode:
        raise ReplayError(
            "service_failed", f"{command[0]} {args[0]} failed. Check the user service log."
        )
    return result.returncode == 0


def installed(root):
    path = unit_path(root)
    stamp = root / "service.sha256"
    if not path.exists() and not path.is_symlink():
        return False
    if (
        path.is_symlink()
        or not path.is_file()
        or path.stat().st_nlink != 1
        or path.stat().st_uid != os.getuid()
        or stamp.is_symlink()
        or not stamp.is_file()
        or stamp.stat().st_nlink != 1
        or stamp.stat().st_uid != os.getuid()
        or digest(path.read_bytes()) != stamp.read_text()
    ):
        raise ReplayError("foreign_service", "Unrecognized unit. Refusing to manage it.", 409)
    return True


def process(root):
    try:
        info = json.loads((root / "status.json").read_bytes())
        proc = psutil.Process(info["pid"])
        if (
            proc.create_time() == info["started"]
            and proc.uids().real == os.getuid()
            and "worker" in proc.cmdline()
            and "start" in proc.cmdline()
            and proc.environ().get("TAPIRUN_WORKER_HOME", str(Path.home() / ".stackbrd/worker"))
            == str(root)
        ):
            return proc
    except (OSError, ValueError, psutil.Error, KeyError):
        pass
    return None


def status(root):
    registered = (root / "identity.json").is_file()
    info = {}
    if (root / "status.json").is_file():
        info = json.loads((root / "status.json").read_bytes())
    alive = process(root) is not None
    return {
        **info,
        "registered": registered,
        "installed": installed(root),
        "running": alive,
        "online": bool(alive and info.get("online") and time.time() - info["seen"] < OFFLINE),
    }


def manage(root, args):
    if args.verb in ("stop", "uninstall") and (root / "owner.json").exists():
        with lease_lock(root, stopping=True):
            return _manage(root, args)
    return _manage(root, args)


def _manage(root, args):
    action = args.verb
    path = unit_path(root)
    mac = sys.platform == "darwin"
    domain = f"gui/{os.getuid()}"
    stamp = root / "service.sha256"
    present = installed(root)
    if action == "install":
        if present or stamp.exists() or stamp.is_symlink():
            raise ReplayError("already_installed", "Service already installed.", 409)
        data = manifest(root, args, mac)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as file:
            file.write(data)
        with stamp.open("x") as file:
            file.write(digest(data))
        if not mac:
            manager("daemon-reload")
    if action == "start":
        if not (root / "identity.json").exists():
            raise ReplayError("register_first", "Run worker register first.")
        if args.image or args.no_mobile:
            raise ReplayError(
                "service_settings", "Set provider options during installation, or use --foreground."
            )
        if mac:
            target = domain + "/" + label(root)
            if not manager("print", target, check=False):
                manager("bootstrap", domain, str(path))
            # On battery, macOS can defer a speculative launch until explicit demand.
            manager("kickstart", target)
        else:
            manager("enable", "--now", path.name)
        deadline = time.monotonic() + 30
        while not status(root)["online"] and time.monotonic() < deadline:
            time.sleep(0.15)
        if not status(root)["online"]:
            raise ReplayError(
                "starting", "No heartbeat yet. Check worker status and the service log.", 503
            )
    if action in ("stop", "uninstall"):
        proc = process(root)
        if proc and (root / "owner.json").exists():
            state = status(root)
            if state.get("active") or state.get("pending_uploads"):
                raise ReplayError(
                    "worker_busy",
                    "Pause admissions and finish leases and uploads before stopping.",
                    409,
                )
        if present:
            if mac:
                if manager("print", domain + "/" + label(root), check=False):
                    manager("bootout", domain, str(path))
            else:
                manager("disable", "--now", path.name)
        if proc and proc.is_running():
            with contextlib.suppress(psutil.NoSuchProcess):
                if process(root) == proc:
                    proc.terminate()
                try:
                    proc.wait(125)
                except psutil.TimeoutExpired as e:
                    raise ReplayError("worker_busy", "Wait for worker shutdown.", 409) from e
        if present and action == "uninstall":
            if installed(root):
                path.unlink()
                stamp.unlink()
            if not mac:
                manager("daemon-reload")
    return {**status(root), "unit": str(path)}
