"""Opt-in SimSlim profile for one newly created CoreSimulator device."""

import json
import os
import plistlib
import secrets
import stat
from contextlib import suppress
from pathlib import Path
from xml.parsers.expat import ExpatError

from . import simctl
from .common import ReplayError, write_json

_STORE_ROOT = Path("/private/var/tmp")


def supports(ios: str) -> bool:
    """SimSlim's persistent on/off mode requires the iOS 18.5 runtime or newer."""
    version = ios.split(".")[:2]
    return (
        len(version) == 2
        and all(v.isdecimal() for v in version)
        and tuple(map(int, version)) >= (18, 5)
    )


def executable(ios: str | None = None) -> Path | None:
    value = os.getenv("TAPIRUN_IOS_SIMSLIM")
    if not value:
        return None
    path = Path(value)
    if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
        raise ReplayError(
            "simslim_unavailable", "TAPIRUN_IOS_SIMSLIM requires an absolute executable path.", 503
        )
    if ios is not None and not supports(ios):
        raise ReplayError("simslim_unsupported", "SimSlim requires iOS 18.5 or later.", 422)
    return path


def _marker(device: simctl.Device, work: Path) -> Path:
    path = work / "simslim.json"
    if (
        work.parent.name != device.session
        or work.parent.is_symlink()
        or work.is_symlink()
        or path.is_symlink()
    ):
        raise ReplayError("ownership_mismatch", "Invalid SimSlim session directory.", 409)
    return path


def _store_stamp(device: simctl.Device) -> list[int] | None:
    # SimSlim 0.18 writes these per-UDID overrides even before the first boot.
    # Never follow links in the shared temp directory.
    directory = _STORE_ROOT / f"com.apple.CoreSimulator.SimDevice.{device.udid}"
    for path, kind in ((directory, stat.S_ISDIR), (directory / "disabled.plist", stat.S_ISREG)):
        try:
            info = path.lstat()
        except FileNotFoundError:
            return None
        if (
            info.st_uid != os.getuid()
            or not kind(info.st_mode)
            or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1)
        ):
            raise ReplayError("ownership_mismatch", "Invalid simulator override store.", 409)
    return [info.st_ino, info.st_ctime_ns]


def _run(path: Path, device: simctl.Device, action: str, *, dropped: bool = False) -> str:
    device.require_owned()
    try:
        if action == "status":
            extra = ("--dropped",) if dropped else ()
            return simctl.run(
                path, action, device.udid, *extra, "--json", timeout=20 if dropped else 60
            )
        return simctl.run(path, action, device.udid, "--boot-timeout", "180s", timeout=195)
    except (OSError, ReplayError) as exc:
        # Tool diagnostics can contain local paths and UDIDs.
        if isinstance(exc, ReplayError) and exc.code == "tool_timeout":
            raise ReplayError("simslim_timeout", f"SimSlim {action} timed out.", 504) from exc
        raise ReplayError("simslim_failed", f"SimSlim {action} failed.", 502) from exc


def _check(path: Path, device: simctl.Device, *, enabled: bool) -> dict:
    try:
        status = json.loads(_run(path, device, "status", dropped=enabled))
        total, disabled = status["managedTotal"], status["managedDisabled"]
        if (
            status["booted"] is True
            and type(total) is int
            and total > 0
            and type(disabled) is int
            and disabled == (total if enabled else 0)
            and (not enabled or status["persistent"] is True)
        ):
            return status
    except (ValueError, KeyError, TypeError):
        pass
    raise ReplayError("simslim_failed", "Could not verify the SimSlim profile.", 502)


def _offline_receipt(device: simctl.Device, status: dict) -> dict:
    """Only trust a complete list observed on the first verified slim boot."""
    try:
        labels = {label for group in status["dropped"] for label in group["labels"]}
        if len(labels) != status["managedTotal"] or not all(isinstance(k, str) for k in labels):
            return {}
        directory = _STORE_ROOT / f"com.apple.CoreSimulator.SimDevice.{device.udid}"
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            return {}
        return {"directory": [info.st_dev, info.st_ino], "labels": sorted(labels)}
    except (OSError, KeyError, TypeError):
        return {}


def _read_store(fd: int) -> tuple[dict, os.stat_result]:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open("disabled.plist", flags, dir_fd=fd), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or info.st_mode & 0o022
            or info.st_size > 1024 * 1024
        ):
            raise ReplayError("ownership_mismatch", "Invalid SimSlim override store.", 409)
        entries = plistlib.load(stream)
    if not isinstance(entries, dict) or not all(type(v) is bool for v in entries.values()):
        raise ValueError("Unexpected launchd overrides")
    return entries, info


def _restore_offline(device: simctl.Device, receipt: dict) -> bool:
    """Undo exactly this fresh device's overrides before its final deletion.

    SimSlim 0.18 uses a per-UDID launchd_sim plist. Its normal off command
    reboots to verify the changes. A disposable device can be checked on disk
    instead, only while shut down, with the original private directory pinned.
    """
    labels = receipt.get("labels")
    if receipt.get("pending") is not False or not isinstance(labels, list) or not labels:
        return False
    if not all(isinstance(k, str) for k in labels):
        return False
    directory = _STORE_ROOT / f"com.apple.CoreSimulator.SimDevice.{device.udid}"
    device.shutdown()
    if device.require_owned()["state"] != "Shutdown":
        return False
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (
            info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or ([info.st_dev, info.st_ino] != receipt.get("directory"))
        ):
            raise ReplayError("ownership_mismatch", "SimSlim override directory changed.", 409)
        try:
            entries, old = _read_store(fd)
        except (ValueError, plistlib.InvalidFileException, ExpatError, FileNotFoundError):
            return False
        if {k for k, disabled in entries.items() if disabled} != set(labels):
            return False
        entries.update(dict.fromkeys(labels, False))
        tmp = f".disabled-{secrets.token_hex(12)}.plist"
        stream = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
        try:
            with os.fdopen(stream, "wb") as file:
                plistlib.dump(entries, file)
                os.fchmod(file.fileno(), stat.S_IMODE(old.st_mode) & 0o644)
            if (
                device.require_owned()["state"] != "Shutdown"
                or directory.lstat().st_ino != info.st_ino
            ):
                raise ReplayError(
                    "ownership_mismatch", "SimSlim device changed during cleanup.", 409
                )
            if _store_stamp(device) != [old.st_ino, old.st_ctime_ns]:
                raise ReplayError("simslim_state", "SimSlim overrides changed during cleanup.", 409)
            os.replace(tmp, "disabled.plist", src_dir_fd=fd, dst_dir_fd=fd)
        finally:
            with suppress(FileNotFoundError):
                os.unlink(tmp, dir_fd=fd)
        if _read_store(fd)[0] != entries:
            raise ReplayError("simslim_failed", "Could not verify restored overrides.", 502)
        return True
    finally:
        os.close(fd)


def activate(device: simctl.Device, work: Path) -> bool:
    """Apply the default profile and let SimSlim perform the first boot."""
    path = executable()
    if path is None:
        return False
    marker = _marker(device, work)
    if device.require_owned()["state"] != "Shutdown":
        raise ReplayError("simslim_state", "SimSlim requires a new, shut down simulator.", 409)
    if marker.exists():
        raise ReplayError("simslim_state", "A SimSlim profile is already pending cleanup.", 409)
    # Persist intent before spawning the CLI, including for interrupted activations.
    before = _store_stamp(device)
    write_json(marker, {"udid": device.udid, "pending": True, "before": before})
    _run(path, device, "on")
    status = _check(path, device, enabled=True)
    offline = _offline_receipt(device, status) if before is None else {}
    write_json(marker, {"udid": device.udid, "pending": False, **offline})
    return True


def restore(device: simctl.Device, work: Path) -> None:
    """Restore before deletion, retaining the receipt for recovery on failure."""
    marker = _marker(device, work)
    if not marker.exists() or (state := device.owned()) is None:
        return
    try:
        receipt = json.loads(marker.read_text())
    except ValueError as exc:
        raise ReplayError("ownership_mismatch", "Invalid SimSlim receipt.", 409) from exc
    if not isinstance(receipt, dict) or receipt.get("udid") != device.udid:
        raise ReplayError("ownership_mismatch", "SimSlim device changed.", 409)
    store = _store_stamp(device)
    if (
        receipt.get("pending") is True
        and state["state"] == "Shutdown"
        and store == receipt.get("before")
    ):
        # A failed launch left the store unchanged. Avoid booting just to undo it.
        marker.unlink()
        return
    path = executable()
    if path is None:
        raise ReplayError("simslim_unavailable", "Restore TAPIRUN_IOS_SIMSLIM for cleanup.", 503)
    try:
        restored = store is not None and _restore_offline(device, receipt)
    except (OSError, ValueError, plistlib.InvalidFileException, ExpatError) as exc:
        # Keep the receipt on a failed write or verification. Do not expose host paths.
        raise ReplayError(
            "simslim_failed", "Could not restore the simulator overrides.", 502
        ) from exc
    if not restored:
        _run(path, device, "off")
        _check(path, device, enabled=False)
    marker.unlink()
