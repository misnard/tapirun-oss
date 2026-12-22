"""APK validation, launch detection and PID-scoped Android diagnostics."""

from __future__ import annotations

import re
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path

from ..apps import MAX_ARCHIVE, MAX_FILES, MAX_PRODUCT
from ..common import ReplayError
from .driver import PACKAGE
from .emulator import Emulator, checked

NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+")


def package(value: str) -> str:
    if len(value) > 255 or not NAME.fullmatch(value) or value == PACKAGE:
        raise ReplayError("invalid_bundle", "Invalid or reserved Android package.", 422)
    return value


def inspect_apk(device: Emulator, file: Path) -> tuple[str, str]:
    try:
        if not 0 < file.stat().st_size <= MAX_ARCHIVE:
            raise ValueError
        with zipfile.ZipFile(file) as archive:
            files = archive.infolist()
            if len(files) > MAX_FILES or sum(e.file_size for e in files) > MAX_PRODUCT:
                raise ValueError
            if len([e for e in files if e.filename == "AndroidManifest.xml"]) != 1:
                raise ValueError
        raw = checked(
            [device.sdk.build_tools / "aapt2", "dump", "badging", file], device.env
        ).decode(errors="replace")
        found = re.search(r"^package: name='([^']+)'", raw, re.M)
        if not found:
            raise ValueError
        bundle = package(found[1])
        title = re.search(r"^application-label:'(.+)'$", raw, re.M)
        return bundle, title[1][:160] if title else bundle
    except (OSError, ValueError, zipfile.BadZipFile, ReplayError) as exc:
        raise ReplayError(
            "invalid_apk", "Send a standalone APK with a valid application ID.", 422
        ) from exc


def component(device: Emulator, bundle: str) -> str:
    result = device.shell(
        "cmd",
        "package",
        "resolve-activity",
        "--brief",
        "-a",
        "android.intent.action.MAIN",
        "-c",
        "android.intent.category.LAUNCHER",
        "-p",
        package(bundle),
    )
    name = result.splitlines()[-1] if result else ""
    if not name.startswith(bundle + "/") or not re.fullmatch(
        r"[a-zA-Z0-9_.$]+/[a-zA-Z0-9_.$]+", name
    ):
        raise ReplayError("no_activity", "No launchable Android activity in this package.", 422)
    return name


def event_diagnosis(text: str, bundle: str, pid: int) -> dict | None:
    for line in reversed(text.splitlines()):
        match = re.search(r"\b(am_crash|am_anr)\s*:\s*\[(\d+),(\d+),([^,]+),\d+,(.*)\]", line)
        # ActivityManager logs PID,userId for crashes and userId,PID for ANRs.
        if match and match[2 if match[1] == "am_crash" else 3] == str(pid) and match[4] == bundle:
            anr = match[1] == "am_anr"
            return {
                "source": "logcat",
                "type": "ANR" if anr else "Android crash",
                "reason": match[5][:420],
            }
    return None


@dataclass
class Launch:
    device: Emulator
    bundle: str
    pid: int
    started: str
    stopped: bool = False
    crash: dict | None = None
    stop_reason: str | None = None

    def status(self) -> dict:
        if not self.crash and not self.stopped:
            entries = self.device.shell(
                "logcat",
                "-d",
                "-b",
                "events",
                "-T",
                self.started,
                "-v",
                "threadtime",
                "am_crash:I",
                "am_anr:I",
                "am_kill:I",
                "*:S",
            )
            self.crash = event_diagnosis(entries, self.bundle, self.pid)
            # Revoking an Android runtime permission may stop the process.
            # Only classify this as expected with positive evidence from ActivityManager.
            if not self.crash and re.search(
                rf"\bam_kill\s*:\s*\[\d+,{self.pid},{re.escape(self.bundle)},-?\d+,"
                r"permissions revoked(?:,|\])",
                entries,
            ):
                self.stopped = True
                self.stop_reason = "permission_revoked"
        if self.stopped:
            state = "stopped"
        elif self.crash:
            state = "anr" if self.crash["type"] == "ANR" else "crashed"
        else:
            pids = self.device.shell("pidof", self.bundle, check=False).split()
            state = "running" if str(self.pid) in pids else "unexpected_exit"
        data = {"bundle": self.bundle, "pid": self.pid, "state": state, "crash": self.crash}
        if self.stop_reason:
            data["stop_reason"] = self.stop_reason
        return data

    def logs(self, lines: int, unified: bool) -> dict:
        out = self.device.shell(
            "logcat",
            "-b",
            "all" if unified else "main,system,crash",
            "-d",
            "-T",
            self.started,
            "--pid",
            self.pid,
            "-v",
            "threadtime",
        )
        return {**self.status(), "lines": out[-128 * 1024 :].splitlines()[-lines:]}


def startup_failure(device: Emulator, bundle: str, since: str) -> Launch | None:
    """Recover a launch that died before pidof. Ignore unrelated or stale exits."""
    entries = device.shell(
        "logcat",
        "-d",
        "-b",
        "events",
        "-T",
        since,
        "-v",
        "threadtime",
        "am_proc_start:I",
        "am_crash:I",
        "am_anr:I",
        "*:S",
    )
    # Bind the most recent start to this exact main process. Do not reuse
    # a crash from an earlier process if Android has since restarted it.
    start = re.compile(rf"\bam_proc_start\s*:\s*\[0,(\d+),\d+,{re.escape(bundle)},")
    lines = entries.splitlines()
    for pos in reversed(range(len(lines))):
        if match := start.search(lines[pos]):
            pid = int(match[1])
            crash = event_diagnosis("\n".join(lines[pos + 1 :]), bundle, pid)
            return Launch(device, bundle, pid, since, crash=crash) if crash else None
    return None


def launch(device: Emulator, bundle: str) -> Launch:
    entry = component(device, bundle)
    since = device.shell("date", "+%s.%N")
    if not re.fullmatch(r"\d+\.\d+", since):
        raise ReplayError("android_clock", "Cannot determine logcat start time.", 502)
    # Android 11 can wait indefinitely for the first frame of an app that
    # already crashed. Bound this wait, never repeat the launch, and check
    # the process and active window independently if the reply timed out.
    try:
        result = device.shell("am", "start", "-W", "-n", entry, timeout=10)
    except ReplayError as exc:
        if exc.code != "tool_timeout":
            raise
    else:
        if not re.search(r"^Status:\s*(?:ok|timeout)\s*$", result, re.M) or re.search(
            r"^Error(?:\s|:)", result, re.M
        ):
            raise ReplayError(
                "launch_failed", "Activity manager failed to launch this package.", 409
            )
    end = time.monotonic() + 6
    while time.monotonic() < end:
        for pid in device.shell("pidof", bundle, check=False).split():
            if pid.isdigit():
                return Launch(device, bundle, int(pid), since)
        if failed := startup_failure(device, bundle, since):
            return failed
        time.sleep(0.25)
    raise ReplayError("launch_failed", "No live Android app process after launch.", 409)
