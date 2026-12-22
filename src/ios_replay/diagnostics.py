"""Per-launch stdout/stderr and simulator-scoped termination evidence."""

from __future__ import annotations

import json
import os
import re
import stat
import time
from dataclasses import dataclass
from pathlib import Path

import psutil

from .common import MIB, ReplayError
from .simctl import sim

REPORTS = Path.home() / "Library/Logs/DiagnosticReports"
FATAL = re.compile(
    r"Fatal error:|Assertion failed:|Terminating app due to uncaught exception|EXC_BAD_ACCESS|SIGABRT",
    re.I,
)


def tail(path: Path, size: int = 64 * 1024) -> str:
    try:

        def private_file(name, flags):
            return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

        with open(path, "rb", opener=private_file) as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                return ""
            f.seek(max(0, info.st_size - size))
            return f.read(size).decode(errors="replace")
    except OSError:
        return ""


def find_report(
    udid: str, bundle: str, pid: int, started: float, directory: Path = REPORTS
) -> dict | None:
    """Never export raw host crash reports, which can include unrelated private data."""
    for path in directory.glob("*.ips"):
        try:
            meta = path.stat()
            if meta.st_mtime < started - 1 or meta.st_size > 16 * MIB or path.is_symlink():
                continue
            with path.open(errors="replace") as stream:
                header = stream.readline(16384)
                if bundle not in header:
                    continue
                report = json.load(stream)
            if (
                report.get("pid") != pid
                or report.get("coalitionName") != f"com.apple.CoreSimulator.SimDevice.{udid}"
                or report.get("bundleInfo", {}).get("CFBundleIdentifier") != bundle
            ):
                continue
            exception = report.get("exception", {})
            return {
                "source": "ips",
                "type": exception.get("type"),
                "signal": exception.get("signal"),
                "reason": report.get("termination", {}).get("indicator"),
                "time": report.get("captureTime"),
            }
        except (OSError, ValueError, TypeError, AttributeError):
            continue
    return None


@dataclass
class Launch:
    udid: str
    bundle: str
    pid: int
    started: float
    output: Path
    stderr: Path
    stopped: bool = False
    crash: dict | None = None

    def status(self) -> dict:
        state = "running"
        try:
            process = psutil.Process(self.pid)
            running = (
                process.create_time() <= self.started + 30
                and process.status() != psutil.STATUS_ZOMBIE
            )
        except psutil.NoSuchProcess:
            running = False
        except psutil.AccessDenied:
            running = psutil.pid_exists(self.pid)
        if self.stopped:
            state = "stopped"
        elif not running:
            if not self.crash or self.crash.get("source") != "ips":
                report = find_report(self.udid, self.bundle, self.pid, self.started)
                if report:
                    self.crash = report
                elif FATAL.search(tail(self.stderr)):
                    self.crash = {
                        "source": "stderr",
                        "reason": "Fatal diagnostic followed by process exit",
                    }
            state = "crashed" if self.crash else "unexpected_exit"
        return {"bundle": self.bundle, "pid": self.pid, "state": state, "crash": self.crash}

    def logs(self, lines: int, unified: bool) -> dict:
        text = tail(self.output) + "\n" + tail(self.stderr)
        warning = None
        if unified:
            # The PID comes from simctl launch, never from an HTTP parameter.
            seconds = max(1, min(60, int(time.time() - self.started) + 1))
            try:
                text += (
                    "\n"
                    + sim(
                        "spawn",
                        self.udid,
                        "log",
                        "show",
                        "--style",
                        "compact",
                        "--last",
                        f"{seconds}s",
                        "--process",
                        str(self.pid),
                        timeout=15,
                    )[-128 * 1024 :]
                )
            except ReplayError as exc:
                warning = str(exc)
        result = {**self.status(), "lines": text.strip().splitlines()[-lines:]}
        if warning:
            result["warning"] = warning
        return result
