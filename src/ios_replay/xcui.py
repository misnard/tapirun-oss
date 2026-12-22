"""Build once per Xcode/source version and run one UI test per session."""

from __future__ import annotations

import contextlib
import hashlib
import json
import shutil
import signal
import subprocess as sp
import threading
import time
import uuid
from pathlib import Path

from .common import DRIVER_ID, ReplayError, bundle_id, write_json
from .simctl import Device, run, sim, tool_env

SOURCE = Path(__file__).parent / "driver"
_build_lock = threading.Lock()


def build(cache: Path) -> Path:
    version = run("xcodebuild", "-version")
    digest = hashlib.sha256(version.encode())
    for name in sorted(SOURCE.rglob("*")):
        if name.suffix in {".swift", ".pbxproj", ".xcscheme"}:
            digest.update(name.read_bytes())
    folder = cache / digest.hexdigest()[:16]
    products = folder / "derived" / "Build" / "Products"

    with _build_lock:
        stamp = folder / ".built"
        if stamp.exists() and (products / stamp.read_text()).is_file():
            return products / stamp.read_text()
        # Xcode writes a workspace and user data alongside a project. Keep the
        # installed wheel read-only and use our own private build directory.
        shutil.copytree(
            SOURCE,
            folder / "project",
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns("xcuserdata"),
        )
        run(
            "xcodebuild",
            "build-for-testing",
            "-project",
            folder / "project" / "ReplayDriver.xcodeproj",
            "-scheme",
            "ReplayDriver",
            "-destination",
            "generic/platform=iOS Simulator",
            "-derivedDataPath",
            folder / "derived",
            "-quiet",
            timeout=240,
        )
        test_run = next(products.glob("ReplayDriver_*.xctestrun"))
        stamp.write_text(test_run.name)
        return test_run


class Driver:
    def __init__(self, device: Device, cache: Path, work: Path):
        self.device = device
        self.cache = cache
        self.work = work
        self.process: sp.Popen | None = None
        self.box: Path | None = None

    def _mailbox(self) -> Path | None:
        try:
            path = sim("get_app_container", self.device.udid, DRIVER_ID, "data", timeout=5)
        except ReplayError:
            return None
        if not path or self.device.udid not in Path(path).parts:
            return None
        return Path(path) / "Documents" / "ios-replay"

    def _launch(self, target: Path) -> None:
        self.work.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.box = self._mailbox()
        if self.box:
            for name in ("ready", "request.json"):
                (self.box / name).unlink(missing_ok=True)
        result = self.work / f"{uuid.uuid4().hex}.xcresult"
        # XCTest logs keystrokes to stdout. Never expose them in provider logs.
        self.process = sp.Popen(
            [
                "xcodebuild",
                "test-without-building",
                "-xctestrun",
                target,
                "-destination",
                f"id={self.device.udid}",
                "-parallel-testing-enabled",
                "NO",
                "-test-timeouts-enabled",
                "NO",
                "-collect-test-diagnostics",
                "never",
                "-resultBundlePath",
                result,
            ],
            env=tool_env(),
            stdin=sp.DEVNULL,
            stdout=sp.DEVNULL,
            stderr=sp.DEVNULL,
            start_new_session=True,
        )

    def start(self, timeout: float = 150, *, target: Path | None = None) -> None:
        if self.running:
            return
        self.device.require_owned()
        if self.process is not None:
            self.close()
        if target is None:
            target = build(self.cache)
        restarted = False
        deadline = time.monotonic() + timeout
        try:
            self._launch(target)
            while time.monotonic() < deadline:
                status = self.process.poll()
                ready = self.box is not None and (self.box / "ready").is_file()
                if status is not None:
                    # A cold XCTest process can exit before it opens the mailbox. Only
                    # restart a confirmed failed launch, never a request, signal or timeout.
                    if status > 0 and not ready and not restarted:
                        self.close()
                        restarted = True
                        time.sleep(max(0, min(1.0, deadline - time.monotonic())))
                        if time.monotonic() >= deadline:
                            break
                        self.device.require_owned()
                        self._launch(target)
                        continue
                    raise ReplayError(
                        "runner_failed",
                        f"XCTest exited ({status}) before its runner was ready. "
                        "Check Xcode and runtime compatibility.",
                        502,
                    )
                if ready:
                    return
                self.box = self._mailbox()
                if self.box and (self.box / "ready").is_file() and self.process.poll() is None:
                    return
                time.sleep(0.35)
            raise ReplayError("runner_timeout", "Timed out waiting for the XCTest runner.", 504)
        except BaseException:
            self.close()
            raise

    @property
    def running(self) -> bool:
        return (
            self.process is not None
            and self.process.poll() is None
            and self.box is not None
            and (self.box / "ready").is_file()
        )

    def call(self, bundle: str, op: str, **data) -> dict:
        if not self.running:
            raise ReplayError(
                "runner_stopped",
                "The UI runner is unavailable. Restart this session's device.",
                503,
            )
        uid = str(uuid.uuid4()).upper()
        assert self.box is not None
        response = self.box / f"{uid}.json"
        write_json(
            self.box / "request.json", {"id": uid, "bundle": bundle_id(bundle), "op": op, **data}
        )
        deadline = time.monotonic() + (60 if op == "type" else 30)
        while time.monotonic() < deadline:
            if response.is_file():
                try:
                    reply = json.loads(response.read_bytes())
                finally:
                    response.unlink(missing_ok=True)
                if "error" in reply:
                    reason = (
                        "Check that an input field has focus."
                        if op == "type"
                        else reply["error"][:500]
                    )
                    raise ReplayError("ui_failed", reason, 409)
                return reply["result"]
            if self.process.poll() is not None:
                raise ReplayError(
                    "runner_failed",
                    "XCTest stopped. Check app logs and restart the session's device.",
                    502,
                )
            time.sleep(0.015)
        self.close()
        raise ReplayError(
            "ui_timeout", "Command outcome unknown. Inspect before repeating an action.", 504
        )

    def preview(self, bundle: str, width: int, temp: Path) -> tuple[int, int]:
        result = self.call(bundle, "preview", width=width)
        assert self.box is not None
        image = self.box / "preview.jpg"
        try:
            if image.is_symlink() or not image.is_file():
                raise ReplayError("preview_failed", "The runner produced no JPEG preview.", 502)
            shutil.copyfile(image, temp)
        finally:
            image.unlink(missing_ok=True)
        return result["width"], result["height"]

    def close(self) -> None:
        process, box = self.process, self.box
        self.process = self.box = None
        if process and process.poll() is None:
            if box and box.is_dir():
                with contextlib.suppress(OSError):
                    write_json(
                        box / "request.json", {"id": str(uuid.uuid4()), "bundle": "", "op": "quit"}
                    )
            try:
                process.wait(timeout=5)
            except sp.TimeoutExpired:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(timeout=4)
                except sp.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        shutil.rmtree(self.work, ignore_errors=True)
