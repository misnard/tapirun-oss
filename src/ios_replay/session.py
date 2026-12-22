"""Lifecycle and UI operations for one serialized simulator lease."""

from __future__ import annotations

import contextlib
import shutil
import tempfile
import threading
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from itertools import chain
from pathlib import Path
from typing import BinaryIO

from PIL import Image

from . import simslim, xcui
from ._native import backend
from .accessibility import UI, compact, viewport
from .apps import MAX_PRODUCT, extract
from .common import MIB, SESSION_ID, ReplayError, bundle_id, write_json
from .diagnostics import Launch
from .journal import Journal, describe
from .models import (
    Action,
    Appearance,
    Capture,
    Location,
    Permission,
    Recording,
    Replay,
    Rotate,
    Text,
    Wait,
)
from .simctl import Device, sim
from .video import Recorder
from .xcui import Driver


class Session:
    provider_name = "ios"
    recorder_type = Recorder
    machine_home: Path | None = None

    def __init__(
        self, base: Path, sid: str, *, byte_limit: int = 2048 * MIB, record_limit: int = 300
    ):
        if not SESSION_ID.fullmatch(sid):
            raise ReplayError("invalid_session", "Invalid session ID.")
        self.id = sid
        self.folder = base / "sessions" / sid
        self.folder.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.work = self.folder / "work"
        self.work.mkdir(mode=0o700)
        self.cache = base / "cache"
        self.journal = Journal(self.folder)
        self.files = self.journal.files
        self.lock = threading.Lock()
        self.created = time.time()
        self.last_use = time.monotonic()
        self.state = "creating"
        self.device: Device | None = None
        self.driver: Driver | None = None
        self.active: Launch | None = None
        self.apps: dict[str, Path] = {}
        self.streams: list[Path] = []
        self.exit_event: dict | None = None
        self.meta: dict = {}
        self.byte_limit = byte_limit
        self.captures = 0
        self.orientation = "portrait"
        self.record_limit = record_limit
        self.recorder: Recorder | None = None
        self.recordings = 0
        self.save()

    def info(self) -> dict:
        return {
            "id": self.id,
            "provider": self.provider_name,
            "state": self.state,
            "created": self.created,
            "recording": self.recorder.tag if self.recorder else None,
            "bundle": self.active.bundle if self.active else None,
            **self.meta,
        }

    def save(self) -> None:
        write_json(
            self.folder / "state.json",
            {**self.info(), "udid": self.device.udid if self.device else None},
        )

    def provision(
        self, runtime: dict, model: dict, *, clone: Callable[[str, str, str], Device] | None = None
    ) -> dict:
        start = time.monotonic()
        self.meta = {"model": model["name"], "ios": runtime["version"]}
        slim = simslim.executable(runtime["version"]) is not None
        self.device = (clone or Device.create)(self.id, model["id"], runtime["id"])
        self.save()
        self.journal.record("create", start, cloned=clone is not None, simslim=slim, **self.meta)
        self.driver = Driver(self.device, self.cache, self.work / "runner")
        self.boot()
        self.meta["ready_ms"] = round((time.monotonic() - start) * 1000)
        self.save()
        return self.info()

    def boot(self) -> dict:
        start = time.monotonic()
        if self.state == "ready" and self.driver.running:
            return self.info()
        if self.provider_name == "ios" and self.state == "creating":
            # XCTest targets a generic simulator. Compile while CoreSimulator starts,
            # joining even on boot failure before lease cleanup can remove the cache.
            with ThreadPoolExecutor(max_workers=1, thread_name_prefix="xcui-build") as pool:
                target = pool.submit(xcui.build, self.cache)
                slim = simslim.activate(self.device, self.work)
                if not slim:
                    self.device.boot()
                self.meta["boot_ms"] = round((time.monotonic() - start) * 1000)
                built = target.result()
            self.driver.start(target=built)
        else:
            self.device.boot()
            self.meta["boot_ms"] = round((time.monotonic() - start) * 1000)
            self.driver.start()
        self.meta["runner_ms"] = round((time.monotonic() - start) * 1000) - self.meta["boot_ms"]
        self.state = "ready"
        self.last_use = time.monotonic()
        self.save()
        self.journal.record("boot", start, **self.meta)
        return self.info()

    def require_ready(self) -> None:
        if self.state != "ready":
            raise ReplayError("not_booted", "Boot this session's device first.", 409)

    def usage(self) -> int:
        if backend is not None:
            return backend.session_usage(self.folder, self.streams, self.machine_home, False)
        used = 0
        shared = set()
        for path in chain(self.folder.rglob("*"), self.streams):
            if self.machine_home and path.is_relative_to(self.machine_home):
                continue
            # XCTest updates its result bundle concurrently with quota checks.
            with contextlib.suppress(FileNotFoundError):
                if not path.is_symlink() and path.is_file():
                    info = path.stat()
                    # A file pinned by one or more downloads occupies space once.
                    if info.st_nlink > 1:
                        key = (info.st_dev, info.st_ino)
                        if key in shared:
                            continue
                        shared.add(key)
                    used += info.st_size
        return used

    def over_quota(self) -> bool:
        return self.usage() > self.byte_limit

    def check_space(self, reserve: int = 0) -> None:
        if (
            self.usage() + reserve > self.byte_limit
            or shutil.disk_usage(self.folder).free < reserve + 1024 * MIB
        ):
            raise ReplayError(
                "storage_limit", "Session quota or minimum free disk space reached.", 507
            )

    def install(self, source: BinaryIO, *, reserve: int = 0) -> dict:
        self.require_ready()
        start = time.monotonic()
        self.check_space(reserve)
        budget = min(
            MAX_PRODUCT,
            self.byte_limit - self.usage() - reserve,
            shutil.disk_usage(self.folder).free - 1024 * MIB,
        )
        with tempfile.TemporaryDirectory(dir=self.work) as temp:
            path, bundle = extract(source, Path(temp), max(0, budget))
            self.check_space(reserve)
            if self.active and self.active.bundle == bundle:
                self._end_active()
            sim("install", self.device.udid, path, timeout=120)
            saved = self.work / f"{uuid.uuid4().hex}.app"
            path.rename(saved)
            previous = self.apps.get(bundle)
            self.apps[bundle] = saved
            if previous:
                shutil.rmtree(previous)
        self.journal.record("install", start, bundle=bundle)
        return {"bundle": bundle}

    def _end_active(self) -> None:
        if self.active:
            if self.active.status()["state"] == "running":
                sim("terminate", self.device.udid, self.active.bundle)
                self.active.stopped = True
            self.logs(100, False)
            self.active = None

    def launch(self, bundle: str) -> dict:
        self.require_ready()
        bundle_id(bundle)
        start = time.monotonic()
        if self.active and self.active.bundle == bundle:
            self._end_active()
        # Simulator processes can silently discard redirects into /private/tmp.
        # These private files follow the verified device, including after daemon failure.
        prefix = self.device.data_path() / f"tapirun-{uuid.uuid4().hex}"
        stdout, stderr = prefix.with_suffix(".out"), prefix.with_suffix(".err")
        for path in (stdout, stderr):
            path.touch(mode=0o600, exist_ok=False)
            self.streams.append(path)
        started = time.time()
        message = sim(
            "launch",
            "--terminate-running-process",
            f"--stdout={stdout}",
            f"--stderr={stderr}",
            self.device.udid,
            bundle,
            timeout=45,
        )
        pid = int(message.rsplit(":", 1)[1].strip())
        self.active = Launch(self.device.udid, bundle, pid, started, stdout, stderr)
        self.exit_event = None
        self.save()
        try:
            foreground = self.driver.call(bundle, "await_foreground")
            self.meta["name"] = foreground.get("name") or bundle
            self.save()
        except ReplayError:
            self.diagnostics()
            raise
        self.journal.record("launch", start, bundle=bundle, pid=pid)
        return {"bundle": bundle, "pid": pid}

    def stop(self, bundle: str | None = None) -> dict:
        self.require_ready()
        start = time.monotonic()
        target = bundle_id(bundle) if bundle else self.current().bundle
        if self.active and self.active.bundle == target:
            self._end_active()
        else:
            sim("terminate", self.device.udid, target)
        self.save()
        self.journal.record("stop", start, bundle=target)
        return {"bundle": target, "stopped": True}

    def reset(self, bundle: str | None = None) -> dict:
        self.require_ready()
        start = time.monotonic()
        target = bundle_id(bundle) if bundle else self.current().bundle
        if target not in self.apps:
            raise ReplayError(
                "not_installed", "Reset requires an app uploaded to this session.", 409
            )
        if self.active and self.active.bundle == target:
            self._end_active()
        sim("uninstall", self.device.udid, target, timeout=60)
        sim("install", self.device.udid, self.apps[target], timeout=120)
        self.journal.record("reset", start, bundle=target)
        return self.launch(target)

    def uninstall(self, bundle: str) -> dict:
        self.require_ready()
        target = bundle_id(bundle)
        if target not in self.apps:
            raise ReplayError("not_installed", "Only uploads to this session can be removed.", 409)
        start = time.monotonic()
        if self.active and self.active.bundle == target:
            self._end_active()
        sim("uninstall", self.device.udid, target, timeout=60)
        shutil.rmtree(self.apps.pop(target))
        self.journal.record("uninstall", start, bundle=target)
        self.save()
        return {"bundle": target}

    def current(self) -> Launch:
        if not self.active:
            raise ReplayError("no_application", "Launch an application first.", 409)
        return self.active

    def diagnostics(self) -> dict:
        current = self.current()
        data = current.status()
        if data["state"] in {"crashed", "unexpected_exit", "anr"}:
            crash = data["crash"]
            message = "Process exited without a confirmed crash."
            if crash:
                message = (
                    " · ".join(str(crash[k]) for k in ("type", "signal", "reason") if crash.get(k))
                    or "iOS crash report received."
                )
            error = {"code": data["state"], "message": message}
            if self.exit_event is None:
                self.exit_event = self.journal.record(
                    "exit", bundle=current.bundle, pid=current.pid, error=error, crash=crash
                )
            elif crash and self.exit_event.get("crash") != crash:
                # macOS may deliver the IPS after the process has disappeared.
                # Keep one failure at its original time and append the new evidence.
                self.exit_event.update(error=error, crash=crash)
                self.journal.record(
                    "diagnosis", bundle=current.bundle, pid=current.pid, crash=crash
                )
        return data

    def logs(self, lines: int = 100, unified: bool = False) -> dict:
        self.diagnostics()
        data = self.current().logs(lines, unified)
        write_json(self.files / "logs.json", data)
        return data

    def ui(self) -> UI:
        self.require_ready()
        status = self.diagnostics()
        if status["state"] != "running":
            raise ReplayError(
                status["state"], "Application is no longer running. Collect logs for details.", 409
            )
        return UI(self.driver, self.active.bundle)

    def inspect(self, full: bool = False, limit: int = 80) -> dict:
        start = time.monotonic()
        root = self.ui().snapshot()
        self.journal.record("inspect", start, full=full)
        return {"root": root} if full else compact(root, limit)

    def screenshot(self, step: Capture) -> dict:
        self.require_ready()
        # Avoid compressing a native PNG only to decode and re-encode a preview.
        # simctl's BMP is lossless and temporary. Native PNGs stay byte-for-byte intact.
        turn = None
        if self.orientation != "portrait" and self.active:
            with contextlib.suppress(ReplayError):
                width, height = viewport(self.ui().snapshot())
                if width > height:
                    turn = (
                        Image.Transpose.ROTATE_90
                        if self.orientation == "left"
                        else Image.Transpose.ROTATE_270
                    )
        native = step.format == "png" and not step.width and turn is None
        self.check_space((16 if native else 32) * MIB)
        self.captures += 1
        ext = "jpg" if step.format == "jpeg" else "png"
        dest = self.files / f"screen-{self.captures:04d}.{ext}"
        codec = "png" if native else "bmp"
        temp = self.work / f"capture.{codec}"
        preview = self.work / f"preview.{ext}"
        try:
            if (
                step.format == "jpeg"
                and step.width
                and step.width <= 1024
                and self.active
                and self.driver.running
            ):
                try:
                    size = self.driver.preview(self.active.bundle, step.width, preview)
                    preview.replace(dest)
                    return {"artifact": describe(dest), "width": size[0], "height": size[1]}
                except ReplayError as exc:
                    # A screenshot is read-only. simctl also works outside a foreground app.
                    if exc.code not in {"ui_failed", "preview_failed"}:
                        raise
            sim("io", self.device.udid, "screenshot", f"--type={codec}", "--mask=ignored", temp)
            with Image.open(temp) as image:
                size = image.size
                if not native:
                    rgb = image.convert("RGB")
                    if turn is not None and image.height > image.width:
                        rgb = rgb.transpose(turn)
                        size = rgb.size
                    if step.width and step.width < rgb.width:
                        size = (step.width, round(rgb.height * step.width / rgb.width))
                        rgb = rgb.resize(size, Image.Resampling.LANCZOS)
                    if step.format == "jpeg":
                        rgb.save(preview, quality=88)
                    else:
                        rgb.save(preview)
            (temp if native else preview).replace(dest)
            return {"artifact": describe(dest), "width": size[0], "height": size[1]}
        finally:
            temp.unlink(missing_ok=True)
            preview.unlink(missing_ok=True)

    def action(self, step: Action) -> dict:
        start = time.monotonic()
        wall = time.time()
        if backend is not None:
            return backend.mobile_action(self, step, start, wall)
        if self.recorder:
            if self.recorder.elapsed >= self.record_limit:
                raise ReplayError("recording_limit", "Stop the recording before continuing.", 409)
            if (
                len(self.journal.events) - self.recorder.event_index >= 200
                and sum("step" in e for e in self.journal.events[self.recorder.event_index :])
                >= 200
            ):
                raise ReplayError("step_limit", "Stop this recording after 200 actions.", 409)
        self.require_ready()
        data = self.perform(step)
        return self.record_action(step, data, start, wall)

    def perform(self, step: Action) -> dict:
        data = {}
        if isinstance(step, Appearance):
            sim("ui", self.device.udid, "appearance", step.mode)
        elif isinstance(step, Location):
            args = (
                ["clear"] if step.latitude is None else ["set", f"{step.latitude},{step.longitude}"]
            )
            sim("location", self.device.udid, *args)
        elif isinstance(step, Permission):
            sim("privacy", self.device.udid, step.action, step.service, bundle_id(step.bundle))
        elif isinstance(step, Rotate):
            self.ui()
            self.driver.call(self.active.bundle, "rotate", text=step.orientation)
            self.orientation = step.orientation
        else:
            data = self.screenshot(step) if isinstance(step, Capture) else self.ui().perform(step)
        return data

    def record_action(self, step: Action, data: dict, start: float, wall: float) -> dict:
        command = step.model_dump(exclude_none=True, exclude_defaults=True)
        if isinstance(step, Text) and step.sensitive:
            command.pop("text")
        details = {"step": command}
        if "touch" in data:
            details["touch"] = data["touch"]
            details["input_delay_ms"] = max(0, round((data.get("started", wall) - wall) * 1000))
        if isinstance(step, Capture):
            # A requested width is a ceiling. Preserve it for replay on larger
            # devices, but record the dimensions of the actual file separately.
            details["file"] = data["artifact"]["name"]
            details["width"] = data["width"]
            details["height"] = data["height"]
        event = self.journal.record(step.op, start, **details)
        data.pop("started", None)
        return {"op": step.op, "duration_ms": event["duration_ms"], **data}

    def start_recording(self, options: Recording) -> dict:
        self.require_ready()
        if self.recorder:
            raise ReplayError("recording_active", "A recording is already in progress.", 409)
        self.check_space(32 * MIB)
        self.recordings += 1
        bundle = self.active.bundle if self.active else None
        recorder = self.recorder_type(self.device, self.journal, bundle, options, self.recordings)
        result = recorder.start()
        self.recorder = recorder
        self.save()
        return result

    def stop_recording(self) -> dict:
        if not self.recorder:
            raise ReplayError("not_recording", "Start a recording first.", 409)
        recorder = self.recorder
        try:
            result = recorder.finish()
        finally:
            self.recorder = None
            self.save()
        return result

    def replay(self, plan: Replay) -> dict:
        options = Recording(canvas=plan.canvas, touches=plan.touches, trim_idle=plan.trim_idle)
        if backend is not None:
            return backend.mobile_replay(self, plan, options, time.sleep)
        app = self.current().bundle
        if plan.scenario.bundle and plan.scenario.bundle != app:
            raise ReplayError("wrong_application", "Launch the scenario's app first.", 409)
        self.start_recording(options)
        try:
            for index, step in enumerate(plan.scenario.steps):
                step_number = index + 1
                delay = (
                    min(step.pause_ms, 30000)
                    if plan.preserve_delays
                    else (0 if isinstance(step, Wait) else plan.pace_ms)
                )
                if self.recorder.elapsed + delay / 1000 >= self.record_limit:
                    raise ReplayError("recording_limit", "Scenario exceeds recording limit.", 409)
                time.sleep(delay / 1000)
                self.check_space()
                self.action(step)
            time.sleep(0.9)
        except Exception as exc:
            self._replay_failed(step_number, exc)
            raise
        return self.stop_recording()

    def _replay_failed(self, step_number, exc) -> None:
        try:
            self.journal.record(
                "replay_failed",
                step_number=step_number,
                error={"code": getattr(exc, "code", "replay_failed"), "message": str(exc)[:500]},
            )
        finally:
            with contextlib.suppress(Exception):
                self.stop_recording()
        if isinstance(exc, ReplayError):
            raise ReplayError(exc.code, f"Step {step_number}: {exc}", exc.status) from exc

    def shutdown(self) -> dict:
        if self.recorder:
            raise ReplayError("recording_active", "Stop the recording before shutdown.", 409)
        start = time.monotonic()
        if self.active:
            self.logs()
        self.driver.close()
        self.device.shutdown()
        self.active = None
        self.state = "shutdown"
        self.save()
        self.journal.record("shutdown", start)
        return self.info()

    def destroy(self) -> dict:
        start = time.monotonic()
        self.state = "closing"
        self.save()
        if self.recorder:
            self.recorder.abort()
            self.recorder = None
            self.journal.record("record_aborted")
        if self.active:
            with contextlib.suppress(OSError, ReplayError):
                self.logs()
        if self.driver:
            self.driver.close()
        if self.device:
            if self.provider_name == "ios":
                simslim.restore(self.device, self.work)
            self.device.delete()
        self.active = None
        self.state = "destroyed"
        self.journal.record("destroy", start)
        self.journal.flush()
        self.save()
        shutil.rmtree(self.work, ignore_errors=True)
        return self.info()
