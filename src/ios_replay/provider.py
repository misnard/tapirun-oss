"""Admission, serialization, cleanup and crash recovery for a private mobile host."""

from __future__ import annotations

import contextlib
import fcntl
import json
import logging
import os
import shutil
import threading
import time
import uuid
from collections import deque
from collections.abc import Iterator
from pathlib import Path

import psutil

from . import simslim
from ._native import backend
from .android.emulator import recover as recover_emulator
from .android.sdk import SDK
from .android.session import AndroidSession
from .catalog import Registry
from .common import MIB, SESSION_ID, ReplayError, write_json
from .config import Limits
from .ios_template import IOSTemplate
from .models import Create
from .session import Session
from .simctl import Device, catalog, choose

log = logging.getLogger(__name__)


class Provider:
    def __init__(self, base: Path, limits: Limits, *, session_builds=False):
        self.registry = Registry(
            {"ios": self._create_ios, "android": self._create_android}, probe=True
        )
        self.base = base.resolve()
        self.limits = limits
        self.session_builds = session_builds
        self.ios_template = IOSTemplate(self.base)
        # Simultaneous cold boots can starve XCTest on a laptop. This bound is
        # independent of how many ready simulators can handle actions at once.
        self.startup = threading.BoundedSemaphore(limits.boots)
        self.sessions: dict[str, Session] = {}
        self.reserved: set[str] = set()
        self.queue: deque[object] = deque()
        self.changed = threading.Condition()
        self.stopping = threading.Event()
        self.worker = threading.Thread(target=self._maintain, name="ios-replay-gc", daemon=True)
        self.file_lock = None

    def start(self) -> None:
        self.base.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.file_lock = (self.base / "daemon.lock").open("a+")
        try:
            fcntl.flock(self.file_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            self.file_lock.close()
            raise ReplayError(
                "daemon_running", "A daemon already manages this directory.", 409
            ) from exc
        self.file_lock.seek(0)
        self.file_lock.truncate()
        self.file_lock.write(str(os.getpid()))
        self.file_lock.flush()
        try:
            self.recover()
            self.worker.start()
        except BaseException:
            self.file_lock.close()
            raise

    def recover(self) -> None:
        # A previous process may have died between simctl create and DELETE.
        # Only a persisted pair (session ID, UDID) can authorize a deletion.
        for path in (self.base / "sessions").glob("*/state.json"):
            sid = path.parent.name
            if not SESSION_ID.fullmatch(sid) or path.parent.is_symlink() or path.is_symlink():
                continue
            try:
                state = json.loads(path.read_text())
                if state["id"] != sid or state.get("state") == "destroyed":
                    continue
                kind = state.get("provider", "ios")
                if kind == "android":
                    if state.get("udid") not in (None, "tapirun-" + sid):
                        continue
                    recover_emulator(path.parent / "work", sid)
                elif kind != "ios":
                    continue
                elif state.get("udid"):
                    device = Device(sid, state["udid"])
                    simslim.restore(device, path.parent / "work")
                    device.delete()
                shutil.rmtree(path.parent / "work", ignore_errors=True)
                write_json(
                    path,
                    {
                        **state,
                        "state": "destroyed",
                        "recording": None,
                        "bundle": None,
                        "recovered": True,
                    },
                )
            except (OSError, ValueError, TypeError, KeyError, psutil.Error, ReplayError) as exc:
                # Do not advertise capacity with a live profiled device outside
                # the ledger. The original host CLI may need to be restored.
                if (path.parent / "work" / "simslim.json").exists():
                    raise ReplayError(
                        "simslim_recovery",
                        "Check simulator ownership and TAPIRUN_IOS_SIMSLIM before restart.",
                        503,
                    ) from exc
                log.warning("Skipped stale session %s after an ownership or cleanup error.", sid)

    def close(self) -> None:
        self.stopping.set()
        with self.changed:
            self.changed.notify_all()
            sessions = list(self.sessions.values())
        if self.worker.is_alive():
            self.worker.join()
        for session in sessions:
            with session.lock:
                if session.state != "destroyed":
                    try:
                        self._release(session)
                    except Exception:
                        log.exception("Could not release %s at shutdown.", session.id)
        try:
            self.ios_template.clear()
        except Exception:
            log.exception("Could not release the iOS template at shutdown.")
        if self.file_lock:
            self.file_lock.close()

    def _warm_ready(self, item):
        return (
            item.state == "ready"
            and time.monotonic() - item.last_use < self.limits.idle
            and time.time() - item.created < self.limits.lifetime
            and item.driver
            and item.driver.running
        )

    def _admit(
        self,
        wait: float,
        *,
        reserve: bool = False,
        match: tuple[str, str] | None = None,
        android: bool = False,
        snapshot: bool = False,
    ) -> Session:
        deadline = time.monotonic() + wait
        ticket = object()
        with self.changed:
            if backend is not None:
                ready = backend.mobile_wait(
                    self, ticket, (wait, deadline), match, android, snapshot, time.monotonic
                )
                if ready is not None:
                    return ready
                return self._allocate(reserve, android, snapshot)

            def available():
                if match is None:
                    return None
                # Prefer the largest remaining lifetime. An expired simulator
                # awaiting the next sweep must not hide a second ready match.
                for candidate in sorted(
                    (self.sessions[sid] for sid in self.reserved),
                    key=lambda item: item.created,
                    reverse=True,
                ):
                    if (candidate.provider_name == "android") != android or bool(
                        candidate.meta.get("snapshot")
                    ) != snapshot:
                        continue
                    if (
                        candidate.meta.get("image" if android else "ios"),
                        candidate.meta.get("model"),
                    ) == match and self._warm_ready(candidate):
                        return candidate
                return None

            full = self.queue or (len(self.sessions) >= self.limits.capacity and not available())
            if full and (not wait or len(self.queue) >= self.limits.queue):
                raise ReplayError(
                    "capacity",
                    "No free session. Retry with wait_seconds or release a device.",
                    429,
                )
            self.queue.append(ticket)
            try:
                while True:
                    if self.queue[0] is ticket and not self.stopping.is_set():
                        candidate = available()
                        if candidate and candidate.lock.acquire(blocking=False):
                            try:
                                if self._warm_ready(candidate):
                                    self.reserved.remove(candidate.id)
                                    candidate.last_use = time.monotonic()
                                    return candidate
                            except BaseException:
                                candidate.lock.release()
                                raise
                            candidate.lock.release()
                        if len(self.sessions) < self.limits.capacity:
                            break
                    if self.stopping.is_set():
                        raise ReplayError("stopping", "The daemon is shutting down.", 503)
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise ReplayError(
                            "queue_timeout", "No slot before the requested deadline.", 429
                        )
                    self.changed.wait(left)
                return self._allocate(reserve, android, snapshot)
            finally:
                self.queue.remove(ticket)
                self.changed.notify_all()

    def _allocate(self, reserve, android, snapshot) -> Session:
        # Keep the condition locked until the new session occupies its slot.
        if self.stopping.is_set():
            raise ReplayError("stopping", "The daemon is shutting down.", 503)
        if shutil.disk_usage(self.base).free < 3 * 1024 * MIB:
            raise ReplayError("low_disk", "Less than 3 GiB free on the host.", 507)
        factory = AndroidSession if android else Session
        options = {"snapshot": snapshot, "disk_limit": self.limits.android_disk} if android else {}
        session = factory(
            self.base,
            uuid.uuid4().hex,
            byte_limit=self.limits.storage,
            record_limit=self.limits.recording,
            **options,
        )
        if self.session_builds:
            # The normal lease cleanup and crash recovery already own this
            # private tree. Never adopt or purge a pre-existing SDK cache.
            session.cache = session.work / "driver-build"
        session.lock.acquire()
        self.sessions[session.id] = session
        if reserve:
            self.reserved.add(session.id)
        return session

    @contextlib.contextmanager
    def boot_slot(self) -> Iterator[None]:
        if not self.startup.acquire(timeout=300):
            raise ReplayError("boot_queue_timeout", "Another simulator is still starting.", 504)
        try:
            if self.stopping.is_set():
                raise ReplayError("stopping", "The daemon is shutting down.", 503)
            yield
        finally:
            self.startup.release()

    def cool(self) -> dict:
        with self.changed:
            sessions = [self.sessions[sid] for sid in self.reserved]
        released = 0
        for session in sessions:
            with session.lock:
                with self.changed:
                    if session.id not in self.reserved:
                        continue
                    session.state = "closing"
                self._release(session)
                released += 1
        self.ios_template.clear()
        return {"released": released}

    def create(self, spec: Create, *, reserve: bool = False) -> dict:
        return self.registry.create(spec, reserve=reserve)

    def _create_ios(self, spec: Create, *, reserve: bool = False) -> dict:
        runtime, model = choose(catalog(), spec.model, spec.ios)
        return self._provision(spec, runtime, model, reserve=reserve)

    def _create_android(self, spec: Create, *, reserve: bool = False) -> dict:
        runtime, model = SDK.detect().choose(spec.model, spec.android)
        return self._provision(spec, runtime, model, reserve=reserve)

    def _provision(self, spec: Create, runtime: dict, model: dict, *, reserve: bool) -> dict:
        start = time.monotonic()
        android = spec.provider == "android"
        session = self._admit(
            spec.wait_seconds,
            reserve=reserve,
            match=None if reserve else (runtime["id" if android else "version"], model["name"]),
            android=android,
            snapshot=spec.snapshot,
        )
        try:
            if session.state == "ready":
                session.journal.record("claim")
                return {
                    **session.info(),
                    "prewarmed": True,
                    "queue_ms": round((time.monotonic() - start) * 1000),
                }
            with self.boot_slot():
                queued_ms = round((time.monotonic() - start) * 1000)
                if reserve and not android and self.ios_template.enabled():
                    info = session.provision(runtime, model, clone=self.ios_template.clone)
                else:
                    info = session.provision(runtime, model)
                if reserve:
                    return {
                        k: info[k]
                        for k in ("provider", "model", "android" if android else "ios", "ready_ms")
                    }
                return {**info, "queue_ms": queued_ms}
        except BaseException:
            self._release(session)
            raise
        finally:
            session.lock.release()
            if reserve:
                with self.changed:
                    self.changed.notify_all()

    def _release(self, session: Session) -> dict:
        result = session.destroy()
        with self.changed:
            self.reserved.discard(session.id)
            self.sessions.pop(session.id, None)
            self.changed.notify_all()
        return result

    def get(self, sid: str) -> Session:
        with self.changed:
            if sid in self.reserved or sid not in self.sessions:
                raise ReplayError("unknown_session", "Session not found or already released.", 404)
            return self.sessions[sid]

    @contextlib.contextmanager
    def use(self, sid: str) -> Iterator[Session]:
        session = self.get(sid)
        if not session.lock.acquire(timeout=3):
            raise ReplayError(
                "session_busy", "Another operation is in progress on this device.", 409
            )
        try:
            if session.state in ("closing", "destroyed"):
                raise ReplayError("session_closed", "This device was released.", 410)
            previous_exit = session.exit_event
            try:
                yield session
            except ReplayError as exc:
                # A crash discovered by this operation already has a detailed
                # exit event. Keep unrelated errors and subsequent attempts.
                event = session.exit_event
                if event is None or event is previous_exit or event["error"]["code"] != exc.code:
                    session.journal.record("error", error=exc.payload()["error"])
                if session.active:
                    with contextlib.suppress(ReplayError):
                        session.diagnostics()
                raise
        finally:
            session.last_use = time.monotonic()
            session.lock.release()

    def destroy(self, sid: str) -> dict:
        session = self.get(sid)
        if not session.lock.acquire(timeout=3):
            raise ReplayError("session_busy", "Wait for the current operation to finish.", 409)
        try:
            if session.state == "destroyed":
                return session.info()
            return self._release(session)
        finally:
            session.lock.release()

    def list(self) -> dict:
        with self.changed:
            sessions = [s.info() for s in self.sessions.values() if s.id not in self.reserved]
            return {
                "sessions": sessions,
                "capacity": self.limits.capacity,
                "queued": len(self.queue),
                "reserved": len(self.reserved),
                "warm_profiles": [
                    {
                        "provider": s.provider_name,
                        **{
                            k: s.meta[k]
                            for k in ("model", "ios", "android", "image", "snapshot")
                            if k in s.meta
                        },
                    }
                    for s in self.sessions.values()
                    if s.id in self.reserved and self._warm_ready(s)
                ],
            }

    def files(self, sid: str) -> Path:
        if not SESSION_ID.fullmatch(sid):
            raise ReplayError("invalid_session", "Invalid session ID.")
        path = self.base / "sessions" / sid / "files"
        if not path.is_dir() or path.parent.is_symlink() or path.is_symlink():
            raise ReplayError("unknown_session", "No retained files for this session.", 404)
        return path

    def stats(self) -> dict:
        memory = psutil.virtual_memory()
        return {
            **self.list(),
            "cpu_percent": psutil.cpu_percent(interval=0.15),
            "cpu_count": psutil.cpu_count(),
            "memory_available_mib": memory.available // MIB,
            "memory_total_mib": memory.total // MIB,
            "disk_free_mib": shutil.disk_usage(self.base).free // MIB,
            "daemon_rss_mib": psutil.Process().memory_info().rss // MIB,
        }

    def _maintain(self) -> None:
        while not self.stopping.wait(self.limits.sweep_interval):
            try:
                self.sweep()
            except Exception:
                log.exception("Maintenance failed. Will retry.")

    def sweep(self) -> None:
        with self.changed:
            sessions = list(self.sessions.values())
        for s in sessions:
            if not s.lock.acquire(blocking=False):
                continue
            try:
                if backend is not None:
                    backend.mobile_maintain(self, s, time.monotonic(), time.time())
                    continue
                if s.state == "destroyed":
                    continue
                expired = (
                    time.monotonic() - s.last_use >= self.limits.idle
                    or time.time() - s.created >= self.limits.lifetime
                )
                if s.state == "closing" or expired or s.over_quota():
                    s.journal.record("cleanup", reason="expired" if expired else "quota_or_retry")
                    self._release(s)
                elif s.recorder and s.recorder.elapsed >= self.limits.recording:
                    s.stop_recording()
                elif s.active:
                    s.diagnostics()
            except Exception:
                log.exception("Cleanup deferred for session %s.", s.id)
            finally:
                s.lock.release()
        try:
            self.ios_template.clear(idle=self.limits.idle)
        except (OSError, ReplayError):
            log.warning("Cleanup deferred for the iOS template.")
        if self.limits.retention:
            threshold = time.time() - self.limits.retention
            for path in (self.base / "sessions").glob("*/state.json"):
                if (
                    not SESSION_ID.fullmatch(path.parent.name)
                    or path.parent.is_symlink()
                    or path.is_symlink()
                ):
                    continue
                try:
                    if path.stat().st_mtime < threshold:
                        data = json.loads(path.read_text())
                        if data.get("state") == "destroyed" and data.get("id") == path.parent.name:
                            shutil.rmtree(path.parent)
                except (ValueError, OSError):
                    log.warning("Could not expire retained session %s.", path.parent.name)
