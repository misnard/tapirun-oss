"""Owner-defined reservations, local admission and paced data transfer."""

from __future__ import annotations

import asyncio
import datetime as dt
import os
import shutil
import time
from pathlib import Path
from typing import Annotated, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import httpx
import psutil
from pydantic import Field, model_validator

from .._native import backend
from ..common import MIB, ReplayError
from ..models import Model
from . import _leases

_worker = backend or _leases

# Mobile values are reservations for admission. Compute profiles also have hypervisor limits.
PROFILES = {"ios": (2, 3072, 3072), "android": (2, 3072, 4096), "vm": (2, 1024, 1024)}
Day = Annotated[int, Field(ge=1, le=7, strict=True)]
Clock = Annotated[str, Field(pattern=r"^(?:[01][0-9]|2[0-3]):[0-5][0-9]$")]


class Budget(Model):
    cpu: int = Field(default=2, ge=1, le=256, strict=True)
    memory_mib: int = Field(default=4096, ge=1024, le=1048576, strict=True)
    disk_mib: int = Field(default=8192, ge=1024, le=10485760, strict=True)
    reserve_mib: int = Field(default=4096, ge=3072, le=10485760, strict=True)
    network_mib_s: int = Field(default=16, ge=1, le=1024, strict=True)
    sessions: int = Field(default=1, ge=1, le=16, strict=True)
    power: Literal["ac", "battery"] = "ac"
    battery_floor: int = Field(default=30, ge=5, le=100, strict=True)
    active_minutes: int = Field(default=1440, ge=1, le=1440, strict=True)
    days: list[Day] = Field(default_factory=lambda: list(range(1, 8)), min_length=1, max_length=7)
    start: Clock = "00:00"
    end: Clock | Literal["24:00"] = "24:00"
    timezone: str = Field(default="UTC", min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_+/-]+$")

    @model_validator(mode="after")
    def check_window(self):
        if self.start == self.end or len(set(self.days)) != len(self.days):
            raise ValueError("Choose distinct weekdays and a non-empty time window.")
        try:
            ZoneInfo(self.timezone)
        except (ValueError, ZoneInfoNotFoundError) as exc:
            raise ValueError("Use an installed IANA time zone.") from exc
        return self

    def local(self, now: float):
        return dt.datetime.fromtimestamp(now, ZoneInfo(self.timezone))

    def open_at(self, now: float):
        local = self.local(now)
        clock, day = local.strftime("%H:%M"), local.isoweekday()
        if self.start < self.end:
            return day in self.days and self.start <= clock < self.end
        # A Monday 22:00–06:00 window includes early Tuesday, not early Monday.
        return (day in self.days and clock >= self.start) or (
            (day - 2) % 7 + 1 in self.days and clock < self.end
        )

    @property
    def resources(self):
        return self.cpu, self.memory_mib, self.disk_mib

    def fits(self, reservations):
        return _worker.worker_fits(self.sessions, self.resources, reservations)


class OwnerState(Model):
    budget: Budget
    paused: bool
    active_seconds: int = Field(ge=0)
    reason: Literal["paused", "hours", "energy", "battery", "power_unknown", "disk"] | None = None


def power_blocked(budget: Budget):
    try:
        battery = psutil.sensors_battery()
    except (OSError, AttributeError, NotImplementedError):
        return "power_unknown"
    if (
        battery is not None
        and not battery.power_plugged
        and (budget.power == "ac" or battery.percent <= budget.battery_floor)
    ):
        return "battery"
    return None


def lease_lock(root: Path, *, stopping=False):
    """Interlock admission and shutdown independently of the last successful heartbeat."""
    try:
        if backend is not None:
            return backend.WorkerLock(root, stopping)
        return _leases.marker_lock(root, stopping)
    except BlockingIOError as exc:
        if stopping:
            raise ReplayError(
                "worker_busy", "Pause admissions and finish starting or active leases.", 409
            ) from exc
        raise ReplayError("owner_budget", "The worker is stopping.", 409) from exc
    except OSError as exc:
        raise ReplayError("foreign_home", "Check the owner marker.", 409) from exc


class OwnerGuard:
    """A local veto even if the server still has an older inventory.

    Booting guests are held before the first await. Unknown local sessions block
    admissions until reconciliation. No operation on an existing lease is vetoed.
    """

    def __init__(self, root: Path, budget: Budget, db):
        self.root, self.budget, self.db = root, budget, db
        self._leases = _worker.WorkerLeases()
        self.lock = None
        db.execute("""CREATE TABLE IF NOT EXISTS power_meter(
            slot INTEGER PRIMARY KEY CHECK(slot=1),day TEXT,seconds REAL,updated REAL,busy INTEGER)""")

    def meter(self, now):
        today = self.budget.local(now).date()
        row = self.db.execute("SELECT * FROM power_meter WHERE slot=1").fetchone()
        seconds = 0.0
        if row:
            midnight = dt.datetime.combine(
                today, dt.time(), ZoneInfo(self.budget.timezone)
            ).timestamp()
            if row["day"] == str(today):
                seconds = row["seconds"]
            if row["busy"]:
                # Charge elapsed wall time conservatively across sleep or a lost heartbeat.
                seconds += max(0.0, now - max(midnight, row["updated"]))
        self.db.execute(
            "INSERT OR REPLACE INTO power_meter VALUES(1,?,?,?,?)",
            (str(today), seconds, now, self._leases.busy()),
        )
        return int(seconds)

    def state(self, now=None):
        now = time.time() if now is None else now
        b = self.budget
        seconds = self.meter(now)
        paused = (self.root / "paused").exists()
        if paused:
            reason = "paused"
        elif not b.open_at(now):
            reason = "hours"
        elif seconds >= b.active_minutes * 60:
            reason = "energy"
        elif shutil.disk_usage(self.root).free < b.reserve_mib * MIB:
            reason = "disk"
        else:
            reason = power_blocked(b)
        return OwnerState(budget=b, paused=paused, reason=reason, active_seconds=seconds)

    @property
    def pending(self):
        return self._leases.pending

    @property
    def live(self):
        return self._leases.live

    def snapshot(self):
        return self._leases.snapshot()

    def starting(self):
        return self._leases.starting()

    def reconcile(self, sessions, snapshot):
        # Unidentified sessions consume the full budget, without granting ownership.
        self._leases.reconcile({s.id for s in sessions}, snapshot, self.budget.resources)
        self._sync_lock()

    def _sync_lock(self):
        if not self._leases.busy():
            self.close()
        elif self.lock is None:
            self.lock = lease_lock(self.root)

    def close(self):
        if self.lock is not None:
            self.lock.close()
            self.lock = None

    def release(self, sid):
        self._leases.release(sid)
        self._sync_lock()
        self.meter(time.time())

    def _admit(self, jid, requirements):
        b = self.budget
        memory = psutil.virtual_memory()
        host = (
            os.cpu_count() or 1,
            memory.total // MIB,
            memory.available // MIB,
            max(0, shutil.disk_usage(self.root).free // MIB - b.reserve_mib),
        )
        return self._leases.reserve(jid, requirements, b.sessions, b.resources, host)

    def reserve(self, jid, requirements):
        if self.state().reason or not self._admit(jid, requirements):
            raise ReplayError(
                "owner_budget", "The machine owner has paused new leases or reached a limit.", 409
            )
        # No await or local effect before both admission and the process lock succeed.
        try:
            self._sync_lock()
            self.meter(time.time())
        except BaseException:
            self._leases.finish(jid)
            if not self._leases.busy():
                self.close()
            raise

    def finish(self, jid, sid=None):
        self._leases.finish(jid, sid)
        self._sync_lock()
        self.meter(time.time())


class Pacer:
    """One aggregate application payload budget for both directions and all transfers."""

    def __init__(self, mib_s):
        self.rate = mib_s * MIB
        self.lock = asyncio.Lock()

    async def pace(self, count):
        async with self.lock:
            await asyncio.sleep(count / self.rate)


class PacedStream(httpx.AsyncByteStream):
    def __init__(self, stream, pacer):
        self.stream, self.pacer = stream, pacer

    async def __aiter__(self):
        async for part in self.stream:
            for start in range(0, len(part), 65536):
                chunk = part[start : start + 65536]
                await self.pacer.pace(len(chunk))
                yield chunk

    async def aclose(self):
        await self.stream.aclose()


class PacedTransport(httpx.AsyncHTTPTransport):
    def __init__(self, budget):
        super().__init__(trust_env=False)
        self.pacer = Pacer(budget.network_mib_s)

    async def handle_async_request(self, request):
        # Heartbeats and lease control must stay responsive during long transfers.
        path = request.url.path
        bulk = "/jobs/" in path or "/uploads/" in path or "/worker/live/" in path
        if bulk:
            request.stream = PacedStream(request.stream, self.pacer)
        response = await super().handle_async_request(request)
        if bulk:
            response.stream = PacedStream(response.stream, self.pacer)
        return response
