"""Private Compute lifecycle, bounded per-command output and lease expiry."""

from __future__ import annotations

import contextlib
import secrets
import shutil
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import psutil

from .._native import backend
from ..common import MIB, ReplayError
from ..compute import Command, Identifier, Lease, Machine, VMSize
from ..config import Limits
from ..models import Create, Model
from . import _runtime
from .driver import KVM, VZ, profile, unknown
from .image import Image
from .ownership import Ownership
from .qualify import qualify

runtime = backend or _runtime
MODEL = "debian-13-arm64"


class CommandInfo(Model):
    id: Identifier
    argv: list[str]
    cwd: str
    started: float
    status: Literal["running", "exited", "failed", "unknown"] = "running"
    code: int | None = None
    error: str | None = None
    timed_out: bool = False
    cancelled: bool = False
    truncated: bool = False


class Output(Model):
    command: CommandInfo
    stdout_b64: str
    stderr_b64: str
    stdout_next: int
    stderr_next: int
    done: bool


class Status(Model):
    id: Identifier
    state: Literal["ready", "busy"]
    machine: Machine
    boot_id: str
    remaining_seconds: int
    expires_at: float
    operation: str | None
    command: CommandInfo | None
    snapshot: Identifier | None


class Checkpoint(Model):
    id: Identifier


@dataclass
class Slot:
    owner: Lease
    created: float
    deadline: float
    boot_ms: int
    idle: int
    cpu: int = 2
    state: object = field(init=False)
    jobs: object = field(init=False)

    def __post_init__(self):
        self.jobs = runtime.VmJobs()
        self.state = runtime.VmLease(
            self.owner.organization, self.owner.session, self.deadline, self.idle, time.monotonic()
        )

    @property
    def busy(self):
        return self.state.busy

    @property
    def remaining(self):
        return self.state.remaining(time.monotonic())

    def brief(self, machine):
        return {
            "id": self.owner.session,
            "provider": "vm",
            "created": self.created,
            "model": MODEL if machine.arch == "aarch64" else "debian-13-x86_64",
            "state": "closing" if self.state.closing else "busy" if self.busy else "ready",
            "bundle": None,
            "recording": None,
            "image": machine.image_sha256,
            "ready_ms": self.boot_ms,
        }


def missing():
    return ReplayError("unknown_session", "Session unavailable.", 404)


class Node:
    def __init__(self, root: Path, image: Image, limits: Limits):
        self.root, self.image, self.limits = root, image, limits
        self.machine = profile(image, limits.lifetime)
        self.lock = threading.Condition()
        self.stopping = threading.Event()
        self.slots: dict[str, Slot] = {}
        self.capacity = runtime.VmCapacity()
        self.probe = None

    def start(self):
        self.state = Ownership(self.root)
        try:
            self.state.recover(self.limits.retention)
            self.driver = (KVM if self.image.engine == "kvm" else VZ)(self.state, self.image)
            self.headroom()
            self.probe = qualify(self.driver, self.machine)
            self.sweeper = threading.Thread(target=self._sweep, name="vm-expiry", daemon=True)
            self.sweeper.start()
        except BaseException:
            self.state.close()
            raise

    def headroom(self, cpu=2, memory_mib=1024):
        # Allow one full checkpoint and a separate restoration file per disk.
        host = (
            psutil.cpu_count() or 1,
            psutil.virtual_memory().available // MIB,
            shutil.disk_usage(self.root).free // MIB,
        )
        if not self.capacity.fits([s.cpu for s in self.slots.values()], (cpu, memory_mib), host):
            raise ReplayError("host_busy", "Insufficient CPU, disk or memory reserve.", 503)

    def enabled(self):
        return bool(self.probe) and not self.stopping.is_set() and self.image.intact()

    def create(self, organization, spec: Create):
        if spec.provider != "vm" or not self.enabled():
            raise ReplayError("provider_unavailable", "Select an available VM host.", 409)
        if spec.model not in (None, self.image.model):
            raise ReplayError("device_unavailable", "Unknown guest image.", 422)
        size = spec if isinstance(spec, VMSize) else VMSize()
        machine = profile(
            self.image, self.limits.lifetime, cpu=size.cpu, memory_mib=size.memory_mib
        )
        started = time.monotonic()
        with self.lock:
            if not self.capacity.enqueue(len(self.slots), self.limits.capacity, self.limits.queue):
                raise ReplayError("queue_full", "No VM slot.", 429)
            try:
                while self.capacity.full(len(self.slots), self.limits.capacity):
                    left = started + spec.wait_seconds - time.monotonic()
                    if left <= 0 or self.stopping.is_set():
                        raise ReplayError("capacity", "No VM slot.", 429)
                    self.lock.wait(left)
                if not self.enabled():
                    raise ReplayError("provider_unavailable", "Requalify this host.", 409)
                self.headroom(size.cpu, size.memory_mib)
                self.capacity.start(size.cpu, size.memory_mib)
            finally:
                self.capacity.dequeue()
        try:
            owner = Lease(organization=organization, session=secrets.token_hex(16))
            begin = time.monotonic()
            self.driver.create(owner, machine)
            vm = self.driver.instance(owner)
            slot = Slot(
                owner,
                vm.record.created,
                vm.deadline,
                round((time.monotonic() - begin) * 1000),
                self.limits.idle,
                cpu=size.cpu,
            )
            with self.lock:
                self.slots[owner.session] = slot
            return slot.brief(self.machine) | {"queue_ms": round((begin - started) * 1000)}
        finally:
            with self.lock:
                self.capacity.finish(size.cpu, size.memory_mib)
                self.lock.notify_all()

    def inventory(self):
        with self.lock:
            return {
                "sessions": [s.brief(self.machine) for s in self.slots.values()],
                "capacity": self.limits.capacity,
                "queued": self.capacity.waiting,
                "reserved": self.capacity.pending,
            }

    def stats(self):
        memory = psutil.virtual_memory()
        return {
            **self.inventory(),
            "cpu_percent": psutil.cpu_percent(),
            "cpu_count": psutil.cpu_count(),
            "memory_available_mib": memory.available // MIB,
            "memory_total_mib": memory.total // MIB,
            "disk_free_mib": shutil.disk_usage(self.root).free // MIB,
            "daemon_rss_mib": psutil.Process().memory_info().rss // MIB,
        }

    def _slot(self, owner):
        slot = self.slots.get(owner.session)
        if not slot or not slot.state.available(
            owner.organization, owner.session, time.monotonic(), False
        ):
            raise missing()
        return slot

    def status(self, owner):
        with self.lock:
            slot = self._slot(owner)
            vm = self.driver.instances[owner.session]
            return Status(
                id=owner.session,
                machine=vm.machine,
                boot_id=vm.boot["boot_id"],
                remaining_seconds=int(slot.remaining),
                expires_at=time.time() + slot.remaining,
                operation=slot.busy,
                state="busy" if slot.busy else "ready",
                snapshot=vm.snapshot.id if vm.snapshot else None,
                command=slot.jobs.latest(),
            )

    def _claim(self, owner, operation):
        slot = self._slot(owner)
        if not self.enabled():
            raise ReplayError("provider_unavailable", "Requalify this host.", 409)
        if not slot.state.claim(operation):
            raise ReplayError("vm_busy", "Wait for the current operation or interrupt it.", 409)
        return slot

    def _finish(self, slot):
        slot.state.finish(time.monotonic())
        self.lock.notify_all()

    @contextlib.contextmanager
    def operation(self, owner, operation):
        with self.lock:
            slot = self._claim(owner, operation)
        try:
            yield
        finally:
            with self.lock:
                self._finish(slot)

    def execute(self, owner, command: Command):
        with self.lock:
            slot = self._claim(owner, "exec")
            try:
                cmd = secrets.token_hex(16)
                cancel = threading.Event()
                worker = threading.Thread(
                    target=self._run, args=(slot, cmd, command, cancel), daemon=True
                )
                slot.jobs.start(cmd, command, time.time(), cancel)
            except BaseException:
                self._finish(slot)
                raise
            try:
                worker.start()
            except RuntimeError:
                slot.jobs.abort(cmd)
                self._finish(slot)
                raise
            return CommandInfo(**slot.jobs.info(cmd))

    def _run(self, slot, cmd, command, cancel):
        def output(kind, chunk):
            with self.lock:
                slot.jobs.append(cmd, kind, chunk)
                self.lock.notify_all()

        result = error = None
        try:
            result = self.driver.execute(
                slot.owner, command, operation=cmd, cancel=cancel, output=output
            )
        except ReplayError as exc:
            error = exc.code
        finally:
            with self.lock:
                try:
                    slot.jobs.finish(cmd, result, error)
                finally:
                    self._finish(slot)

    def _job_slot(self, owner, cmd):
        if self.state.unknown(owner, cmd):
            raise unknown()
        return self._slot(owner)

    def read(self, owner, cmd, out, err, wait):
        with self.lock:
            slot = self._job_slot(owner, cmd)
            if wait and (seconds := slot.jobs.poll_timeout(cmd, out, err, wait, slot.remaining)):
                self.lock.wait(seconds)
                # Recheck ownership and expiry after dropping the condition lock.
                slot = self._job_slot(owner, cmd)
            return Output(**slot.jobs.page(cmd, out, err))

    def interrupt(self, owner, cmd):
        with self.lock:
            slot = self._job_slot(owner, cmd)
            return CommandInfo(**slot.jobs.interrupt(cmd))

    def release(self, owner, *, internal=False):
        with self.lock:
            slot = self.slots.get(owner.session)
            if not slot or not slot.state.close(
                owner.organization, owner.session, time.monotonic(), internal
            ):
                raise missing()
            slot.jobs.cancel_latest()
            self.lock.notify_all()
            while slot.busy:
                self.lock.wait(0.25)
        try:
            self.driver.destroy(owner)
        except BaseException:
            with self.lock:
                slot.state.retry()
            raise
        with self.lock:
            self.slots.pop(owner.session)
            self.lock.notify_all()
        return slot.brief(self.machine) | {"state": "destroyed"}

    def _sweep(self):
        while not self.stopping.wait(min(1, self.limits.sweep_interval)):
            approved = self.image.intact()
            with self.lock:
                expired = [
                    slot.owner
                    for sid, slot in self.slots.items()
                    if not slot.state.closing
                    and slot.state.expired(
                        approved,
                        bool(slot.busy) or self.driver.instances[sid].live,
                        time.monotonic(),
                    )
                ]
            for owner in expired:
                with contextlib.suppress(ReplayError):
                    self.release(owner, internal=True)
            self.state.expire(self.limits.retention)

    def close(self):
        self.stopping.set()
        self.sweeper.join()
        errors = []
        try:
            for slot in list(self.slots.values()):
                try:
                    self.release(slot.owner, internal=True)
                except (ReplayError, OSError) as exc:
                    # An unverified lease must not prevent other owned VMs from closing.
                    errors.append(exc)
        finally:
            self.state.close()
        if errors:
            raise ExceptionGroup("Check remaining Compute leases.", errors)
