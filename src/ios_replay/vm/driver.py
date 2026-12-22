"""One private hypervisor process and disposable disk per signed lease."""

from __future__ import annotations

import contextlib
import io
import json
import math
import secrets
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

import psutil

from .._native import backend
from ..common import MIB, ReplayError
from ..compute import Command, Exit, File, Isolation, Lease, Machine, Network, Snapshot, VMSize
from .channel import MAX_FILE, Channel
from .image import Image
from .ownership import Ownership, Record, refused
from .sealed import seal, unseal

GIB = 1024 * MIB
MOUNTS = {
    "/": ("/dev/vda", "ext4"),
    "/work": ("/dev/vdb", "ext4"),
    "/proc": ("proc", "proc"),
    "/sys": ("sysfs", "sysfs"),
    "/sys/fs/cgroup": ("none", "cgroup2"),
    "/dev": ("devtmpfs", "devtmpfs"),
    "/run": ("tmpfs", "tmpfs"),
    "/tmp": ("tmpfs", "tmpfs"),
}


def profile(image: Image, lifetime=1800, *, cpu=2, memory_mib=1024):
    try:
        size = VMSize(cpu=cpu, memory_mib=memory_mib)
    except ValueError as exc:
        raise ReplayError("unsupported_profile", "Unsupported CPU or RAM allocation.", 422) from exc
    return Machine(
        image_sha256=image.sha256,
        arch=image.arch,
        isolation=Isolation(
            cpus=size.cpu, memory_mib=size.memory_mib, disk_gib=1, ttl_seconds=min(3600, lifetime)
        ),
    )


def attest(hello: dict, machine: Machine, previous: str | None):
    expected = machine.isolation
    if uuid.UUID(hello["boot_id"]).version != 4 or hello["boot_id"] == previous:
        raise ReplayError("isolation_failed", "The guest did not meet its isolation profile.", 409)
    if backend is not None:
        resources = (expected.cpus, expected.memory_mib, expected.disk_gib)
        if not backend.vm_attest(json.dumps(hello).encode(), machine.arch, resources):
            raise ReplayError(
                "isolation_failed", "The guest did not meet its isolation profile.", 409
            )
        return
    mounts = hello["mounts"]
    seen = {path: (src, fs) for src, path, fs, _ in mounts}
    options = {path: set(opts.split(",")) for _, path, _, opts in mounts}
    if not (
        hello["protocol"] == 1
        and hello["arch"] == machine.arch
        and hello["links"] == ["lo"]
        and hello["worker"] == 1000
        and hello["cpus"] == expected.cpus
        and 0.85 * expected.memory_mib <= hello["memory_kib"] / 1024 <= expected.memory_mib
        and hello["disk_bytes"] == GIB * expected.disk_gib
        and hello["pids"] == 128
        and hello["cgroup_kill"] is True
        and len(mounts) == len(MOUNTS)
        and seen == MOUNTS
        and {"ro", "nosuid", "nodev"} <= options["/"]
        and {"rw", "nosuid", "nodev"} <= options["/work"]
        and "hidepid=invisible" in options["/proc"]
    ):
        raise ReplayError("isolation_failed", "The guest did not meet its isolation profile.", 409)


@dataclass
class Instance:
    record: Record
    folder: Path
    machine: Machine
    deadline: float
    process: subprocess.Popen | None = None
    wire: Channel | None = None
    boot: dict | None = None
    snapshot: Snapshot | None = None
    key: bytes | None = None

    @property
    def disk(self):
        return self.folder / "work.raw"

    @property
    def live(self):
        return self.process is not None and self.process.poll() is None and self.wire is not None


def unknown():
    return ReplayError(
        "outcome_unknown", "The operation may have run. Do not retry automatically.", 503
    )


class GuestDriver:
    """The node serializes operations per lease. A channel never changes tenants."""

    def __init__(self, state: Ownership, image: Image):
        self.state = state
        self.image = image
        self.instances: dict[str, Instance] = {}

    def instance(self, owner: Lease) -> Instance:
        instance = self.instances.get(owner.session)
        if not instance or instance.record.owner != owner:
            raise ReplayError("unknown_session", "Session unavailable.", 404)
        self.state.verify(instance.record)
        return instance

    def command(self, limits, remaining, mode):
        raise NotImplementedError

    def _boot(self, vm, mode):
        self.state.verify(vm.record)
        if not self.image.intact():
            raise ReplayError("invalid_image", "Image has changed. Requalify the host.", 409)
        limits = vm.machine.isolation
        remaining = math.ceil(vm.deadline - time.monotonic())
        if remaining <= 0:
            raise ReplayError("lease_expired", "Session expired.", 410)
        with self.state.open_log(vm.record) as log:
            # Nothing from an exec request is used to launch the hypervisor.
            proc = subprocess.Popen(
                self.command(limits, remaining, mode),
                cwd=vm.folder,
                env={},
                start_new_session=True,
                bufsize=0,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=log,
            )
        vm.process = proc
        wire = None
        try:
            vm.record.pid = proc.pid
            vm.record.started = psutil.Process(proc.pid).create_time()
            self.state.save(vm.record)
            wire = Channel(proc, vm.deadline)
            hello = wire.header("hello")
            attest(hello, vm.machine, vm.boot and vm.boot["boot_id"])
            vm.boot = hello
            vm.wire = wire
        except BaseException:
            if wire is not None:
                wire.close()
            self._stop(vm)
            raise

    def _stop(self, vm, clean=False):
        proc = vm.process
        if proc is None:
            return
        try:
            if clean:
                vm.wire.begin(timeout=10, op="stop")
                vm.wire.header("stopped")
        finally:
            if vm.wire is not None:
                vm.wire.close()
            vm.wire = None
            proc.stdin.close()
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                # A Popen handle belongs to the exact child we spawned. Never
                # terminate a PID read from disk.
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=5)
            proc.stdout.close()
            vm.process = None
            vm.record.pid = vm.record.started = None
            self.state.save(vm.record)

    def create(self, lease: Lease, machine: Machine) -> None:
        limits = machine.isolation
        if (
            machine
            != profile(
                self.image, limits.ttl_seconds, cpu=limits.cpus, memory_mib=limits.memory_mib
            )
            or not self.image.intact()
        ):
            raise ReplayError("unsupported_profile", "This host cannot apply the policy.", 409)
        if lease.session in self.instances:
            raise refused()
        record = self.state.register(lease, self.image.sha256)
        vm = Instance(
            record,
            self.state.active / lease.session,
            machine,
            time.monotonic() + machine.isolation.ttl_seconds,
        )
        self.instances[lease.session] = vm
        try:
            self.state.create_disk(record, machine.isolation.disk_gib * GIB)
            self._boot(vm, "new")
        except BaseException:
            self.destroy(lease)
            raise

    @contextlib.contextmanager
    def _operation(self, owner, operation=None):
        vm = self.instance(owner)
        if not self.image.intact():
            raise ReplayError("invalid_image", "Image has changed. Requalify the host.", 409)
        if not vm.live or time.monotonic() >= vm.deadline:
            raise ReplayError("lease_expired", "Guest unavailable.", 410)
        vm.record.operation = operation or secrets.token_hex(16)
        self.state.save(vm.record)
        try:
            yield vm
        except (
            ValueError,
            KeyError,
            TypeError,
            EOFError,
            OSError,
            subprocess.SubprocessError,
        ) as exc:
            self.state.interrupted(vm.record)
            self._stop(vm)
            raise unknown() from exc
        finally:
            vm.record.operation = None
            self.state.save(vm.record)

    def execute(
        self,
        lease: Lease,
        command: Command,
        *,
        operation=None,
        cancel=None,
        output=lambda _stream, _data: None,
    ) -> Exit:
        with self._operation(lease, operation) as vm:
            return vm.wire.execute(command, cancel or threading.Event(), output)

    def upload(self, lease: Lease, file: File, source: BinaryIO) -> None:
        if file.size > MAX_FILE:
            raise ReplayError("file_too_large", "File exceeds the 16 MiB transfer limit.", 413)
        self.instance(lease)
        if source.seekable():
            start = source.tell()
            size = source.seek(0, io.SEEK_END) - start
            source.seek(start)
        else:
            buffer = io.BytesIO()
            while chunk := source.read(file.size + 1 - buffer.tell()):
                buffer.write(chunk)
                if buffer.tell() > file.size:
                    break
            size = buffer.tell()
            buffer.seek(0)
            source = buffer
        if size != file.size:
            raise ReplayError(
                "invalid_length", "Source length differs from the declared size.", 422
            )
        with self._operation(lease) as vm:
            vm.wire.upload(file, source)

    def download(self, lease: Lease, path: str, destination: BinaryIO) -> File:
        with self._operation(lease) as vm:
            return vm.wire.download(path, destination)

    def network(self, lease: Lease, policy: Network) -> tuple:
        self.instance(lease)
        if policy != Network():
            raise ReplayError(
                "unsupported_profile", "Only deny without forwarding is available.", 409
            )
        return ()

    def snapshot(self, lease: Lease) -> Snapshot:
        with self._operation(lease) as vm:
            self._stop(vm, clean=True)
            snap = Snapshot(owner=lease, id=secrets.token_hex(16), image_sha256=self.image.sha256)
            pending = vm.folder / "saving"
            try:
                key = seal(vm.disk, pending, snap)
                pending.replace(vm.folder / "checkpoint")
                vm.key, vm.snapshot = key, snap
            finally:
                pending.unlink(missing_ok=True)
                self._boot(vm, "restore")
            return snap

    def restore(self, lease: Lease, snapshot: Snapshot) -> None:
        with self._operation(lease) as vm:
            if (
                snapshot != vm.snapshot
                or snapshot.owner != lease
                or not vm.key
                or snapshot.image_sha256 != vm.machine.image_sha256
            ):
                raise ReplayError("unknown_snapshot", "Private checkpoint unavailable.", 404)
            pending = vm.folder / "restoring"
            try:
                # Authenticate first. Rejection leaves the original machine live.
                unseal(
                    vm.folder / "checkpoint",
                    pending,
                    snapshot,
                    vm.key,
                    vm.machine.isolation.disk_gib * GIB,
                )
                self._stop(vm, clean=True)
                pending.replace(vm.disk)
                self._boot(vm, "restore")
            finally:
                pending.unlink(missing_ok=True)

    def destroy(self, lease: Lease):
        if lease.session not in self.instances:
            return
        vm = self.instance(lease)
        self._stop(vm)
        vm.key = None
        self.state.remove(vm.record)
        del self.instances[lease.session]


class VZ(GuestDriver):
    def command(self, limits, remaining, mode):
        return [
            self.image.folder / "tapirun-vz",
            self.image.folder,
            str(limits.cpus),
            str(limits.memory_mib),
            str(remaining),
            mode,
        ]


class KVM(GuestDriver):
    def command(self, limits, remaining, mode):
        from . import kvm

        if not kvm.available() or self.image.engine != "kvm":
            raise ReplayError("provider_unavailable", "KVM acceleration unavailable.", 409)
        return kvm.command(self.image, limits, remaining, mode)
