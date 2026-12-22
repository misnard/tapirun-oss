"""An operator pins the whole boot chain, including VZ or the host QEMU digest."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .._native import backend
from ..common import ReplayError
from . import kvm

FILES = ("Image", "initrd", "root.raw", "tapirun-vz")
KVM_FILES = ("Image", "initrd", "root.raw", "kvm.json")


def inventory() -> dict:
    system = platform.system()
    process_arch = platform.machine()
    native_arch = process_arch
    accelerated = False
    if system == "Darwin":

        def sysctl(name):
            result = subprocess.run(
                ["/usr/sbin/sysctl", "-n", name], capture_output=True, timeout=5
            )
            return result.returncode == 0 and result.stdout.strip() == b"1"

        if sysctl("hw.optional.arm64"):
            native_arch = "arm64"
        accelerated = sysctl("kern.hv_support")
    return {
        "system": system,
        "process_arch": process_arch,
        "native_arch": native_arch,
        "hypervisor": accelerated,
        "kvm_access": kvm.available(),
        "executables": {
            tool: bool(shutil.which(tool))
            for tool in (
                "limactl",
                "swiftc",
                "codesign",
                "qemu-system-aarch64",
                "qemu-system-x86_64",
                "firecracker",
            )
        },
    }


def digest(path: Path) -> str:
    if backend is not None:
        return backend.artifact_checksum(path)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stamp(path: Path) -> tuple:
    if backend is not None:
        measured = backend.vm_image_stamp(path)
        if measured is None:
            raise ValueError("Invalid image file")
        return measured
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o022
        or info.st_nlink != 1
    ):
        raise ValueError("Invalid image file")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def measure(folder: Path, files=FILES) -> str:
    hashes = {name: digest(folder / name) for name in files}
    return hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()


@dataclass(frozen=True)
class Image:
    folder: Path
    sha256: str
    stamps: tuple
    engine: str = "vz"
    arch: str = "aarch64"

    @property
    def abi(self):
        return "arm64" if self.arch == "aarch64" else "x86_64"

    @property
    def model(self):
        return "debian-13-" + self.abi

    def snapshot(self):
        if self.engine == "kvm":
            return (*[stamp(self.folder / name) for name in KVM_FILES], kvm.binary_stamp(self.arch))
        return tuple(stamp(self.folder / name) for name in FILES)

    @classmethod
    def linux(cls, folder, expected, host):
        arch = host["native_arch"]
        if not host["kvm_access"] or arch not in kvm.ARCHES or os.geteuid() == 0:
            raise ReplayError(
                "provider_unavailable",
                "Compute needs an unprivileged user with a working /dev/kvm.",
                409,
            )
        try:
            folder = folder.resolve()
            stamps = (*[stamp(folder / name) for name in KVM_FILES], kvm.binary_stamp(arch))
            image = cls(folder, expected, stamps, "kvm", arch)
            if not image.intact() or measure(folder, KVM_FILES) != expected:
                raise ValueError
            metadata = json.loads((folder / "kvm.json").read_bytes())
            if metadata["format"] != 1 or metadata["arch"] != arch:
                raise ValueError
            kvm.verify_binary(arch, metadata["qemu_sha256"])
            if not image.intact():
                raise ValueError
            return image
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
            raise ReplayError(
                "invalid_image", "Check the KVM bundle SHA-256, architecture and QEMU digest.", 409
            ) from exc

    @classmethod
    def verify(cls, folder: Path, expected: str) -> Image:
        host = inventory()
        if host["system"] == "Linux":
            return cls.linux(folder, expected, host)
        if not (
            host["system"] == "Darwin" and host["native_arch"] == "arm64" and host["hypervisor"]
        ):
            raise ReplayError("provider_unavailable", "Compute requires VZ on Apple Silicon.", 409)
        folder = folder.resolve()
        try:
            if folder.stat().st_mode & 0o077 or folder.stat().st_uid != os.getuid():
                raise ValueError
            image = cls(folder, expected, tuple(stamp(folder / name) for name in FILES))
            if measure(folder) != expected or not image.intact():
                raise ValueError
            result = subprocess.run(
                [folder / "tapirun-vz", "--probe"],
                capture_output=True,
                timeout=5,
                check=True,
                env={},
            )
            if result.stdout.strip() != b"stackbrd-vz-1":
                raise ValueError
            return image
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise ReplayError(
                "invalid_image", "Check the private image, SHA-256 and VZ signature.", 409
            ) from exc

    def intact(self) -> bool:
        try:
            folder = self.folder.lstat()
            return (
                stat.S_ISDIR(folder.st_mode)
                and folder.st_uid == os.getuid()
                and not (folder.st_mode & 0o077)
                and self.stamps == self.snapshot()
            )
        except (OSError, ValueError):
            return False
