"""Linux host gates and a fixed QEMU topology. There is no software fallback."""

from __future__ import annotations

import fcntl
import json
import os
import platform
import stat
import subprocess
import sys
from pathlib import Path

from .._native import backend
from ..common import ReplayError

KVM_GET_API_VERSION = 0xAE00
ARCHES = {"aarch64", "x86_64"}


def available():
    if platform.system() != "Linux" or platform.machine() not in ARCHES:
        return False
    try:
        fd = os.open("/dev/kvm", os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            return stat.S_ISCHR(os.fstat(fd).st_mode) and fcntl.ioctl(fd, KVM_GET_API_VERSION) == 12
        finally:
            os.close(fd)
    except OSError:
        return False


def binary(arch):
    if arch not in ARCHES:
        raise ValueError("Unsupported architecture")
    return Path("/usr/bin") / ("qemu-system-" + arch)


def binary_stamp(arch):
    file = binary(arch)
    st = file.lstat()
    if not (
        stat.S_ISREG(st.st_mode)
        and st.st_uid == 0
        and not st.st_mode & 0o6022
        and os.access(file, os.X_OK)
    ):
        raise ValueError("Use a trusted system QEMU installation.")
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def verify_binary(arch, expected):
    from .image import digest

    if arch != platform.machine() or digest(binary(arch)) != expected:
        raise ValueError("Wrong binary")
    accel = subprocess.run(
        [binary(arch), "-accel", "help"], capture_output=True, timeout=5, env={}, check=True
    )
    if b"kvm" not in accel.stdout.splitlines():
        raise ValueError("Missing accelerator")


def command(image, limits, remaining, mode):
    """Only proven image paths and operator profiles enter this argv, never guest input."""
    if mode not in {"new", "restore"} or image.arch not in ARCHES or not 1 <= remaining <= 3600:
        raise ReplayError("unsupported_profile", "Invalid KVM boot profile.", 409)

    launcher = [
        sys.executable,
        "-IB",
        str(Path(__file__).with_name("kvm_watch.py")),
        str(os.getpid()),
        str(remaining),
        str(binary(image.arch)),
    ]
    if backend is not None:
        args = backend.vm_kvm_args(
            image.folder, image.arch, limits.cpus, limits.memory_mib, remaining, mode
        )
        if args is None:
            raise ReplayError("unsupported_profile", "Invalid KVM boot profile.", 409)
        return launcher + args

    def disk(name, path, readonly):
        return json.dumps(
            {
                "node-name": name,
                "driver": "raw",
                "read-only": readonly,
                "file": {"driver": "file", "filename": str(path)},
            },
            separators=(",", ":"),
        )

    machine = "virt,gic-version=host" if image.arch == "aarch64" else "q35"
    return [
        *launcher,
        "-no-user-config",
        "-nodefaults",
        "-no-reboot",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "none",
        "-parallel",
        "none",
        "-nic",
        "none",
        "-machine",
        machine,
        "-accel",
        "kvm",
        "-cpu",
        "host",
        "-smp",
        str(limits.cpus),
        "-m",
        str(limits.memory_mib),
        "-sandbox",
        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-kernel",
        str(image.folder / "Image"),
        "-initrd",
        str(image.folder / "initrd"),
        "-append",
        "panic=-1 quiet stackbrd-channel=virtio stackbrd=" + mode,
        "-blockdev",
        disk("rootdisk", image.folder / "root.raw", True),
        "-device",
        "virtio-blk-pci,drive=rootdisk",
        "-blockdev",
        disk("workdisk", "work.raw", False),
        "-device",
        "virtio-blk-pci,drive=workdisk",
        "-device",
        "virtio-rng-pci",
        "-device",
        "virtio-serial-pci",
        "-chardev",
        "stdio,id=control,signal=off",
        "-device",
        "virtserialport,chardev=control,name=stackbrd.guest",
    ]
