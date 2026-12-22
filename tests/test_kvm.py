"""Verify Linux admission and the fixed boot chain, even on a non-KVM test runner."""

import json
import os
from types import SimpleNamespace

import pytest

from ios_replay.android.sdk import SDK
from ios_replay.common import ReplayError
from ios_replay.vm import kvm
from ios_replay.vm.driver import KVM, profile
from ios_replay.vm.image import KVM_FILES, Image, measure


@pytest.mark.parametrize("version,expected", [(12, True), (11, False), (0, False)])
def test_real_device_and_kernel_api_required(monkeypatch, version, expected):
    with monkeypatch.context() as m:
        m.setattr(kvm.platform, "system", lambda: "Linux")
        m.setattr(kvm.platform, "machine", lambda: "x86_64")
        original_open = os.open
        fd = original_open(os.devnull, os.O_RDWR)

        def io(handle, request):
            assert (handle, request) == (fd, 0xAE00)
            return version

        def device(name, flags):
            assert name == "/dev/kvm" and flags & os.O_NOFOLLOW
            return fd

        m.setattr(kvm.os, "open", device)
        m.setattr(kvm.fcntl, "ioctl", io)
        assert kvm.available() is expected
    with pytest.raises(OSError):
        os.fstat(fd)


def test_no_acceleration_no_admission(monkeypatch, tmp_path):
    monkeypatch.setattr(kvm.platform, "system", lambda: "Linux")
    monkeypatch.setattr(kvm, "available", lambda: False)
    with pytest.raises(ReplayError, match="KVM"):
        SDK.acceleration(None)
    with pytest.raises(ReplayError, match="/dev/kvm"):
        Image.verify(tmp_path, "0" * 64)
    image = Image(tmp_path, "0" * 64, (), "kvm")
    with pytest.raises(ReplayError, match="KVM"):
        KVM(None, image).command(profile(image).isolation, 10, "new")


@pytest.mark.parametrize("arch", ["aarch64", "x86_64"])
def test_linux_boot_chain(monkeypatch, tmp_path, arch):
    host = {"native_arch": arch, "kvm_access": True}
    folder = tmp_path / "space,extra=off"
    folder.mkdir(mode=0o700)
    for name in KVM_FILES:
        (folder / name).write_bytes(b"boot")
    info = {"format": 1, "arch": arch, "qemu_sha256": "a" * 64}
    (folder / "kvm.json").write_text(json.dumps(info))
    expected = measure(folder, KVM_FILES)
    monkeypatch.setattr(kvm.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(kvm, "binary_stamp", lambda arch: (1, 2, 3))
    verified = []
    monkeypatch.setattr(kvm, "verify_binary", lambda *args: verified.append(args))
    image = Image.linux(folder, expected, host)
    assert verified == [(arch, info["qemu_sha256"])]
    assert image.intact() and profile(image).arch == arch
    assert image.model == ("debian-13-arm64" if arch == "aarch64" else "debian-13-x86_64")
    for mode in ("new", "restore"):
        cmd = kvm.command(image, profile(image).isolation, 60, mode)
        assert cmd[cmd.index("-accel") + 1] == "kvm"
        assert cmd[cmd.index("-cpu") + 1] == "host"
        assert "tcg" not in " ".join(cmd)
        assert "spawn=deny" in cmd[cmd.index("-sandbox") + 1]
        for flag in ("-nic", "-display", "-monitor", "-serial"):
            assert cmd[cmd.index(flag) + 1] == "none"
        root, work = [json.loads(cmd[i + 1]) for i, flag in enumerate(cmd) if flag == "-blockdev"]
        assert root["read-only"] and root["file"]["filename"] == str(folder / "root.raw")
        assert not work["read-only"] and work["file"]["filename"] == "work.raw"
    for ttl, mode in [(0, "new"), (3601, "new"), (10, "new debug")]:
        with pytest.raises(ReplayError):
            kvm.command(image, profile(image).isolation, ttl, mode)
    with pytest.raises(ReplayError, match="SHA-256"):
        Image.linux(folder, "0" * 64, host)
    monkeypatch.setattr(kvm, "binary_stamp", lambda arch: (4, 5, 6))
    assert not image.intact()
    (folder / "initrd").chmod(0o666)
    with pytest.raises(ReplayError, match="SHA-256"):
        Image.linux(folder, expected, host)


def test_wrong_binary_or_missing_accelerator(monkeypatch, tmp_path):
    from ios_replay.vm.image import digest

    qemu = tmp_path / "qemu"
    qemu.write_bytes(b"qemu")
    monkeypatch.setattr(kvm.platform, "machine", lambda: "aarch64")
    monkeypatch.setattr(kvm, "binary", lambda arch: qemu)
    monkeypatch.setattr(
        kvm.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(stdout=b"tcg\nkvm-disabled\n"),
    )
    with pytest.raises(ValueError, match="Wrong binary"):
        kvm.verify_binary("aarch64", "0" * 64)
    with pytest.raises(ValueError, match="Missing accelerator"):
        kvm.verify_binary("aarch64", digest(qemu))
