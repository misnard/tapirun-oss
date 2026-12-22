"""Test the optional guest payload without running PID 1 or a hypervisor."""

import hashlib
import runpy
import subprocess
from pathlib import Path

import pytest

COMPUTE = Path(__file__).resolve().parents[1] / "scripts" / "compute"
bundle = runpy.run_path(str(COMPUTE / "guest_bundle.py"))["bundle"]


def fixture_binary(tmp_path, machine=62):
    path = tmp_path / "source-guest"
    data = (
        b"\x7fELF\x02\x01\x01"
        + bytes(11)
        + machine.to_bytes(2, "little")
        + b"--stackbrd-init-v1"
        + bytes(range(256)) * 1024
    )
    path.write_bytes(data)
    return path, hashlib.sha256(data).hexdigest()


def test_guest_opt_in_requires_matching_arch_and_digest(tmp_path):
    binary, digest = fixture_binary(tmp_path)
    for args in [
        ("x86_64", binary, None),
        ("x86_64", None, digest),
        ("x86_64", binary, "0" * 64),
        ("aarch64", binary, digest),
    ]:
        with pytest.raises(SystemExit):
            bundle(*args)
    alias = tmp_path / "alias"
    alias.symlink_to(binary)
    with pytest.raises(OSError):
        bundle("x86_64", alias, digest)
    binary.write_bytes(binary.read_bytes().replace(b"--stackbrd-init-v1", b"--old-helper"))
    with pytest.raises(SystemExit, match="PID 1"):
        bundle("x86_64", binary, hashlib.sha256(binary.read_bytes()).hexdigest())
    binary.write_bytes(bytes(128))
    with pytest.raises(SystemExit):
        bundle("x86_64", binary, hashlib.sha256(binary.read_bytes()).hexdigest())


@pytest.mark.parametrize("arch,machine,engine", [("x86_64", 62, "kvm"), ("aarch64", 183, "vz")])
@pytest.mark.parametrize("native", [False, True])
def test_pack_builder_stdin_and_entrypoint(arch, machine, engine, native, tmp_path):
    # Exercise the actual framing and generated init script. Skip building
    # Debian, discovering kernel modules, and packing the cpio archive.
    binary, digest = fixture_binary(tmp_path, machine)
    program = "prepare.py" if engine == "vz" else "prepare_kvm.py"
    builder = runpy.run_path(str(COMPUTE / program))["bundle"]
    args = (binary, digest) if native else ()
    payload, flags = builder(arch, *args)
    source = (COMPUTE / "guest.py").read_bytes()
    if not native:
        assert payload == source and not flags
    script = (COMPUTE / "initrd.sh").read_text()
    unpack = script.split("ln -s busybox bin/sh\n", 1)[1].split("chmod 755 init", 1)[0]
    command = ["bash", "-ec", "modprobe() { return 0; }\n" + unpack, "initrd.sh", engine, *flags]
    subprocess.run(command, cwd=tmp_path, input=payload, check=True)
    if native:
        assert not (tmp_path / "guest.py").exists()
    else:
        assert (tmp_path / "guest.py").read_bytes() == source
    init = (tmp_path / "init").read_text()
    assert ("exec switch_root /newroot /run/tapirun-guest --stackbrd-init-v1" in init) == native
    assert ("python3" in init) != native
    assert (tmp_path / "tapirun-guest").exists() == native
    if native:
        assert (tmp_path / "tapirun-guest").read_bytes() == binary.read_bytes()
        assert "cp /tapirun-guest /newroot/run/tapirun-guest" in init
        (tmp_path / "tapirun-guest").unlink()
        with pytest.raises(subprocess.CalledProcessError):
            subprocess.run(command, cwd=tmp_path, input=payload[:-1], check=True)
