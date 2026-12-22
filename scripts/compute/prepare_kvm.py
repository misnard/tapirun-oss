"""Assemble the private Linux boot chain from a trusted native Debian builder."""

import argparse
import json
import os
import platform
import runpy
import shutil
import subprocess
import tempfile
from pathlib import Path

from ios_replay.vm import kvm
from ios_replay.vm.image import KVM_FILES, digest, measure

HERE = Path(__file__).resolve().parent
# These builders also run under python -IB, without a script import path.
bundle = runpy.run_path(str(HERE / "guest_bundle.py"))["bundle"]


def prepare(rootfs, root_hash, kernel, kernel_hash, out, guest_binary=None, guest_sha256=None):
    arch = platform.machine()
    if platform.system() != "Linux" or os.geteuid() == 0 or arch not in kvm.ARCHES:
        raise SystemExit("Use an unprivileged Linux arm64 or x86_64 builder.")
    if out.exists() or out.is_symlink() or kernel.name != "vmlinuz-" + platform.release():
        raise SystemExit("Choose a new directory and the running kernel with matching modules.")
    payload, flags = bundle(arch, guest_binary, guest_sha256)
    kvm.binary_stamp(arch)
    binary_hash = digest(kvm.binary(arch))
    kvm.verify_binary(arch, binary_hash)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        stage = Path(tmp) / "boot"
        stage.mkdir(mode=0o700)
        for src, name, sha in ((rootfs, "root.raw", root_hash), (kernel, "Image", kernel_hash)):
            if not src.is_file() or src.is_symlink():
                raise SystemExit("Supply original, regular boot files.")
            shutil.copyfile(src, stage / name)
            if digest(stage / name) != sha:
                raise SystemExit("Source digest mismatch.")
        with (stage / "initrd").open("xb") as target:
            subprocess.run(
                ["bash", HERE / "initrd.sh", "kvm", *flags],
                input=payload,
                stdout=target,
                check=True,
            )
        meta = {"format": 1, "arch": arch, "qemu_sha256": binary_hash, "kernel": platform.release()}
        (stage / "kvm.json").write_text(json.dumps(meta, sort_keys=True) + "\n")
        result = {
            "sha256": measure(stage, KVM_FILES),
            "kvm_access": kvm.available(),
            "qualified": False,
        }
        stage.rename(out)
    return result


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rootfs", type=Path, required=True)
    parser.add_argument("--root-sha256", required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--kernel-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--guest-binary", type=Path)
    parser.add_argument("--guest-sha256")
    a = parser.parse_args()
    print(
        json.dumps(
            prepare(
                a.rootfs,
                a.root_sha256,
                a.kernel,
                a.kernel_sha256,
                a.output,
                a.guest_binary,
                a.guest_sha256,
            )
        )
    )
