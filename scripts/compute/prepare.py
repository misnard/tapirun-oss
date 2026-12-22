"""Build the complete, private Compute boot chain using a disposable Lima VM."""

import argparse
import json
import os
import runpy
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path

from ios_replay.vm.image import digest, inventory, measure

HERE = Path(__file__).resolve().parent
# These builders also run under python -IB, without a script import path.
bundle = runpy.run_path(str(HERE / "guest_bundle.py"))["bundle"]


def run(*cmd, **opts):
    return subprocess.run(cmd, check=True, **opts)


def prepare(destination: Path, guest_binary=None, guest_sha256=None):
    payload, flags = bundle("aarch64", guest_binary, guest_sha256)
    info = inventory()
    print(json.dumps(info, indent=2))
    if (info["system"], info["native_arch"], info["hypervisor"]) != ("Darwin", "arm64", True):
        raise SystemExit("VZ on Apple Silicon required")
    if destination.exists():
        raise SystemExit("Choose a fresh image directory")
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    name = "sb" + secrets.token_hex(4)
    home = Path(tempfile.mkdtemp(prefix="l-", dir=destination.parent)).resolve()
    if len(os.fsencode(home / name / "default_fd.sock")) >= 104:
        home.rmdir()
        raise SystemExit("Use a shorter path for Lima's local sockets")
    env = {**os.environ, "LIMA_HOME": str(home)}
    vm = home / name
    stage = home / "_image"

    identity = None
    try:
        run("limactl", "create", "-y", "--name=" + name, HERE / "builder.yaml", env=env)
        identity = digest(vm / "vz-identifier")
        run("limactl", "start", "-y", name, env=env)
        stage.mkdir(mode=0o700)
        ssh = ["ssh", "-F", vm / "ssh.config", "-o", "BatchMode=yes", "lima-" + name]
        run(
            *ssh,
            "sudo apt-get update && sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends mmdebstrap busybox-static cpio xz-utils",
        )
        run(*ssh, "sudo bash -s", input=(HERE / "rootfs.sh").read_bytes())
        run(*ssh, "cat > initrd.sh", input=(HERE / "initrd.sh").read_bytes())
        with (stage / "initrd").open("xb") as file:
            run(*ssh, "bash initrd.sh vz", *flags, input=payload, stdout=file)
        for src, dst in [
            ("/var/tmp/tapirun-root.raw", "root.raw"),
            ("/boot/vmlinuz-$(uname -r)", "Image"),
            ("/var/tmp/tapirun-packages", "packages.tsv"),
        ]:
            expected = run(*ssh, "sudo sha256sum " + src, capture_output=True).stdout.split()[0]
            with (stage / dst).open("xb") as file:
                run(*ssh, "sudo cat " + src, stdout=file)
            if digest(stage / dst).encode() != expected:
                raise RuntimeError("Invalid transfer")
        host = stage / "tapirun-vz"
        run("xcrun", "swiftc", "-O", HERE / "Host.swift", "-o", host)
        run("codesign", "-s", "-", "--entitlements", HERE / "entitlements.plist", "--force", host)
        run(host, "--probe")
        fingerprint = measure(stage)
        (stage / "sha256").write_text(fingerprint + "\n")
        stage.rename(destination)
        print("Approved image SHA-256:", fingerprint)
    finally:
        if identity:
            rows = run(
                "limactl", "list", "--json", env=env, capture_output=True
            ).stdout.splitlines()
            machines = [json.loads(row) for row in rows]
            if (
                len(machines) == 1
                and machines[0]["name"] == name
                and Path(machines[0]["dir"]) == vm
                and not vm.is_symlink()
                and digest(vm / "vz-identifier") == identity
            ):
                if machines[0]["status"] != "Stopped":
                    run("limactl", "stop", name, env=env)
                run("limactl", "delete", name, env=env)
                if not vm.exists():
                    shutil.rmtree(home)
        if home.exists():
            print("Check builder ownership and cleanup in", home)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--guest-binary", type=Path)
    parser.add_argument("--guest-sha256")
    args = parser.parse_args()
    prepare(args.destination.resolve(), args.guest_binary, args.guest_sha256)
