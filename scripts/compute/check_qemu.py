"""Private QEMU transport test only. Does not publish a provider or attest KVM access."""

import argparse
import contextlib
import hashlib
import io
import json
import os
import platform
import secrets
import tempfile
import time
from pathlib import Path

from ios_replay.compute import Command, File, Lease
from ios_replay.vm import kvm
from ios_replay.vm.driver import GuestDriver, profile
from ios_replay.vm.image import KVM_FILES, Image, measure
from ios_replay.vm.ownership import Ownership
from ios_replay.vm.qualify import qualify

PROJECT = Path(__file__).resolve().parents[2] / "examples/TrailTime"


class TransportTest(GuestDriver):
    """Isolated test subclass, deliberately absent from the installed worker."""

    def command(self, limits, remaining, mode):
        args = kvm.command(self.image, limits, remaining, mode)
        args[args.index("-accel") + 1] = "tcg"
        args[args.index("-cpu") + 1] = "max"
        if self.image.arch == "aarch64":
            args[args.index("-machine") + 1] = "virt,gic-version=3"
        return args


def send(driver, owner, name, data):
    spec = File(path="/work/" + name, size=len(data), sha256=hashlib.sha256(data).hexdigest())
    driver.upload(owner, spec, io.BytesIO(data))


def check(folder, expected):
    if os.getuid() == 0 or platform.system() != "Linux":
        raise SystemExit("Use an unprivileged Linux laboratory.")
    folder = folder.resolve()
    arch = platform.machine()
    image = Image(folder, expected, (), "kvm", arch)
    image = Image(folder, expected, image.snapshot(), "kvm", arch)
    if not image.intact() or measure(folder, KVM_FILES) != expected:
        raise SystemExit("Use an approved laboratory boot chain.")
    metadata = json.loads((folder / "kvm.json").read_bytes())
    if metadata["arch"] != arch or metadata["format"] != 1:
        raise SystemExit("Check native architecture.")
    kvm.verify_binary(arch, metadata["qemu_sha256"])
    with tempfile.TemporaryDirectory() as work, contextlib.closing(Ownership(Path(work))) as state:
        driver = TransportTest(state, image)
        machine = profile(image)
        probe = qualify(driver, machine)
        owner = Lease(session=secrets.token_hex(16), organization="transport")
        start = time.monotonic()
        driver.create(owner, machine)
        try:
            for path in sorted(PROJECT.rglob("*")):
                if path.is_file() and (
                    path.name in {"Makefile", "test.py"} or path.suffix in {".c", ".h"}
                ):
                    send(driver, owner, str(path.relative_to(PROJECT)), path.read_bytes())

            def run(*argv):
                return driver.execute(owner, Command(argv=argv, timeout_seconds=90))

            assert run("make", "deps").code == 0
            before = run("make", "test")
            assert before.code != 0 and b"2/5 passed" in before.stdout
            fixed = (
                (PROJECT / "main.c")
                .read_bytes()
                .replace(b"distance * 60 / 4000", b"(distance * 60 + 3999) / 4000")
            )
            send(driver, owner, "main.c", fixed)
            after = run("make", "test")
            assert after.code == 0 and b"5/5 passed" in after.stdout
            stream = io.BytesIO()
            result = driver.download(owner, "/work/trail-time", stream)
            assert result.sha256 == hashlib.sha256(stream.getvalue()).hexdigest()
        finally:
            driver.destroy(owner)
        assert not any(state.active.iterdir())
        return {
            "accelerator": "tcg",
            "qualified_host": False,
            "probe": probe,
            "trailtime": {
                "before": 2,
                "after": 5,
                "tests": 5,
                "binary_sha256": result.sha256,
                "elapsed_ms": round((time.monotonic() - start) * 1000),
            },
            "remaining_guests": 0,
        }


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    opt = parser.parse_args()
    print(json.dumps(check(opt.image, opt.sha256), indent=2))
