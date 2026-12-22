"""Choose the portable PID 1 or a pinned native Linux PID 1."""

import hashlib
import os
import stat
from pathlib import Path

MAX_BINARY = 4 * 1024**2  # Leave room for stdin and PID 1 in the 8 MiB /run.
MACHINES = {"aarch64": 183, "x86_64": 62}


def bundle(arch, binary=None, expected=None):
    if binary is None and expected is None:
        return Path(__file__).with_name("guest.py").read_bytes(), []
    if not binary or not expected or arch not in MACHINES:
        raise SystemExit("Supply both --guest-binary and --guest-sha256 for a supported guest.")
    fd = os.open(binary, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SystemExit("Supply a regular guest binary.")
        data = stream.read(MAX_BINARY + 1)
    if not 64 <= len(data) <= MAX_BINARY or hashlib.sha256(data).hexdigest() != expected:
        raise SystemExit("Guest binary SHA-256 or size mismatch.")
    if (
        data[:7] != b"\x7fELF\x02\x01\x01"
        or int.from_bytes(data[18:20], "little") != MACHINES[arch]
    ):
        raise SystemExit("Guest binary architecture mismatch.")
    if b"--stackbrd-init-v1" not in data:
        raise SystemExit("Require the native PID 1 build, not a transfer-only guest helper.")
    return data, ["native", expected]
