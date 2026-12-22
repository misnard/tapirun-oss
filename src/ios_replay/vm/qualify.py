"""Attest a fresh guest before advertising any Compute capability."""

import hashlib
import io
import os
import secrets
import threading
import time

from ..common import ReplayError
from ..compute import Command, File, Lease, Machine
from .driver import GuestDriver

# This runs inside the guest, using the exact same wire operation as a client.
PROBE = """
import os, socket, sys
if (os.getuid(), os.getgid(), os.getgroups()) != (1000, 1000, []):
    sys.exit(1)
if set(os.environ) - {'HOME', 'PATH', 'LANG', 'USER', 'LC_CTYPE'}:
    sys.exit(2)
if os.getcwd() != '/work' or os.uname().sysname != 'Linux':
    sys.exit(3)
if os.listdir('/sys/class/net') != ['lo'] or len(open('/proc/net/route').readlines()) > 1:
    sys.exit(4)
with socket.socket() as sock:
    sock.settimeout(0.5)
    if sock.connect_ex(('192.0.2.1', 443)) == 0:
        sys.exit(5)
if 'NoNewPrivs:\\t1' not in open('/proc/self/status').read():
    sys.exit(6)
print('private', flush=True)
sys.stderr.write('probe')
"""


def require(condition):
    if not condition:
        raise ReplayError("qualification_failed", "The private Compute probe failed.", 409)


def qualify(driver: GuestDriver, machine: Machine):
    start = time.monotonic()
    owner = Lease(organization="probe", session=secrets.token_hex(16))
    driver.create(owner, machine)
    try:
        boot = driver.instance(owner).boot
        ready = time.monotonic()
        result = driver.execute(owner, Command(argv=["python3", "-ISc", PROBE], timeout_seconds=5))
        require(result.code == 0 and result.stdout == b"private\n" and result.stderr == b"probe")
        cancel = threading.Event()
        stopped = driver.execute(
            owner,
            Command(argv=["sh", "-c", "echo live; sleep 6"], timeout_seconds=3),
            cancel=cancel,
            output=lambda _kind, _chunk: cancel.set(),
        )
        require(stopped.cancelled and stopped.code != 0)
        data = os.urandom(65537)
        file = File(path="/work/check", size=len(data), sha256=hashlib.sha256(data).hexdigest())
        driver.upload(owner, file, io.BytesIO(data))
        snapshot = driver.snapshot(owner)
        require(not driver.execute(owner, Command(argv=["rm", "check"])).code)
        driver.restore(owner, snapshot)
        stream = io.BytesIO()
        require(driver.download(owner, file.path, stream) == file and stream.getvalue() == data)
        require(driver.instance(owner).boot["boot_id"] != boot["boot_id"])
    finally:
        driver.destroy(owner)
    require(not (driver.state.active / owner.session).exists())
    return {
        "kernel": boot["kernel"],
        "arch": boot["arch"],
        "image_sha256": machine.image_sha256,
        "boot_ms": round((ready - start) * 1000),
        "qualification_ms": round((time.monotonic() - start) * 1000),
    }
