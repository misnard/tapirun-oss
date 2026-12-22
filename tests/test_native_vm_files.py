"""Filesystem safeguards and a full driver cycle with an isolated byte-stream peer."""

import hashlib
import io
import json
import os
import sys
import uuid
from types import SimpleNamespace

import pytest

from ios_replay._native import backend
from ios_replay.common import ReplayError
from ios_replay.compute import Command, File, Lease
from ios_replay.vm import channel, driver, image, ownership


@pytest.fixture(params=["portable", "native"])
def store(request, monkeypatch, tmp_path):
    native = backend if request.param == "native" else None
    if request.param == "native" and native is None:
        pytest.skip("native VM module unavailable")
    for module in (ownership, channel, driver, image):
        monkeypatch.setattr(module, "backend", native)
    state = ownership.Ownership(tmp_path / "home")
    try:
        yield state
    finally:
        state.close()


@pytest.fixture
def native_store(tmp_path):
    if backend is None:
        pytest.skip("native VM module unavailable")
    state = ownership.Ownership(tmp_path / "home")
    try:
        yield state
    finally:
        state.close()


@pytest.fixture
def owner():
    return Lease(organization="north", session=uuid.uuid4().hex)


def test_image_digest_and_timestamps(store, tmp_path):
    path = tmp_path / "initrd"
    data = os.urandom(65537)
    path.write_bytes(data)
    assert image.digest(path) == hashlib.sha256(data).hexdigest()
    info = path.stat()
    assert image.stamp(path) == (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )
    (tmp_path / "alias").hardlink_to(path)
    with pytest.raises(ValueError):
        image.stamp(path)


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "unknown", "fifo"])
def test_remove_refuses_untrusted_entries_before_unlinking(store, owner, tmp_path, kind):
    record = store.register(owner, "a" * 64)
    folder = store.active / owner.session
    store.create_disk(record, 4096)
    with pytest.raises(FileExistsError):
        store.create_disk(record, 8192)
    original = tmp_path / "private"
    original.write_bytes(b"untouched")
    unexpected = folder / ("unknown" if kind == "unknown" else "boot.log")
    if kind == "symlink":
        unexpected.symlink_to(original)
    elif kind == "hardlink":
        unexpected.hardlink_to(original)
    elif kind == "fifo":
        os.mkfifo(unexpected)
    else:
        unexpected.write_bytes(b"other")
    if kind != "unknown":
        with pytest.raises((ReplayError, OSError)):
            store.open_log(record)
    with pytest.raises(ReplayError, match="ownership"):
        store.remove(record)
    assert original.read_bytes() == b"untouched"
    assert (folder / "work.raw").stat().st_size == 4096
    store.verify(record)
    unexpected.unlink()
    store.remove(record)
    assert not folder.exists()


def test_records_portable_across_native_upgrade(store, owner, monkeypatch):
    if backend is None:
        pytest.skip("native VM module unavailable")
    record = store.register(owner, "a" * 64)
    monkeypatch.setattr(ownership, "backend", None if ownership.backend is not None else backend)
    store.verify(record)
    record.operation = uuid.uuid4().hex
    store.save(record)
    store.verify(record)
    store.remove(record)


def test_directory_replacement_cannot_redirect_updates_or_cleanup(native_store, owner):
    store = native_store
    record = store.register(owner, "a" * 64)
    store.create_disk(record, 1024)
    folder = store.active / owner.session
    handle = store._directory(record)
    raw = handle.record()
    other = folder.with_name("old")
    folder.rename(other)
    folder.mkdir(mode=0o700)
    (folder / "instance.json").write_bytes(raw)
    with pytest.raises(OSError):
        handle.remove(raw)
    with pytest.raises(OSError):
        handle.save(raw, "0" * 12)
    with pytest.raises(ReplayError):
        store.remove(record)
    assert (folder / "instance.json").read_bytes() == raw
    assert (other / "work.raw").stat().st_size == 1024


def test_reject_tampered_record_during_recovery(native_store, owner):
    store = native_store
    record = store.register(owner, "a" * 64)
    store.create_disk(record, 4096)
    handle = store._directory(record)
    data = handle.record()
    record.operation = uuid.uuid4().hex
    store.save(record)
    with pytest.raises(OSError):
        handle.remove(data)
    store.verify(record)
    assert (store.active / owner.session / "work.raw").stat().st_size == 4096
    store.remove(record)


# No hardware, hypervisor or arbitrary guest program. Simulate the documented
# protocol using the same subprocess and pipes as an actual VZ/KVM launcher.
PEER = r"""
import json
import os
import sys

assert os.getsid(0) == os.getpid()
assert os.stat("work.raw").st_size == 1 << 30
assert "HOME" not in os.environ
print(sys.argv[1], flush=True)
reader, writer = sys.stdin.buffer, sys.stdout.buffer

def send(kind, **fields):
    writer.write(json.dumps({"type":kind, **fields}).encode() + b"\n")
    writer.flush()

for line in reader:
    msg = json.loads(line)
    op = msg["op"]
    if op == "exec":
        data = reader.read(msg["stdin_size"])
        send("started")
        send("stdout", size=len(data))
        writer.write(data)
        send("exit", code=17)
    elif op == "put":
        send("accept")
        blob = reader.read(msg["size"])
        sha = msg["sha256"]
        send("ok", size=len(blob), sha256=sha)
    elif op == "get":
        send("file", size=len(blob))
        writer.write(blob)
        send("ok", size=len(blob), sha256=sha)
    else:
        raise ValueError(op)
"""


def test_driver_boot_exec_transfer_destroy(store, owner):
    guest = SimpleNamespace(sha256="a" * 64, arch="aarch64", intact=lambda: True)
    machine = driver.profile(guest)
    options = {"/": "ro,nosuid,nodev", "/work": "rw,nosuid,nodev", "/proc": "hidepid=invisible"}
    hello = {
        "type": "hello",
        "protocol": 1,
        "boot_id": str(uuid.uuid4()),
        "arch": guest.arch,
        "links": ["lo"],
        "worker": 1000,
        "cpus": 2,
        "memory_kib": 1024**2,
        "disk_bytes": 1 << 30,
        "pids": 128,
        "cgroup_kill": True,
        "mounts": [[src, p, fs, options.get(p, "rw")] for p, (src, fs) in driver.MOUNTS.items()],
    }
    host = driver.GuestDriver(store, guest)
    host.command = lambda *_: [sys.executable, "-IBc", PEER, json.dumps(hello)]
    host.create(owner, machine)
    try:
        vm = host.instance(owner)
        assert vm.live and store.inspect(owner.session).pid == vm.process.pid
        proc = vm.process
        result = host.execute(owner, Command(argv=("echo",), stdin=b"hello\x00world"))
        assert result.code == 17 and result.stdout == b"hello\x00world"
        data = bytes(range(256)) * 257
        file = File(path="/work/input", size=len(data), sha256=hashlib.sha256(data).hexdigest())
        host.upload(owner, file, io.BytesIO(data))
        output = io.BytesIO()
        assert host.download(owner, file.path, output) == file
        assert output.getvalue() == data
        assert store.inspect(owner.session).operation is None
    finally:
        host.destroy(owner)
    assert proc.returncode == 0
    assert not (store.active / owner.session).exists()
