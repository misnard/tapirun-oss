"""Real arm64 tests opt in with a prepared, private image and separate pinned digest."""

import hashlib
import io
import os
import secrets
import shutil
import tempfile
import time
from pathlib import Path

import pytest

from ios_replay.common import MIB, ReplayError
from ios_replay.compute import Command, File, Lease, Network, Snapshot
from ios_replay.config import Limits
from ios_replay.models import Create
from ios_replay.vm.driver import KVM, VZ, attest, profile
from ios_replay.vm.image import FILES, KVM_FILES, Image
from ios_replay.vm.node import Node
from ios_replay.vm.ownership import Ownership
from ios_replay.vm.qualify import qualify
from ios_replay.vm.sealed import seal, unseal


def lease(org="north"):
    return Lease(organization=org, session=secrets.token_hex(16))


def test_sealed_disk_integrity_and_scope(tmp_path):
    disk = tmp_path / "work.raw"
    with disk.open("wb") as file:
        file.write(b"sensitive" * 8000)
        file.seek(10 * MIB - 4)
        file.write(b"last")
    snap = Snapshot(owner=lease(), id=secrets.token_hex(16), image_sha256="b" * 64)
    cipher = tmp_path / "checkpoint"
    key = seal(disk, cipher, snap)
    assert b"sensitive" not in cipher.read_bytes()
    restored = tmp_path / "valid"
    unseal(cipher, restored, snap, key, disk.stat().st_size)
    assert disk.read_bytes() == restored.read_bytes()
    for change in ({"owner": lease("south")}, {"id": "0" * 32}, {"image_sha256": "a" * 64}):
        with pytest.raises(ReplayError, match="authentication"):
            unseal(
                cipher,
                tmp_path / secrets.token_hex(8),
                snap.model_copy(update=change),
                key,
                disk.stat().st_size,
            )
    data = cipher.read_bytes()
    for corrupted in (data[:-1], data + b"x", data[:20] + bytes([data[20] ^ 1]) + data[21:]):
        cipher.write_bytes(corrupted)
        with pytest.raises(ReplayError, match="authentication"):
            unseal(cipher, tmp_path / secrets.token_hex(8), snap, key, disk.stat().st_size)


def test_refuse_unowned_folder_and_recover_interruption(tmp_path):
    home = tmp_path / "node"
    store = Ownership(home)
    owner = lease()
    record = store.register(owner, "a" * 64)
    folder = store.active / owner.session
    path = folder / "instance.json"
    good = path.read_bytes()
    path.write_bytes(good.replace(b"north", b"south"))
    with pytest.raises(ReplayError, match="ownership"):
        store.recover(60)
    assert path.is_file()
    with pytest.raises(ReplayError, match="ownership"):
        store.save(record)
    assert path.read_bytes() != good
    path.write_bytes(good)
    with pytest.raises(ReplayError, match="ownership"):
        store.save(record.model_copy(update={"image": "d" * 64}))
    sub = folder / "work.raw"
    sub.symlink_to(tmp_path / "personal")
    with pytest.raises(ReplayError, match="ownership"):
        store.remove(record)
    assert sub.is_symlink()
    sub.unlink()
    record.operation = secrets.token_hex(16)
    store.save(record)
    store.close()
    store = Ownership(home)
    store.recover(60)
    assert not folder.exists()
    assert store.unknown(record.owner, record.operation)
    assert not store.unknown(
        record.owner.model_copy(update={"organization": "south"}), record.operation
    )
    store.expire(0)
    assert not store.unknown(record.owner, record.operation)
    store.close()


@pytest.fixture
def real(tmp_path):
    if not os.environ.get("TAPIRUN_TEST_IMAGE"):
        pytest.skip("Set TAPIRUN_TEST_IMAGE and TAPIRUN_TEST_SHA256 for VZ")
    image = Image.verify(
        Path(os.environ["TAPIRUN_TEST_IMAGE"]), os.environ["TAPIRUN_TEST_SHA256"]
    )
    store = Ownership(tmp_path / "node")
    driver = (KVM if image.engine == "kvm" else VZ)(store, image)
    try:
        yield driver, profile(image)
    finally:
        for vm in list(driver.instances.values()):
            driver.destroy(vm.record.owner)
        store.close()
        assert not list(store.active.iterdir())


def test_qualification(real):
    driver, machine = real
    assert qualify(driver, machine)["boot_ms"] > 0
    assert not driver.instances


def test_real_isolation_timeout_io(real):
    driver, machine = real
    owner = lease()
    with pytest.raises(ReplayError):
        driver.create(owner, machine.model_copy(update={"network": Network(egress="open")}))
    driver.create(owner, machine)
    vm = driver.instance(owner)
    for field in (
        {"links": ["lo", "eth0"]},
        {"mounts": vm.boot["mounts"] + [["X", "/Users", "virtiofs", "ro"]]},
        {"cpus": 3},
    ):
        with pytest.raises(ReplayError):
            attest(vm.boot | field, machine, None)
    with pytest.raises(ReplayError):
        driver.network(owner, Network(guest_tcp_ports=[80]))
    assert driver.network(owner, Network()) == ()

    def run(*cmd, **params):
        return driver.execute(owner, Command(argv=cmd, **params))

    data = os.urandom(MIB)
    assert run("cat", stdin=data).stdout == data
    assert run("sh", "-c", "echo ignored >&0", stdin=b"immutable").code != 0
    oversized = File(path="/work/huge", size=16 * MIB + 1, sha256="1" * 64)
    with pytest.raises(ReplayError, match="16 MiB"):
        driver.upload(owner, oversized, io.BytesIO())
    assert run("truncate", "-s", str(oversized.size), "huge").code == 0
    with pytest.raises(ReplayError, match="16 MiB"):
        driver.download(owner, oversized.path, io.BytesIO())
    assert run("test", "-f", "huge").code == 0
    assert run("sh", "-c", "printf foo; printf bar >&2; exit 7").code == 7
    r = run("sh", "-c", "printf abc; printf def >&2", output_limit=4)
    assert r.truncated and len(r.stdout) + len(r.stderr) == 4
    r = run("sh", "-c", "setsid sleep 20 & sleep 25", timeout_seconds=1)
    assert r.timed_out and run("pgrep", "sleep").code == 1
    run("sh", "-c", "ln -s /etc link; mkfifo pipe; touch safe; ln safe shadow")
    for path in ["link/passwd", "pipe", "safe", "shadow"]:
        file = File(path="/work/" + path, sha256=hashlib.sha256(data).hexdigest(), size=len(data))
        with pytest.raises(ReplayError):
            driver.download(owner, file.path, io.BytesIO())
        with pytest.raises(ReplayError):
            driver.upload(owner, file, io.BytesIO(data))
    with pytest.raises(ReplayError):
        run("pwd", cwd="/work/link")
    file = File(path="/work/src/blob", size=len(data), sha256=hashlib.sha256(data).hexdigest())
    driver.upload(owner, file, io.BytesIO(data))
    for wrong_size in [data[:-1], data + b"extra"]:
        with pytest.raises(ReplayError, match="length"):
            driver.upload(owner, file, io.BytesIO(wrong_size))
    with pytest.raises(ReplayError, match="mismatch"):
        driver.upload(owner, file, io.BytesIO(b"0" * len(data)))
    stream = io.BytesIO()
    assert driver.download(owner, file.path, stream) == file and data == stream.getvalue()
    assert run("pwd", cwd="/work/src").stdout == b"/work/src\n"
    driver.destroy(owner)
    driver.destroy(owner)
    with pytest.raises(ReplayError):
        run("id")


def test_two_live_machines_restore_and_tamper(real):
    driver, machine = real
    a, b = lease(), lease("south")
    driver.create(a, machine)
    driver.create(b, machine)
    one, two = driver.instance(a), driver.instance(b)
    assert one.live and two.live and one.boot["boot_id"] != two.boot["boot_id"]
    forged = a.model_copy(update={"organization": "south"})
    with pytest.raises(ReplayError):
        driver.destroy(forged)
    with pytest.raises(ReplayError):
        driver.execute(forged, Command(argv=["id"]))
    snap = driver.snapshot(a)
    with pytest.raises(ReplayError):
        driver.restore(b, snap)
    with pytest.raises(ReplayError):
        driver.restore(a, snap.model_copy(update={"image_sha256": "0" * 64}))
    boot = one.boot
    path = one.folder / "checkpoint"
    raw = path.read_bytes()
    path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    with pytest.raises(ReplayError, match="authentication"):
        driver.restore(a, snap)
    assert one.live and one.boot == boot
    path.write_bytes(raw)
    driver.restore(a, snap)
    assert one.live and one.boot != boot and two.live
    assert not list(one.folder.glob("restoring"))


def test_changed_boot_chain_revokes_running_leases(real, tmp_path):
    original, _ = real
    # Deliberately change a throwaway copy. Never touch the operator's image.
    with tempfile.TemporaryDirectory(dir=tmp_path) as directory:
        replica = Path(directory) / "image"
        replica.mkdir(mode=0o700)
        for name in KVM_FILES if original.image.engine == "kvm" else FILES:
            shutil.copyfile(original.image.folder / name, replica / name)
            (replica / name).chmod(0o700 if name == "tapirun-vz" else 0o600)
        approved = Image.verify(replica, original.image.sha256)
        replica.chmod(0o755)
        assert not approved.intact()
        replica.chmod(0o700)
        node = Node(tmp_path / "live", approved, Limits())
        node.start()
        try:
            assert node.enabled()
            spec = Create(provider="vm")
            sid = node.create("first", spec)["id"]
            owner = Lease(organization="first", session=sid)
            job = node.execute(owner, Command(argv=["sleep", "60"]))
            assert job.status == "running"
            with (replica / "initrd").open("ab") as output:
                output.write(b"changed")
            assert not node.enabled()
            with pytest.raises(ReplayError):
                node.create("second", spec)
            with pytest.raises(ReplayError):
                node.execute(owner, Command(argv=["true"]))
            end = time.monotonic() + 6
            while node.inventory()["sessions"] and time.monotonic() < end:
                time.sleep(0.1)
            assert not node.inventory()["sessions"]
            assert not list(node.state.active.iterdir())
            with pytest.raises(ReplayError, match="SHA-256"):
                Image.verify(replica, approved.sha256)
        finally:
            node.close()
    assert original.image.intact()
