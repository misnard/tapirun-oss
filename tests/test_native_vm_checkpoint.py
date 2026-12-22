"""Both disk engines must exchange authenticated v1 snapshots in either direction."""

import hashlib
import os

import pytest

from ios_replay._native import backend
from ios_replay.common import MIB, ReplayError
from ios_replay.compute import Lease, Snapshot
from ios_replay.vm import sealed


@pytest.fixture
def snapshot():
    return Snapshot(
        owner=Lease(organization="probe", session="1" * 32),
        id="2" * 32,
        image_sha256="3" * 64,
    )


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").digest()


@pytest.mark.parametrize("writer", ["portable", "native"])
@pytest.mark.parametrize("reader", ["portable", "native"])
@pytest.mark.parametrize("sparse", [True, False])
def test_checkpoint_interoperability(tmp_path, monkeypatch, snapshot, writer, reader, sparse):
    if backend is None and "native" in (writer, reader):
        pytest.skip("native VM module unavailable")
    disk, checkpoint, restored = (
        tmp_path / name for name in ("work.raw", "checkpoint", "restoring")
    )
    with disk.open("xb") as file:
        if sparse:
            file.seek(8 * MIB)
        file.write(os.urandom(MIB + 13))
        if sparse:
            file.truncate(16 * MIB)
    expected = checksum(disk)
    size = disk.stat().st_size
    monkeypatch.setattr(sealed, "backend", backend if writer == "native" else None)
    key = sealed.seal(disk, checkpoint, snapshot)
    monkeypatch.setattr(sealed, "backend", backend if reader == "native" else None)
    sealed.unseal(checkpoint, restored, snapshot, key, size)
    assert checksum(restored) == expected
    assert restored.stat().st_size == size
    restored.unlink()
    with checkpoint.open("r+b") as output:
        output.seek(-1, os.SEEK_END)
        last = output.read(1)[0]
        output.seek(-1, os.SEEK_END)
        output.write(bytes([last ^ 1]))
    with pytest.raises(ReplayError) as err:
        sealed.unseal(checkpoint, restored, snapshot, key, size)
    assert err.value.code == "snapshot_invalid"
    assert not restored.exists()
    assert checksum(disk) == expected


@pytest.mark.parametrize("engine", ["portable", "native"])
def test_empty_disk_and_exclusive_output(tmp_path, monkeypatch, snapshot, engine):
    if engine == "native" and backend is None:
        pytest.skip("native VM module unavailable")
    monkeypatch.setattr(sealed, "backend", backend if engine == "native" else None)
    disk, checkpoint, restored = (
        tmp_path / name for name in ("work.raw", "checkpoint", "restoring")
    )
    with disk.open("xb") as file:
        file.truncate(MIB)
    key = sealed.seal(disk, checkpoint, snapshot)
    restored.write_bytes(b"untouched")
    with pytest.raises(FileExistsError):
        sealed.unseal(checkpoint, restored, snapshot, key, MIB)
    assert restored.read_bytes() == b"untouched"
    restored.unlink()
    sealed.unseal(checkpoint, restored, snapshot, key, MIB)
    assert restored.read_bytes() == bytes(MIB)
