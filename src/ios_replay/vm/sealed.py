"""Authenticated, sparse, powered-off checkpoints of the private /work disk."""

from __future__ import annotations

import contextlib
import errno
import os
import secrets
import struct
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .._native import backend
from ..common import MIB, ReplayError
from ..compute import Snapshot

# Each record contains a disk offset, the length, then at most one MiB of data.
# One tag covers the sequence and its metadata. Restore to a new inaccessible
# temporary file, verify the tag, then atomically replace the offline disk.
HEADER = struct.Struct(">QI")


def _extents(file, size):
    pos = 0
    while pos < size:
        try:
            start = os.lseek(file.fileno(), pos, os.SEEK_DATA)
            end = min(size, os.lseek(file.fileno(), start, os.SEEK_HOLE))
        except OSError as exc:
            if exc.errno == errno.ENXIO:
                break
            if exc.errno not in (errno.EINVAL, errno.ENOTSUP):
                raise
            start, end = pos, size
        if not pos <= start < end:
            raise OSError("Invalid disk extent")
        file.seek(start)
        pos = start
        while pos < end:
            data = file.read(min(MIB, end - pos))
            if not data:
                raise OSError("Incomplete disk")
            yield pos, data
            pos += len(data)


def _aad(snap, size):
    return b"stackbrd-v1\0" + snap.model_dump_json().encode() + struct.pack(">Q", size)


@contextlib.contextmanager
def _pending(target):
    with target.open("xb") as out:
        try:
            yield out
        except BaseException:
            with contextlib.suppress(OSError):
                if os.path.samestat(os.fstat(out.fileno()), target.lstat()):
                    target.unlink()
            raise


def seal(disk: Path, target: Path, snap: Snapshot) -> bytes:
    key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    if backend is not None:
        backend.vm_seal(disk, target, snap.model_dump_json().encode(), nonce, cipher)
        return key
    with disk.open("rb", buffering=0) as source, _pending(target) as out:
        size = os.fstat(source.fileno()).st_size
        cipher.authenticate_additional_data(_aad(snap, size))
        out.write(nonce)
        for offset, chunk in _extents(source, size):
            out.write(cipher.update(HEADER.pack(offset, len(chunk))))
            out.write(cipher.update(chunk))
        out.write(cipher.finalize())
        out.write(cipher.tag)
        out.flush()
        os.fsync(out.fileno())
    return key


def unseal(source: Path, target: Path, snap: Snapshot, key: bytes, size: int):
    def decryptor(nonce, tag):
        return Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()

    try:
        if backend is not None:
            backend.vm_unseal(source, target, snap.model_dump_json().encode(), size, decryptor)
            return
        with source.open("rb") as file, _pending(target) as out:
            length = os.fstat(file.fileno()).st_size
            if length < 28 or length > size + size // 32 + 28:
                raise ValueError
            nonce = file.read(12)
            file.seek(-16, 2)
            tag = file.read(16)
            file.seek(12)
            cipher = decryptor(nonce, tag)
            cipher.authenticate_additional_data(_aad(snap, size))
            out.truncate(size)
            last = 0
            while file.tell() < length - 16:
                offset, n = HEADER.unpack(cipher.update(file.read(HEADER.size)))
                if not (1 <= n <= MIB and last <= offset and offset + n <= size):
                    raise ValueError
                last = offset + n
                out.seek(offset)
                out.write(cipher.update(file.read(n)))
            if file.tell() != length - 16:
                raise ValueError
            cipher.finalize()
            out.flush()
            os.fsync(out.fileno())
    except (InvalidTag, ValueError, struct.error) as exc:
        raise ReplayError("snapshot_invalid", "Checkpoint authentication failed.", 409) from exc
