"""Disk operations shared by both transports and the portable storage backend."""

import asyncio
import fcntl
import hashlib
import os
import stat
from contextlib import suppress

from ..common import MIB, SESSION_ID, ReplayError


async def disk_io(function, *args):
    """Keep the caller's lock and file alive until a pending disk operation stops."""
    task = asyncio.create_task(asyncio.to_thread(function, *args))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        # Cancelling to_thread cannot interrupt an in-flight write or native borrow.
        pending = asyncio.gather(task, return_exceptions=True)
        while not pending.done():
            with suppress(asyncio.CancelledError):
                await asyncio.shield(pending)
        raise


def _read_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("Expected a regular file.")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def artifact_checksum(path):
    with _read_file(path) as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def artifact_write(path, offset, data, sha, final_block):
    if hashlib.sha256(data).hexdigest() != sha:
        raise ReplayError("checksum_mismatch", "Block SHA-256 mismatch.", 422)
    if path.is_symlink() or path.parent.is_symlink():
        raise ReplayError("storage_unavailable", "Invalid object path.", 507)
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags, 0o600), "r+b") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise ReplayError("storage_unavailable", "Invalid object path.", 507)
        if info.st_size < offset:
            raise ReplayError("storage_unavailable", "Storage behind committed offset.", 507)
        # Discard any tail written before a crash but not committed to SQLite.
        stream.seek(offset)
        stream.truncate()
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
        if final_block:
            stream.seek(0)
            return hashlib.file_digest(stream, "sha256").hexdigest()
    return None


class UploadBlocks:
    def __init__(self, path, size, offset, block_bytes, attempts):
        self.block_bytes = block_bytes
        if attempts:
            self.block_bytes = min(block_bytes, (64 * 1024) >> min(attempts, 2))
        self.remaining = size - offset
        self.count = None
        if not 0 <= offset <= size or not 16 * 1024 <= block_bytes <= MIB:
            raise ReplayError("offset_conflict", "Inconsistent block receipt.", 409)
        self.stream = _read_file(path)
        try:
            if os.fstat(self.stream.fileno()).st_size != size:
                raise ReplayError("artifact_unavailable", "Missing queued object.", 409)
            self.stream.seek(offset)
        except BaseException:
            self.close()
            raise

    def next_block(self):
        if self.count is not None:
            raise ValueError("Missing receipt.")
        offset = self.stream.tell()
        self.count = min(self.block_bytes, self.remaining)
        data = self.stream.read(self.count)
        if len(data) != self.count:
            raise OSError("Truncated artifact.")
        return offset, data, hashlib.sha256(data).hexdigest()

    def acknowledge(self, offset, completed, elapsed):
        if self.count is None:
            raise ValueError("No pending block.")
        if self.stream.tell() != offset or completed != (self.remaining == self.count):
            raise ReplayError("offset_conflict", "Inconsistent block receipt.", 409)
        self.remaining -= self.count
        if elapsed > 1:
            self.block_bytes = max(16 * 1024, self.block_bytes // 2)
        elif elapsed < 0.25 and self.count == self.block_bytes:
            self.block_bytes = min(MIB, self.block_bytes * 2)
        self.count = None

    def close(self):
        self.stream.close()


class PartialDownload:
    def __init__(self, dest, aid, size):
        self.dest, self.size = dest, size
        if not SESSION_ID.fullmatch(aid):
            raise ReplayError("invalid_path", "Invalid artifact ID.")
        self.part = dest.parent / (".tapirun-" + aid + ".part")
        if dest.name.lower() == self.part.name:
            raise ReplayError("invalid_path", "Reserved download name.")
        flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
        self.output = os.fdopen(os.open(self.part, flags, 0o600), "r+b")
        try:
            self._lock()
        except BaseException:
            self.close()
            raise

    def _lock(self):
        props = self.props = os.fstat(self.output.fileno())
        if (
            not stat.S_ISREG(props.st_mode)
            or props.st_uid != os.getuid()
            or props.st_nlink != 1
            or props.st_mode & 0o077
        ):
            raise ReplayError(
                "private_file", "Check partial download ownership and permissions.", 409
            )
        try:
            fcntl.flock(self.output, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ReplayError(
                "busy", "A download for this object is already running.", 409
            ) from exc
        if self.output.seek(0, os.SEEK_END) > self.size:
            raise ReplayError("invalid_partial", "Check the partial download size.", 409)

    def tell(self):
        return self.output.tell()

    def check_range(self, status, content_range):
        offset = self.tell()
        if 0 < offset < self.size and (
            status != 206 or content_range != f"bytes {offset}-{self.size - 1}/{self.size}"
        ):
            raise ReplayError("bad_range", "The server returned a different byte range.", 502)

    def write(self, block):
        if self.tell() + len(block) > self.size:
            raise ReplayError("bad_length", "Object exceeded its advertised length.", 502)
        self.output.write(block)

    def publish(self, sha):
        if self.tell() != self.size:
            raise ReplayError("incomplete_download", "Repeat this download to continue.", 502)
        self.output.flush()
        os.fsync(self.output.fileno())
        self.output.seek(0)
        actual = hashlib.file_digest(self.output, "sha256").hexdigest()
        info = self.part.stat(follow_symlinks=False)
        if (
            not os.path.samestat(self.props, info)
            or info.st_nlink != 1
            or info.st_size != self.size
        ):
            raise ReplayError("file_changed", "Partial download changed.", 409)
        if actual != sha:
            self.part.unlink(missing_ok=True)
            raise ReplayError("hash_mismatch", "Object failed verification. Download again.", 502)
        os.link(self.part, self.dest, follow_symlinks=False)
        self.part.unlink()

    def close(self):
        self.output.close()
