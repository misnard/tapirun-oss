"""Filesystem and process identity checks for a single dedicated Compute home."""

from __future__ import annotations

import fcntl
import hmac
import json
import os
import secrets
import stat
import time
from pathlib import Path

import psutil

from .._native import backend
from ..common import SESSION_ID, ReplayError, write_json
from ..compute import Digest, Identifier, Lease
from ..models import Model

FILES = {"instance.json", "work.raw", "checkpoint", "restoring", "saving", "boot.log"}
MAX_RECORD = 65536


class Record(Model):
    owner: Lease
    image: Digest
    device: int
    inode: int
    created: float
    pid: int | None = None
    started: float | None = None
    operation: Identifier | None = None


def refused():
    return ReplayError(
        "ownership_uncertain", "Cannot prove lease ownership. Inspect the host.", 409
    )


def private(folder: Path):
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = folder.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise refused()


class Ownership:
    def __init__(self, root: Path):
        private(root)
        self.root = root.resolve()
        self.lock = (self.root / "node.lock").open("a")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.active = self.root / "machines"
            self.lost = self.root / "interrupted"
            for path in (self.active, self.lost):
                private(path)
            key = self.root / "identity.key"
            if not key.exists():
                with key.open("xb") as file:
                    os.fchmod(file.fileno(), 0o600)
                    file.write(secrets.token_bytes(32))
            if key.is_symlink() or key.stat().st_mode & 0o077:
                raise refused()
            self.key = key.read_bytes()
            if len(self.key) != 32:
                raise refused()
        except BaseException:
            self.lock.close()
            raise

    def close(self):
        self.lock.close()

    def _directory(self, record):
        try:
            directory = backend.VmDirectory(self.active, record.owner.session)
            if (directory.device, directory.inode) != (record.device, record.inode):
                raise refused()
            return directory
        except OSError as exc:
            raise refused() from exc

    def create_disk(self, record, size):
        if backend is not None:
            self._directory(record).create_disk(size)
            return
        with (self.active / record.owner.session / "work.raw").open("xb") as file:
            file.truncate(size)

    def open_log(self, record):
        if backend is not None:
            return os.fdopen(self._directory(record).open_log(), "ab")
        path = self.active / record.owner.session / "boot.log"
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(path, flags, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid():
                raise refused()
            return os.fdopen(fd, "ab")
        except BaseException:
            os.close(fd)
            raise

    def register(self, owner, image):
        folder = self.active / owner.session
        folder.mkdir(mode=0o700)
        info = folder.stat()
        record = Record(
            owner=owner, image=image, device=info.st_dev, inode=info.st_ino, created=time.time()
        )
        self._write(record)
        return record

    def save(self, record):
        current = self.inspect(record.owner.session)
        if (
            current.model_copy(
                update={"pid": record.pid, "started": record.started, "operation": record.operation}
            )
            != record
        ):
            raise refused()
        self._write(record)

    def _write(self, record):
        payload = record.model_dump_json()
        mac = hmac.digest(self.key, payload.encode(), "sha256").hex()
        if backend is not None:
            data = json.dumps([payload, mac], ensure_ascii=False).encode()
            self._directory(record).save(data, secrets.token_hex(6))
            return
        write_json(self.active / record.owner.session / "instance.json", [payload, mac])

    def inspect(self, sid: str):
        return self._inspect(sid)[0]

    def _inspect(self, sid: str):
        try:
            if not SESSION_ID.fullmatch(sid):
                raise ValueError
            if backend is not None:
                directory = backend.VmDirectory(self.active, sid)
                device, inode = directory.device, directory.inode
                raw = directory.record()
            else:
                directory = None
                folder = self.active / sid
                info = folder.lstat()
                if (
                    not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != os.getuid()
                    or info.st_mode & 0o077
                ):
                    raise ValueError
                device, inode = info.st_dev, info.st_ino
                path = folder / "instance.json"
                st = path.lstat()
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid():
                    raise ValueError
                with path.open("rb") as stream:
                    raw = stream.read(MAX_RECORD + 1)
                if len(raw) > MAX_RECORD:
                    raise ValueError
            data, mac = json.loads(raw)
            if not hmac.compare_digest(hmac.digest(self.key, data.encode(), "sha256").hex(), mac):
                raise ValueError
            record = Record.model_validate_json(data)
            if record.owner.session != sid or device != record.device or inode != record.inode:
                raise ValueError
            return record, directory, raw
        except (ValueError, OSError, TypeError, AttributeError) as exc:
            raise refused() from exc

    def verify(self, record):
        if self.inspect(record.owner.session) != record:
            raise refused()

    def interrupted(self, record):
        if record.operation:
            write_json(
                self.lost / record.owner.session,
                {"owner": record.owner.model_dump(), "id": record.operation},
            )

    def unknown(self, owner: Lease, operation: str):
        path = self.lost / owner.session
        if not path.is_file() or path.is_symlink():
            return False
        return json.loads(path.read_bytes()) == {"owner": owner.model_dump(), "id": operation}

    def remove(self, record: Record):
        current, directory, raw = self._inspect(record.owner.session)
        if current != record:
            raise refused()
        folder = self.active / record.owner.session
        if record.pid is not None:
            # The VZ or KVM launcher exits on loss of its parent. Never signal
            # a recovered PID. An unrelated process may already own the number.
            deadline = time.monotonic() + 4
            while True:
                try:
                    proc = psutil.Process(record.pid)
                    if proc.create_time() != record.started:
                        break
                    if Path(proc.cwd()) != folder or proc.name() not in {
                        "tapirun-vz",
                        "tapirun-kvm",
                    }:
                        raise refused()
                except psutil.NoSuchProcess:
                    break
                except psutil.AccessDenied as exc:
                    raise refused() from exc
                if time.monotonic() >= deadline:
                    raise refused()
                time.sleep(0.1)
        if directory is not None:
            try:
                directory.remove(raw)
            except OSError as exc:
                raise refused() from exc
            return
        self.verify(record)
        entries = list(folder.iterdir())
        for entry in entries:
            st = entry.lstat()
            if (entry.name not in FILES and not entry.name.startswith(".instance.json.")) or (
                not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid()
            ):
                raise refused()
        for entry in entries:
            if entry.name != "instance.json":
                entry.unlink()
        (folder / "instance.json").unlink()
        folder.rmdir()

    def recover(self, retention):
        for folder in self.active.iterdir():
            record = self.inspect(folder.name)
            self.interrupted(record)
            self.remove(record)
        self.expire(retention)

    def expire(self, retention):
        for path in self.lost.iterdir():
            if (
                SESSION_ID.fullmatch(path.name)
                and not path.is_symlink()
                and path.is_file()
                and path.stat().st_mtime < time.time() - retention
            ):
                path.unlink(missing_ok=True)
