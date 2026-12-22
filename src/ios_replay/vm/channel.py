"""One private vsock byte stream per boot. Never replay a failed request."""

from __future__ import annotations

import hashlib
import json
import os
import select
import subprocess
import time
from collections.abc import Callable
from threading import Event
from typing import BinaryIO

from .._native import backend
from ..common import MIB, ReplayError
from ..compute import Command, Exit, File

MAX_FILE = 16 * MIB
CHUNK = 65536
ERRORS = {
    "checksum_mismatch": "File SHA-256 mismatch. No file published.",
    "guest_access_denied": "Guest path unavailable or access denied.",
    "exec_failed": "Cannot start this program inside the guest.",
    "file_too_large": "File exceeds the 16 MiB transfer limit.",
}


def _reply(line: bytes, *expected: str) -> dict:
    try:
        message = json.loads(line)
    except RecursionError as exc:
        # Malformed frames must take the driver's normal interrupted-operation path.
        raise ValueError("Invalid guest header") from exc
    if not isinstance(message, dict):
        raise ValueError
    if message["type"] == "error":
        code = message.get("code")
        if code not in ERRORS:
            raise ValueError
        raise ReplayError(code, ERRORS[code], 422)
    if message["type"] not in expected:
        raise ValueError
    return message


class Channel:
    def __init__(self, process: subprocess.Popen, expires: float):
        self.process = process
        self.expires = expires
        self.deadline = min(expires, time.monotonic() + 15)
        self._native = backend is not None
        transport = backend.VmTransport if backend is not None else _Pipes
        self._wire = transport(process.stdout.fileno(), process.stdin.fileno())

    def close(self):
        # Drop the native pipe duplicates before the driver closes the Popen
        # handles, even if a traceback still references this Channel.
        self._wire = None

    def begin(self, timeout=60, **request):
        self._timeout(timeout)
        self.send(json.dumps(request, ensure_ascii=False).encode() + b"\n")

    def _timeout(self, seconds=60):
        now = time.monotonic()
        self.deadline = min(self.expires, now + seconds)
        return self.deadline - now

    def send(self, data: bytes):
        self._wire.send(data, self.deadline - time.monotonic())

    def read(self, size: int) -> bytes:
        if type(size) is not int or not 0 <= size <= CHUNK:
            raise ValueError
        return self._wire.read(size, self.deadline - time.monotonic())

    def header(self, *expected):
        return _reply(self._wire.header(self.deadline - time.monotonic()), *expected)

    def execute(self, command: Command, cancel: Event, output: Callable[[str, bytes], None]):
        timeout = command.timeout_seconds + 8
        if self._native:
            receipt = self._wire.execute(
                command.model_dump_json(exclude={"stdin"}).encode(),
                command.stdin,
                self._timeout(timeout),
                cancel.is_set,
                output,
            )
            return Exit(**receipt)
        spec = command.model_dump(exclude={"stdin"})
        self.begin(timeout=timeout, op="exec", **spec, stdin_size=len(command.stdin))
        self.send(command.stdin)
        self.header("started")
        final, stdout, stderr = self._wire.collect(
            command.output_limit, self.deadline - time.monotonic(), cancel.is_set, output
        )
        reply = _reply(final, "exit")
        del reply["type"]
        if (
            set(reply) - {"code", "timed_out", "cancelled", "truncated"}
            or type(reply.get("code")) is not int
            or not -(2**63) <= reply["code"] < 2**63
        ):
            raise ValueError("Invalid guest acknowledgement")
        return Exit.model_validate(
            {**reply, "stdout": bytes(stdout), "stderr": bytes(stderr)}, strict=True
        )

    def upload(self, file: File, source: BinaryIO):
        if file.size > MAX_FILE:
            raise ValueError
        if self._native:
            return self._wire.put(file.path, file.size, file.sha256, source, self._timeout())
        self.begin(op="put", **file.model_dump())
        self.header("accept")
        self._wire.upload(source, file.size, self.deadline - time.monotonic())
        reply = self.header("ok")
        if (
            type(reply["size"]) is not int
            or reply["size"] != file.size
            or reply["sha256"] != file.sha256
        ):
            raise ValueError

    def download(self, path: str, target: BinaryIO) -> File:
        if self._native:
            size, digest = self._wire.get(path, target, self._timeout())
            return File(path=path, size=size, sha256=digest)
        self.begin(op="get", path=path)
        size = self.header("file")["size"]
        if type(size) is not int or not 0 <= size <= MAX_FILE:
            raise ValueError
        digest = self._wire.download(target, size, self.deadline - time.monotonic())
        reply = self.header("ok")
        if type(reply["size"]) is not int or reply["size"] != size or digest != reply["sha256"]:
            raise ReplayError("checksum_mismatch", "Invalid guest file digest.", 502)
        return File(path=path, size=size, sha256=digest)


class _Pipes:
    """Transport for portable installs without the native module."""

    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        for fd in (reader, writer):
            os.set_blocking(fd, False)
        self.buffer = bytearray()

    def send(self, data, timeout):
        deadline = time.monotonic() + timeout
        view = memoryview(data)
        while view:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([], [self.writer], [], left)[1]:
                raise TimeoutError
            try:
                n = os.write(self.writer, view[:CHUNK])
            except BlockingIOError:
                continue
            if not n:
                raise BrokenPipeError
            view = view[n:]

    def _fill(self, deadline, interrupt):
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            if interrupt:
                interrupt()
                left = min(left, 0.1)
            if select.select([self.reader], [], [], left)[0]:
                data = os.read(self.reader, CHUNK)
                if not data:
                    raise EOFError
                self.buffer.extend(data)
                return

    def read(self, size, timeout, interrupt=None):
        if timeout <= 0:
            raise TimeoutError
        deadline = time.monotonic() + timeout
        while len(self.buffer) < size:
            self._fill(deadline, interrupt)
        data = bytes(self.buffer[:size])
        del self.buffer[:size]
        return data

    def header(self, timeout, interrupt=None):
        if timeout <= 0:
            raise TimeoutError
        deadline = time.monotonic() + timeout
        while b"\n" not in self.buffer:
            if len(self.buffer) > CHUNK:
                raise ValueError
            self._fill(deadline, interrupt)
        end = self.buffer.index(10)
        if end > CHUNK:
            raise ValueError
        line = bytes(self.buffer[:end])
        del self.buffer[: end + 1]
        return line

    def collect(self, remaining, timeout, cancelled, output):
        if not 1 <= remaining <= MAX_FILE:
            raise ValueError
        deadline = time.monotonic() + timeout
        interrupted = False
        result = {"stdout": bytearray(), "stderr": bytearray()}

        def interrupt():
            nonlocal interrupted
            if not interrupted and cancelled():
                self.send(b"\x03", deadline - time.monotonic())
                interrupted = True

        while True:
            interrupt()
            line = self.header(deadline - time.monotonic(), interrupt)
            reply = _reply(line, "exit", "stdout", "stderr")
            kind = reply["type"]
            if kind == "exit":
                return line, result["stdout"], result["stderr"]
            size = reply["size"]
            if type(size) is not int or not 1 <= size <= min(remaining, CHUNK):
                raise ValueError
            data = self.read(size, deadline - time.monotonic(), interrupt)
            output(kind, data)
            result[kind].extend(data)
            remaining -= size

    def upload(self, source, remaining, timeout):
        deadline = time.monotonic() + timeout
        while remaining:
            requested = min(remaining, CHUNK)
            chunk = source.read(requested)
            if not chunk or len(chunk) > requested:
                raise EOFError
            self.send(chunk, deadline - time.monotonic())
            remaining -= len(chunk)

    def download(self, target, remaining, timeout):
        deadline = time.monotonic() + timeout
        digest = hashlib.sha256()
        while remaining:
            chunk = self.read(min(remaining, CHUNK), deadline - time.monotonic())
            digest.update(chunk)
            if target.write(chunk) != len(chunk):
                raise OSError("Incomplete download")
            remaining -= len(chunk)
        return digest.hexdigest()
