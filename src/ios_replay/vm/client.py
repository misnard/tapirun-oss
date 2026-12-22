"""Portable Compute client. No host dependencies, implicit retries or host execution."""

from __future__ import annotations

import base64
import hashlib
import os
from collections.abc import Callable
from pathlib import Path

import httpx
from pydantic import TypeAdapter

from .._native import backend
from ..client import Client, check, network_error, session_id
from ..common import MIB, ReplayError
from ..compute import Command, Exit, File, GuestFile

MAX_FILE = 16 * MIB
guest_path = TypeAdapter(GuestFile)


class VM:
    def __init__(self, client: Client, session: str):
        self.client = client
        self.id = session_id(session)
        self.path = f"sessions/{self.id}/vm"

    def status(self) -> dict:
        return self.client.get(self.id, "vm")

    def start(self, command: Command) -> dict:
        return self.client.post(self.id, "vm/commands", command.model_dump(mode="json"))

    def read(self, command: str, *, out=0, err=0, wait=0) -> dict:
        return self.client.get(
            self.id, "vm/commands/" + session_id(command), out=out, err=err, wait=wait
        )

    def cancel(self, command: str) -> dict:
        return self.client.request("DELETE", self.path + "/commands/" + session_id(command))

    def wait(self, command: str, *, output: Callable[[str, bytes], None] | None = None) -> Exit:
        def poll(out, err):
            return self.read(command, out=out, err=err, wait=1)

        collect = backend.vm_wait if backend is not None else self._collect
        info, stdout, stderr = collect(command, poll, output)
        if info["status"] != "exited":
            raise ReplayError(
                info.get("error") or "outcome_unknown",
                "Command failed or outcome unknown. Inspect the lease before retrying.",
                502,
            )
        return Exit(
            stdout=stdout,
            stderr=stderr,
            **{k: info[k] for k in ("code", "truncated", "timed_out", "cancelled")},
        )

    @staticmethod
    def _collect(command, poll, output):
        result = {"stdout": bytearray(), "stderr": bytearray()}
        while True:
            page = poll(len(result["stdout"]), len(result["stderr"]))
            if page["command"]["id"] != command:
                raise ReplayError("invalid_response", "Unexpected command identifier.", 502)
            chunks = {}
            remaining = MAX_FILE - sum(map(len, result.values()))
            try:
                for stream, data in result.items():
                    encoded = page[stream + "_b64"]
                    cursor = page[stream + "_next"]
                    if not isinstance(encoded, str) or len(encoded) > ((remaining + 2) // 3) * 4:
                        raise ValueError
                    chunk = base64.b64decode(encoded, validate=True)
                    if (
                        type(cursor) is not int
                        or cursor != len(data) + len(chunk)
                        or len(chunk) > remaining
                    ):
                        raise ValueError
                    remaining -= len(chunk)
                    chunks[stream] = chunk
                if type(page["done"]) is not bool:
                    raise ValueError
            except ValueError as exc:
                raise ReplayError("invalid_response", "Invalid command stream.", 502) from exc
            for stream, chunk in chunks.items():
                result[stream].extend(chunk)
                if output and chunk:
                    output(stream, chunk)
            if page["done"]:
                return page["command"], result["stdout"], result["stderr"]

    def run(self, argv: list[str], *, output=None, **options) -> Exit:
        return self.wait(self.start(Command(argv=argv, **options))["id"], output=output)

    def upload(self, path: str, data: bytes) -> File:
        if len(data) > MAX_FILE:
            raise ReplayError("file_too_large", "File exceeds 16 MiB.", 413)
        digest = (
            backend.vm_checksum(data) if backend is not None else hashlib.sha256(data).hexdigest()
        )
        meta = File(path=path, size=len(data), sha256=digest)
        reply = self.client.request(
            "POST",
            self.path + "/files",
            params={"path": path, "sha256": meta.sha256},
            content=data,
            headers={"Content-Type": "application/octet-stream"},
        )
        if File.model_validate(reply) != meta:
            raise ReplayError("checksum_mismatch", "Invalid upload receipt.", 502)
        return meta

    def download(self, path: str) -> tuple[File, bytes]:
        guest_path.validate_python(path)
        try:
            with self.client.http.stream(
                "GET", self.path + "/files", params={"path": path}
            ) as response:
                if not response.is_success:
                    response.read()
                    check(response)
                size = response.headers.get("content-length", "")
                sha = response.headers.get("x-sha256", "")
                if backend is not None:
                    data = backend.vm_download(size, sha, response.iter_bytes())
                    return File(path=path, sha256=sha, size=len(data)), data
                if (
                    not size.isascii()
                    or not size.isdecimal()
                    or len(size) > 9
                    or int(size) > MAX_FILE
                ):
                    raise ReplayError("invalid_length", "Invalid download size.", 502)
                buf = bytearray()
                for chunk in response.iter_bytes():
                    if len(chunk) + len(buf) > int(size):
                        raise ReplayError("invalid_length", "Unexpected download size.", 502)
                    buf.extend(chunk)
        except httpx.HTTPError as exc:
            raise network_error(exc) from exc
        if len(buf) != int(size) or hashlib.sha256(buf).hexdigest() != sha:
            raise ReplayError("checksum_mismatch", "Guest download integrity failure.", 502)
        return File(path=path, sha256=sha, size=len(buf)), bytes(buf)

    def save(self, path: str, destination: Path) -> File:
        meta, data = self.download(path)
        with destination.open("xb") as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(data)
        return meta

    def snapshot(self) -> str:
        return self.client.post(self.id, "vm/snapshots")["id"]

    def restore(self, checkpoint: str) -> dict:
        return self.client.post(self.id, f"vm/snapshots/{session_id(checkpoint)}/restore")


def result_json(command_id: str, result: Exit) -> dict:
    reply = {"id": command_id, **result.model_dump(exclude={"stdout", "stderr"})}
    for key in ("stdout", "stderr"):
        data = getattr(result, key)
        try:
            reply[key] = data.decode()
        except UnicodeDecodeError:
            reply[key + "_b64"] = base64.b64encode(data).decode()
    return reply
