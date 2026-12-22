"""Machine-readable Compute tools. Embedded transfers never read a local client path."""

from __future__ import annotations

import base64
import binascii
import tempfile
from pathlib import Path

from ..client import output_dir
from ..common import FILENAME, ReplayError
from ..compute import Command
from .client import VM, result_json


def register(tool, client):
    def machine(session):
        return VM(client, client.selected(session))

    @tool
    def tapirun_vm_status(session: str | None = None):
        """Read remaining lifetime, resources, current command and private checkpoint."""
        return machine(session).status()

    @tool
    def tapirun_vm_exec(
        argv: list[str],
        session: str | None = None,
        cwd: str = "/work",
        env: dict[str, str] | None = None,
        stdin: str = "",
        timeout_seconds: int = 60,
        output_limit: int = 65536,
        wait: bool = True,
    ):
        """Run argv once in Linux. Use wait=false for a handle. Inspect status after disconnect."""
        vm = machine(session)
        info = vm.start(
            Command(
                argv=argv,
                cwd=cwd,
                env=env or {},
                stdin=stdin.encode(),
                timeout_seconds=timeout_seconds,
                output_limit=output_limit,
            )
        )
        if not wait:
            return info
        return result_json(info["id"], vm.wait(info["id"]))

    @tool
    def tapirun_vm_output(command: str, session: str | None = None, out: int = 0, err: int = 0):
        """Read stdout_b64 and stderr_b64 from byte offsets. Advance using stdout_next, stderr_next."""
        return machine(session).read(command, out=out, err=err, wait=1)

    @tool
    def tapirun_vm_cancel(command: str, session: str | None = None):
        """Interrupt the command and its descendants. Check output until done."""
        return machine(session).cancel(command)

    @tool
    def tapirun_vm_upload(
        path: str, session: str | None = None, text: str | None = None, data_b64: str | None = None
    ):
        """Publish UTF-8 text or base64 bytes atomically under /work. Returns SHA-256 and size."""
        if (text is None) == (data_b64 is None):
            raise ReplayError("invalid_arguments", "Provide either text or data_b64.")
        try:
            data = text.encode() if text is not None else base64.b64decode(data_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ReplayError("invalid_arguments", "Invalid base64 data.") from exc
        return machine(session).upload(path, data).model_dump()

    @tool
    def tapirun_vm_download(path: str, session: str | None = None, inline: bool = True):
        """Read a verified /work file. Use inline=false for binaries to save privately and return only the receipt."""
        vm = machine(session)
        if inline:
            meta, data = vm.download(path)
            return {**meta.model_dump(), "data_b64": base64.b64encode(data).decode()}
        # Keep the remote name informational. No guest directory, caller-selected
        # destination, or pre-existing result can become a local write target.
        folder = output_dir(vm.id).absolute()
        if folder.is_symlink():
            raise ReplayError("private_file", "Check the output directory.", 409)
        folder.mkdir(parents=True, mode=0o700, exist_ok=True)
        name = Path(path).name
        target = Path(tempfile.mkdtemp(prefix="vm-", dir=folder)) / (
            name if FILENAME.fullmatch(name) else "download.bin"
        )
        try:
            meta = vm.save(path, target)
        except BaseException:
            target.unlink(missing_ok=True)
            target.parent.rmdir()
            raise
        return {**meta.model_dump(), "local_path": str(target)}

    @tool
    def tapirun_vm_snapshot(session: str | None = None):
        """Replace the private /work checkpoint. Linux reboots, memory is discarded."""
        return {"id": machine(session).snapshot()}

    @tool
    def tapirun_vm_restore(checkpoint: str, session: str | None = None):
        """Replace /work from this lease's checkpoint and reboot the private VM."""
        return machine(session).restore(checkpoint)
