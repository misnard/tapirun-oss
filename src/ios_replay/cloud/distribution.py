"""Private, read-only installer catalog. No general file server or directory listing."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import stat
import tarfile
import tempfile
import zipfile
from contextlib import ExitStack
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from fastapi import Request
from starlette.background import BackgroundTask
from starlette.responses import StreamingResponse

from ..common import MIB, ReplayError
from .identity import auth
from .protocol import digest

TARGETS = {"macos-arm64", "linux-arm64", "linux-x86_64"}


def invalid():
    return ReplayError(
        "unverified_distribution",
        "Check the installer catalog, signatures and pinned public key.",
        409,
    )


def stamp(st):
    if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o022 or not 1 <= st.st_size <= 512 * MIB:
        raise invalid()
    return st.st_dev, st.st_ino, st.st_size, st.st_ctime_ns, st.st_mtime_ns


class Distribution:
    def __init__(self, root: Path, pin: str):
        self.files = {}
        if not root.is_dir() or root.is_symlink() or not pin:
            raise invalid()
        self.root = root.resolve()
        try:
            self.load(pin)
        except (OSError, ValueError, TypeError, KeyError, InvalidSignature) as exc:
            raise invalid() from exc

    def read(self, name, maximum=MIB):
        path = self.root / name
        expected = stamp(path.lstat())
        if expected[2] > maximum:
            raise invalid()
        with path.open("rb") as stream:
            if stamp(os.fstat(stream.fileno())) != expected:
                raise invalid()
            value = stream.read(maximum + 1)
        if len(value) != expected[2]:
            raise invalid()
        self.files[name] = (expected, digest(value))
        return value

    def signed(self, name):
        signature = self.read(name + ".sig", 1024)
        path = self.root / name
        expected = stamp(path.lstat())
        with path.open("rb") as stream:
            if stamp(os.fstat(stream.fileno())) != expected:
                raise invalid()
            sha = hashlib.file_digest(stream, "sha256")
        self.key.verify(
            signature, sha.digest(), padding.PKCS1v15(), utils.Prehashed(hashes.SHA256())
        )
        self.files[name] = (expected, sha.hexdigest())
        return sha.hexdigest(), expected[2]

    def load(self, pin):
        public = self.read("tapirun.pub", 8192)
        if digest(public) != pin:
            raise invalid()
        self.key = serialization.load_pem_public_key(public)
        if not isinstance(self.key, rsa.RSAPublicKey) or self.key.key_size < 3072:
            raise invalid()
        raw = self.read("catalog.json")
        if self.signed("catalog.json")[0] != digest(raw):
            raise invalid()
        info = json.loads(raw)
        if (
            info["format"] != 1
            or info["key_sha256"] != pin
            or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[1-9][0-9]*)?", info["version"])
            or not re.fullmatch("[a-f0-9]{40}", info["revision"])
            or not re.fullmatch("[a-f0-9]{40}", info["recipe_revision"])
            or self.signed("installer.py")[0] != info["installer_sha256"]
            or len(info["bundles"]) != len(TARGETS)
        ):
            raise invalid()
        seen = set()
        for item in info["bundles"]:
            target = item["target"]
            base = f"tapirun-{info['version']}-{target}"
            if (
                target not in TARGETS
                or target in seen
                or item["file"] != base + ".zip"
                or item["inventory"] != base + ".json"
                or self.signed(item["file"]) != (item["sha256"], item["bytes"])
            ):
                raise invalid()
            raw = self.read(item["inventory"])
            inventory = json.loads(raw)
            if (
                self.signed(item["inventory"])[0] != digest(raw)
                or any(
                    inventory[k] != info[k]
                    for k in ("format", "version", "revision", "recipe_revision")
                )
                or inventory["target"] != target
                or inventory["python"] != item["python"]
                or item["python"] != ("3.12" if target == "macos-arm64" else "3.13")
            ):
                raise invalid()
            seen.add(target)
        # Valid, separately signed files from two different builds must never
        # form a kit. Bind the entire set, including the detached signatures.
        sums = "".join(f"{sha}  {name}\n" for name, (_, sha) in sorted(self.files.items()))
        if self.signed("SHA256SUMS")[0] != digest(sums):
            raise invalid()
        self.catalog = info

    def open(self, name):
        if name not in self.files:
            raise ReplayError("not_found", "Unknown distribution file.", 404)
        expected, sha = self.files[name]
        try:
            file = os.fdopen(
                os.open(self.root / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
            )
        except OSError as exc:
            raise invalid() from exc
        try:
            if stamp(os.fstat(file.fileno())) != expected:
                raise invalid()
        except BaseException:
            file.close()
            raise
        return file, expected[2], sha

    def kit(self, name, item, *, invitation=None):
        """One download for the selected OS. No temporary file or unsigned program."""
        stack = ExitStack()
        members = []
        length = 1024
        try:
            names = ["tapirun.pub"]
            for entry in ("installer.py", item["file"], item["inventory"], "catalog.json"):
                names.extend((entry, entry + ".sig"))
            if invitation is not None:
                names.append("invitation.json")
            for entry in names:
                if entry == "invitation.json":
                    file, size = io.BytesIO(invitation), len(invitation)
                else:
                    file, size, _ = self.open(entry)
                stack.enter_context(file)
                if invitation is not None:
                    entry = entry.replace("installer.py", "tapirun")
                header = tarfile.TarInfo(entry)
                header.size = size
                header.mode = 0o700 if entry == "tapirun" else 0o600
                padding_size = -size % 512
                members.append((header.tobuf(tarfile.USTAR_FORMAT), file, padding_size))
                length += 512 + size + padding_size
        except BaseException:
            stack.close()
            raise

        def chunks():
            with stack:
                for header, file, padding_size in members:
                    yield header
                    while data := file.read(MIB):
                        yield data
                    if padding_size:
                        yield bytes(padding_size)
                yield bytes(1024)

        return StreamingResponse(
            chunks(),
            media_type="application/x-tar",
            headers={
                "Content-Disposition": f'attachment; filename="{name}"',
                "Content-Length": str(length),
            },
            background=BackgroundTask(stack.close),
        )

    def agent_bundle(self, target):
        """Transport only the MCP wheels. The original signed inventory stays intact."""
        item = next(b for b in self.catalog["bundles"] if b["target"] == target)
        # Identical requests produce identical bytes, including ZIP timestamps.
        output = tempfile.TemporaryFile()  # noqa: SIM115 - streamed and closed by the response
        try:
            with zipfile.ZipFile(output, "w") as archive:
                for name in ("SHA256SUMS", "catalog.json", item["inventory"]):
                    for part in (name, name + ".sig"):
                        source, _, _ = self.open(part)
                        with source:
                            content = source.read(MIB + 1)
                        if len(content) > MIB:
                            raise invalid()
                        if part == item["inventory"]:
                            inventory = json.loads(content)
                        archive.writestr(zipfile.ZipInfo(part), content)
                source, _, _ = self.open(item["file"])
                with source, zipfile.ZipFile(source) as bundle:
                    for wheel in inventory["packages"]:
                        if wheel["package"] in ("av", "imageio-ffmpeg", "pillow"):
                            continue
                        name = "wheels/" + wheel["file"]
                        member = bundle.getinfo(name)
                        if (
                            member.compress_type != zipfile.ZIP_STORED
                            or member.file_size != wheel["bytes"]
                            or output.tell() + member.file_size > 64 * MIB
                        ):
                            raise invalid()
                        with (
                            bundle.open(member) as src,
                            archive.open(zipfile.ZipInfo(name), "w") as dst,
                        ):
                            shutil.copyfileobj(src, dst, MIB)
            length = output.tell()
            output.seek(0)
        except BaseException:
            output.close()
            raise

        def chunks():
            with output:
                while data := output.read(MIB):
                    yield data

        return StreamingResponse(
            chunks(),
            media_type="application/zip",
            headers={"Content-Length": str(length)},
            background=BackgroundTask(output.close),
        )

    def download(self, name):
        for item in self.catalog["bundles"]:
            if name == item["file"].removesuffix(".zip") + ".tar":
                return self.kit(name, item)
        file, length, sha = self.open(name)

        def chunks():
            with file:
                while data := file.read(MIB):
                    yield data

        return StreamingResponse(
            chunks(),
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{name}"',
                "X-SHA256": sha,
                "Content-Length": str(length),
            },
            background=BackgroundTask(file.close),
        )


def register(app, packages, pin, *, gate=None):
    distribution = Distribution(packages, pin) if packages else None

    @app.get("/v1/installers")
    async def catalog(request: Request):
        auth(request, "fleet")
        return distribution.catalog if distribution else {"bundles": []}

    @app.get("/v1/installers/{name}")
    async def download(request: Request, name: str):
        who = auth(request)
        if not (gate and name == "catalog.json" and gate.can_probe(request, who)):
            who.require("fleet")
        else:
            who.require("read")
        if not distribution:
            raise ReplayError("not_found", "No installer distribution configured.", 404)
        return distribution.download(name)

    return distribution
