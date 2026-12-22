"""One private snapshot for MCP uploads. Never run a project build script or extract an archive."""

from __future__ import annotations

import io
import os
import plistlib
import stat
import struct
import unicodedata
import zipfile
import zlib
from pathlib import Path
from urllib.parse import quote
from xml.parsers.expat import ExpatError

from ...apps import MAX_FILES, members
from ...client import session_id
from ...common import MIB, ReplayError
from ..protocol import digest
from . import apk_manifest
from .plan import APK, ZIP
from .spec import filtered

MAX_UPLOAD = 256 * MIB
MAX_EXPANDED = 1024 * MIB
MEDIA = {"ios": ZIP, "android": APK}


def snapshot(name, provider):
    """Open each directory without following links and read one bounded, stable regular file."""
    path = Path(name)
    if (
        not path.is_absolute()
        or ".." in path.parts
        or path.suffix.lower() != (".apk" if provider == "android" else ".zip")
    ):
        raise ReplayError("invalid_path", "Choose an absolute .apk or Simulator .zip path.", 422)
    try:
        # macOS returns /var/... and /tmp/... aliases for its private temporary locations.
        if path.parts[1] in ("tmp", "var") and os.uname().sysname == "Darwin":
            path = Path("/private", *path.parts[1:])
        folder = os.open("/", os.O_DIRECTORY | os.O_RDONLY)
        try:
            for part in path.parts[1:-1]:
                child = os.open(part, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW, dir_fd=folder)
                os.close(folder)
                folder = child
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
        finally:
            os.close(folder)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(fd)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid != os.getuid()
                or before.st_nlink != 1
                or before.st_mode & 0o022
            ):
                raise ValueError
            if not 0 < before.st_size <= MAX_UPLOAD:
                raise ReplayError("build_size", "Use a nonempty build up to 256 MiB.", 413)
            data = stream.read(before.st_size + 1)
            after = os.fstat(fd)
            if (
                before.st_size != len(data)
                or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ctime_ns != after.st_ctime_ns
            ):
                raise ValueError
            return data
    except (OSError, ValueError) as exc:
        raise ReplayError(
            "unsafe_build",
            "Choose your own stable, regular build file without links or shared write access.",
            422,
        ) from exc


def validate(data, provider, bundle=None):
    """Validate metadata on both sides. The worker also validates the installed bundle."""
    if not 0 < len(data) <= MAX_UPLOAD:
        raise ReplayError("build_size", "Use a nonempty build up to 256 MiB.", 413)
    try:
        # Bound central-directory allocation before zipfile constructs its per-entry objects.
        pos = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
        if pos < 0 or not data.startswith(b"PK\x03\x04"):
            raise ValueError
        disk, start, count, total, size, offset, comment = struct.unpack_from(
            "<4H2LH", data, pos + 4
        )
        if (
            disk
            or start
            or count != total
            or not 1 <= total <= MAX_FILES
            or size > 8 * MIB
            or offset + size != pos
            or pos + 22 + comment != len(data)
        ):
            raise ValueError
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) != total or sum(i.file_size for i in entries) > MAX_EXPANDED:
                raise ValueError
            names = set()
            for item in entries:
                name = item.filename.removesuffix("/")
                canonical = unicodedata.normalize("NFC", name).casefold()
                if (
                    len(name) > 1024
                    or any(s in ("", ".", "..") for s in name.split("/"))
                    or "\\" in name
                    or ":" in name
                    or "\x00" in item.orig_filename
                    or canonical in names
                    or item.flag_bits & 1
                    or item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    or stat.S_IFMT(item.external_attr >> 16) not in (0, stat.S_IFDIR, stat.S_IFREG)
                ):
                    raise ValueError
                names.add(canonical)
            if provider == "ios":
                root, _ = members(archive, MAX_EXPANDED)
                info = archive.getinfo(root + "/Info.plist")
                if info.file_size > 4 * MIB:
                    raise ValueError
                props = plistlib.loads(archive.read(info))
                executable = props["CFBundleExecutable"]
                if (
                    not isinstance(executable, str)
                    or not executable
                    or "/" in executable
                    or not archive.getinfo(root + "/" + executable).file_size
                    or props.get("CFBundlePackageType", "APPL") != "APPL"
                    or "iPhoneSimulator" not in props["CFBundleSupportedPlatforms"]
                    or not isinstance(props["CFBundleIdentifier"], str)
                ):
                    raise ValueError
                actual = props["CFBundleIdentifier"]
            elif provider == "android":
                manifest = archive.getinfo("AndroidManifest.xml")
                if not 8 < manifest.file_size <= 4 * MIB:
                    raise ValueError
                actual = apk_manifest.package(archive.read(manifest))
            else:
                raise ValueError
            if (bundle is not None and actual != bundle) or archive.testzip() is not None:
                raise ValueError
            return actual
    except (
        KeyError,
        ValueError,
        TypeError,
        IndexError,
        OverflowError,
        RecursionError,
        RuntimeError,
        struct.error,
        zipfile.BadZipFile,
        plistlib.InvalidFileException,
        ExpatError,
        zlib.error,
        EOFError,
        OSError,
    ) as exc:
        raise ReplayError(
            "invalid_build",
            "Use a standalone APK or one signed-off Simulator .app ZIP for this project.",
            422,
        ) from exc


def submit(client, path, project, providers, reason, reference, check_only):
    if project is None or len(providers) != 1 or providers[0] not in MEDIA:
        raise ReplayError(
            "build_target", "Select one approved project and exactly one of android or ios.", 422
        )
    project = session_id(project)
    provider = providers[0]
    data = snapshot(path, provider)
    bundle = validate(data, provider)
    sha = digest(data)
    ref = reference or provider + "-" + sha
    route = "projects/" + project + "/build-missions/" + provider
    headers = {"Idempotency-Key": ref}
    check = client.request("GET", route + "/approval", params={"sha256": sha}, headers=headers)
    if (
        check["project"] != project
        or check["provider"] != provider
        or check["bundle"] != bundle
        or check["sha256"] != sha
        or check["reference"] != ref
    ):
        raise ReplayError("build_mismatch", "Approval does not match the requested build.", 409)
    if check_only:
        return {**check, "bytes": len(data), "uploaded": False}
    if check.get("mission"):
        result = client.request("GET", "missions/" + session_id(check["mission"]))
    else:
        if not check["approved"]:
            raise ReplayError(
                "approval_required",
                f"Ask the owner to approve {provider} SHA-256 {sha} for project {project}. No upload or reservation.",
                403,
            )
        try:
            result = client.request(
                "POST",
                route,
                content=data,
                timeout=240,
                headers={
                    **headers,
                    "Content-Type": MEDIA[provider],
                    "X-SHA256": sha,
                    "X-Stackbrd-Reason": quote(filtered(reason) or "Local build", safe=""),
                },
            )
        except ReplayError as exc:
            if exc.status < 500:
                raise
            raise ReplayError(
                "upload_interrupted",
                f"Check this build with check_only=true and reference {ref}. Never change the reference after an uncertain submission.",
                503,
            ) from exc
    if (
        result["project"] != project
        or not result.get("local_build")
        or len(result["runs"]) != 1
        or result["runs"][0]["provider"] != provider
        or result["runs"][0]["build_sha256"] != sha
    ):
        raise ReplayError(
            "build_mismatch", "Unexpected mission receipt. Inspect your existing missions.", 409
        )
    return result
