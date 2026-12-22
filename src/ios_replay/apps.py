"""Portable, bounded transfer of a single simulator product."""

from __future__ import annotations

import contextlib
import os
import plistlib
import shutil
import stat
import tempfile
import unicodedata
import zipfile
import zlib
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO
from xml.parsers.expat import ExpatError

from .common import MIB, ReplayError, bundle_id

MAX_FILES = 40000
MAX_ARCHIVE = 512 * MIB
MAX_PRODUCT = 1024 * MIB


def inspect_app(app: Path) -> str:
    try:
        info = app / "Info.plist"
        if info.is_symlink() or info.stat().st_size > 4 * MIB:
            raise ValueError
        data = plistlib.loads(info.read_bytes())
        name = data["CFBundleExecutable"]
        if (
            not isinstance(name, str)
            or not name
            or Path(name).name != name
            or (app / name).is_symlink()
            or not (app / name).is_file()
        ):
            raise ValueError
        if data.get("CFBundlePackageType", "APPL") != "APPL":
            raise ValueError
        if (
            "CFBundleSupportedPlatforms" in data
            and "iPhoneSimulator" not in data["CFBundleSupportedPlatforms"]
        ):
            raise ReplayError(
                "wrong_platform",
                "Build the .app for iOS Simulator. Device builds and IPA files cannot run here.",
                422,
            )
        if not isinstance(data["CFBundleIdentifier"], str):
            raise ValueError
        return bundle_id(data["CFBundleIdentifier"])
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        OverflowError,
        plistlib.InvalidFileException,
        ExpatError,
    ) as e:
        raise ReplayError(
            "invalid_app", "Expected a .app with Info.plist, identifier and executable.", 422
        ) from e


@contextlib.contextmanager
def archive(path: Path) -> Iterator[BinaryIO]:
    """Accept an existing .zip or zip a local build, retaining executable bits."""
    path = path.expanduser().resolve()
    if path.is_file() and path.suffix == ".zip":
        if path.stat().st_size > MAX_ARCHIVE:
            raise ReplayError("archive_too_large", "Compressed upload exceeds 512 MiB.", 413)
        with path.open("rb") as f:
            yield f
        return
    if not path.is_dir() or path.suffix != ".app":
        raise ReplayError(
            "invalid_app", "Select a simulator .app directory or a .zip containing one."
        )
    inspect_app(path)
    with tempfile.TemporaryFile() as temp:
        total = 0
        with zipfile.ZipFile(temp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=2) as z:
            for index, child in enumerate(path.rglob("*"), 1):
                if child.is_symlink() or not (child.is_file() or child.is_dir()):
                    raise ReplayError(
                        "invalid_app",
                        "Symlinks and special files are not allowed in an uploaded app.",
                    )
                if child.is_file():
                    total += child.stat().st_size
                if index > MAX_FILES or total > MAX_PRODUCT:
                    raise ReplayError(
                        "product_too_large", "App exceeds 1 GiB or 40,000 entries.", 413
                    )
                z.write(child, child.relative_to(path.parent))
        if temp.tell() > MAX_ARCHIVE:
            raise ReplayError("archive_too_large", "Compressed upload exceeds 512 MiB.", 413)
        temp.seek(0)
        yield temp


def members(z: zipfile.ZipFile, maximum: int) -> tuple[str, list[zipfile.ZipInfo]]:
    if len(z.filelist) > MAX_FILES or sum(e.file_size for e in z.filelist) > maximum:
        raise ReplayError(
            "product_too_large", f"App exceeds {maximum // MIB} MiB or {MAX_FILES} entries.", 413
        )
    seen = set()
    roots = set()
    valid = []
    for entry in z.infolist():
        name = entry.filename.removesuffix("/")
        parts = name.split("/")
        if parts[0] == "__MACOSX" or name == ".DS_Store":
            continue
        key = unicodedata.normalize("NFC", name).casefold()
        mode = entry.external_attr >> 16
        if (
            not name
            or len(name) > 1024
            or any(p in {"", ".", ".."} for p in parts)
            or "\\" in name
            or ":" in name
            or "\x00" in entry.orig_filename
            or key in seen
            or entry.flag_bits & 1
            or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
            or stat.S_IFMT(mode) not in (0, stat.S_IFDIR, stat.S_IFREG)
        ):
            raise ReplayError(
                "unsafe_archive", "Invalid ZIP entry, symlink, encryption or name collision.", 422
            )
        seen.add(key)
        roots.add(parts[0])
        valid.append(entry)
    if len(roots) != 1 or not (root := roots.pop()).endswith(".app") or root == ".app":
        raise ReplayError("invalid_archive", "ZIP must contain exactly one top-level .app.", 422)
    return root, valid


def extract(source: BinaryIO, empty_dir: Path, maximum: int = MAX_PRODUCT) -> tuple[Path, str]:
    """Only call with a new private directory. Never follow archive-provided links."""
    if any(empty_dir.iterdir()):
        raise ValueError("Expected an empty private directory.")
    try:
        with zipfile.ZipFile(source) as z:
            root, entries = members(z, maximum)
            for e in entries:
                target = empty_dir / e.filename
                if e.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with z.open(e) as src, target.open("xb") as dst:
                    shutil.copyfileobj(src, dst, length=256 * 1024)
                os.chmod(target, 0o700 if e.external_attr >> 16 & 0o111 else 0o600)
        app = empty_dir / root
        identifier = inspect_app(app)
        executable = plistlib.loads((app / "Info.plist").read_bytes())["CFBundleExecutable"]
        (app / executable).chmod(0o700)
        return app, identifier
    except (
        zipfile.BadZipFile,
        RuntimeError,
        EOFError,
        UnicodeError,
        ValueError,
        NotImplementedError,
        zlib.error,
        OSError,
    ) as exc:
        raise ReplayError("invalid_archive", "Cannot extract this simulator app ZIP.", 422) from exc


def products() -> dict[str, tuple[Path, str]]:
    """Only direct, non-symlink builds in an explicitly configured Mac directory."""
    if not (root := os.getenv("IOS_REPLAY_APPS_DIR")):
        return {}
    folder = Path(root).expanduser()
    if not folder.is_absolute() or not folder.is_dir() or folder.is_symlink():
        raise ReplayError(
            "products_directory",
            "Configure an absolute, existing IOS_REPLAY_APPS_DIR on the Mac.",
            503,
        )
    entries = {}
    for path in sorted(folder.glob("*.app")):
        if path.name.startswith(".") or path.is_symlink() or not path.is_dir():
            continue
        try:
            entries[path.name] = (path, inspect_app(path))
        except ReplayError:
            continue
    return entries


def product(name: str) -> Path:
    # Never join a user-supplied path onto the Mac's filesystem.
    entry = products().get(name)
    if entry is None:
        raise ReplayError("unknown_product", "Choose a name from 'ios-replay products'.", 404)
    return entry[0]
