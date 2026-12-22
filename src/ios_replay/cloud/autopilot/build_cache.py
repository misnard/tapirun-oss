"""One ephemeral incremental workspace per builder lane. Never adopt another process's files."""

from __future__ import annotations

import os
import re
import shutil
import stat
import tempfile
import time
from pathlib import Path

from ...common import ReplayError
from .spec import fingerprint


def invalid():
    return ReplayError("unapproved_build", "Check the local approval and source fingerprints.", 403)


def toolchain(provider):
    """Invalidate on changes to local compiler binaries, SDK selection or dependency seed."""
    paths = [
        os.environ.get(k)
        for k in (
            "DEVELOPER_DIR",
            "JAVA_HOME",
            "ANDROID_HOME",
            "ANDROID_SDK_ROOT",
            "GRADLE_USER_HOME",
            "GRADLE_RO_DEP_CACHE",
        )
    ]
    tools = ("xcodegen", "xcrun", "xcodebuild") if provider == "ios" else ("java", "gradle")
    paths.extend(shutil.which(binary) for binary in tools)
    result = []
    for path in paths:
        if path and os.path.exists(path):
            entry = os.stat(path)
            result.append((os.path.realpath(path), entry.st_ino, entry.st_mtime_ns))
        else:
            result.append(path)
    return fingerprint(result)


def checked_file(root, path):
    """Reject redirected reads and writes, including links in a parent component."""
    if path.resolve(strict=True) != path or not path.is_relative_to(root):
        raise invalid()
    item = path.lstat()
    if not stat.S_ISREG(item.st_mode) or item.st_nlink != 1 or item.st_uid != os.getuid():
        raise invalid()
    return item


class Workspace:
    """Bounded to the last successful revision of one mission, never a global artifact store."""

    def __init__(self):
        self.directory = None
        self.root = None
        self.scope = None
        self.files = {}
        self.expires = 0
        self.binary = None

    def close(self):
        if self.directory:
            self.directory.cleanup()
            self.__init__()

    def expire(self):
        if self.directory and self.expires <= time.time():
            self.close()

    def stage(self, assignment, files):
        scope = assignment.get("cache_scope")
        # A legacy controller supplies no isolation scope. Always start clean there.
        if scope is not None and not re.fullmatch("[a-f0-9]{64}", scope):
            raise invalid()
        key = (
            scope,
            assignment["template"],
            assignment["provider"],
            toolchain(assignment["provider"]),
        )
        self.expire()
        if not scope or self.scope != key:
            self.close()
        if not self.directory:
            self.directory = tempfile.TemporaryDirectory(prefix="tapirun-build-")
            self.root = Path(self.directory.name).resolve(strict=True)
            self.identity = self.root.stat()
            self.scope = key
        root = self.root
        if (
            root.resolve(strict=True) != root
            or not root.samefile(self.directory.name)
            or not os.path.samestat(root.stat(), self.identity)
            or root.stat().st_mode & 0o077
        ):
            raise invalid()
        self.expires = min(assignment["expires"], time.time() + 600)
        source = root / "source"
        if self.binary is not None:
            if self.files.keys() != files.keys():
                raise invalid()
            for name, old in self.files.items():
                path = source / name
                expected = old.encode()
                if (
                    checked_file(root, path).st_size != len(expected)
                    or path.read_bytes() != expected
                ):
                    raise invalid()
            if self.files == files:
                return root, self.binary
        for name, content in files.items():
            if self.files.get(name) == content:
                continue
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.parent.resolve() != path.parent:
                raise invalid()
            # Atomic replacement gives Xcode and Gradle a changed inode and
            # mtime only for edited files. Keep the approved source tree intact.
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
                tmp.write(content.encode())
            os.replace(tmp.name, path)
        return root, None
