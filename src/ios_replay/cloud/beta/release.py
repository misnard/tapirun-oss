"""Verify an extracted, signed delivery before executing any of its programs."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import zipfile
from pathlib import Path, PurePosixPath

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from ...common import MIB, ReplayError
from ..distribution import Distribution, stamp
from ..ingress import Approved, Build

REVISION = re.compile("[0-9a-f]{40}")
META = re.compile(rb'<meta name="tapirun-revision" content="([a-f0-9]{40})"\s*/?>')
APPLICATIONS = {"ios": "out/Sentiers.zip", "android": "out/Sentiers.apk"}


def require(ok, code="release_mismatch"):
    if not ok:
        raise ReplayError(code, "Check the signed release, console, kits and runtime.", 409)


def console_revision(body):
    matches = META.findall(body)
    return matches[0].decode() if len(matches) == 1 else None


def unchanged(root, stamps):
    """Recheck the file identities recorded by the signed serving process."""
    try:
        for name, before in stamps.items():
            path = root / name
            if path.resolve() != path or stamp(path.lstat()) != tuple(before):
                return False
        return bool(stamps)
    except (OSError, ReplayError, RuntimeError):
        return False


def read_manifest(root, dist):
    path = root / "SHA256SUMS"
    require(not path.is_symlink() and 0 < path.stat().st_size <= MIB)
    raw = path.read_bytes()
    sig = root / "SHA256SUMS.sig"
    require(not sig.is_symlink() and sig.stat().st_size <= 1024)
    dist.key.verify(sig.read_bytes(), raw, padding.PKCS1v15(), hashes.SHA256())
    records = {}
    seen = set()
    for line in raw.decode().splitlines():
        sha, _, name = line.partition("  ")
        parts = PurePosixPath(name)
        require(
            re.fullmatch("[a-f0-9]{64}", sha)
            and name
            and parts.as_posix() == name
            and not parts.is_absolute()
            and ".." not in parts.parts
            and "\\" not in name
            and name.casefold() not in seen
        )
        records[name] = sha
        seen.add(name.casefold())
    require(all(records.get("packages/" + name) == item[1] for name, item in dist.files.items()))
    return records


class Release:
    """The public key pin comes from the operator, never from the supplied directory."""

    def __init__(self, path: Path, pin: str, expected: str | None = None, *, legacy=False):
        try:
            require(not path.is_symlink() and path.is_dir(), "missing_release")
            self.root = path.resolve(strict=True)
            self.dist = Distribution(self.root / "packages", pin)
            self.console = self.root / "site/dist"
            self.files = {
                self.root / name: stamp((self.root / name).lstat())
                for name in ("SHA256SUMS", "SHA256SUMS.sig")
            }
            self.records = read_manifest(self.root, self.dist)
            self.catalog = self.dist.catalog
            self.revision = self.catalog["revision"]
            self.version = self.catalog["version"]
            self.pin = pin
            require(
                self.revision == self.catalog["recipe_revision"]
                and (expected is None or expected == self.revision)
            )
            require(
                self.version == "0.6.1"
                if legacy
                else re.fullmatch(
                    r"0\.[789]\.[0-9]+|1\.0\.(?:0|[1-9][0-9]*)(?:-rc\.[1-9][0-9]*)?", self.version
                ),
                "unsupported_release",
            )
            # Include guides, examples, sources and media in the initial check.
            # Distribution already bound the large kits to the outer manifest.
            for name in self.records:
                if not name.startswith("packages/") or name[9:] not in self.dist.files:
                    self.verify(name)
            if not legacy:
                for entry in self.root.rglob("*"):
                    require(not entry.is_symlink())
                    if not entry.is_dir():
                        name = entry.relative_to(self.root).as_posix()
                        require(name in self.records or name in ("SHA256SUMS", "SHA256SUMS.sig"))
            self.verify("REVISION")
            require((self.root / "REVISION").read_text().strip() == self.revision)
            for bundle in self.catalog["bundles"]:
                with zipfile.ZipFile(self.dist.root / bundle["file"]) as z:
                    manifest = z.getinfo("manifest.json")
                    require(
                        manifest.file_size < MIB
                        and z.read(manifest) == (self.dist.root / bundle["inventory"]).read_bytes()
                    )
            site = {
                p.relative_to(self.root).as_posix()
                for p in self.console.rglob("*")
                if p.is_file() or p.is_symlink()
            }
            require(
                site == {n for n in self.records if n.startswith("site/dist/")}
                and "site/dist/index.html" in site
                and any(n.endswith(".js") and n.startswith("site/dist/assets/") for n in site),
                "stale_console",
            )
            for name in site:
                self.verify(name)
            if not legacy:
                require(
                    console_revision((self.console / "index.html").read_bytes()) == self.revision,
                    "stale_console",
                )
            self.verify("examples/Sentiers/scenario.json")
            bundle = json.loads((self.root / "examples/Sentiers/scenario.json").read_bytes())[
                "bundle"
            ]
            builds = {}
            for provider, name in APPLICATIONS.items():
                self.verify(name)
                builds[provider] = [Build(bundle=bundle, sha256=self.records[name])]
            self.approved = Approved(**builds)
            self.stamps = {
                path.relative_to(self.root).as_posix(): before
                for path, before in self.files.items()
            }
            self.stamps.update(
                {"packages/" + name: ref[0] for name, ref in self.dist.files.items()}
            )
            require(self.intact())
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            InvalidSignature,
            zipfile.BadZipFile,
        ) as exc:
            raise ReplayError(
                "unverified_release", "Invalid signed release or mismatched files.", 409
            ) from exc

    def verify(self, name):
        path = self.root / name
        require(name in self.records)
        if path in self.files:
            return
        require(path.resolve(strict=True) == path)
        with path.open("rb") as stream:
            before = stamp(os.fstat(stream.fileno()))
            require(hashlib.file_digest(stream, "sha256").hexdigest() == self.records[name])
            require(before == stamp(path.lstat()))
        # Only the console, kits and app policy are served by the live
        # process. Other signed files are checked again on every cold start.
        if name.startswith("site/dist/") or name in (
            "REVISION",
            "examples/Sentiers/scenario.json",
            *APPLICATIONS.values(),
        ):
            self.files[path] = before

    @property
    def index(self):
        return self.records["site/dist/index.html"]

    @property
    def description(self):
        return {
            "path": str(self.root),
            "version": self.version,
            "revision": self.revision,
            "index": self.index,
            "catalog": self.dist.files["catalog.json"][1],
        }

    def intact(self):
        return unchanged(self.root, self.stamps)

    def serves(self, path):
        name = "site/dist/" + (path or "index.html")
        return name in self.stamps and unchanged(self.root, {name: self.stamps[name]})

    def install(self, root):
        """One verified immutable runtime per revision. No activation of an existing worker."""
        target = {"Darwin": "macos", "Linux": "linux"}.get(platform.system())
        arch = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x86_64"}.get(platform.machine())
        local = next(
            (x for x in self.catalog["bundles"] if x["target"] == f"{target}-{arch}"), None
        )
        require(
            local and local["python"] == f"{sys.version_info.major}.{sys.version_info.minor}",
            "runtime_platform",
        )
        prefix = root / "runtimes" / self.revision
        cmd = [
            sys.executable,
            "-IB",
            self.dist.root / "installer.py",
            "--prefix",
            prefix,
            "--worker-home",
            root / "unused-worker",
        ]
        require(self.intact())
        try:
            result = subprocess.run(
                [*cmd, "install", self.dist.root / local["file"], "--fingerprint", self.pin],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=240,
            )
            require(
                result.returncode == 0 and json.loads(result.stdout)["active"] == self.revision,
                "runtime_failed",
            )
            runtime = prefix / "current/bin/python"
            check = subprocess.run(
                [runtime, "-IBc", "import ios_replay as p; print(p.__version__,p.__revision__)"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=20,
            )
            require(
                check.returncode == 0 and check.stdout.strip() == f"{self.version} {self.revision}",
                "runtime_mismatch",
            )
            return runtime
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
            raise ReplayError(
                "runtime_failed", "Check the local installation and free space.", 409
            ) from exc


def reopen(info, pin):
    release = Release(Path(info["path"]), pin, info["revision"])
    require(release.description == info)
    return release
