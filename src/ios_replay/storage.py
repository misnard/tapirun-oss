"""Private local links and explicitly requested copies to a configured object store."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import subprocess
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Protocol
from urllib.parse import urlsplit

from .common import ReplayError
from .config import endpoint
from .journal import CONTENT_TYPES, artifact
from .models import Share


class Store(Protocol):
    def share(self, sid: str, path: Path, expires: int) -> dict: ...


@contextmanager
def revision(path: Path) -> Iterator[Path]:
    """Keep the same bytes from validation through HTTP Range or remote upload.

    The provider publishes by atomic replacement. A private hard link pins the
    inode without copying an entire report or holding the simulator lock.
    """
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".transfer-") as directory:
        pinned = Path(directory) / path.name
        try:
            os.link(path, pinned, follow_symlinks=False)
        except FileNotFoundError as exc:
            raise ReplayError("artifact_missing", "No such artifact.", 404) from exc
        yield artifact(pinned.parent, pinned.name)


class Local:
    def __init__(self, secret: str):
        self.key = hmac.digest(secret.encode(), b"ios-replay:local-share:v1", "sha256")

    def sign(self, sid: str, name: str, version: str, until: int) -> str:
        data = f"GET\n{sid}\n{name}\n{version}\n{until}"
        return hmac.digest(self.key, data.encode(), "sha256").hex()

    @staticmethod
    def version(path: Path) -> str:
        # Files such as logs and reports can be replaced atomically. Bind to one revision.
        stat = path.stat()
        return hashlib.sha256(
            f"{stat.st_ino}:{stat.st_size}:{stat.st_mtime_ns}".encode()
        ).hexdigest()[:32]

    def share(self, sid: str, path: Path, expires: int) -> dict:
        version = self.version(path)
        until = int(time.time()) + expires
        signature = self.sign(sid, path.name, version, until)
        return {
            "target": "local",
            "url": f"/share/{sid}/{path.name}?v={version}&expires={until}&signature={signature}",
            "expires_at": until,
        }

    def verify(self, sid: str, name: str, version: str, until: int, signature: str) -> None:
        if until <= time.time() or not hmac.compare_digest(
            self.sign(sid, name, version, until).encode(), signature.encode()
        ):
            raise ReplayError("invalid_signature", "Link is invalid or expired.", 403)

    def resolve(self, folder: Path, name: str, version: str) -> Path:
        path = artifact(folder, name)
        if self.version(path) != version:
            raise ReplayError("link_replaced", "The shared version is no longer available.", 410)
        return path


def required(key: str) -> str:
    value = os.getenv(key)
    if not value:
        raise ReplayError("storage_config", f"Missing {key} on the Mac.", 503)
    return value


class S3:
    target = "s3"

    def __init__(self):
        try:
            import boto3
            from botocore.config import Config
        except ImportError as exc:
            raise ReplayError("storage_config", "Install ios-replay[s3] on the Mac.", 503) from exc
        self.bucket = required("IOS_REPLAY_S3_BUCKET")
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", self.bucket):
            raise ReplayError("storage_config", "Invalid bucket name.", 503)
        self.s3 = boto3.client(
            "s3",
            endpoint_url=self.origin(),
            region_name=self.region(),
            aws_access_key_id=required("IOS_REPLAY_S3_ACCESS_KEY_ID"),
            aws_secret_access_key=required("IOS_REPLAY_S3_SECRET_ACCESS_KEY"),
            config=Config(
                signature_version="s3v4",
                s3={"addressing_style": "path"},
                connect_timeout=10,
                read_timeout=120,
                retries={"total_max_attempts": 2},
            ),
        )

    def origin(self) -> str:
        value = endpoint(required("IOS_REPLAY_S3_ENDPOINT"))
        if urlsplit(value).hostname.rstrip(".").endswith(".r2.cloudflarestorage.com"):
            raise ReplayError("storage_config", "For Cloudflare R2 use target r2 and cf.", 503)
        return value

    def region(self) -> str:
        return os.getenv("IOS_REPLAY_S3_REGION", "us-east-1")

    def upload(self, path: Path, key: str) -> None:
        with path.open("rb") as file:
            self.s3.put_object(
                Body=file,
                Bucket=self.bucket,
                Key=key,
                ContentType=CONTENT_TYPES.get(path.suffix, "application/octet-stream"),
            )

    def share(self, sid: str, path: Path, expires: int) -> dict:
        with path.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        key = f"ios-replay/{sid}/{digest}/{path.name}"
        self.upload(path, key)
        # SigV4 signing is local, with no network request to the endpoint.
        until = int(time.time()) + expires
        url = self.s3.generate_presigned_url(
            "get_object",
            Params={"Bucket": self.bucket, "Key": key},
            ExpiresIn=expires,
        )
        return {"target": self.target, "url": url, "expires_at": until}


class R2(S3):
    """Use cf for the transfer. No bucket creation or changes to its access policy."""

    target = "r2"

    def origin(self) -> str:
        account = required("CLOUDFLARE_ACCOUNT_ID")
        if not re.fullmatch("[0-9a-f]{32}", account):
            raise ReplayError("storage_config", "Invalid Cloudflare account ID.", 503)
        return f"https://{account}.r2.cloudflarestorage.com"

    def region(self) -> str:
        return "auto"

    def upload(self, path: Path, key: str) -> None:
        if path.stat().st_size > 300_000_000:
            raise ReplayError("r2_size", "The cf upload limit is 300 MB.", 413)
        cmd = [
            "cf",
            "r2",
            "objects",
            "put",
            key,
            "--bucket-name",
            self.bucket,
            "--file",
            str(path.resolve()),
            "--content-type",
            CONTENT_TYPES.get(path.suffix, "application/octet-stream"),
        ]
        if local := os.environ.get("IOS_REPLAY_R2_LOCAL"):
            cmd.extend(["--local", "--persist-to", str(Path(local).resolve())])
        # Do not forward the daemon token, S3 signing keys or app content to CLI logs.
        env = {k: v for k, v in os.environ.items() if not k.startswith("IOS_REPLAY_")}
        env["CI"] = "1"
        try:
            subprocess.run(
                cmd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=180,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ReplayError(
                "r2_upload",
                "cf upload failed. Check cf 1.x, credentials and bucket on the Mac.",
                502,
            ) from exc

    def share(self, sid: str, path: Path, expires: int) -> dict:
        if os.environ.get("IOS_REPLAY_R2_LOCAL"):
            raise ReplayError(
                "local_only", "cf local test mode cannot issue a live download link.", 409
            )
        return super().share(sid, path, expires)


def share(local: Local, sid: str, path: Path, spec: Share) -> dict:
    store: Store = local
    if spec.target != "local":
        if spec.target != os.getenv("IOS_REPLAY_STORAGE", "local"):
            raise ReplayError("storage_disabled", "Remote export is disabled for this target.", 403)
        try:
            store = R2() if spec.target == "r2" else S3()
            return store.share(sid, path, spec.expires)
        except ReplayError:
            raise
        except Exception as exc:
            raise ReplayError("storage_error", "Object upload or URL signing failed.", 502) from exc
    return store.share(sid, path, spec.expires)
