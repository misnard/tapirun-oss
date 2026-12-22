"""Client and daemon configuration. A token is never a CLI argument."""

from __future__ import annotations

import hashlib
import ipaddress
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .common import DEFAULT_URL, MIB, ReplayError, home


def loopback(host: str) -> bool:
    if host.casefold() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def endpoint(value: str | None = None) -> str:
    value = (value or os.environ.get("IOS_REPLAY_URL") or DEFAULT_URL).rstrip("/")
    try:
        url = urlsplit(value)
        if (
            not url.hostname
            or url.username is not None
            or url.password
            or url.query
            or url.fragment
            or url.path
            or url.port == 0
        ):
            raise ValueError
        if url.scheme != "https" and not (url.scheme == "http" and loopback(url.hostname)):
            raise ValueError
    except ValueError as exc:
        raise ReplayError(
            "invalid_url", "Use a loopback HTTP address through SSH or an HTTPS origin."
        ) from exc
    return value


def keygen(path: Path) -> dict:
    """Issue a high-entropy client key locally. Register only its SHA-256 on the fleet."""
    key = secrets.token_urlsafe(36)
    with path.open("x") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(key + "\n")
    return {"file": str(path), "sha256": hashlib.sha256(key.encode()).hexdigest()}


def token_path() -> Path:
    return Path(os.environ.get("IOS_REPLAY_TOKEN_FILE") or home() / "token").expanduser()


def token(*, create: bool = False) -> str:
    text = os.environ.get("IOS_REPLAY_TOKEN")
    if not text:
        path = token_path()
        try:
            if create and not path.exists():
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                try:
                    with os.fdopen(
                        os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w"
                    ) as f:
                        f.write(secrets.token_urlsafe(36) + "\n")
                except FileExistsError:
                    pass
            if path.stat().st_mode & 0o077:
                raise ReplayError(
                    "token_permissions", "Restrict the token file to its owner (chmod 600)."
                )
            text = path.read_text().strip()
        except OSError as exc:
            raise ReplayError(
                "missing_token",
                "Start 'ios-replay serve' on the Mac and configure IOS_REPLAY_TOKEN_FILE.",
            ) from exc
    if not 32 <= len(text) <= 512 or not text.isascii() or not text.isprintable() or " " in text:
        raise ReplayError(
            "invalid_token",
            "Use a random token with 32 to 512 printable ASCII characters without spaces.",
        )
    return text


@dataclass(frozen=True)
class Limits:
    capacity: int = 2
    boots: int = 1
    queue: int = 8
    idle: int = 900
    lifetime: int = 3600
    recording: int = 300
    upload: int = 240
    storage: int = 2048 * MIB
    android_disk: int = 6144 * MIB
    retention: int = 7 * 86400
    sweep_interval: int = 5

    @classmethod
    def from_env(cls) -> Limits:
        def number(name, default, low, high):
            key = f"IOS_REPLAY_{name}"
            try:
                n = int(os.environ.get(key, str(default)))
                if low <= n <= high:
                    return n
            except ValueError:
                pass
            raise ReplayError(
                "invalid_config", f"{key} must be an integer between {low} and {high}."
            )

        return cls(
            capacity=number("MAX_SESSIONS", 2, 1, 16),
            boots=number("MAX_BOOTS", 1, 1, 16),
            queue=number("MAX_QUEUE", 8, 0, 16),
            idle=number("IDLE_SECONDS", 900, 5, 86400),
            lifetime=number("LIFETIME_SECONDS", 3600, 60, 86400),
            recording=number("RECORD_SECONDS", 300, 5, 1800),
            upload=number("UPLOAD_SECONDS", 240, 1, 600),
            storage=number("SESSION_MIB", 2048, 64, 65536) * MIB,
            android_disk=number("ANDROID_DISK_MIB", 6144, 512, 32768) * MIB,
            retention=number("RETENTION_HOURS", 168, 0, 8760) * 3600,
        )
