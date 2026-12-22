"""Shared messages. Requests are allow-listed operations, never arbitrary host URLs."""

from __future__ import annotations

import hashlib
import re
import secrets
from typing import Annotated, Literal

from pydantic import Field, model_validator

from .._native import backend
from ..catalog import Descriptor
from ..common import SESSION_ID, ReplayError
from ..compute import ComputeCreate, Digest, Identifier, VMSize
from ..models import Create, Model, ProviderName
from ..responses import Catalog, Leases
from .budget import Budget, OwnerState

PROTOCOL = 1
HEARTBEAT = 3
OFFLINE = 15
POLL = 10
Name = Annotated[str, Field(min_length=1, max_length=80, pattern=r"^[\w .@+-]+$")]
Role = Literal["owner", "admin", "developer", "viewer"]
Token = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_-]{32,128}$")]
Permission = Literal[
    "read", "run", "artifacts", "share", "fleet", "members", "keys", "settings", "audit"
]
PERMISSIONS = {
    "viewer": {"read", "artifacts"},
    "developer": {"read", "run", "artifacts"},
    "admin": {"read", "run", "artifacts", "share", "fleet", "members", "keys", "audit"},
    "owner": {"read", "run", "artifacts", "share", "fleet", "members", "keys", "audit", "settings"},
}


def uid():
    return secrets.token_hex(16)


def key():
    return secrets.token_urlsafe(36)


def digest(value: bytes | str):
    return hashlib.sha256(value.encode() if isinstance(value, str) else value).hexdigest()


MAX_FRAME = 256 * 1024


class LiveOffer(Model):
    ticket: Identifier
    sid: Identifier
    provider: Literal["ios", "android"]


class PairingCode(Model):
    code: Token = Field(repr=False)


class Hardware(Model):
    organization: Identifier
    policy_sha256: Digest
    device: Digest = Field(repr=False)
    budget: Budget


class Enroll(PairingCode):
    name: Name
    fingerprint: Digest
    protocol: int
    hardware: Hardware | None = None


class Capacity(Model):
    system: str = Field(max_length=80)
    arch: str = Field(max_length=32)
    cores: int = Field(ge=1)
    cpu_percent: float = Field(ge=0, le=100)
    memory_mib: int = Field(ge=1)
    available_mib: int = Field(ge=0)
    disk_mib: int = Field(ge=1)
    free_mib: int = Field(ge=0)
    virtualization: list[str]
    xcode: list[str]
    providers: list[Descriptor]
    devices: dict[ProviderName, Catalog]
    inventory: Leases
    version: str = Field(max_length=48)
    health: Literal["healthy", "degraded", "unavailable"]
    diagnostics: list[str] = Field(default_factory=list)
    supports_prewarm: bool = False
    pending_uploads: int | None = Field(default=None, ge=0)
    vm_sizes: list[VMSize] | None = Field(default=None, max_length=9)
    lifetime_seconds: int | None = Field(default=None, ge=60, le=86400)
    owner: OwnerState | None = None


class Heartbeat(Model):
    capacity: Capacity
    boot: Identifier
    protocol: int
    offline: bool = False
    graphical_session: bool | None = None


class Placement(Create):
    host: Identifier | None = None
    image: str | None = Field(
        default=None,
        max_length=140,
        description="VM image model name or exact lowercase SHA-256 runtime ID from GET /v1/images.",
    )
    arch: Literal["arm64", "aarch64", "x86_64", "amd64"] | None = None
    cpu: int | None = Field(default=None, ge=1, le=256)
    memory_mib: int | None = Field(default=None, ge=128, le=1048576)
    disk_mib: int | None = Field(default=None, ge=128, le=10485760)
    priority: int = Field(default=0, ge=0, le=10)
    project: Name = "default"

    @model_validator(mode="after")
    def image_for_vm(self):
        if self.image and (self.provider != "vm" or (self.model and self.model != self.image)):
            raise ValueError("Select exactly one VM image.")
        return self

    @property
    def pinned_image(self):
        return self.image if self.image and re.fullmatch(r"[a-f0-9]{64}", self.image) else None

    def local(self):
        data = self.model_dump(include=set(Create.model_fields), exclude={"wait_seconds"})
        if self.image:
            # Protocol 1 binds one approved image at worker start. A digest
            # selects that worker, never an arbitrary image to fetch or open.
            data["model"] = None if self.pinned_image else self.image
        if self.provider == "vm" and (
            self.cpu not in (2, None) or self.memory_mib not in (1024, None)
        ):
            return ComputeCreate(**data, cpu=self.cpu or 2, memory_mib=self.memory_mib or 1024)
        return Create(**data)


OPERATIONS = {
    "GET": r"(?:inspect|preview|logs|vm(?:/files|/commands/[a-f0-9]{32})?)",
    "POST": r"(?:boot|shutdown|install|uninstall|launch|stop|reset|actions|record/(?:start|stop)|replay|report|vm/(?:commands|files|snapshots(?:/[a-f0-9]{32}/restore)?))",
    "DELETE": r"vm/commands/[a-f0-9]{32}",
}


def _portable_operation(method: str, path: str, provider: str):
    if path == "sessions":
        return method == "POST"
    if path == "prewarm":
        return method in ("POST", "DELETE") and provider in ("ios", "android")
    parts = path.split("/", 2)
    if len(parts) < 2 or parts[0] != "sessions" or not SESSION_ID.fullmatch(parts[1]):
        return False
    if len(parts) == 2:
        return method in ("GET", "DELETE")
    return parts[2].startswith("vm") == (provider == "vm") and bool(
        re.fullmatch(OPERATIONS.get(method, r"(?!)"), parts[2])
    )


valid_operation = backend.valid_operation if backend is not None else _portable_operation


class Work(Model):
    id: Identifier
    org: Identifier
    provider: ProviderName
    method: Literal["GET", "POST", "DELETE"]
    path: str
    params: dict[str, str]
    media_type: str
    size: int = Field(ge=0, le=512 * 1024**2)
    sha256: Digest

    @model_validator(mode="after")
    def allowed(self):
        if not valid_operation(self.method, self.path, self.provider):
            raise ValueError("Unsupported operation.")
        return self


def compatible(version: int):
    if version != PROTOCOL:
        raise ReplayError("protocol_mismatch", f"Worker protocol {PROTOCOL} required.", 426)
