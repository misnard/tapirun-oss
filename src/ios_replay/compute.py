"""Host contract for a private Linux VM, separate from mobile actions."""

from __future__ import annotations

from typing import Annotated, BinaryIO, Literal, Protocol, Self

from pydantic import AfterValidator, ConfigDict, Field, model_validator

from .common import MIB, SESSION_ID
from .models import Create, Model

Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Identifier = Annotated[str, Field(pattern=f"^{SESSION_ID.pattern}$")]
Profile = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,62}$")]
Port = Annotated[int, Field(ge=1, le=65535, strict=True)]
Argument = Annotated[str, Field(max_length=8192, pattern=r"^[^\x00]*$")]
Variable = Annotated[str, Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")]


def _guest_path(path: str) -> str:
    """The backend must also confine symlink resolution and writes inside the guest."""
    if (
        not path.startswith("/work/")
        or "\\" in path
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in path)
        or any(part in {"", ".", ".."} for part in path.split("/")[2:])
    ):
        raise ValueError("Expected a canonical guest path below /work.")
    return path


GuestFile = Annotated[str, Field(max_length=1024), AfterValidator(_guest_path)]


class VMSize(Model):
    """Resource choices attested at each VZ boot. No incremental host configuration."""

    cpu: Literal[1, 2, 4] = 2
    memory_mib: Literal[1024, 2048, 4096] = 1024
    disk_mib: Literal[1024] = 1024


class ComputeCreate(Create, VMSize):
    """The direct Compute request also accepts the 0.4 defaults."""


def supported_sizes(cores=4, memory_mib=8192):
    return [
        VMSize(cpu=cpu, memory_mib=memory)
        for cpu in (1, 2, 4)
        for memory in (1024, 2048, 4096)
        if cpu <= cores and memory + 3072 <= memory_mib
    ]


class Lease(Model):
    """Assigned by the authenticated scheduler, never taken from an exec request."""

    model_config = ConfigDict(frozen=True)
    organization: Profile
    session: Identifier


class Isolation(Model):
    user: Literal["worker"] = "worker"
    disk: Literal["ephemeral"] = "ephemeral"
    host_mounts: Literal[False] = False
    cpus: int = Field(2, ge=1, le=16)
    memory_mib: int = Field(2048, ge=512, le=65536)
    disk_gib: int = Field(12, ge=1, le=256)
    ttl_seconds: int = Field(1800, ge=30, le=86400)


class Network(Model):
    # Profiles reference operator-managed rules. Unknown policies must fail closed.
    egress: Profile = "deny"
    guest_tcp_ports: tuple[Port, ...] = Field((), max_length=8)

    @model_validator(mode="after")
    def distinct_ports(self) -> Self:
        if len(set(self.guest_tcp_ports)) != len(self.guest_tcp_ports):
            raise ValueError("Duplicate guest port.")
        return self


class Forward(Model):
    guest_port: Port
    address: Literal["127.0.0.1"] = "127.0.0.1"
    host_port: Port


class Machine(Model):
    image_sha256: Digest
    arch: Literal["aarch64", "x86_64"]
    isolation: Isolation = Field(default_factory=Isolation)
    network: Network = Field(default_factory=Network)


class Command(Model):
    model_config = ConfigDict(ser_json_bytes="base64", val_json_bytes="base64")
    argv: tuple[Argument, ...] = Field(min_length=1, max_length=256)
    cwd: Literal["/work"] | GuestFile = "/work"
    env: dict[Variable, Argument] = Field(default_factory=dict, max_length=64, repr=False)
    stdin: bytes = Field(
        b"", max_length=MIB, repr=False, description="Base64-encoded bytes in JSON."
    )
    timeout_seconds: int = Field(60, ge=1, le=3600)
    output_limit: int = Field(MIB, ge=1, le=16 * MIB)

    @model_validator(mode="after")
    def executable(self) -> Self:
        if not self.argv[0]:
            raise ValueError("An executable is required.")
        if (
            sum(len(x.encode()) + 1 for x in (*self.argv, *self.env, *self.env.values()))
            > 128 * 1024
        ):
            raise ValueError("Arguments and environment exceed 128 KiB.")
        return self


class Exit(Model):
    code: int
    stdout: bytes = Field(repr=False)
    stderr: bytes = Field(repr=False)
    timed_out: bool = False
    truncated: bool = False
    cancelled: bool = False


class File(Model):
    path: GuestFile
    sha256: Digest
    size: int = Field(ge=0, le=1024 * MIB)


class Snapshot(Model):
    owner: Lease
    id: Identifier
    image_sha256: Digest


class Compute(Protocol):
    """Private driver contract. All calls are scoped to one verified organization and lease."""

    def create(self, lease: Lease, machine: Machine) -> None: ...
    def execute(self, lease: Lease, command: Command) -> Exit: ...
    def upload(self, lease: Lease, file: File, source: BinaryIO) -> None: ...
    def download(self, lease: Lease, path: GuestFile, destination: BinaryIO) -> File: ...
    def snapshot(self, lease: Lease) -> Snapshot: ...
    def restore(self, lease: Lease, snapshot: Snapshot) -> None: ...
    def network(self, lease: Lease, policy: Network) -> tuple[Forward, ...]: ...
    def destroy(self, lease: Lease) -> None: ...
