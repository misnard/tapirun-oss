"""The REST outputs live next to the executable API, so OpenAPI stays accurate."""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from .models import Application, Canvas, Model, Recording


class Failure(Model):
    class Detail(Model):
        code: str
        message: str

    error: Detail


class Diagnosis(Model):
    macOS: str | None = None
    arch: str
    xcode: str | None = None
    simctl: str | None = None
    runtimes: list[str] = Field(default_factory=list)
    ffmpeg: str | None = None
    android: dict | None = None
    ok: bool


class DeviceType(Model):
    name: str
    id: str


class Runtime(Model):
    version: str
    id: str
    models: list[DeviceType]
    api: int | None = None
    tag: str | None = None
    abi: str | None = None


class Catalog(Model):
    runtimes: list[Runtime]


class Lease(Model):
    provider: Literal["ios", "android", "vm"] = "ios"
    id: str = Field(pattern=r"^[a-f0-9]{32}$")
    state: Literal["creating", "ready", "busy", "shutdown", "closing", "destroyed"]
    created: float = Field(description="Unix seconds")
    recording: str | None
    bundle: str | None
    model: str | None = None
    ios: str | None = None
    android: str | None = None
    image: str | None = None
    snapshot: bool = False
    name: str | None = None
    boot_ms: int | None = None
    runner_ms: int | None = None
    ready_ms: int | None = None


class Warm(Model):
    provider: Literal["ios", "android"] = "ios"
    model: str
    android: str | None = None
    ios: str | None = None
    ready_ms: int


class Released(Model):
    released: int


class Created(Lease):
    prewarmed: bool = False
    queue_ms: int


class WarmProfile(Model):
    provider: Literal["ios", "android"]
    model: str
    ios: str | None = None
    android: str | None = None
    image: str | None = None
    snapshot: bool = False


class Leases(Model):
    sessions: list[Lease]
    capacity: int
    queued: int
    reserved: int = 0
    warm_profiles: list[WarmProfile] = Field(default_factory=list)


class Resources(Leases):
    cpu_percent: float
    cpu_count: int
    memory_available_mib: int
    memory_total_mib: int
    disk_free_mib: int
    daemon_rss_mib: int


class Launched(Application):
    pid: int


class Stopped(Application):
    stopped: bool


class Logs(Launched):
    state: Literal["running", "stopped", "unexpected_exit", "crashed", "anr"]
    lines: list[str]
    stop_reason: Literal["permission_revoked"] | None = None
    crash: dict | None
    warning: str | None = None


class Attributes(Model):
    role: str
    id: str | None = None
    label: str | None = None
    title: str | None = None
    value: str | None = None
    placeholder: str | None = None
    enabled: bool = True
    selected: bool = False
    focused: bool = False


class CompactNode(Attributes):
    at: tuple[float, float] = Field(
        description="Center in iOS points or Android pixels, origin at top left"
    )


class Element(Attributes):
    frame: tuple[float, float, float, float] = Field(
        description="x, y, width, height in iOS points or Android pixels"
    )
    children: list[Element] | None = None


class CompactTree(Model):
    size: tuple[float, float]
    nodes: list[CompactNode]
    truncated: bool


class Tree(Model):
    root: Element


class File(Model):
    name: str
    bytes: int
    type: str


class Artifacts(Model):
    artifacts: list[File]


class TouchTrace(Model):
    size: tuple[float, float]
    x: float
    y: float
    x2: float | None = None
    y2: float | None = None
    duration: float | None = None


class ActionResult(Model):
    op: Literal[
        "tap",
        "long_press",
        "swipe",
        "scroll",
        "type",
        "key",
        "wait",
        "screenshot",
        "appearance",
        "rotate",
        "location",
        "permission",
    ]
    duration_ms: int
    match: Element | None = None
    touch: TouchTrace | None = None
    artifact: File | None = None
    width: int | None = None
    height: int | None = None


class Started(Recording):
    recording: str


class Movie(Model):
    canvas: Canvas = "native"
    recording: str
    codec: Literal["h264"]
    pixel_format: Literal["yuv420p"]
    width: int
    height: int
    duration: float
    fps: float
    frames: int
    source_seconds: float
    trimmed_seconds: float
    sha256: str = Field(pattern="^[a-f0-9]{64}$")
    touches: bool
    steps: int
    replayable: bool
    video: File
    thumbnail: File
    actions: File
    metadata: File


class Report(Model):
    artifact: File
    errors: int


class Link(Model):
    target: Literal["local", "s3", "r2"]
    url: str = Field(
        description="Relative to the client origin for local URLs, absolute for S3 and R2"
    )
    expires_at: int = Field(description="Unix seconds")


class Build(Application):
    name: str


class Products(Model):
    products: list[Build]
