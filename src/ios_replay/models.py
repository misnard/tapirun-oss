"""One wire format for live actions, saved scenarios and validation."""

from __future__ import annotations

from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, model_validator

from .common import BUNDLE

Label = Annotated[str, Field(min_length=1, max_length=1024)]
Coordinate = Annotated[float, Field(ge=0, le=10000)]
Seconds = Annotated[float, Field(ge=0, le=30)]
Bundle = Annotated[str, Field(pattern=f"^{BUNDLE.pattern}$")]
Direction = Literal["up", "down", "left", "right"]
KeyName = Literal["return", "delete", "space", "back", "home", "recents"]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


ProviderName = Literal["ios", "android", "vm"]


class Create(Model):
    provider: ProviderName | None = Field(
        None,
        description="Defaults to ios for legacy clients. Discover enabled providers via GET /v1/providers.",
    )
    model: str | None = Field(None, max_length=140)
    ios: str | None = Field(None, max_length=100)
    android: str | None = Field(
        None, max_length=160, description="Android release, API level or installed SDK image ID."
    )
    snapshot: bool = Field(
        False, description="Use private Android Quick Boot snapshots on shutdown and reboot."
    )
    wait_seconds: float = Field(0, ge=0, le=300)

    @model_validator(mode="after")
    def check_platform(self) -> Self:
        if self.provider in ("android", "vm") and self.ios is not None:
            raise ValueError("Only the iOS provider accepts an iOS version.")
        if self.provider != "android" and (self.android is not None or self.snapshot):
            raise ValueError("Select provider android for Android images and snapshots.")
        return self


class Application(Model):
    bundle: Bundle


class Point(Model):
    x: Coordinate
    y: Coordinate


class Selector(Model):
    text: Label | None = None
    identifier: Label | None = None
    role: str | None = Field(None, min_length=1, max_length=64)
    index: int | None = Field(None, ge=0, le=10000)
    contains: bool = False

    @model_validator(mode="after")
    def check_selector(self) -> Self:
        if bool(self.text) == bool(self.identifier):
            raise ValueError("Provide either text or identifier.")
        if self.contains and not self.text:
            raise ValueError("contains requires text.")
        return self


class Step(Model):
    pause_ms: int = Field(
        0, ge=0, le=3_600_000, description="Delay before this step, capped during replay."
    )


class Touch(Step):
    op: Literal["tap", "long_press"]
    target: Point | Selector
    duration: float = Field(0.8, ge=0.1, le=5)
    timeout: Seconds = 4


class Motion(Step):
    op: Literal["swipe", "scroll"]
    direction: Direction | None = None
    start: Point | None = None
    end: Point | None = None
    velocity: float | None = Field(None, ge=200, le=5000)

    @model_validator(mode="after")
    def check_gesture(self) -> Self:
        if self.direction is not None:
            if self.start or self.end:
                raise ValueError("Choose a direction or two points.")
        elif not self.start or not self.end or self.start == self.end:
            raise ValueError("Provide a direction or two different points.")
        return self


class Text(Step):
    op: Literal["type"]
    text: Label
    sensitive: bool = Field(
        False, description="Omit text from the journal. This prevents automatic replay."
    )


class Key(Step):
    op: Literal["key"]
    key: KeyName


class Wait(Step):
    op: Literal["wait"]
    target: Selector
    timeout: Seconds = 8


class Capture(Step):
    op: Literal["screenshot"]
    format: Literal["png", "jpeg"] = "png"
    width: int | None = Field(None, ge=128, le=4096)


class Appearance(Step):
    op: Literal["appearance"]
    mode: Literal["dark", "light"]


class Rotate(Step):
    op: Literal["rotate"]
    orientation: Literal["portrait", "left", "right"]


class Location(Step):
    op: Literal["location"]
    latitude: float | None = Field(None, ge=-90, le=90)
    longitude: float | None = Field(None, ge=-180, le=180)

    @model_validator(mode="after")
    def pair(self) -> Self:
        if (self.latitude is None) != (self.longitude is None):
            raise ValueError("Provide both latitude and longitude, or omit both to clear.")
        return self


class Permission(Step):
    op: Literal["permission"]
    action: Literal["grant", "revoke", "reset"]
    service: Literal[
        "camera",
        "notifications",
        "calendar",
        "contacts",
        "location",
        "location-always",
        "photos",
        "photos-add",
        "microphone",
        "motion",
        "reminders",
    ]
    bundle: Bundle


SystemAction = Annotated[Appearance | Rotate | Location | Permission, Field(discriminator="op")]
Action = Annotated[
    Touch | Motion | Text | Key | Wait | Capture | Appearance | Rotate | Location | Permission,
    Field(discriminator="op"),
]
action_adapter = TypeAdapter(Action)


class Scenario(Model):
    version: Literal[1] = 1
    bundle: Bundle | None = None
    steps: list[Action] = Field(min_length=1, max_length=200)


Canvas = Literal["native", "story", "square", "wide"]


class Recording(Model):
    canvas: Canvas = "native"
    touches: bool = False
    trim_idle: bool = False


class Replay(Recording):
    scenario: Scenario
    preserve_delays: bool = False
    pace_ms: int = Field(450, ge=0, le=5000)


class Share(Model):
    target: Literal["local", "s3", "r2"] = "local"
    expires: int = Field(900, ge=1, le=86400, description="Lifetime of the GET URL in seconds.")


class Product(Model):
    name: str = Field(
        min_length=5, max_length=255, description="Exact .app name in the Mac catalog"
    )
