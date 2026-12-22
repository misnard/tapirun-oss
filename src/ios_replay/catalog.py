"""Capability discovery never allocates a machine or consults a user's AVD catalog."""

from __future__ import annotations

import os
import platform
import threading
import time
from collections.abc import Callable, Collection
from typing import Literal

from .android import sdk
from .common import ReplayError
from .models import Create, Model, ProviderName

MOBILE = (
    "install",
    "uninstall",
    "launch",
    "stop",
    "reset",
    "inspect",
    "input",
    "screenshot",
    "record",
    "replay",
    "logs",
    "report",
    "location",
    "appearance",
    "rotate",
    "permission",
)
CAPABILITIES = {"ios": MOBILE, "android": (*MOBILE, "navigation", "quick_boot", "anr")}
VM_CAPABILITIES = ("exec", "cancel", "output", "upload", "download", "snapshot", "restore")
FLEET_CAPABILITIES = {**CAPABILITIES, "vm": VM_CAPABILITIES}
KINDS = {"ios": "simulator", "android": "emulator", "vm": "vm"}


class Descriptor(Model):
    id: ProviderName
    kind: Literal["simulator", "emulator", "vm"]
    status: Literal["enabled", "unavailable", "planned"]
    capabilities: tuple[str, ...] = ()


class Catalog(Model):
    providers: tuple[Descriptor, ...]


def describe(available: Collection[str], *, compute=False) -> Catalog:
    # A mobile registry must never enable arbitrary guest execution.
    supported = FLEET_CAPABILITIES if compute else CAPABILITIES
    available = supported.keys() & set(available)
    return Catalog(
        providers=tuple(
            Descriptor(
                id=name,
                kind=kind,
                status="enabled"
                if name in available
                else ("planned" if name == "vm" and not compute else "unavailable"),
                capabilities=supported[name] if name in available else (),
            )
            for name, kind in KINDS.items()
        )
    )


def enabled(spec: Create, available: Collection[str] = ("ios",)) -> ProviderName:
    name = spec.provider or "ios"
    if name not in available or name not in FLEET_CAPABILITIES:
        raise ReplayError(
            "provider_unavailable", f"{name} unavailable. See GET /v1/providers.", 409
        )
    return name


def ios_available() -> bool:
    if platform.system() != "Darwin":
        return False
    from .simctl import catalog

    try:
        return bool(catalog())
    except (ReplayError, OSError, ValueError):
        return False


def _ios_inventory() -> dict:
    from .simctl import doctor

    if platform.system() != "Darwin":
        return {}
    try:
        return doctor()
    except (OSError, ReplayError, ValueError, KeyError, TypeError, IndexError):
        # Never pass raw tool output through to clients.
        return {}


def host_doctor(provider: Literal["ios", "android"] | None = None) -> dict:
    """Keep the combined inventory for API clients. Only probe a requested toolchain."""
    if provider == "ios":
        info = _ios_inventory()
        if info.get("ok"):
            return {"provider": provider, **info}
        if platform.system() != "Darwin":
            reason = "Use a Mac with Xcode and an iOS Simulator runtime."
        elif not info:
            reason = "Check Xcode, simctl, FFmpeg and any TAPIRUN_IOS_SIMSLIM setting."
        else:
            reason = "Install an available iOS 17+ Simulator runtime (18.5+ with SimSlim)."
        raise ReplayError("provider_unavailable", f"ios: {reason}", 503)

    android = sdk.doctor()
    if provider == "android":
        if not android["ok"]:
            raise ReplayError("provider_unavailable", f"android: {android['reason']}", 503)
        return {"provider": provider, "arch": platform.machine(), **android}

    info = _ios_inventory()
    return {
        **info,
        "arch": platform.machine(),
        "android": android,
        "ok": bool(info.get("ok") or android["ok"]),
    }


class Registry:
    def __init__(self, backends: dict[ProviderName, Callable[..., dict]], *, probe: bool = False):
        if not backends or not set(backends) <= CAPABILITIES.keys():
            raise ValueError("Provide at least one supported provider.")
        self.backends = backends.copy()
        self.probe = probe
        self.lock = threading.Lock()
        self.next_check = 0.0
        self.available = set(backends)
        if probe:
            self.allowed = set(os.getenv("TAPIRUN_PROVIDERS", "ios,android").split(","))
            if not self.allowed <= CAPABILITIES.keys():
                raise ReplayError(
                    "invalid_config", "Use ios, android or ios,android for TAPIRUN_PROVIDERS."
                )

    def catalog(self) -> Catalog:
        if self.probe and time.monotonic() >= self.next_check:
            with self.lock:
                if time.monotonic() >= self.next_check:
                    current = set(self.backends) & self.allowed
                    if "android" in current and not sdk.doctor()["ok"]:
                        current.remove("android")
                    if "ios" in current and not ios_available():
                        current.remove("ios")
                    self.available = current
                    self.next_check = time.monotonic() + 10
        return describe(self.available)

    def supports(self, name: ProviderName) -> bool:
        return any(p.id == name and p.status == "enabled" for p in self.catalog().providers)

    def create(self, spec: Create, *, reserve: bool = False) -> dict:
        self.catalog()
        return self.backends[enabled(spec, self.available)](spec, reserve=reserve)
