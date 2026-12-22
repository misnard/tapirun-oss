"""Match current host inventories without allocating devices or exposing other tenants."""

from __future__ import annotations

from dataclasses import dataclass

from .android.sdk import choose_image
from .catalog import FLEET_CAPABILITIES, Descriptor, describe
from .catalog import Catalog as Providers
from .common import ReplayError
from .models import Create
from .responses import Catalog, Leases
from .simctl import choose


@dataclass
class Host:
    name: str
    inventory: Leases
    providers: dict[str, Descriptor]
    devices: Catalog | None = None

    def rank(self, spec: Create, allocating: int) -> tuple[bool, int] | None:
        """Prefer a ready matching reservation, then the node with the most free slots."""
        android = spec.provider == "android"
        if self.devices is None:
            return None
        inventory = [r.model_dump(exclude_none=True) for r in self.devices.runtimes if r.models]
        if spec.provider == "vm":
            if not any(
                spec.model in (None, model["id"], model["name"])
                for runtime in inventory
                for model in runtime["models"]
            ):
                return None
            return False, self.inventory.capacity - len(
                self.inventory.sessions
            ) - self.inventory.reserved - allocating
        try:
            if android:
                runtime, model = choose_image(inventory, spec.model, spec.android)
            else:
                runtime, model = choose(inventory, spec.model, spec.ios)
        except (ReplayError, KeyError):
            return None
        warm = sum(
            item.provider == (spec.provider or "ios")
            and item.model == model["name"]
            and item.snapshot == spec.snapshot
            and (item.image == runtime["id"] if android else item.ios == runtime["version"])
            for item in self.inventory.warm_profiles
        )
        free = self.inventory.capacity - len(self.inventory.sessions) - self.inventory.reserved
        # A concurrent request may have already claimed a warm device. Under-count
        # temporarily rather than assigning the same credit twice.
        return (warm > allocating, free + warm - allocating)


def capabilities(hosts: list[Host]) -> Providers:
    catalog = describe({provider for host in hosts for provider in host.providers}, compute=True)
    for item in catalog.providers:
        if item.status == "enabled":
            # Only advertise actions supported by every potential destination.
            item.capabilities = tuple(
                action
                for action in FLEET_CAPABILITIES[item.id]
                if all(
                    action in h.providers[item.id].capabilities
                    for h in hosts
                    if item.id in h.providers
                )
            )
    return catalog


def merge_devices(hosts: list[Host]) -> dict:
    merged = {}
    for host in hosts:
        if host.devices is None:
            continue
        for runtime in host.devices.runtimes:
            current = merged.setdefault(runtime.id, runtime.model_dump(exclude_none=True))
            seen = {m["id"] for m in current["models"]}
            current["models"].extend(m.model_dump() for m in runtime.models if m.id not in seen)
    return {"runtimes": list(merged.values())}
