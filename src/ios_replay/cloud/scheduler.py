"""Transactional placement and durable admission for the private fleet."""

from __future__ import annotations

import json
import time

from .._native import backend
from ..common import ReplayError
from ..compute import VMSize
from ..fleet_routing import Host, capabilities, merge_devices
from .budget import PROFILES, Budget
from .protocol import OFFLINE, Capacity, Placement


def last_session(db, row):
    event = db.one(
        """SELECT detail FROM events WHERE org=? AND target=?
           AND event='worker.graphical_session' ORDER BY seq DESC LIMIT 1""",
        row["org"],
        row["id"],
    )
    return json.loads(event["detail"])["open"] if event else None


def qualified(info):
    return [
        p["id"]
        for p in info.get("providers", [])
        if p["status"] == "enabled" and p["id"] in info.get("devices", {})
    ]


def reason(info, now):
    """Report facts from the last inventory, never infer sleep from silence."""
    if info["state"] == "revoked":
        return "revoked"
    if not info.get("last_seen"):
        return "awaiting_inventory"
    if info["state"] == "offline":
        return "offline"
    if info["draining"]:
        return "draining"
    if owner := info.get("owner"):
        if owner["paused"]:
            return "paused"
        if owner["reason"]:
            return owner["reason"]
        budget = Budget.model_validate(owner["budget"])
        if not budget.open_at(now):
            return "hours"
        if owner["active_seconds"] >= budget.active_minutes * 60:
            return "energy"
    if not qualified(info):
        return "unqualified"
    if info["state"] != "healthy":
        return "disk" if info.get("free_mib", 0) < 3072 else info["state"]
    return None


class CapacityError(ReplayError):
    """Preserve the protocol's capacity error and give the operator a precise reason."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__(
            "capacity", f"No matching resources are free ({reason}). Check tapirun hosts.", 429
        )


class ProviderUnavailable(ReplayError):
    """Keep the HTTP error stable and expose a shared placement cause to the journal."""

    def __init__(self, message, causes):
        super().__init__("provider_unavailable", message, 409)
        cause = next(iter(causes)) if len(causes) == 1 else None
        self.reason = cause or self.code


def unavailable(db, org, kind, requested):
    causes = set()
    for row in workers(db, org):
        if requested and row["id"] != requested:
            continue
        info = describe_worker(db, row)
        if kind in qualified(info):
            causes.add(reason(info, time.time()))
        elif kind == "ios" and last_session(db, row) is False:
            causes.add("offline" if info["state"] == "offline" else "graphical_session")
    label = {"ios": "iOS", "android": "Android", "vm": "Compute"}[kind]
    if causes == {"offline"}:
        message = f"{label} worker offline. Restore the worker link and check tapirun hosts."
    elif causes == {"graphical_session"}:
        message = "Open the worker’s macOS graphical session and check tapirun hosts for iOS."
    else:
        known = ", ".join(sorted(c for c in causes if c))
        detail = f" ({known})" if known else ""
        message = f"No healthy compatible worker for {label}{detail}. Check tapirun hosts and your worker budget."
    return ProviderUnavailable(message, causes)


def host(row, kind=None):
    info = Capacity.model_validate_json(row["info"])
    return Host(
        row["id"],
        info.inventory,
        {p.id: p for p in info.providers if p.status == "enabled" and p.id in info.devices},
        info.devices.get(kind),
    )


def online(row, now):
    return bool(
        row["connected"]
        and not row["revoked"]
        and row["seen"]
        and row["seen"] > now - OFFLINE
        and row["info"]
    )


def admitting(info, now):
    if info["health"] != "healthy":
        return False
    owner = info.get("owner")
    if not owner:
        return True
    budget = Budget.model_validate(owner["budget"])
    return (
        not owner["paused"]
        and not owner["reason"]
        and budget.open_at(now)
        and owner["active_seconds"] < budget.active_minutes * 60
    )


def within_budget(info, leases, extra=()):
    if not (owner := info.get("owner")):
        return True
    budget = Budget.model_validate(owner["budget"])
    reserved = [(r["cpu"], r["memory"], r["disk"]) for r in leases if r["cpu"]]
    return budget.fits([*reserved, *extra])


def workers(db, org, available=False, *, requested=None):
    now = time.time()
    sql = "SELECT * FROM workers WHERE org=? AND revoked IS NULL"
    rows = (
        db.all(sql + " AND id=?", org, requested)
        if requested
        else db.all(sql + " ORDER BY created", org)
    )
    for row in rows:
        if not available or (
            online(row, now) and not row["draining"] and admitting(json.loads(row["info"]), now)
        ):
            yield row


def describe_worker(db, row):
    info = json.loads(row["info"] or "{}")
    active = db.one("SELECT count(*) n FROM leases WHERE worker=? AND ended IS NULL", row["id"])[
        "n"
    ]
    inventory = info.pop("inventory", {})
    state = (
        "revoked"
        if row["revoked"]
        else "offline"
        if not online(row, time.time())
        else "draining"
        if row["draining"]
        else "degraded"
        if info["health"] == "healthy" and not admitting(info, time.time())
        else info["health"]
    )
    return {
        **info,
        "id": row["id"],
        "name": row["name"],
        "state": state,
        "draining": bool(row["draining"]),
        "last_seen": row["seen"],
        "active": active,
        "capacity": inventory.get("capacity", 0),
        "warm_profiles": inventory.get("warm_profiles", []),
    }


def discovery(db, org, kind=None):
    policy = db.one("SELECT * FROM organizations WHERE id=?", org)
    hosts = [host(w, kind) for w in workers(db, org, True)]
    allowed = set(json.loads(policy["providers"]))
    for h in hosts:
        h.providers = {k: v for k, v in h.providers.items() if k in allowed}
    if not kind:
        return capabilities(hosts)
    matching = [h for h in hosts if kind in h.providers and h.devices]
    if not matching:
        raise ReplayError("provider_unavailable", "No qualified host for this provider.", 409)
    return merge_devices(matching)


def resources(spec: Placement):
    provider = spec.provider or "ios"
    values = (spec.cpu, spec.memory_mib, spec.disk_mib)
    profile = PROFILES[provider]
    if provider == "vm":
        try:
            size = VMSize(
                cpu=spec.cpu or 2,
                memory_mib=spec.memory_mib or 1024,
                disk_mib=spec.disk_mib or 1024,
            )
        except ValueError as exc:
            raise ReplayError(
                "unsupported_profile", "Use an advertised VM profile from images.", 422
            ) from exc
        return size.cpu, size.memory_mib, size.disk_mib
    return tuple(max(p, v or 0) for v, p in zip(values, profile, strict=True))


def sizes(info):
    # First generation workers have no notion of selectable VZ sizes.
    if info.get("vm_sizes") is None:
        return {PROFILES["vm"]}
    return {(r["cpu"], r["memory_mib"], r["disk_mib"]) for r in info["vm_sizes"]}


def offers_image(info, spec):
    if not spec.pinned_image:
        return True
    images = info["devices"].get("vm", {}).get("runtimes", [])
    return len(images) == 1 and images[0]["id"] == spec.pinned_image


def current_leases(db, h):
    wid = h.name
    leases = db.all(
        """SELECT l.* FROM leases l WHERE l.worker=? AND
           (l.ended IS NULL OR (l.state NOT IN ('cancelled','destroyed') AND
            EXISTS(SELECT 1 FROM runs r WHERE r.lease=l.id AND r.ended IS NULL)))""",
        wid,
    )
    # A recently destroyed lease can still be in the last heartbeat.
    # Unknown leases still count until independently reconciled.
    h.inventory.sessions = [
        s
        for s in h.inventory.sessions
        if not db.one(
            "SELECT 1 FROM leases WHERE worker=? AND sid=? AND state='destroyed'", wid, s.id
        )
    ]
    return leases


def required_disk(info, leases, kind, disk, warm, reserved_disk):
    """Minimum free space in MiB for one offer, including boots missed by telemetry."""
    vm_count = sum(r["provider"] == "vm" for r in leases)
    boot_space = (4 + 3 * (vm_count + 1)) * 1024 if kind == "vm" else 0
    warm_disk = PROFILES[kind][2] if warm else 0
    floor = max(boot_space, disk - warm_disk + reserved_disk)
    if owner := info.get("owner"):
        floor = max(floor, owner["budget"]["reserve_mib"] + disk + reserved_disk)
    return floor


def disk_forecast(db, row, info, allowed):
    """Project the default profile independently of slots and other admission limits."""
    if info["state"] in ("offline", "revoked") or not info.get("last_seen"):
        return {}
    kinds = [kind for kind in info["qualified"] if kind in allowed and kind in PROFILES]
    if not kinds:
        return {}
    h = host(row)
    leases = current_leases(db, h)
    seen = {s.id for s in h.inventory.sessions}
    reserved = sum(r["disk"] for r in leases if r["sid"] not in seen)
    starting = sum(r["ready"] is None for r in leases)
    forecasts = {}
    for kind in kinds:
        warm = False
        if h.inventory.warm_profiles:
            rank = host(row, kind).rank(Placement(provider=kind).local(), starting)
            warm = bool(rank and rank[0])
        # Runtime.inventory degrades a worker below 3 GiB, even with a warm device.
        minimum = max(3072, required_disk(info, leases, kind, PROFILES[kind][2], warm, reserved))
        margin = info["free_mib"] - minimum
        forecasts[kind] = {
            "free_mib": info["free_mib"],
            "required_mib": minimum,
            "margin_mib": margin,
            "state": "blocked" if margin < 0 else "low" if margin < 2048 else "ok",
        }
    return forecasts


def resource_limit(h, info, leases, kind, requirements, warm, slots):
    """Apply the same admission checks to real and projected reservations."""
    cpu, memory, disk = requirements
    seen = {s.id for s in h.inventory.sessions}
    hot = [PROFILES[p.provider] for p in h.inventory.warm_profiles]
    if warm:
        hot.remove(PROFILES[kind])
    if backend is not None:
        owner = None
        if info.get("owner"):
            budget = Budget.model_validate(info["owner"]["budget"])
            owner = budget.sessions, budget.resources, budget.reserve_mib
        return backend.resource_limit(
            slots,
            (info["cores"], info["memory_mib"], info["available_mib"], info["free_mib"]),
            [
                (r["provider"] == "vm", r["sid"] not in seen, (r["cpu"], r["memory"], r["disk"]))
                for r in leases
            ],
            hot,
            requirements,
            kind == "vm",
            PROFILES[kind] if warm else (0, 0, 0),
            owner,
        )
    reserve = [r for r in leases if r["sid"] not in seen]
    # Mirror the Compute driver's host reserve while accounting for
    # pending guests the worker has not included in its telemetry yet.
    hold = 3072 if kind == "vm" else 0
    # These estimates remain reserved while a fresh mobile device waits.
    hot_cpu = sum(p[0] for p in hot)
    hot_memory = sum(p[1] for p in hot)
    warm_memory = PROFILES[kind][1] if warm else 0
    reserved_disk = sum(r["disk"] for r in reserve)
    minimum = required_disk(info, leases, kind, disk, warm, reserved_disk)
    if slots < 1:
        return "busy"
    elif not within_budget(info, leases, [requirements, *hot]):
        return "owner_budget"
    elif info["free_mib"] < minimum:
        return "disk"
    elif info["cores"] < cpu + hot_cpu + sum(r["cpu"] for r in leases):
        return "cpu"
    elif info["memory_mib"] < memory + hot_memory + sum(r["memory"] for r in leases) or info[
        "available_mib"
    ] < hold + memory - warm_memory + sum(r["memory"] for r in reserve):
        return "memory"
    return None


def free_slots(db, row, admission, limit):
    """How many default jobs can start? Per-engine alternatives share one budget."""
    allowed = [kind for kind, error in admission.items() if not error]
    counts = dict.fromkeys(PROFILES, 0)
    if not allowed or not limit:
        return 0, counts
    if limit == 1:
        counts.update(dict.fromkeys(allowed, 1))
        return 1, counts
    info = json.loads(row["info"])
    h = host(row)
    leases = current_leases(db, h)
    inv = h.inventory
    starting = sum(r["ready"] is None for r in leases)
    unreserved = inv.capacity - len(inv.sessions) - inv.reserved - starting
    if inv.warm_profiles:
        # Legacy, prewarmed pools have device-specific credits. A cold offer
        # can never consume another engine's prewarmed device.
        for kind in allowed:
            counts[kind] = min(
                limit, max(0, unreserved + sum(p.provider == kind for p in inv.warm_profiles))
            )
        held = sum(p.provider not in allowed for p in inv.warm_profiles)
        return min(limit, max(0, unreserved + inv.reserved - held)), counts

    def project(kinds):
        pending = []
        for kind in kinds:
            cpu, memory, disk = profile = PROFILES[kind]
            while len(pending) < min(limit, unreserved):
                if resource_limit(h, info, [*leases, *pending], kind, profile, False, 1):
                    break
                pending.append(
                    {"sid": None, "provider": kind, "cpu": cpu, "memory": memory, "disk": disk}
                )
        return len(pending)

    for kind in allowed:
        counts[kind] = project([kind])
    # Compute uses the smallest default profile but has its own boot-space
    # floor. Once that floor binds, a mobile reservation can still fit.
    if len(allowed) == 1:
        return counts[allowed[0]], counts
    return project(sorted(allowed, key=PROFILES.get)), counts


def select(db, org, spec, *, prepare=False):
    kind = spec.provider or "ios"
    requirements = resources(spec)
    choices = []
    refused = set()
    supported = matched = sized = False
    aliases = {"amd64": "x86_64", "aarch64": "arm64"}
    for row in workers(db, org, True, requested=spec.host):
        wid = row["id"]
        h = host(row, kind)
        if kind not in h.providers:
            continue
        info = json.loads(row["info"])
        if prepare and not info.get("supports_prewarm"):
            continue
        supported = True
        if kind == "vm" and requirements not in sizes(info):
            continue
        sized = True
        if not offers_image(info, spec):
            continue
        if spec.arch and aliases.get(spec.arch, spec.arch) != aliases.get(
            info["arch"], info["arch"]
        ):
            continue
        leases = current_leases(db, h)
        seen = {s.id for s in h.inventory.sessions}
        starting = [r for r in leases if r["sid"] not in seen]
        # A concurrent iOS claim cannot consume Android's single-use warm
        # device. Cold capacity, however, remains shared across all engines.
        same = sum(r["provider"] == kind for r in starting)
        rank = h.rank(spec.local(), same)
        if not rank:
            continue
        matched = True
        warm, free = rank
        if prepare or not warm:
            # A preheat cannot claim a device already held for another request.
            warm = False
            free = (
                h.inventory.capacity
                - len(h.inventory.sessions)
                - h.inventory.reserved
                - len(starting)
            )
        slots = min(h.inventory.capacity - len(leases), free)
        cause = resource_limit(h, info, leases, kind, requirements, warm, slots)
        if cause:
            refused.add(cause)
        else:
            affinity = bool(
                spec.project != "default"
                and db.one(
                    "SELECT 1 FROM leases WHERE project=? AND worker=? AND ready IS NOT NULL",
                    spec.project,
                    wid,
                )
            )
            choices.append(
                (
                    warm,
                    affinity,
                    slots,
                    -info["cpu_percent"],
                    info["available_mib"],
                    info["free_mib"],
                    wid,
                )
            )
    if choices:
        return max(choices)[-1]
    if matched:
        raise CapacityError(next(iter(refused)) if len(refused) == 1 else "capacity")
    if supported and not sized:
        raise ReplayError(
            "unsupported_profile", "Qualified VM profile unavailable on this host.", 422
        )
    if supported:
        raise ReplayError("device_unavailable", "No matching image, architecture or device.", 422)
    raise unavailable(db, org, kind, spec.host)


def schedule(db, lease, policy, now, *, prepare=False):
    start = time.perf_counter()
    # Caller holds BEGIN IMMEDIATE. Count reservations before the first side effect.
    if (
        db.one(
            "SELECT count(*) FROM leases WHERE org=? AND worker IS NOT NULL AND ended IS NULL",
            lease["org"],
        )[0]
        >= policy["capacity"]
    ):
        raise ReplayError("quota", "Organization session limit reached.", 429)
    spec = Placement.model_validate_json(lease["spec"])
    if lease["provider"] not in json.loads(policy["providers"]):
        raise ReplayError("forbidden", "Provider disabled by organization policy.", 403)
    wid = select(db, lease["org"], spec, prepare=prepare)
    elapsed = (time.perf_counter() - start) * 1000
    now = max(now, time.time())
    db.run(
        "UPDATE leases SET worker=?,scheduled=?,state='reserved',placement_ms=? WHERE id=?",
        wid,
        now,
        elapsed,
        lease["id"],
    )
    db.run(
        "UPDATE jobs SET worker=?,state='pending',expires=? WHERE id=?", wid, now + 30, lease["id"]
    )
    db.event(
        lease["org"],
        "scheduler",
        "lease.reserved",
        lease["id"],
        lease["id"],
        worker=wid,
        placement_ms=round(elapsed, 3),
        queue_ms=round((now - lease["queued"]) * 1000, 3),
    )
