"""A redacted, tenant-scoped view of the local operator journal."""

from __future__ import annotations

import json
import re
import shutil
import time
from pathlib import Path

from fastapi import Request
from pydantic import Field

from ... import __revision__, __version__
from ...common import MIB, ReplayError
from ...models import Model
from ..cli import private_json
from ..discovery import capacity, fleet
from ..identity import auth
from ..store import private
from .probe import CHECKS, TARGETS
from .release import console_revision, unchanged
from .volumes import blockers


class Engine(Model):
    provider: str
    registered: int
    online: int
    qualified: int
    available: int
    reason: str | None


class History(Model):
    retained: int
    missing: int


class Notice(Model):
    attempt: str
    requested: str
    result: str
    finished: float
    reason: str | None


def take_notice(root, state, user):
    """Claim one completed decision per owner across reconnects, tabs and key rotations."""
    seen = private(root / "notifications") / user
    private(seen)
    if not state.get("receipt"):
        return None
    pending = []
    for path in (root / "receipts").glob("*.json"):
        if not re.fullmatch("[a-f0-9]{32}", path.stem) or (seen / path.stem).exists():
            continue
        record = private_json(path)
        if (
            record["attempt"] == path.stem
            and record["result"] in ("failed", "verified", "rolled_back")
            and record["finished"] <= state["receipt"]["finished"]
        ):
            pending.append(Notice(**{k: record[k] for k in Notice.model_fields}))
    for notice in sorted(pending, key=lambda n: n.finished):
        try:
            (seen / notice.attempt).touch(mode=0o600, exist_ok=False)
        except FileExistsError:
            continue
        return notice
    return None


class Installation(Model):
    version: str
    api: str | None
    console: str | None
    catalog: str | None
    kits_version: str | None
    kits: list[str]
    index_sha256: str | None = None
    catalog_sha256: str | None = None
    intact: bool


class Deployment(Model):
    can_probe: bool = False
    target: str
    status: str
    mode: str
    reason: str | None
    attempt: str | None
    requested: str | None
    previous: str | None
    observed: Installation | None
    checked_at: float | None
    backup: dict | None
    receipt: dict | None
    blockers: dict[str, int]
    engines: list[Engine] = Field(default_factory=list)
    history: History | None = None
    worker_port: int | None = None
    client_port: int | None = None


def engines(db, org, mode):
    policy, _, hosts = fleet(db, org, disks=False)
    connected = [h for h in hosts if h["state"] != "offline"]
    slots = capacity(db, org)
    enabled = json.loads(policy["providers"])
    result = []
    for provider in ("ios", "android", "vm"):
        equipped = [h for h in hosts if provider in h["qualified"]]
        matching = [h for h in equipped if h["state"] != "offline"]
        reason = None
        if mode == "testing":
            reason = "testing"
        elif mode != "open":
            reason = "maintenance"
        elif not hosts:
            reason = "unregistered"
        elif not connected:
            reason = "offline"
        elif provider not in enabled:
            reason = "disabled"
        elif equipped and not matching:
            # A different engine can still be online. Prefer the last known
            # inventory over suggesting a reinstall on an unreachable host.
            reason = "offline"
        elif not matching:
            reason = (
                "graphical_session"
                if any(h["admission"][provider] == "graphical_session" for h in connected)
                else "unqualified"
            )
        elif not slots["by_provider"][provider]:
            reasons = [h["admission"][provider] for h in matching]
            reason = reasons[0] if all(r == reasons[0] for r in reasons) else "capacity"
            reason = reason or "capacity"
        result.append(
            Engine(
                provider=provider,
                registered=len(hosts),
                online=len(connected),
                qualified=len(matching),
                available=0 if reason else slots["by_provider"][provider],
                reason=reason,
            )
        )
    return result


def history(app, org):
    retained = missing = 0
    for row in app.state.db.all(
        "SELECT * FROM objects WHERE org=? AND completed IS NOT NULL AND expires>?",
        org,
        time.time(),
    ):
        try:
            path = app.state.library.path(row)
            if (
                path.is_file()
                and not path.is_symlink()
                and not path.parent.is_symlink()
                and path.stat().st_size == row["bytes"]
            ):
                retained += 1
                continue
        except OSError:
            pass
        missing += 1
    return History(retained=retained, missing=missing)


def observed(console, distribution, release=None):
    site = None
    try:
        if console:
            site = console_revision((console / "index.html").read_bytes())
    except OSError:
        pass
    catalog = distribution.catalog if distribution else {}
    valid = bool(
        release
        and release.intact()
        and __revision__ == site == catalog.get("revision") == release.revision
        and __version__ == catalog["version"]
    )
    return Installation(
        version=__version__,
        api=__revision__,
        console=site,
        catalog=catalog.get("revision"),
        kits_version=catalog.get("version"),
        kits=sorted(b["target"] for b in catalog.get("bundles", [])),
        index_sha256=release.index if valid else None,
        catalog_sha256=distribution.files["catalog.json"][1] if distribution else None,
        intact=valid,
    )


def view(cfg, state, current, counts, *, owner=True):
    mode = state.get("mode", "open")
    status = state.get("status", "unmanaged")
    reason = state.get("reason")
    ports = cfg.get("ports", {})
    if (
        current
        and cfg
        and not (
            current.intact
            and current.api == current.console == current.catalog
            and current.kits_version == current.version
            and current.kits == TARGETS
        )
    ):
        status, reason = "failed", "release_mismatch"
    elif (mode == "open" and not current) or (
        status == "verified" and (not current or current.api != state.get("requested"))
    ):
        status, reason = "maintenance", "unreachable"
    elif status == "verified" and (
        mode != "open"
        or not all(state.get("proofs", {}).get(current.api, {}).get(k) is True for k in CHECKS)
    ):
        status, reason = "failed", "missing_proof"
    if mode in ("drain", "stop") and any(counts.values()):
        reason = "busy"
    return Deployment(
        target=cfg.get("target", "local"),
        attempt=state.get("attempt"),
        mode=mode,
        status=status,
        reason=reason,
        requested=state.get("requested"),
        checked_at=state.get("checked_at"),
        observed=current,
        previous=(state.get("previous") or {}).get("revision") if owner else None,
        backup=state.get("backup") if owner else None,
        receipt=state.get("receipt") if owner else None,
        blockers=counts if owner else {},
        worker_port=ports.get("worker") if owner else None,
        client_port=ports.get("client") if owner else None,
    )


def low_space(folder):
    # Minimum operating margin for durable writes. Worker budgets are separate.
    return shutil.disk_usage(folder).free < MIB


def storage_issue(result):
    result.status, result.reason = "maintenance", "storage_unavailable"
    for engine in result.engines:
        engine.reason = result.reason
        engine.available = 0


def local(root: Path, cfg, state, *, running=True):
    live = {}
    if (root / "live.json").exists():
        live = private_json(root / "live.json")
    if (
        not running
        or live.get("generation") != state.get("generation")
        or time.time() - live.get("at", 0) > 12
    ):
        live = {}
    current = Installation.model_validate(live["observed"]) if live else None
    if (
        current
        and live.get("stamps")
        and not unchanged(Path(state["active"]["path"]), live["stamps"])
    ):
        current.intact = False
    status = view(cfg, state, current, live.get("blockers", {}))
    if live:
        status.engines = [Engine.model_validate(item) for item in live["engines"]]
        status.history = History.model_validate(live["history"])
    if low_space(root / "control"):
        storage_issue(status)
    return status.model_dump()


class Transfers:
    """Keep downloads counted until the final response byte and the metering receipt."""

    def __init__(self, app, gate):
        self.app, self.gate = app, gate

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "")
        tracked = scope["type"] == "http" and (
            "/artifacts/" in path
            or "/uploads" in path
            or path.startswith(("/v1/shared/", "/v1/replays/", "/v1/installers/"))
            or path.endswith(("/install", "/vm/files", "/result", "/begin"))
        )
        if tracked:
            self.gate.streams += 1
        try:
            await self.app(scope, receive, send)
        finally:
            if tracked:
                self.gate.streams -= 1


def register(app, console, distribution, gate):
    @app.post("/v1/deployment/notification")
    async def notification(request: Request) -> Notice | None:
        who = auth(request, "settings")
        if not gate or who.org != gate.config["org"] or request.state.channel != "owner":
            raise ReplayError("forbidden", "Only the target owner can claim a receipt.", 403)
        return take_notice(gate.root, gate.state(), who.user)

    @app.get("/v1/deployment")
    async def deployment(request: Request) -> Deployment:
        who = auth(request, "read")
        db = app.state.db
        state = gate.state() if gate else {}
        cfg = gate.config if gate else {}
        owner = "settings" in who.permissions and (not gate or who.org == cfg["org"])
        current = observed(console, distribution, gate.release if gate else None)
        counts = blockers(db.db, gate.streams if gate else 0) if owner else {}
        result = view(cfg, state, current, counts, owner=owner)
        if gate and "fleet" in who.permissions and request.state.channel == "owner":
            result.worker_port = gate.config["ports"]["worker"]
            result.client_port = gate.config["ports"]["client"]
        result.can_probe = bool(gate and gate.can_probe(request, who))
        result.engines = engines(db, who.org, result.mode)
        if app.state.degraded or low_space(db.folder):
            storage_issue(result)
        if "artifacts" in who.permissions:
            result.history = history(app, who.org)
        return result
