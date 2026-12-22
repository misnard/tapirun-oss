"""Signed child process. Shutdown is a local, generation-bound journal transition."""

from __future__ import annotations

import json
import os
import socket
import sys
import time
from pathlib import Path

from ... import __revision__, __version__
from ...common import ReplayError
from .. import telemetry
from ..api import create_control
from ..cli import private_json, write_json
from ..ingress import Listeners
from .release import reopen, require
from .status import engines, history, observed
from .volumes import blockers, check_copy


def frozen():
    return ReplayError("maintenance", "New sessions are paused. Check the deployment status.", 409)


class Gate:
    streams = 0
    last = None
    changed = 0.0
    quiet = None
    server = None

    def __init__(self, root, cfg, release, generation):
        self.root = root
        self.config = cfg
        self.release = release
        self.generation = generation

    def state(self):
        try:
            state = private_json(self.root / "rollout.json")
            if (
                state["generation"] == self.generation
                and state["active"] == self.release.description
            ):
                return state
        except (OSError, ValueError, TypeError, KeyError, ReplayError):
            pass
        raise frozen()

    def guard(self, request, path):
        state = self.state()
        mode = state["mode"]
        if (
            mode != "testing"
            and state.get("probe")
            and request.state.fingerprint == state["probe"]["hash"]
        ):
            raise ReplayError("unauthorized", "Probe key retired.", 401)
        if mode == "open":
            return
        if mode == "stop":
            # A final heartbeat or receipt can still block shutdown. No new
            # upload or download may start after the barrier is set.
            if path in (
                "/v1/worker/heartbeat",
                "/v1/worker/pull",
                "/v1/deployment",
                "/v1/health",
            ) or (request.method == "GET" and not path.startswith("/v1/")):
                return
            raise frozen()
        if path.startswith("/v1/worker/") and path not in (
            "/v1/worker/register",
            "/v1/worker/preview",
            "/v1/worker/retire",
            "/v1/worker/rotate",
        ):
            return
        if request.method in ("GET", "HEAD"):
            return
        if mode == "drain" and (
            path.startswith(("/v1/sessions/", "/v1/jobs/"))
            or (path == "/v1/prewarm" and request.method == "DELETE")
        ):
            return
        if mode == "testing" and state["step"] == "probe":
            if (
                request.state.channel == "client"
                and request.state.fingerprint == state["probe"]["hash"]
                and (path == "/v1/sessions" or path.startswith("/v1/sessions/"))
            ):
                return
            if (
                request.state.channel == "owner"
                and path in ("/v1/hosts/pairing", "/v1/hosts/codes")
            ) or path in ("/v1/worker/register", "/v1/worker/preview"):
                return
        if (
            request.method == "DELETE"
            and path.startswith("/v1/sessions/")
            and request.state.channel == "owner"
        ):
            return
        raise frozen()

    def can_probe(self, request, who):
        state = self.state()
        return (
            state["mode"] == "testing"
            and state["step"] == "probe"
            and request.state.channel == "client"
            and state["probe"]["id"] == who.id
        )

    def allows(self, credential):
        state = self.state()
        return state["mode"] == "open" or (
            state["mode"] == "testing"
            and state["step"] == "probe"
            and state["probe"]["id"] == credential
        )

    def admit(self, db, who, spec):
        if not self.allows(who.id):
            raise frozen()
        if self.state()["mode"] == "testing" and (
            spec.provider != "vm"
            or spec.wait_seconds
            or db.one("SELECT 1 FROM leases WHERE agent=?", who.id)
        ):
            raise ReplayError("probe_consumed", "Inspect the first probe before proceeding.", 409)
        if not self.release.intact():
            raise ReplayError("release_mismatch", "The release changed after verification.", 409)

    def tick(self, app):
        try:
            state = self.state()
        except ReplayError:
            # Missing or corrupt control files never reopen admissions.
            return
        db = app.state.db
        now = time.monotonic()
        mode = state["mode"]
        if (
            mode != "testing"
            and (probe := state.get("probe"))
            and getattr(self, "retired", None) != probe["id"]
        ):
            db.run(
                "UPDATE credentials SET revoked=? WHERE id=? AND hash=? AND revoked IS NULL",
                time.time(),
                probe["id"],
                probe["hash"],
            )
            self.retired = probe["id"]
        counts = blockers(db.db, self.streams)
        changed = (state["attempt"], mode, counts)
        if self.last != changed or now - self.changed >= 4:
            current = observed(self.release.console, self.release.dist, self.release)
            org = self.config["org"]
            data = {
                "generation": self.generation,
                "mode": mode,
                "at": time.time(),
                "blockers": counts,
                "observed": current.model_dump(),
                "stamps": self.release.stamps,
                "engines": [item.model_dump() for item in engines(db, org, mode)],
                "history": history(app, org).model_dump(),
            }
            write_json(self.root / "live.json", data)
            self.last, self.changed = changed, now
        if mode != "stop" or any(counts.values()):
            self.quiet = None
        elif self.quiet is None:
            self.quiet = now
        elif now - self.quiet >= 0.5 and self.server:
            self.server.should_exit = True
        # Compare the exact stopped history before the first retention sweep.
        return state["step"] != "booting"


def serve(root, generation, fds):
    import uvicorn

    cfg = private_json(root / "instance.json")
    if cfg["format"] != 1:
        from .handover import check_binding

        check_binding(root, cfg)
    state = private_json(root / "rollout.json")
    require(cfg["inode"] == root.stat().st_ino and state["generation"] == generation)
    release = reopen(state["active"], cfg["pin"])
    require(__version__ == release.version and __revision__ == release.revision, "runtime_mismatch")
    ports = Listeners(**cfg["ports"])
    sockets = [socket.socket(fileno=int(fd)) for fd in fds]
    require(
        [s.getsockname() for s in sockets]
        == [("127.0.0.1", p) for p in (ports.owner, ports.worker, ports.client)]
    )
    gate = Gate(root, cfg, release, generation)
    app = create_control(
        root / "control",
        release.console,
        packages=release.dist.root,
        pin=cfg["pin"],
        listeners=ports,
        approved=release.approved,
        gate=gate,
    )
    telemetry.configure()
    gate.server = uvicorn.Server(
        uvicorn.Config(
            app, access_log=False, proxy_headers=False, ws="none", timeout_graceful_shutdown=20
        )
    )
    gate.server.run(sockets=sockets)
    require(gate.server.started, "startup_failed")


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1] == "check":
        print(json.dumps(check_copy(Path(sys.argv[2]))))
    elif sys.argv[1] == "serve":
        serve(Path(sys.argv[2]), sys.argv[3], sys.argv[4:])
    else:
        raise SystemExit(2)
