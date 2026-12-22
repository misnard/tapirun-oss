"""Three loopback listeners sharing the same ASGI lifespan, writer and scheduler."""

from __future__ import annotations

import re
import socket
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass

from pydantic import Field, TypeAdapter

from .._native import backend
from ..common import ReplayError
from ..compute import Digest
from ..models import Application, Bundle, Model, Replay, action_adapter
from .protocol import PERMISSIONS, digest

# Match the raw target as well as the decoded route. Never use Host, forwarding
# headers, or the peer's ephemeral port to decide which capability was reached.
IDENT = rb"[0-9a-f]{32}"
WORKER = {
    "GET": re.compile(rb"identity|live"),
    "POST": re.compile(
        rb"preview|register|rotate|retire|heartbeat|pull|uploads|jobs/" + IDENT + rb"/begin"
    ),
    "PUT": re.compile(rb"(?:uploads|live)/" + IDENT + rb"|jobs/" + IDENT + rb"/result"),
}
PREFIX = b"/v1/worker/"


def valid_query(route, query):
    if route.startswith(b"live/"):
        return re.fullmatch(b"boot=" + IDENT + b"&ticket=" + IDENT, query)
    if route in (b"live", b"pull") or route.endswith(b"/begin"):
        return re.fullmatch(b"boot=" + IDENT, query)
    if route.endswith(b"/result"):
        return re.fullmatch(rb"status=[2-5][0-9]{2}", query)
    if route.startswith(b"uploads/"):
        return re.fullmatch(rb"offset=[0-9]{1,12}", query)
    return not query


def denied():
    return ReplayError("wrong_channel", "Use the dedicated private listener.", 403)


@dataclass(frozen=True)
class Listeners:
    owner: int
    worker: int
    client: int

    def __post_init__(self):
        ports = (self.owner, self.worker, self.client)
        if not all(type(p) is int and 1 <= p <= 65535 for p in ports) or len(set(ports)) != 3:
            raise ReplayError("invalid_port", "Choose three distinct loopback ports.")

    @contextmanager
    def bind(self):
        # Pre-bind *all* sockets before startup touches the database.
        with ExitStack() as stack:
            sockets = []
            for port in (self.owner, self.worker, self.client):
                sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    sock.bind(("127.0.0.1", port))
                    sock.listen()
                except OSError as exc:
                    raise ReplayError("port_busy", "Private listener unavailable.", 409) from exc
                sockets.append(sock)
            yield sockets

    def channel(self, request):
        scope = request.scope
        server = scope.get("server")
        raw = scope.get("raw_path")
        if not server or server[0] != "127.0.0.1" or not raw or len(server) != 2:
            raise denied()
        path = scope["path"]
        if len(request.headers.getlist("authorization")) > 1:
            raise denied()
        if server[1] == self.worker:
            query = scope.get("query_string", b"")
            if raw != path.encode():
                raise denied()
            if backend is not None:
                if not backend.worker_route(request.method, raw, query):
                    raise denied()
            else:
                pattern = WORKER.get(request.method)
                if (
                    not pattern
                    or not raw.startswith(PREFIX)
                    or not pattern.fullmatch(raw[len(PREFIX) :])
                    or not valid_query(raw[len(PREFIX) :], query)
                ):
                    raise denied()
            return "worker"
        if path.startswith("/v1/worker/") or raw.startswith(PREFIX):
            raise denied()
        if server[1] == self.owner:
            return "owner"
        if server[1] == self.client and not path.startswith("/v1/shared/"):
            return "client"
        raise denied()


def check_client(db, who):
    if not who.permissions <= PERMISSIONS["developer"]:
        raise denied()
    if who.kind != "user":
        duration = db.one("SELECT expires-created FROM credentials WHERE id=?", who.id)[0]
        if duration > 86400:
            raise ReplayError("agent_lifetime", "Use an agent key valid for at most 24 hours.", 403)


class Build(Model):
    bundle: Bundle
    sha256: Digest


class Approved(Model):
    ios: list[Build] = Field(default_factory=list)
    android: list[Build] = Field(default_factory=list)

    def check(self, provider, path, payload, media):
        """Check artifacts and all explicit targets, including nested replay steps."""
        if provider == "vm":
            return
        apps = getattr(self, provider)
        op = path.rsplit("/", 1)[-1]
        if op == "install":
            expected = (
                "application/zip"
                if provider == "ios"
                else "application/vnd.android.package-archive"
            )
            if media != expected or digest(payload) not in {app.sha256 for app in apps}:
                raise ReplayError("unapproved_build", "Use an approved application build.", 403)
            return
        bundles = []
        try:
            if op == "replay":
                scenario = Replay.model_validate_json(payload).scenario
                bundles.append(scenario.bundle)
                bundles.extend(getattr(step, "bundle", None) for step in scenario.steps)
            elif op == "actions":
                bundles.append(getattr(action_adapter.validate_json(payload), "bundle", None))
            elif op in ("launch", "uninstall", "reset", "stop"):
                app = TypeAdapter(Application | None).validate_json(payload or b"null")
                if app:
                    bundles.append(app.bundle)
        except ValueError as exc:
            raise ReplayError("invalid_request", "Check the mobile action.", 422) from exc
        if not (set(bundles) - {None}) <= {app.bundle for app in apps}:
            raise ReplayError("unapproved_app", "Choose an approved application.", 403)
