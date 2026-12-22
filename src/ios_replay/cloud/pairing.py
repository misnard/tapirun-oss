"""Browser-approved pairing. Only the public request ID travels in a browser fragment."""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from typing import Literal

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import Request
from pydantic import Field
from starlette.concurrency import run_in_threadpool

from .. import __revision__
from ..common import ReplayError
from ..compute import Digest, Identifier
from ..models import Model
from .access import unavailable
from .autopilot.records import project_for
from .delegation import RIGHTS, Invitation, Revision
from .identity import principal
from .ingress import denied
from .protocol import digest, uid

TTL = 600


def scope(who):
    # A public account selector, not a credential. Approval still requires the live web session.
    return digest(f"stackbrd-pair-v1/{who.org}/{who.user}")


def available(provider, dist):
    return (
        provider
        and dist
        and __revision__
        and __revision__ == dist.catalog["revision"] == dist.catalog["recipe_revision"]
        and dist.catalog.get("installer_sha256")
    )


def setup(provider, dist, who):
    if not available(provider, dist):
        return None
    pin = dist.catalog["key_sha256"]
    launcher = dist.catalog["installer_sha256"]
    origin = provider.agent_origin
    # All interpolated values must be safe shell literals, even if a release is malformed.
    if not (
        all(re.fullmatch("[0-9a-f]{64}", s) for s in (pin, launcher))
        and re.fullmatch("[0-9a-f]{40}", __revision__)
        and re.fullmatch(r"https://[a-z0-9.-]+(?::[0-9]+)?", provider.origin)
        and (origin == provider.origin or re.fullmatch(r"http://127\.0\.0\.1:[0-9]+", origin))
    ):
        return None
    command = (
        '(set -eu; umask 077; d=$(mktemp -d); trap \'rm -rf "$d"\' EXIT; cd "$d"; '
        "for f in tapirun.pub tapirun.sig tapirun; do "
        f'curl -qfsS --noproxy "*" --max-time 60 --max-filesize 1048576 "{origin}/v1/agent-connect/$f" -o "$f"; done; '
        "tapirun_sha256() { /usr/bin/openssl dgst -sha256 \"$1\" | awk '{print $NF}'; }; "
        f'test "$(tapirun_sha256 tapirun.pub)" = {pin}; test "$(tapirun_sha256 tapirun)" = {launcher}; '
        "/usr/bin/openssl dgst -sha256 -verify tapirun.pub -signature tapirun.sig tapirun; "
        "case $(uname -s) in Darwin) py=python3.12;; *) py=python3.13;; esac; "
        '"$(command -v "$py" || echo python3)" -IB tapirun connect '
        f"--url {origin} --console {provider.origin} --fingerprint {pin} "
        f"--revision {__revision__} --scope {scope(who)})"
    )
    return {"command": command, "fingerprint": pin, "origin": origin, "revision": __revision__}


class Start(Model):
    client: Literal["codex", "claude"]
    target: Literal["macos-arm64", "linux-arm64", "linux-x86_64"]
    revision: Revision
    scope: Digest
    public_key: str = Field(pattern=r"^[a-f0-9]{182}$")


class Proof(Model):
    id: Identifier
    proof: str = Field(pattern=r"^[a-f0-9]{16,144}$", repr=False)


class Bind(Proof):
    public_key: Digest


class Poll(Proof):
    connected: bool = Field(default=False, strict=True)


class Approval(Model):
    approve: bool = Field(strict=True)
    projects: list[Identifier] = Field(default_factory=list, max_length=49)
    lifetime: int = Field(default=3600, ge=60, le=86400, strict=True)


def proof_message(operation, ref, start, **fields):
    data = {"action": operation, "id": ref, "start": start, **fields}
    return b"stackbrd-pair-v1\n" + json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


@dataclass
class Pair:
    id: str
    start: Start
    key: ec.EllipticCurvePublicKey
    expires_at: int
    state: str = "pending"
    creator: str | None = None
    policy: dict | None = None
    invitation: str | None = None
    delivered: bool = False

    def summary(self):
        return {
            "id": self.id,
            "client": self.start.client,
            "target": self.start.target,
            "fingerprint": digest(self.start.public_key + self.id)[:12],
            "expires_at": self.expires_at,
            "state": self.state,
        }

    def check(self, operation, body):
        # Bind each signature to this request, operation and the final approved policy.
        fields = {}
        if isinstance(body, Bind):
            fields.update(public_key=body.public_key, policy=self.policy)
        message = proof_message(operation, self.id, self.start.model_dump(), **fields)
        try:
            self.key.verify(bytes.fromhex(body.proof), message, ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError) as exc:
            raise denied() from exc


def register(app, provider, dist):
    from .onboarding import member, welcome

    # Bounded, ephemeral requests per control plane. A restart discards pending approvals.
    pending: dict[str, Pair] = {}

    def ready(request):
        if request.state.channel != "client" or not available(provider, dist):
            raise unavailable()

    def find(request, ref, who=None):
        ready(request)
        pair = pending.get(ref)
        if not pair or pair.expires_at <= time.time() or (who and scope(who) != pair.start.scope):
            raise unavailable()
        return pair

    def approved(pair):
        if pair.state != "approved" or not pair.creator:
            raise denied()
        db = app.state.db
        who = principal(db, "id", pair.creator).require(*RIGHTS)
        if not who.web_developer or scope(who) != pair.start.scope:
            raise denied()
        for pid in pair.policy["projects"]:
            project_for(db, who, pid)
        return who

    @app.get("/v1/agent-connect/{name}", include_in_schema=False)
    async def bootstrap(request: Request, name: str):
        ready(request)
        if name not in ("tapirun", "tapirun.sig", "tapirun.pub"):
            raise unavailable()
        return dist.download(
            name.replace("tapirun", "installer.py") if name != "tapirun.pub" else name
        )

    @app.post("/v1/agent-connect/start", include_in_schema=False)
    async def start(request: Request, body: Start):
        ready(request)
        if body.revision != __revision__ or not any(
            b["target"] == body.target for b in dist.catalog["bundles"]
        ):
            raise unavailable()
        now = int(time.time())
        for ref in [k for k, item in pending.items() if item.expires_at <= now]:
            del pending[ref]
        if len(pending) >= 128:
            raise ReplayError("pairing_capacity", "Too many pending connections.", 429)
        try:
            key = serialization.load_der_public_key(bytes.fromhex(body.public_key))
        except (ValueError, UnsupportedAlgorithm) as exc:
            raise denied() from exc
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
            key.curve, ec.SECP256R1
        ):
            raise denied()
        pair = Pair(uid(), body, key, now + TTL)
        pending[pair.id] = pair
        return pair.summary()

    @app.get("/v1/google/agents/pair/{ref}", include_in_schema=False)
    async def inspect(request: Request, ref: Identifier):
        who = member(request, *RIGHTS)
        return find(request, ref, who).summary()

    @app.post("/v1/google/agents/pair/{ref}", include_in_schema=False)
    async def approve(request: Request, ref: Identifier, body: Approval):
        who = member(request, *RIGHTS)
        pair = find(request, ref, who)
        if pair.state != "pending" or not who.web_developer:
            raise denied()
        if not body.approve:
            pair.state = "denied"
            return pair.summary()
        db = app.state.db
        with db.write():
            for pid in body.projects:
                project_for(db, who, pid)
            projects = list(dict.fromkeys([welcome(db, who), *body.projects]))
            policy = {
                "origin": provider.agent_origin,
                "organization": who.org,
                "team": db.one("SELECT name FROM organizations WHERE id=?", who.org)[0],
                "lifetime": body.lifetime,
                "projects": projects,
            }
            db.event(who.org, who.id, "agent.pair_approved", pair.id, lifetime=body.lifetime)
        pair.creator, pair.policy, pair.state = who.id, policy, "approved"
        return pair.summary()

    @app.post("/v1/agent-connect/poll", include_in_schema=False)
    async def poll(request: Request, body: Poll):
        pair = find(request, body.id)
        pair.check("connected" if body.connected else "poll", body)
        if body.connected:
            who = approved(pair)
            if not pair.invitation or not app.state.db.one(
                """SELECT 1 FROM agent_links a JOIN credentials c ON a.credential=c.id
                WHERE a.invitation=? AND c.user=? AND c.org=? AND c.revoked IS NULL AND c.expires>?""",
                pair.invitation,
                who.user,
                who.org,
                time.time(),
            ):
                raise denied()
            pair.state = "connected"
        elif pair.state == "approved":
            approved(pair)
        return {**pair.summary(), "policy": pair.policy}

    @app.post("/v1/agent-connect/kit", include_in_schema=False)
    async def kit(request: Request, body: Proof):
        pair = find(request, body.id)
        pair.check("kit", body)
        approved(pair)
        if pair.delivered:
            raise denied()
        pair.delivered = True
        return await run_in_threadpool(dist.agent_bundle, pair.start.target)

    @app.post("/v1/agent-connect/accept", include_in_schema=False)
    async def bind(request: Request, body: Bind):
        pair = find(request, body.id)
        pair.check("accept", body)
        if pair.invitation or not pair.delivered:
            raise denied()
        identity = digest(bytes.fromhex(body.public_key))
        ref = identity[:32]
        db = app.state.db
        with db.write():
            who = approved(pair)
            if db.one("SELECT 1 FROM codes WHERE substr(hash,1,32)=?", ref) or db.one(
                "SELECT 1 FROM agent_links WHERE invitation=?", ref
            ):
                raise denied()
            invitation = Invitation(
                **pair.policy,
                name=pair.start.client,
                public_key=body.public_key,
                revision=pair.start.revision,
                expires_in=TTL,
                expires_at=pair.expires_at,
                invitation=ref,
            )
            db.run(
                "INSERT INTO codes VALUES(?,?,'agent',?,'developer',?,?)",
                identity,
                who.org,
                pair.expires_at,
                pair.start.client,
                who.id,
            )
            db.run("INSERT INTO agent_offers VALUES(?,?)", identity, invitation.model_dump_json())
            db.event(
                who.org,
                who.id,
                "agent.approved",
                ref,
                projects=invitation.projects,
                lifetime=invitation.lifetime,
            )
        pair.invitation = ref
        return invitation
