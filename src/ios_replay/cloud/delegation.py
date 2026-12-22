"""One-time, owner-approved service delegation. Only public keys cross the wire."""

from __future__ import annotations

import json
import time
from typing import Annotated, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI, Request
from pydantic import Field, field_validator

from .. import __revision__
from ..common import ReplayError
from ..compute import Digest, Identifier
from ..config import endpoint
from ..models import Model
from .identity import auth, principal
from .ingress import denied
from .protocol import PERMISSIONS, Name, digest, uid

RIGHTS = sorted(PERMISSIONS["developer"])
Revision = Annotated[str, Field(pattern="^[a-f0-9]{40}$")]


class Offer(Model):
    name: Name
    origin: str = Field(pattern=r"^http://127\.0\.0\.1:[1-9][0-9]{0,4}$")
    public_key: Digest
    revision: Revision
    lifetime: int = Field(ge=60, le=86400, strict=True)
    expires_in: int = Field(ge=60, le=86400, strict=True)

    @field_validator("origin")
    @classmethod
    def allowed_port(cls, value):
        try:
            endpoint(value)
        except ReplayError as exc:
            raise ValueError("Invalid client origin.") from exc
        return value


class Invitation(Offer):
    origin: str = Field(
        pattern=r"^(?:http://127\.0\.0\.1:[1-9][0-9]{0,4}|https://[a-z0-9.-]+(?::[1-9][0-9]{0,4})?)$"
    )
    invitation: Identifier
    organization: Identifier
    team: Name
    role: Literal["developer"] = "developer"
    permissions: tuple[Literal["artifacts"], Literal["read"], Literal["run"]] = (
        "artifacts",
        "read",
        "run",
    )
    expires_at: int
    projects: list[Identifier] = Field(default_factory=list, max_length=50)

    def message(self, fingerprint):
        data = {
            "policy": self.model_dump(exclude=set() if self.projects else {"projects"}),
            "credential": fingerprint,
        }
        return (
            b"stackbrd-join-v1\n" + json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
        )


class Acceptance(Model):
    invitation: Identifier
    fingerprint: Digest
    proof: str = Field(pattern="^[a-f0-9]{128}$", repr=False)


class Receipt(Model):
    invitation: Identifier
    organization: Identifier
    user: Identifier
    key: Identifier
    expires_at: float
    origin: str
    revision: Revision


def invalid():
    return ReplayError("invalid_code", "Invitation expired, revoked, invalid or already used.", 401)


def owner(who):
    who.require("members", "keys", *RIGHTS)
    if who.role != "owner" or who.kind != "user":
        raise ReplayError("forbidden", "The organization owner must approve this delegation.", 403)


def receipt(db, who, ref):
    row = db.one(
        """SELECT a.*,c.expires FROM agent_links a JOIN credentials c ON c.id=a.credential
        WHERE c.org=? AND c.id=? AND a.invitation=?""",
        who.org,
        who.id,
        ref,
    )
    if not row:
        raise ReplayError("not_found", "Guest access unavailable.", 404)
    return Receipt(
        invitation=ref,
        organization=who.org,
        user=who.user,
        key=who.id,
        origin=row["origin"],
        revision=row["revision"],
        expires_at=row["expires"],
    )


def register(app: FastAPI):
    @app.post("/v1/agent-invitations", status_code=201)
    async def prepare(request: Request, body: Offer) -> Invitation:
        if request.state.channel != "owner":
            raise denied()
        who = auth(request)
        owner(who)
        if __revision__ and body.revision != __revision__:
            raise ReplayError("release_mismatch", "Prepare a kit for this server revision.", 409)
        db = app.state.db
        identity = digest(bytes.fromhex(body.public_key))
        ref = identity[:32]
        with db.write():
            if db.one("SELECT 1 FROM codes WHERE substr(hash,1,32)=?", ref) or db.one(
                "SELECT 1 FROM agent_links WHERE invitation=?", ref
            ):
                raise ReplayError("key_reused", "Prepare a fresh invitation.", 409)
            invitation = Invitation(
                **body.model_dump(),
                invitation=ref,
                organization=who.org,
                team=db.one("SELECT name FROM organizations WHERE id=?", who.org)[0],
                expires_at=int(time.time()) + body.expires_in,
            )
            db.run(
                "INSERT INTO codes VALUES(?,?,'agent',?,'developer',?,?)",
                identity,
                who.org,
                invitation.expires_at,
                body.name,
                who.id,
            )
            db.run("INSERT INTO agent_offers VALUES(?,?)", identity, invitation.model_dump_json())
            db.event(who.org, who.id, "agent.invited", ref, lifetime=body.lifetime)
        return invitation

    @app.post("/v1/agent-invitations/accept", status_code=201)
    async def accept(request: Request, body: Acceptance) -> Receipt:
        if request.state.channel != "client":
            raise denied()
        db = app.state.db
        with db.write():
            now = time.time()
            row = db.one(
                """SELECT c.*,a.policy FROM codes c JOIN agent_offers a USING(hash)
                WHERE c.purpose='agent' AND substr(c.hash,1,32)=? AND c.expires>?""",
                body.invitation,
                now,
            )
            if not row:
                raise invalid()
            invitation = Invitation.model_validate_json(row["policy"])
            admin = principal(db, "id", row["creator"])
            if invitation.projects:
                from .autopilot.records import project_for

                if not admin.web_developer:
                    raise invalid()
                admin.require(*RIGHTS)
                for pid in invitation.projects:
                    project_for(db, admin, pid)
            else:
                owner(admin)
            if (
                admin.org != invitation.organization
                or row["org"] != admin.org
                or (__revision__ and invitation.revision != __revision__)
            ):
                raise invalid()
            try:
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(invitation.public_key)).verify(
                    bytes.fromhex(body.proof), invitation.message(body.fingerprint)
                )
            except (InvalidSignature, ValueError) as exc:
                raise invalid() from exc
            if db.one("SELECT 1 FROM credentials WHERE hash=?", body.fingerprint) or db.one(
                "SELECT 1 FROM workers WHERE hash=?", body.fingerprint
            ):
                raise ReplayError("key_reused", "Generate a new guest key.", 409)
            db.run("DELETE FROM codes WHERE hash=?", row["hash"])
            kid = uid()
            user = admin.user if invitation.projects else uid()
            if not invitation.projects:
                db.run("INSERT INTO users VALUES(?,?,?)", user, invitation.name, now)
                db.run("INSERT INTO members VALUES(?,?,?)", admin.org, user, invitation.role)
                db.event(admin.org, user, "member.joined", user, role=invitation.role)
            db.run(
                "INSERT INTO credentials VALUES(?,?,?,?,'service',?,?,?,?,NULL)",
                kid,
                admin.org,
                user,
                invitation.name,
                body.fingerprint,
                json.dumps(RIGHTS),
                now,
                now + invitation.lifetime,
            )
            db.run(
                "INSERT INTO agent_links VALUES(?,?,?,?)",
                kid,
                invitation.invitation,
                invitation.origin,
                invitation.revision,
            )
            for pid in invitation.projects:
                db.run("INSERT INTO project_grants VALUES(?,?)", kid, pid)
            db.event(admin.org, admin.id, "agent.delegated", kid, invitation=invitation.invitation)
            return receipt(db, principal(db, "id", kid), invitation.invitation)

    @app.get("/v1/agent-links/{ref}")
    async def recover(request: Request, ref: Identifier) -> Receipt:
        if request.state.channel != "client":
            raise denied()
        return receipt(app.state.db, auth(request), ref)

    @app.delete("/v1/agent-links/{ref}")
    async def leave(request: Request, ref: Identifier) -> dict[str, bool]:
        if request.state.channel != "client":
            raise denied()
        who = auth(request)
        db = app.state.db
        with db.write():
            receipt(db, who, ref)
            db.run("UPDATE credentials SET revoked=? WHERE id=?", time.time(), who.id)
            db.event(who.org, who.id, "agent.left", ref)
        app.state.broker.notify()
        return {"revoked": True}
