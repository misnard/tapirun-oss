"""Private tenants, one-time invitations, scoped credentials and administrative events."""

from __future__ import annotations

import json
import time
from typing import Literal

from fastapi import FastAPI, Request
from pydantic import Field

from .._native import backend
from ..common import ReplayError
from ..compute import Digest, Identifier
from ..models import Model, ProviderName
from . import availability
from .identity import auth, issue, machine, organization, principal
from .protocol import PERMISSIONS, Name, Permission, Role, Token, digest, key, uid


class Organization(Model):
    name: Name
    owner: Name


class Invite(Model):
    name: Name
    role: Role = "developer"
    expires_in: int = Field(86400, ge=60, le=604800)


class Accept(Model):
    code: Token = Field(repr=False)


class ChangeRole(Model):
    role: Role


class NewKey(Model):
    name: Name
    member: Identifier | None = None
    kind: Literal["api", "service"] = "api"
    permissions: set[Permission] = Field(min_length=1)
    expires_in: int = Field(2592000, ge=60, le=31536000)


class Rotation(Model):
    fingerprint: Digest


class Policy(Model):
    capacity: int | None = Field(None, ge=1, le=1024)
    queue: int | None = Field(None, ge=0, le=1024)
    storage: int | None = Field(None, ge=0, le=2**50)
    retention: int | None = Field(None, ge=1, le=8760)
    rpm: int | None = Field(None, ge=1, le=100000)
    included: int | None = Field(None, ge=0, le=10**9)
    pricing: Literal["personal", "dedicated", "shared", "metered"] | None = None
    providers: list[ProviderName] | None = Field(None, max_length=3)
    rates: dict[ProviderName, int] | None = None


def unavailable():
    return ReplayError("not_found", "Resource unavailable.", 404)


def check_role(who, role):
    if role in ("admin", "owner") and who.role != "owner":
        raise ReplayError("forbidden", "Only the owner may manage this role.", 403)


def settings(db, org):
    row = dict(db.one("SELECT * FROM organizations WHERE id=?", org))
    for k in ("providers", "rates"):
        row[k] = json.loads(row[k])
    return row


def forget(db, org, user, actor):
    # Credentials are tombstones for metering. Strip display names and detach
    # their owner, without keeping any usable digest or rewriting lease counts.
    for cred in db.all("SELECT id FROM credentials WHERE org=? AND user=?", org, user):
        db.run("DELETE FROM codes WHERE creator=?", cred["id"])
    db.run(
        """UPDATE credentials SET name='Removed',user='',revoked=?,hash=lower(hex(randomblob(32)))
           WHERE org=? AND user=?""",
        time.time(),
        org,
        user,
    )
    db.run("DELETE FROM members WHERE org=? AND user=?", org, user)
    db.run(
        "DELETE FROM users WHERE id=? AND NOT EXISTS(SELECT 1 FROM members WHERE user=?)",
        user,
        user,
    )
    db.event(org, actor, "member.removed", user)


def dispatch(request: Request, operation: str, body=None, **params):
    """Use one transaction for authorization, dispatch, audit and broker effects."""
    db = request.app.state.db
    if body is not None:
        params.update(body.model_dump(mode="json", exclude_none=True))

    def apply():
        return json.loads(
            backend.control_access(
                db.db,
                operation,
                json.dumps(params),
                request.state.fingerprint,
                request.state.channel,
                time.time(),
                PERMISSIONS,
            )
        )

    if operation in ("worker_identity", "audit", "google_session"):
        return apply()
    notify = operation in ("worker_rotate", "revoke", "manage")
    with db.write():
        result = apply()
        if operation == "manage":
            availability.observe(db, result["id"])
            if result["action"] == "revoke":
                request.app.state.broker.revoke(result["id"])
        elif operation == "worker_retire" and result.pop("changed", False):
            availability.observe(db, result["id"])
            notify = True
    if notify:
        request.app.state.broker.notify()
    return result


def register(app: FastAPI):
    @app.post("/v1/organizations", status_code=201)
    async def create_organization(request: Request, body: Organization):
        if backend is not None:
            return dispatch(request, "create_organization", body)
        who = auth(request, "settings")
        db = app.state.db
        with db.write():
            org, value = organization(db, body.name, body.owner)
            db.event(who.org, who.id, "organization.provisioned", org)
        return {"organization": org, "token": value}

    @app.get("/v1/organization")
    async def get_policy(request: Request):
        return settings(app.state.db, auth(request, "read").org)

    @app.patch("/v1/organization")
    async def configure(request: Request, body: Policy):
        if backend is not None:
            return dispatch(request, "policy", body)
        who = auth(request, "settings")
        db = app.state.db
        values = body.model_dump(exclude_none=True)
        if "rates" in values and (
            set(values["rates"]) != {"ios", "android", "vm"}
            or any(v < 0 or v > 100000 for v in values["rates"].values())
        ):
            raise ReplayError("invalid_price", "Set a non-negative rate for each provider.", 422)
        with db.write():
            for field, value in values.items():
                if field not in Policy.model_fields:
                    raise ValueError("Invalid policy field")
                db.run(
                    f"UPDATE organizations SET {field}=? WHERE id=?",
                    json.dumps(value) if field in ("providers", "rates") else value,
                    who.org,
                )
            db.event(who.org, who.id, "policy.updated", who.org, fields=list(values))
        return settings(db, who.org)

    @app.get("/v1/members")
    async def members(request: Request):
        who = auth(request, "members")
        return {
            "members": [
                dict(row)
                for row in app.state.db.all(
                    """SELECT u.id,u.name,m.role,u.created FROM users u
                         JOIN members m ON m.user=u.id WHERE m.org=? ORDER BY u.created""",
                    who.org,
                )
            ]
        }

    @app.get("/v1/invitations")
    async def invitations(request: Request):
        who = auth(request, "members")
        rows = app.state.db.all(
            """SELECT substr(hash,1,32) AS id,name,role,expires FROM codes
                         WHERE purpose IN ('invite','agent','google') AND org=? AND expires>? ORDER BY expires""",
            who.org,
            time.time(),
        )
        return {"invitations": [dict(row) for row in rows]}

    @app.delete("/v1/invitations/{ref}")
    async def withdraw(request: Request, ref: Identifier):
        if backend is not None:
            return dispatch(request, "withdraw", ref=ref)
        who = auth(request, "members")
        db = app.state.db
        with db.write():
            row = db.one(
                "SELECT hash,role FROM codes WHERE purpose IN ('invite','agent','google') AND org=? AND substr(hash,1,32)=?",
                who.org,
                ref,
            )
            if not row:
                raise unavailable()
            check_role(who, row["role"])
            db.run("DELETE FROM codes WHERE hash=?", row["hash"])
            db.event(who.org, who.id, "invitation.withdrawn", ref)
        return {"withdrawn": True}

    @app.post("/v1/invitations", status_code=201)
    async def invite(request: Request, body: Invite):
        if backend is not None:
            return dispatch(request, "invite", body)
        who = auth(request, "members")
        check_role(who, body.role)
        db = app.state.db
        expires = time.time() + body.expires_in
        code = key()
        with db.write():
            db.run(
                "INSERT INTO codes VALUES(?,?,'invite',?,?,?,?)",
                digest(code),
                who.org,
                expires,
                body.role,
                body.name,
                who.id,
            )
            db.event(who.org, who.id, "member.invited", who.org, role=body.role)
        return {"code": code, "expires_at": expires}

    @app.post("/v1/invitations/accept", status_code=201)
    async def accept(request: Request, body: Accept):
        if backend is not None:
            return dispatch(request, "accept", body)
        db = app.state.db
        now = time.time()
        with db.write():
            row = db.one(
                "SELECT * FROM codes WHERE hash=? AND purpose='invite' AND expires>?",
                digest(body.code),
                now,
            )
            if not row:
                raise ReplayError("invalid_code", "Invitation invalid or already used.", 401)
            if request.state.channel == "client" and row["role"] not in ("viewer", "developer"):
                raise ReplayError(
                    "wrong_channel", "Accept this invitation on the owner listener.", 403
                )
            inviter = principal(db, "id", row["creator"]).require("members")
            check_role(inviter, row["role"])
            db.run("DELETE FROM codes WHERE hash=?", row["hash"])
            user = uid()
            db.run("INSERT INTO users VALUES(?,?,?)", user, row["name"], now)
            db.run("INSERT INTO members VALUES(?,?,?)", row["org"], user, row["role"])
            _, value = issue(
                db,
                row["org"],
                user,
                row["name"],
                "user",
                PERMISSIONS[row["role"]],
                now + 90 * 86400,
            )
            db.event(row["org"], user, "member.joined", user, role=row["role"])
        return {"organization": row["org"], "user": user, "role": row["role"], "token": value}

    def member(who, user):
        row = app.state.db.one("SELECT role FROM members WHERE org=? AND user=?", who.org, user)
        if not row:
            raise unavailable()
        if user == who.user:
            raise ReplayError("self_update", "Use a different owner for this operation.", 409)
        check_role(who, row["role"])
        return row

    @app.patch("/v1/members/{user}")
    async def role(request: Request, user: Identifier, body: ChangeRole):
        if backend is not None:
            return dispatch(request, "role", body, user=user)
        who = auth(request, "members")
        previous = member(who, user)["role"]
        check_role(who, body.role)
        db = app.state.db
        with db.write():
            db.run("UPDATE members SET role=? WHERE org=? AND user=?", body.role, who.org, user)
            db.run(
                "UPDATE credentials SET permissions=? WHERE org=? AND user=? AND kind='user'",
                json.dumps(sorted(PERMISSIONS[body.role])),
                who.org,
                user,
            )
            if previous != body.role:
                # Never upgrade an existing browser cookie, even on a later re-promotion.
                db.run(
                    """UPDATE credentials SET revoked=? WHERE org=? AND user=?
                       AND kind='web' AND revoked IS NULL""",
                    time.time(),
                    who.org,
                    user,
                )
            db.event(who.org, who.id, "member.role", user, role=body.role)
        return {"user": user, "role": body.role}

    @app.delete("/v1/members/{user}")
    async def remove(request: Request, user: Identifier):
        if backend is not None:
            return dispatch(request, "remove", user=user)
        who = auth(request, "members")
        member(who, user)
        db = app.state.db
        with db.write():
            forget(db, who.org, user, who.id)
        return {"removed": True}

    @app.delete("/v1/account")
    async def delete_account(request: Request):
        if backend is not None:
            return dispatch(request, "delete_account")
        who = auth(request)
        db = app.state.db
        if who.kind != "user":
            raise ReplayError("forbidden", "Use a user credential.", 403)
        if who.role == "owner" and not db.one(
            "SELECT 1 FROM members WHERE org=? AND role='owner' AND user<>?", who.org, who.user
        ):
            raise ReplayError(
                "last_owner", "Assign another owner before removing your account.", 409
            )
        with db.write():
            forget(db, who.org, who.user, who.id)
        return {"removed": True}

    @app.post("/v1/account/rotate")
    async def rotate_user(request: Request):
        if backend is not None:
            return dispatch(request, "rotate_user")
        who = auth(request)
        if who.kind != "user":
            raise ReplayError("forbidden", "Use a user credential.", 403)
        db = app.state.db
        with db.write():
            db.run("UPDATE credentials SET revoked=? WHERE id=?", time.time(), who.id)
            kid, value = issue(
                db, who.org, who.user, who.name, "user", who.permissions, time.time() + 90 * 86400
            )
            db.event(who.org, who.user, "key.rotated", kid)
        return {"id": kid, "token": value}

    @app.get("/v1/keys")
    async def keys(request: Request):
        who = auth(request, "keys")
        rows = app.state.db.all(
            """SELECT id,user,name,kind,permissions,created,expires,revoked FROM credentials
                        WHERE org=? AND kind!='user' ORDER BY created DESC""",
            who.org,
        )
        return {
            "keys": [{**dict(row), "permissions": json.loads(row["permissions"])} for row in rows]
        }

    @app.post("/v1/keys", status_code=201)
    async def create_key(request: Request, body: NewKey):
        if backend is not None:
            return dispatch(request, "create_key", body)
        who = auth(request, "keys", *body.permissions)
        if body.permissions.intersection(("members", "settings", "keys")):
            raise ReplayError("forbidden", "Use a user account for identity administration.", 403)
        db = app.state.db
        expires = time.time() + body.expires_in
        with db.write():
            user = who.user
            if body.member:
                who.require("members")
                role = member(who, body.member)["role"]
                if db.one("SELECT 1 FROM google_accounts WHERE user=?", body.member):
                    raise ReplayError(
                        "agent_policy", "Approve projects in the member console.", 403
                    )
                if (
                    role not in ("developer", "viewer")
                    or body.kind != "service"
                    or body.expires_in > 86400
                    or not body.permissions <= PERMISSIONS[role]
                ):
                    raise ReplayError(
                        "agent_policy", "Use a temporary service key within the member's role.", 403
                    )
                user = body.member
            kid, value = issue(db, who.org, user, body.name, body.kind, body.permissions, expires)
            if body.member:
                db.event(who.org, who.id, "agent.delegated", kid)
        return {"id": kid, "token": value, "expires_at": expires}

    @app.delete("/v1/keys/{kid}")
    async def revoke(request: Request, kid: Identifier):
        if backend is not None:
            return dispatch(request, "revoke", kid=kid)
        who = auth(request, "keys")
        db = app.state.db
        with db.write():
            if not db.run(
                "UPDATE credentials SET revoked=? WHERE org=? AND id=? AND kind!='user' AND revoked IS NULL",
                time.time(),
                who.org,
                kid,
            ):
                raise unavailable()
            db.run("DELETE FROM codes WHERE creator=?", kid)
            db.event(who.org, who.id, "key.revoked", kid)
        app.state.broker.notify()
        return {"revoked": True}

    @app.post("/v1/worker/rotate")
    async def rotate(request: Request, body: Rotation):
        if backend is not None:
            return dispatch(request, "worker_rotate", body)
        w = machine(request)
        db = app.state.db
        with db.write():
            if db.one("SELECT 1 FROM workers WHERE hash=?", body.fingerprint) or db.one(
                "SELECT 1 FROM credentials WHERE hash=?", body.fingerprint
            ):
                raise ReplayError("key_reused", "Generate a distinct worker key.", 409)
            db.run("UPDATE workers SET hash=? WHERE id=?", body.fingerprint, w["id"])
            db.event(w["org"], w["id"], "worker.rotated", w["id"])
        app.state.broker.notify()
        return {"rotated": True}

    @app.get("/v1/worker/identity")
    async def worker_identity(request: Request):
        if backend is not None:
            return dispatch(request, "worker_identity")
        w = machine(request)
        managed = app.state.db.one("SELECT 1 FROM hardware WHERE worker=?", w["id"])
        return {"id": w["id"], "organization": w["org"], "managed": bool(managed)}

    @app.post("/v1/worker/retire")
    async def retire(request: Request):
        if backend is not None:
            return dispatch(request, "worker_retire")
        db = app.state.db
        with db.write():
            w = db.one("SELECT * FROM workers WHERE hash=?", request.state.fingerprint)
            if not w:
                raise ReplayError("unauthorized", "Unknown retirement identity.", 401)
            wid = w["id"]
            if w["revoked"]:
                return {"id": wid, "retired": True}
            info = json.loads(w["info"] or "{}")
            if (
                db.one("SELECT 1 FROM leases WHERE worker=? AND ended IS NULL", wid)
                or db.one("SELECT 1 FROM jobs WHERE worker=? AND ended IS NULL", wid)
                or info.get("pending_uploads")
                or info.get("inventory", {}).get("warm_profiles")
            ):
                raise ReplayError(
                    "worker_busy", "Drain all leases and transfers before removal.", 409
                )
            db.run(
                "UPDATE workers SET revoked=?,draining=1,connected=0 WHERE id=?", time.time(), wid
            )
            db.event(w["org"], wid, "worker.retired", wid)
            availability.observe(db, wid)
        app.state.broker.notify()
        return {"id": wid, "retired": True}

    @app.post("/v1/hosts/{wid}/{action}")
    async def manage(
        request: Request, wid: Identifier, action: Literal["drain", "resume", "revoke"]
    ):
        if backend is not None:
            return dispatch(request, "manage", wid=wid, action=action)
        who = auth(request)
        if not (who.web_owner and action in ("drain", "resume")):
            who.require("fleet")
        db = app.state.db
        with db.write():
            row = db.one(
                "SELECT * FROM workers WHERE id=? AND org=? AND revoked IS NULL", wid, who.org
            )
            if not row:
                raise unavailable()
            if action == "revoke":
                db.run("UPDATE workers SET revoked=?,draining=1 WHERE id=?", time.time(), wid)
                availability.observe(db, wid)
                app.state.broker.revoke(wid)
            else:
                db.run("UPDATE workers SET draining=? WHERE id=?", int(action == "drain"), wid)
                availability.observe(db, wid)
            db.event(who.org, who.id, "worker." + action, wid)
        app.state.broker.notify()
        return {"id": wid, "action": action}

    @app.get("/v1/audit")
    async def audit(request: Request, limit: int = 100):
        if backend is not None:
            return dispatch(request, "audit", limit=max(1, min(500, limit)))
        who = auth(request, "audit")
        items = app.state.db.all(
            "SELECT * FROM events WHERE org=? ORDER BY seq DESC LIMIT ?",
            who.org,
            max(1, min(500, limit)),
        )
        return {"events": [{**dict(r), "detail": json.loads(r["detail"])} for r in items]}
