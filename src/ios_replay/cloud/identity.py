"""Separate worker and client credentials. Every request derives its organization here."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass

from fastapi import Request

from .._native import backend
from ..common import ReplayError
from .protocol import PERMISSIONS, Enroll, compatible, digest, key, uid
from .store import Store


@dataclass(frozen=True)
class Principal:
    org: str
    user: str
    id: str
    name: str
    role: str
    kind: str
    permissions: frozenset[str]

    @property
    def web_owner(self):
        # A project-scoped agent may belong to the same user. It never inherits the console.
        return self.kind == "web" and self.role == "owner"

    @property
    def web_developer(self):
        return self.kind == "web" and self.role in ("developer", "owner")

    def require(self, *scopes):
        if not self.permissions.issuperset(scopes):
            raise ReplayError("forbidden", "Insufficient permissions.", 403)
        return self


def issue(db: Store, org, user, name, kind, permissions, expires):
    value = key()
    kid = uid()
    db.run(
        "INSERT INTO credentials VALUES(?,?,?,?,?,?,?,?,?,NULL)",
        kid,
        org,
        user,
        name,
        kind,
        digest(value),
        json.dumps(sorted(permissions)),
        time.time(),
        expires,
    )
    db.event(org, user, "key.issued", kid, kind=kind)
    return kid, value


def organization(db: Store, name: str, owner: str):
    org, user = uid(), uid()
    now = time.time()
    db.run("INSERT INTO organizations(id,name,created) VALUES(?,?,?)", org, name, now)
    db.run("INSERT INTO users VALUES(?,?,?)", user, owner, now)
    db.run("INSERT INTO members VALUES(?,?,?)", org, user, "owner")
    db.event(org, user, "organization.created", org)
    _, value = issue(db, org, user, owner, "user", PERMISSIONS["owner"], now + 90 * 86400)
    return org, value


def principal(db: Store, column, value):
    if backend is not None:
        row, perms = backend.resolve_principal(db, column, value, time.time(), PERMISSIONS)
    else:
        if column not in ("id", "hash"):
            raise ValueError("Invalid credential column")
        row = db.one(
            f"""SELECT c.*,m.role FROM credentials c JOIN members m ON
                  m.org=c.org AND m.user=c.user WHERE c.{column}=? AND c.revoked IS NULL AND c.expires>?""",
            value,
            time.time(),
        )
        if not row:
            raise ReplayError("unauthorized", "Invalid, expired or revoked credential.", 401)
        perms = PERMISSIONS[row["role"]].intersection(json.loads(row["permissions"]))
    return Principal(
        row["org"], row["user"], row["id"], row["name"], row["role"], row["kind"], frozenset(perms)
    )


def invited(db: Store, who: Principal) -> bool:
    """A join delegation is scoped to the guest's own history and retained results."""
    return who.kind == "web" or bool(db.one("SELECT 1 FROM agent_links WHERE credential=?", who.id))


def scoped(db, who):
    return bool(db.one("SELECT 1 FROM project_grants WHERE credential=?", who.id))


def worker(db: Store, fingerprint):
    row = db.one("SELECT * FROM workers WHERE hash=? AND revoked IS NULL", fingerprint)
    if not row:
        raise ReplayError("unauthorized", "Invalid worker identity.", 401)
    return row


def invitation(db: Store, code):
    row = db.one(
        """SELECT c.*,o.name AS organization_name,o.providers,o.capacity,o.retention
           FROM codes c JOIN organizations o ON o.id=c.org
           WHERE c.purpose IN ('enroll','hardware') AND c.hash=? AND c.expires>?""",
        digest(code),
        time.time(),
    )
    if not row:
        raise ReplayError("invalid_code", "Code expired or already used.", 401)
    principal(db, "id", row["creator"]).require("fleet")
    return row


def terms(db: Store, row):
    """Bind the plan to the organization settings actually shown to the machine owner."""
    plan = {
        "organization": row["org"],
        "name": row["organization_name"],
        "providers": json.loads(row["providers"]),
        "capacity": row["capacity"],
        "retention_hours": row["retention"],
        "scope": db.one("SELECT scope FROM controller")[0],
    }
    return {**plan, "policy_sha256": digest(json.dumps(plan, sort_keys=True))}


def preview(db: Store, code):
    row = invitation(db, code)
    return {**terms(db, row), "expires_at": row["expires"]}


def paired_id(code):
    # Bind the console to this invitation even when several hosts share a name.
    # The 288-bit random code and its stored fingerprint never appear in the fleet.
    return digest("stackbrd/paired-host/v1/" + code)[:32]


def enroll(db: Store, body: Enroll):
    compatible(body.protocol)
    with db.write():
        row = invitation(db, body.code)
        claim = body.hardware
        if row["purpose"] == "hardware" and not claim:
            raise ReplayError("update_required", "Confirm the organization and budget first.", 426)
        if claim:
            if (
                claim.organization != row["org"]
                or claim.policy_sha256 != terms(db, row)["policy_sha256"]
            ):
                raise ReplayError(
                    "organization_changed",
                    "The organization or its policy changed. Review it again with worker setup.",
                    409,
                )
            if db.one(
                """SELECT 1 FROM hardware h JOIN workers w ON h.worker=w.id
                   WHERE h.device=? AND w.revoked IS NULL""",
                claim.device,
            ):
                raise ReplayError("device_registered", "This machine is already associated.", 409)
        if db.one("SELECT 1 FROM workers WHERE hash=?", body.fingerprint) or db.one(
            "SELECT 1 FROM credentials WHERE hash=?", body.fingerprint
        ):
            raise ReplayError("key_reused", "Generate a distinct worker key.", 409)
        wid = paired_id(body.code) if row["purpose"] == "hardware" else uid()
        db.run("DELETE FROM codes WHERE hash=?", row["hash"])
        db.run(
            "INSERT INTO workers(id,org,name,hash,created) VALUES(?,?,?,?,?)",
            wid,
            row["org"],
            body.name,
            body.fingerprint,
            time.time(),
        )
        if claim:
            db.run(
                "INSERT INTO hardware VALUES(?,?,?)",
                wid,
                claim.device,
                claim.budget.model_dump_json(),
            )
        db.event(row["org"], row["creator"], "worker.registered", wid, managed=bool(claim))
    return {"id": wid, "organization": row["org"], "protocol": body.protocol}


def enrollment_code(db: Store, who: Principal, *, hardware=False):
    who.require("fleet")
    code = key()
    expires = time.time() + 300
    with db.write():
        db.run(
            "INSERT INTO codes(hash,org,purpose,expires,creator) VALUES(?,?,?,?,?)",
            digest(code),
            who.org,
            "hardware" if hardware else "enroll",
            expires,
            who.id,
        )
        db.event(who.org, who.id, "worker.code", who.org)
    out = {"code": code, "expires_at": expires}
    if hardware:
        out["worker"] = paired_id(code)
    return out


def auth(request: Request, *scopes):
    return principal(request.app.state.db, "hash", request.state.fingerprint).require(*scopes)


def machine(request: Request):
    return worker(request.app.state.db, request.state.fingerprint)
