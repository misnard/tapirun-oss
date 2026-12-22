"""One owner-approved product, one project, one immutable mobile plan. No free session access."""

from __future__ import annotations

import asyncio
import json
import re
import time
from typing import Annotated, Literal
from urllib.parse import unquote

from fastapi import Header, Request
from pydantic import Field

from ...common import ReplayError
from ...compute import Digest, Identifier
from ...models import Model
from ..access import unavailable
from ..delegation import owner
from ..identity import auth, principal, scoped
from ..ingress import denied
from ..protocol import digest
from . import products, records
from .spec import Start, Token, filtered, fingerprint

Provider = Literal["android", "ios"]
ROUTE = "/v1/projects/{pid}/build-missions/{provider}"
UPLOAD = re.compile(r"/v1/projects/([0-9a-f]{32})/build-missions/(ios|android)")


class Approval(Model):
    sha256: Digest
    lifetime: int = Field(default=3600, ge=60, le=86400, strict=True)


def build_signature(pid, provider, sha):
    return fingerprint(["local-build-v1", pid, provider, sha])


def target(db, who, pid, provider):
    project = records.approved_project(records.project_for(db, who, pid))
    selected = project.targets.get(provider)
    if not selected or not selected.mobile:
        raise unavailable()
    return selected


def expiration(db, who, pid, provider, sha):
    row = db.one(
        """SELECT creator,expires FROM codes WHERE purpose='agent_build' AND org=? AND hash=? AND expires>?""",
        who.org,
        build_signature(pid, provider, sha),
        time.time(),
    )
    if row:
        try:
            signer = principal(db, "id", row["creator"])
            owner(signer)
        except ReplayError:
            # An expired reviewer credential invalidates the approval, not the agent's login.
            return None
        if signer.org != who.org:
            raise denied()
        return row["expires"]
    return None


def require_approval(db, who, pid, provider, sha):
    if not expiration(db, who, pid, provider, sha):
        raise ReplayError(
            "unapproved_build", "Ask the project owner to approve this exact build.", 403
        )


def agent(request):
    who = auth(request, "read", "run", "artifacts")
    if (
        request.state.channel != "client"
        or who.kind != "service"
        or not scoped(request.app.state.db, who)
    ):
        raise denied()
    return who


def admission(request, pid, provider):
    """Reject unauthorized requests before allowing the larger upload body in the middleware."""
    db = request.app.state.db
    who = agent(request)
    target(db, who, pid, provider)
    hashes = request.headers.getlist("x-sha256")
    refs = request.headers.getlist("idempotency-key")
    if (
        len(hashes) != 1
        or not re.fullmatch("[0-9a-f]{64}", hashes[0])
        or len(refs) != 1
        or not re.fullmatch("[A-Za-z0-9_.-]{1,80}", refs[0])
    ):
        raise ReplayError(
            "build_headers", "Supply one X-SHA256 and one stable Idempotency-Key.", 422
        )
    if request.headers.getlist("content-type") != [products.MEDIA[provider]]:
        raise ReplayError("invalid_media", "Use the media type for the selected mobile build.", 415)
    require_approval(db, who, pid, provider, hashes[0])
    return products.MAX_UPLOAD


def admin(request):
    if request.state.channel != "owner":
        raise denied()
    who = auth(request, "settings")
    owner(who)
    return who


def register(app):
    @app.put(ROUTE + "/approval")
    async def approve_local_build(
        request: Request, pid: Identifier, provider: Provider, spec: Approval
    ) -> dict:
        """Authorize one exact mobile product for a limited time on this private project."""
        db = request.app.state.db
        who = admin(request)
        with db.write():
            selected = target(db, who, pid, provider)
            expires = time.time() + spec.lifetime
            db.run(
                """INSERT INTO codes(hash,org,purpose,expires,name,creator) VALUES(?,?,'agent_build',?,?,?)
                ON CONFLICT(hash) DO UPDATE SET creator=excluded.creator,expires=excluded.expires
                WHERE codes.org=excluded.org AND codes.purpose='agent_build'""",
                build_signature(pid, provider, spec.sha256),
                who.org,
                expires,
                provider,
                who.id,
            )
            require_approval(db, who, pid, provider, spec.sha256)
            db.event(
                who.org,
                who.id,
                "project.build_approved",
                pid,
                provider=provider,
                sha256=spec.sha256,
                expires=expires,
            )
        return {
            "project": pid,
            "provider": provider,
            "bundle": selected.mobile.bundle,
            "sha256": spec.sha256,
            "expires_at": expires,
        }

    @app.delete(ROUTE + "/approval")
    async def revoke_local_build(
        request: Request, pid: Identifier, provider: Provider, sha256: Digest
    ) -> dict:
        """Remove an approval. Pending worker operations must still pass authorization."""
        from .engine import stop

        db = request.app.state.db
        who = admin(request)
        with db.write():
            records.project_for(db, who, pid, active=False)
            signature = build_signature(pid, provider, sha256)
            db.run(
                "DELETE FROM codes WHERE org=? AND hash=? AND purpose='agent_build'",
                who.org,
                signature,
            )
            for row in db.all(
                "SELECT id FROM missions WHERE org=? AND project=? AND signature=? AND ended IS NULL",
                who.org,
                pid,
                signature,
            ):
                stop(db, row["id"], "build_revoked")
            db.event(
                who.org, who.id, "project.build_revoked", pid, provider=provider, sha256=sha256
            )
        app.state.broker.notify()
        return {"revoked": True}

    @app.get(ROUTE + "/approval")
    async def check_local_build(
        request: Request,
        pid: Identifier,
        provider: Provider,
        sha256: Digest,
        idempotency_key: Annotated[Token | None, Header()] = None,
    ) -> dict:
        """Read approval and recover the same member's mission without uploading a binary."""
        who = admin(request) if request.state.channel == "owner" else agent(request)
        db = request.app.state.db
        selected = target(db, who, pid, provider)
        ref = idempotency_key or provider + "-" + sha256
        existing = db.one(
            "SELECT id,signature FROM missions WHERE org=? AND project=? AND reference=?",
            who.org,
            pid,
            f"{who.user}:build:{ref}",
        )
        if existing:
            records.mission_for(db, who, existing["id"])
            if existing["signature"] != build_signature(pid, provider, sha256):
                raise ReplayError(
                    "key_conflict", "Another binary already uses this reference.", 409
                )
        expires = expiration(db, who, pid, provider, sha256)
        return {
            "project": pid,
            "provider": provider,
            "bundle": selected.mobile.bundle,
            "test_sha256": selected.tests(),
            "sha256": sha256,
            "reference": ref,
            "approved": bool(expires),
            "expires_at": expires,
            "mission": existing["id"] if existing else None,
        }

    @app.post(
        ROUTE,
        status_code=202,
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {
                    media: {"schema": {"type": "string", "format": "binary"}}
                    for media in products.MEDIA.values()
                },
            }
        },
    )
    async def start_build_mission(
        request: Request,
        pid: Identifier,
        provider: Provider,
        x_sha256: Annotated[Digest, Header()],
        idempotency_key: Annotated[Token, Header()],
        x_stackbrd_reason: Annotated[str, Header(max_length=4800)] = "Local build",
    ) -> dict:
        """Submit one approved build. Keep the same Idempotency-Key after interruption."""
        from . import engine

        db = request.app.state.db
        who = agent(request)
        selected = target(db, who, pid, provider)
        data = await request.body()
        if await asyncio.to_thread(digest, data) != x_sha256:
            raise ReplayError(
                "checksum_mismatch", "The upload does not match the approved digest.", 422
            )
        await asyncio.to_thread(products.validate, data, provider, selected.mobile.bundle)
        spec = Start(
            project=pid,
            providers=[provider],
            reason=filtered(unquote(x_stackbrd_reason)) or "Local build",
            reference=idempotency_key,
        )
        with db.write():
            # Recheck the delegation, approval and admission decisions after the transfer.
            who = agent(request)
            if provider not in json.loads(
                db.one("SELECT providers FROM organizations WHERE id=?", who.org)[0]
            ):
                raise ReplayError("provider_disabled", "Provider disabled.", 403)
            mid = records.start(db, who, spec, local=(x_sha256, data))
        # Try placement immediately. The normal monitor resumes the durable run if
        # no device is free or this process stops between commit and reservation.
        state = request.app.state
        row = records.mission_for(db, who, mid)
        if row["state"] == "running":
            task = engine.Mission(state.broker, state.library, row)
            if task.run and task.run["state"] == "placing" and not task.lease and not task.ctx:
                try:
                    task.check()
                    task.prepare(who, selected)
                except ReplayError as exc:
                    with db.write():
                        engine.stop(db, mid, exc.code)
        state.broker.notify()
        return records.detail(db, who, mid)
