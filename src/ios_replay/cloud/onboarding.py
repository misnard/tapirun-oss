"""Private VM exercises, approved one-shot projects and explicit agent delegation."""

from __future__ import annotations

import base64
import json
import time
from typing import Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Request
from pydantic import Field

from .. import __revision__
from ..common import ReplayError
from ..compute import Identifier
from ..models import Model
from .access import unavailable
from .autopilot import records
from .autopilot.spec import Project, Start, Token
from .beta import status
from .delegation import Invitation
from .identity import auth
from .ingress import denied
from .protocol import digest

WELCOME_FILE = "tapirun.txt"
WELCOME_BYTES = b"Tapirun OK\n"


def exercise(name, request, filename, script, expected):
    return Project.model_validate(
        {
            "name": name,
            "request": request,
            "repair": False,
            "limits": {"attempts": 1, "minutes": 3, "seconds": 180, "wait": 60},
            "targets": {
                "vm": {
                    "compute": {
                        "command": {
                            "argv": ["/bin/sh", "-c", script],
                            "timeout_seconds": 10,
                        },
                        "outputs": [filename],
                        "checksums": {filename: digest(expected)},
                    }
                }
            },
        }
    )


# Keep the original welcome identity and the exact Start payload used by tapirun_first_result.
WELCOME = exercise(
    "Première mission",
    "Créer tapirun.txt en VM et vérifier son empreinte après restitution.",
    WELCOME_FILE,
    "printf 'Tapirun OK\\n' > /work/tapirun.txt",
    WELCOME_BYTES,
)
EXAMPLES = {
    "welcome": WELCOME,
    "csv": exercise(
        "Tableau CSV",
        "Calculer les doubles de 1, 2 et 3 et les exporter dans doubles.csv.",
        "doubles.csv",
        r"""{ printf 'n,double\n'; for n in 1 2 3; do printf '%s,%s\n' "$n" "$((2*n))"; done; } > /work/doubles.csv""",
        b"n,double\n1,2\n2,4\n3,6\n",
    ),
    "json": exercise(
        "Calcul en JSON",
        "Calculer la somme et le produit de 6 et 7 et vérifier le fichier calcul.json.",
        "calcul.json",
        r"""printf '{"sum":%s,"product":%s}\n' "$((6+7))" "$((6*7))" > /work/calcul.json""",
        b'{"sum":13,"product":42}\n',
    ),
}


class Launch(Model):
    project: Identifier
    reference: Token


class Agent(Model):
    client: Literal["codex", "claude"]
    projects: list[Identifier] = Field(default_factory=list, max_length=49)
    lifetime: int = Field(default=3600, ge=60, le=86400, strict=True)


def example_id(db, who, project):
    """Resolve existing kits, including pre-RC3 IDs. Never resurrect a retired project."""
    fingerprint = project.identity()
    row = db.one(
        """SELECT id,retired FROM projects WHERE org=? AND member=? AND hash=?
           ORDER BY retired IS NULL DESC, created DESC LIMIT 1""",
        who.org,
        who.user,
        fingerprint,
    )
    if row:
        return row["id"] if row["retired"] is None else None
    # A stable preview ID lets the library stay read-only until an explicit launch or grant.
    return digest(f"stackbrd/exercise/v1/{who.org}/{who.user}/{fingerprint}")[:32]


def ensure_example(db, who, slug, pid):
    project = EXAMPLES[slug]
    if not pid:
        raise unavailable()
    if db.one("SELECT 1 FROM projects WHERE id=?", pid):
        if records.approved_project(records.project_for(db, who, pid)) != project:
            raise unavailable()
        return pid
    db.run(
        "INSERT INTO projects VALUES(?,?,?,?,?,?,?,NULL)",
        pid,
        who.org,
        who.user,
        project.name,
        project.model_dump_json(),
        project.identity(),
        time.time(),
    )
    db.event(who.org, who.id, "project." + slug, pid)
    return pid


def welcome(db, who):
    return ensure_example(db, who, "welcome", example_id(db, who, WELCOME))


def enabled(db, who):
    return set(json.loads(db.one("SELECT providers FROM organizations WHERE id=?", who.org)[0]))


def card(db, who, pid, project, slug=None):
    latest = db.one(
        """SELECT m.* FROM missions m JOIN credentials c ON m.credential=c.id
           WHERE m.project=? AND m.org=? AND c.user=?
           ORDER BY m.created DESC, m.rowid DESC LIMIT 1""",
        pid,
        who.org,
        who.user,
    )
    vm = project.targets.get("vm")
    return {
        "id": pid,
        "name": project.name,
        "request": project.request,
        "providers": list(project.targets),
        "limits": project.limits.model_dump(),
        "welcome": slug == "welcome",
        "example": slug,
        "outputs": vm.compute.outputs if vm else [],
        "latest": records.summary(db, latest) if latest else None,
    }


def member(request, *permissions):
    who = auth(request, *permissions)
    if who.kind != "web" or request.state.channel != "client":
        raise denied()
    return who


def developer(request):
    who = member(request, "read", "run", "artifacts")
    if not who.web_developer:
        raise denied()
    return who


def register(app, provider, dist):
    from . import pairing

    pairing.register(app, provider, dist)

    @app.get("/v1/google/library", include_in_schema=False)
    async def library(request: Request):
        who = developer(request)
        db = app.state.db
        allowed = enabled(db, who)
        projects = []
        if "vm" in allowed:
            for slug, project in EXAMPLES.items():
                if pid := example_id(db, who, project):
                    projects.append(card(db, who, pid, project, slug))
        examples = {p["id"] for p in projects}
        for row in records.visible_projects(db, who):
            project = records.approved_project(row)
            if (
                row["id"] not in examples
                and not project.repair
                and not project.build_only
                and project.targets.keys() <= allowed
            ):
                projects.append(card(db, who, row["id"], project))
        return {"projects": projects}

    @app.post("/v1/google/launch", status_code=202, include_in_schema=False)
    async def launch(request: Request, body: Launch):
        who = developer(request)
        db = app.state.db
        if app.state.degraded or status.low_space(db.folder):
            raise ReplayError("storage_unavailable", "Check control plane storage.", 507)
        with db.write():
            reason = "Run approved project"
            for slug, example in EXAMPLES.items():
                if body.project == example_id(db, who, example):
                    ensure_example(db, who, slug, body.project)
                    if slug == "welcome":
                        reason = "Verify my first VM result"
                    break
            project = records.approved_project(records.project_for(db, who, body.project))
            if project.repair:
                raise ReplayError("agent_required", "Use a delegated agent for repairs.", 403)
            if not project.targets.keys() <= enabled(db, who):
                raise ReplayError("provider_disabled", "Provider disabled.", 403)
            spec = Start(
                project=body.project,
                reference=body.reference,
                providers=list(project.targets),
                reason=reason,
            )
            mid = records.start(db, who, spec)
            app.state.mission_ready.set()
            return records.detail(db, who, mid)

    @app.get("/v1/google/agents", include_in_schema=False)
    async def agents(request: Request):
        who = member(request, "read")
        db = app.state.db
        rows = db.all(
            """SELECT c.id,c.name,c.expires FROM credentials c JOIN agent_links a ON a.credential=c.id
                    WHERE c.org=? AND c.user=? AND c.revoked IS NULL AND c.expires>? ORDER BY c.created DESC""",
            who.org,
            who.user,
            time.time(),
        )
        return {
            "agents": [dict(r) for r in rows],
            "quick": pairing.setup(provider, dist, who) if "run" in who.permissions else None,
            "targets": [b["target"] for b in dist.catalog["bundles"]] if dist else [],
            "projects": [
                {"id": p["id"], "name": p["name"], "limits": p["limits"]}
                for p in records.list_projects(db, who)
                if p["fingerprint"] != WELCOME.identity()
            ],
        }

    @app.post("/v1/google/agents", include_in_schema=False)
    async def authorize(request: Request, body: Agent):
        who = member(request, "run", "read", "artifacts")
        if not dist or not provider:
            raise ReplayError("kit_unavailable", "Configure the signed agent kit.", 503)
        catalog = dist.catalog
        if catalog["revision"] != catalog["recipe_revision"] or catalog["revision"] != __revision__:
            raise ReplayError("release_mismatch", "Check the kit and API revision.", 409)
        db = app.state.db
        seed = Ed25519PrivateKey.generate()
        public = seed.public_key().public_bytes_raw()
        identity = digest(public)
        with db.write():
            for pid in body.projects:
                records.project_for(db, who, pid)
            projects = list(dict.fromkeys([welcome(db, who), *body.projects]))
            invite = Invitation(
                name=body.client,
                origin=provider.agent_origin,
                public_key=public.hex(),
                lifetime=body.lifetime,
                expires_in=600,
                expires_at=int(time.time()) + 600,
                revision=catalog["revision"],
                invitation=identity[:32],
                organization=who.org,
                projects=projects,
                team=db.one("SELECT name FROM organizations WHERE id=?", who.org)[0],
            )
            db.run(
                "INSERT INTO codes VALUES(?,?,'agent',?,'developer',?,?)",
                identity,
                who.org,
                invite.expires_at,
                body.client,
                who.id,
            )
            db.run("INSERT INTO agent_offers VALUES(?,?)", identity, invite.model_dump_json())
            db.event(
                who.org,
                who.id,
                "agent.approved",
                invite.invitation,
                projects=projects,
                lifetime=body.lifetime,
            )
        return {
            "invitation": invite.invitation,
            "expires_at": invite.expires_at,
            "expires_in": max(0.0, min(float(invite.expires_in), invite.expires_at - time.time())),
            "origin": invite.origin,
            "fingerprint": catalog["key_sha256"],
            "code": base64.urlsafe_b64encode(seed.private_bytes_raw()).decode().rstrip("="),
        }

    @app.get("/v1/google/agents/{ref}/kit", include_in_schema=False)
    async def kit(request: Request, ref: Identifier, target: str):
        who = member(request, "run")
        row = app.state.db.one(
            """SELECT a.policy FROM codes c JOIN agent_offers a USING(hash)
              WHERE c.org=? AND c.creator=? AND substr(c.hash,1,32)=? AND c.expires>?""",
            who.org,
            who.id,
            ref,
            time.time(),
        )
        if row and dist:
            for item in dist.catalog["bundles"]:
                if item["target"] == target:
                    return dist.kit(
                        "tapirun-" + ref + ".tar", item, invitation=row["policy"].encode()
                    )
        raise unavailable()

    @app.delete("/v1/google/agents/{kid}", include_in_schema=False)
    async def revoke(request: Request, kid: Identifier):
        who = member(request)
        db = app.state.db
        with db.write():
            if not db.one(
                """SELECT 1 FROM credentials c JOIN agent_links a ON c.id=a.credential
                            WHERE c.id=? AND c.org=? AND c.user=?""",
                kid,
                who.org,
                who.user,
            ):
                raise unavailable()
            db.run(
                "UPDATE credentials SET revoked=coalesce(revoked,?) WHERE id=?", time.time(), kid
            )
            db.event(who.org, who.id, "agent.revoked", kid)
        app.state.broker.notify()
        return {"revoked": True}
