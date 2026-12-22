"""OpenAPI for the broker, including only operations actually forwarded over protocol v1."""

from __future__ import annotations

import json
import re
import secrets
from copy import deepcopy

from ..api import create_app
from ..vm.api import create_compute
from .protocol import valid_operation

JSON = "application/json"
BINARY = "application/octet-stream"
FILE = {"type": "string", "format": "binary"}
STR = {"type": "string"}
INT = {"type": "integer"}
NUM = {"type": "number"}
BOOL = {"type": "boolean"}
OBJ = {"type": "object"}
IDENTIFIER = {"type": "string", "pattern": "^[a-f0-9]{32}$"}
HASH = {"type": "string", "pattern": "^[a-f0-9]{64}$"}
SCHEMAS = "#/components/schemas/"
SESSION = "/v1/sessions/{sid}"


def ref(name):
    return {"$ref": SCHEMAS + name}


def array(item):
    return {"type": "array", "items": item}


def optional(item):
    return {"anyOf": [item, {"type": "null"}]}


def record(**fields):
    return {"type": "object", "properties": fields, "required": list(fields)}


def content(schema, mime=JSON):
    return {mime: {"schema": schema}}


def header(name, schema, description=""):
    return {
        "in": "header",
        "name": name,
        "required": False,
        "schema": schema,
        "description": description,
    }


def models(schemas):
    slots = {
        "hosts": INT,
        "healthy": INT,
        "offline": INT,
        "capacity": INT,
        "active": INT,
        "available": INT,
        "queue_limit": INT,
        "queued": INT,
        "quota": INT,
        "by_provider": OBJ,
    }
    host = record(
        id=IDENTIFIER,
        name=STR,
        state=STR,
        last_seen=optional(NUM),
        connected_since=optional(NUM),
        active=INT,
        capacity=INT,
        available=INT,
        by_provider={"type": "object", "additionalProperties": INT},
        disk_by_provider={
            "type": "object",
            "additionalProperties": record(
                state={"type": "string", "enum": ["ok", "low", "blocked"]},
                free_mib=INT,
                required_mib=INT,
                margin_mib=INT,
            ),
        },
        qualified=array(STR),
        reason=optional(STR),
        graphical_session=optional(BOOL),
        last_ios_command=optional(NUM),
        admission={"type": "object", "additionalProperties": optional(STR)},
        draining=BOOL,
        warm_profiles=array(ref("WarmProfile")),
    )
    inventory = {
        key: val for key, val in schemas["Capacity"]["properties"].items() if key != "inventory"
    }
    host["properties"].update(inventory)
    machine = {"cpu": INT, "memory_mib": INT, "disk_mib": INT}
    usage = {
        "organization": IDENTIFIER,
        "mode": STR,
        "sessions": INT,
        "active": INT,
        "pending": INT,
        "queued": INT,
        "offline": INT,
        "minutes": INT,
        "used_seconds": NUM,
        "estimated_cents": INT,
        "included_remaining": INT,
        "billable_minutes": INT,
        "pricing": STR,
        "rates": OBJ,
        "storage_bytes": INT,
        "storage_reserved": INT,
        "storage_quota": INT,
        "upload_bytes": INT,
        "download_bytes": INT,
        "by_agent": OBJ,
        "by_worker": OBJ,
        "by_provider": OBJ,
        "by_project": OBJ,
    }
    sample = record(samples=INT, p50_ms=optional(NUM), p95_ms=optional(NUM))
    return {
        "FleetCapacity": record(**slots),
        "Health": record(
            **slots,
            ok=BOOL,
            storage=STR,
            time=NUM,
            version=STR,
            protocol=INT,
            providers=array(ref("Descriptor")),
        ),
        "Worker": host,
        "ReplayLink": record(url=optional(STR), expires_at=optional(INT), title=optional(STR)),
        "Replay": record(
            title=optional(STR),
            platform={"enum": ["ios", "android"]},
            result={"enum": ["passed", "failed", None]},
            recorded_at=NUM,
            expires_at=INT,
            track=optional(
                record(
                    duration=NUM,
                    width=INT,
                    height=INT,
                    touches=BOOL,
                    events=array(
                        {
                            "type": "object",
                            "required": ["op", "time"],
                            "properties": {"op": STR, "time": NUM, "x": NUM, "y": NUM},
                        }
                    ),
                )
            ),
        ),
        "Settings": record(
            id=IDENTIFIER,
            name=STR,
            capacity=INT,
            queue=INT,
            retention=INT,
            storage=INT,
            rpm=INT,
            created=NUM,
            providers=array(STR),
            included=INT,
            rates=OBJ,
            pricing=STR,
        ),
        "Event": record(
            seq=INT, at=NUM, event=STR, target=optional(STR), correlation=optional(STR), detail=OBJ
        ),
        "Artifact": record(
            id=IDENTIFIER,
            sid=IDENTIFIER,
            name=STR,
            kind=STR,
            sha256=HASH,
            bytes=INT,
            offset=INT,
            created=NUM,
            completed=optional(NUM),
            expires=NUM,
            type=STR,
        ),
        "Job": record(
            id=IDENTIFIER,
            lease=IDENTIFIER,
            worker=optional(IDENTIFIER),
            method=STR,
            path=STR,
            state=STR,
            outcome=STR,
            created=NUM,
            expires=NUM,
            started=optional(NUM),
            ended=optional(NUM),
            status=optional(INT),
        ),
        "SessionHistory": record(
            request_id=IDENTIFIER,
            id=optional(IDENTIFIER),
            provider=STR,
            state=STR,
            worker=optional(IDENTIFIER),
            queued=NUM,
            scheduled=optional(NUM),
            ready=optional(NUM),
            ended=optional(NUM),
            project=STR,
            agent=STR,
            priority=INT,
            info=OBJ,
            expires=NUM,
            **machine,
        ),
        "Usage": record(**usage),
        "UsageLine": record(
            session=IDENTIFIER,
            organization=IDENTIFIER,
            provider=STR,
            worker=STR,
            agent=STR,
            name=optional(STR),
            project=STR,
            requested_at=NUM,
            reserved_at=NUM,
            ready_at=NUM,
            ended_at=optional(NUM),
            queue_ms=NUM,
            placement_ms=optional(NUM),
            startup_ms=NUM,
            reserved_seconds=NUM,
            used_seconds=NUM,
            minutes=INT,
            included=INT,
            billable_minutes=INT,
            pricing=STR,
            cents_per_minute=INT,
            estimated_cents=INT,
            storage_bytes=INT,
            upload_bytes=INT,
            download_bytes=INT,
            **machine,
        ),
        "Statement": record(**usage, lines=array(ref("UsageLine")), generated_at=NUM),
        "Metrics": record(
            capacity=ref("FleetCapacity"),
            scheduler=sample,
            queue=sample,
            startup=sample,
            mean_startup_ms=optional(NUM),
            actions=sample,
            transfers=sample,
        ),
        "Stats": record(**slots, sessions=array(ref("Lease")), usage=ref("Usage")),
        "Estimate": record(
            worker=IDENTIFIER, provider=STR, cents_per_minute=INT, mode=STR, pricing=STR, **machine
        ),
        "ClientIdentity": record(
            organization=IDENTIFIER,
            user=IDENTIFIER,
            key=IDENTIFIER,
            name=STR,
            role=STR,
            kind=STR,
            permissions=array(STR),
        ),
    }


def replies():
    code = record(code=STR, expires_at=NUM)
    events = record(events=array(ref("Event")))
    removed = record(removed=BOOL)
    return {
        "get whoami": ref("ClientIdentity"),
        "get organization": ref("Settings"),
        "patch organization": ref("Settings"),
        "post organizations": record(organization=IDENTIFIER, token=STR),
        "get members": record(
            members=array(record(id=IDENTIFIER, name=STR, role=STR, created=NUM))
        ),
        "get invitations": record(
            invitations=array(record(id=IDENTIFIER, name=STR, role=STR, expires=NUM))
        ),
        "post invitations": code,
        "delete invitations/{ref}": record(withdrawn=BOOL),
        "post invitations/accept": record(
            organization=IDENTIFIER, user=IDENTIFIER, role=STR, token=STR
        ),
        "patch members/{user}": record(user=IDENTIFIER, role=STR),
        "delete members/{user}": removed,
        "delete account": removed,
        "post account/rotate": record(id=IDENTIFIER, token=STR),
        "get keys": record(
            keys=array(
                record(
                    id=IDENTIFIER,
                    user=STR,
                    name=STR,
                    kind=STR,
                    permissions=array(STR),
                    created=NUM,
                    expires=NUM,
                    revoked=optional(NUM),
                )
            )
        ),
        "post keys": record(id=IDENTIFIER, token=STR, expires_at=NUM),
        "delete keys/{kid}": record(revoked=BOOL),
        "get audit": events,
        "get activity": events,
        "get incidents": record(
            incidents=array(ref("Event")),
            intervals=array(
                record(
                    worker=IDENTIFIER,
                    name=STR,
                    started=NUM,
                    ended=optional(NUM),
                    seconds=NUM,
                    reason=STR,
                    active=INT,
                    pending_uploads=optional(INT),
                    last_seen=optional(NUM),
                    requests=array(IDENTIFIER),
                    providers=array(STR),
                    outcome_unknown=INT,
                )
            ),
        ),
        "get metrics": ref("Metrics"),
        "get stats": ref("Stats"),
        "get capacity": ref("FleetCapacity"),
        "get usage": ref("Usage"),
        "get usage/statement": ref("Statement"),
        "get health": ref("Health"),
        "get doctor": ref("Health"),
        "get hosts": record(hosts=array(ref("Worker"))),
        "get hosts/{wid}": ref("Worker"),
        "get installers": {
            "type": "object",
            "required": ["bundles"],
            "properties": {
                "format": INT,
                "version": STR,
                "revision": STR,
                "recipe_revision": STR,
                "installer_sha256": HASH,
                "key_sha256": HASH,
                "bundles": array(
                    record(target=STR, python=STR, file=STR, inventory=STR, bytes=INT, sha256=HASH)
                ),
            },
        },
        "post hosts/codes": code,
        "post hosts/pairing": record(code=STR, expires_at=NUM, worker=IDENTIFIER),
        "post worker/preview": record(
            organization=IDENTIFIER,
            name=STR,
            providers=array(STR),
            capacity=INT,
            retention_hours=INT,
            policy_sha256=HASH,
            expires_at=NUM,
            scope=HASH,
        ),
        "post hosts/{wid}/{action}": record(id=IDENTIFIER, action=STR),
        "post worker/register": record(id=IDENTIFIER, organization=IDENTIFIER, protocol=INT),
        "get worker/identity": record(id=IDENTIFIER, organization=IDENTIFIER, managed=BOOL),
        "post worker/retire": record(id=IDENTIFIER, retired=BOOL),
        "post worker/rotate": record(rotated=BOOL),
        "post worker/heartbeat": record(
            protocol=INT, draining=BOOL, extensions=array(STR), release=array(IDENTIFIER)
        ),
        "put worker/jobs/{jid}/result": record(state=STR),
        "post worker/uploads": ref("Artifact"),
        "put worker/uploads/{aid}": ref("Artifact"),
        "get providers": ref("ios_replay__catalog__Catalog"),
        "get devices": ref("Catalog"),
        "get images": record(
            vm_sizes=array(ref("VMSize")),
            images={"type": "object", "additionalProperties": array(ref("Runtime"))},
            profiles={
                "type": "object",
                "additionalProperties": record(cpu=INT, memory_mib=INT, disk_mib=INT),
            },
        ),
        "post estimate": ref("Estimate"),
        "post sessions": ref("Created"),
        "get sessions": ref("Leases"),
        "post reservations": ref("Job"),
        "get jobs/{jid}": {"allOf": [ref("Job"), record(session=optional(IDENTIFIER))]},
        "delete jobs/{jid}": record(id=IDENTIFIER, state=STR),
        "get history": record(sessions=array(ref("SessionHistory"))),
        "get timeline/{sid}": record(
            actions=array(
                record(
                    id=IDENTIFIER,
                    method=STR,
                    path=STR,
                    action=optional(STR),
                    outcome=STR,
                    state=STR,
                    status=optional(INT),
                    created=NUM,
                    ended=optional(NUM),
                    agent=optional(STR),
                )
            )
        ),
        "get artifacts": record(artifacts=array(ref("Artifact"))),
        "get artifacts/{aid}": ref("Artifact"),
        "delete artifacts/{aid}": removed,
        "post artifacts/{aid}/share": ref("Link"),
        "post artifacts/{aid}/replay": ref("ReplayLink"),
        "get artifacts/{aid}/replay": ref("ReplayLink"),
        "delete artifacts/{aid}/replay": ref("ReplayLink"),
        "get replays/{rid}": ref("Replay"),
        "get sessions/{sid}/artifacts": ref("Artifacts"),
        "post sessions/{sid}/artifacts/{name}/share": ref("Link"),
    }


def routed(document):
    """Reuse the direct contracts. Compute has a distinct File model."""
    paths = document["paths"]
    shared = document["components"]["schemas"]
    secret = secrets.token_urlsafe(36)
    # No lifespan is entered. No provider, database or credentials are provisioned.
    for provider, app in (("ios", create_app(None, secret)), ("vm", create_compute(None, secret))):
        source = app.openapi()
        if provider == "vm":
            schemas = source["components"]["schemas"]
            schemas["VMFile"] = schemas.pop("File")
            source = json.loads(
                json.dumps(source).replace('"' + SCHEMAS + 'File"', '"' + SCHEMAS + 'VMFile"')
            )
        for key, schema in source["components"]["schemas"].items():
            if key in shared and shared[key] != schema:
                raise ValueError(f"Incompatible session schema: {key}")
            shared[key] = schema
        for path, methods in source["paths"].items():
            if not path.startswith(SESSION):
                continue
            concrete = re.sub(r"\{\w+\}", "1" * 32, path[4:])
            for method, operation in methods.items():
                if valid_operation(method.upper(), concrete, provider):
                    paths.setdefault(path, {}).setdefault(method, operation)
    paths[SESSION + "/preview"] = {
        "get": {
            "operationId": "session_preview",
            "summary": "Observe the active app without recording an action",
            "parameters": [{"in": "path", "name": "sid", "schema": IDENTIFIER, "required": True}],
            "responses": {
                "200": {"description": "Current screen", "content": content(FILE, "image/jpeg")},
                "204": {"description": "Busy or no foreground application"},
            },
        }
    }


def decorate(document):
    routed(document)
    document["info"]["description"] = (
        "Private, single-origin control plane. All times are Unix seconds unless suffixed _ms. "
        "Register with a one-use code and the SHA-256 fingerprint of a fresh local worker key. "
        "A 503 outcome_unknown requires reconciliation. Never repeat an uncertain mutation."
    )
    components = document["components"]
    components["schemas"].update(models(components["schemas"]))
    components["securitySchemes"] = {
        "BuilderKey": {
            "type": "http",
            "scheme": "bearer",
            "description": "Short-lived per-project builder key on the private owner listener.",
        },
        "ClientKey": {
            "type": "http",
            "scheme": "bearer",
            "description": "Personal, service or API key. Its organization is authoritative.",
        },
        "ReplayKey": {
            "type": "apiKey",
            "in": "header",
            "name": "Authorization",
            "description": "Replay followed by a space and the signature from the link fragment.",
        },
        "ReplayVideo": {"type": "apiKey", "in": "cookie", "name": "stackbrd-film"},
        "WorkerKey": {
            "type": "http",
            "scheme": "bearer",
            "description": "Registered worker only. Separate from client keys.",
        },
    }
    known = replies()
    for path, methods in document["paths"].items():
        name = path.removeprefix("/v1/")
        for method, op in methods.items():
            schema = known.get(f"{method} {name}")
            op["tags"] = op.get("tags", [name.partition("/")[0].title()])
            public = name in {
                "worker/register",
                "worker/preview",
                "invitations/accept",
                "agent-invitations/accept",
                "shared/{aid}",
            }
            scheme = "WorkerKey" if name.startswith("worker/") else "ClientKey"
            if name.startswith("builder/"):
                scheme = "BuilderKey"
            if name.startswith("replays/"):
                scheme = "ReplayVideo" if name.endswith("/video") else "ReplayKey"
            op["security"] = [] if public else [{scheme: []}]
            responses = op["responses"]
            ok = next(r for k, r in responses.items() if k.startswith("2"))
            if schema:
                ok["content"] = content(schema)
            if (path.startswith(SESSION) and "/artifacts" not in name) or (
                method == "post" and name in {"sessions", "reservations", "prewarm"}
            ):
                op.setdefault("parameters", []).append(
                    header(
                        "Idempotency-Key",
                        {"type": "string", "pattern": "^[a-zA-Z0-9._-]{1,128}$"},
                        "One logical operation per credential. A different payload returns 409.",
                    )
                )
                ok.setdefault("headers", {})["X-Job-ID"] = {"schema": IDENTIFIER}
            if name in {
                "artifacts/{aid}/download",
                "replays/{rid}/video",
                "shared/{aid}",
                "sessions/{sid}/artifacts/{name}",
            }:
                ok["content"] = content(FILE, BINARY)
                op.setdefault("parameters", []).append(
                    header("Range", STR, "Example: bytes=1048576-")
                )
                responses["206"] = {
                    "description": "Partial download",
                    "content": content(FILE, BINARY),
                }
                responses["416"] = {"description": "Range not satisfiable"}
            if name in {"worker/jobs/{jid}/begin", "installers/{name}"}:
                ok["content"] = content(FILE, BINARY)
            if name in {"worker/uploads/{aid}", "worker/jobs/{jid}/result", "builder/jobs/{rid}"}:
                op["requestBody"] = {"required": True, "content": content(FILE, BINARY)}
                if name.endswith("/result"):
                    op.setdefault("parameters", []).append(header("X-SHA256", HASH))
            for status, desc in (
                ("422", "Invalid request"),
                ("default", "Control or provider error"),
            ):
                responses[status] = {"description": desc, "content": content(ref("Failure"))}
            for response in responses.values():
                response.setdefault("headers", {})["X-Request-ID"] = {"schema": IDENTIFIER}
    return document


def register(app):
    original = app.openapi

    def contract():
        if app.openapi_schema is None:
            base = original()
            app.openapi_schema = None
            app.openapi_schema = decorate(deepcopy(base))
        return app.openapi_schema

    app.openapi = contract
