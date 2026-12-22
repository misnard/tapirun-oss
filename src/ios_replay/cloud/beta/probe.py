"""Portable end-to-end probe through the tester's private origin. Never retry a mutation."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
from pathlib import Path

import httpx
from pydantic import Field

from ...client import Client
from ...common import ReplayError
from ...compute import Digest, Identifier
from ...models import Model
from ...vm.client import VM
from ..protocol import Placement, digest

CHECKS = (
    "authenticated",
    "anonymous_denied",
    "scope_denied",
    "console",
    "catalog",
    "catalog_bytes",
    "vm",
    "returned",
    "download",
)
TARGETS = ["linux-arm64", "linux-x86_64", "macos-arm64"]


def require(condition):
    if not condition:
        raise ReplayError(
            "probe_failed", "Probe failed. Keep the receipt and inspect the history.", 409
        )


def signature(data, token):
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    return hmac.digest(token.encode(), b"tapirun/probe/1\0" + raw, "sha256").hex()


class Proof(Model):
    attempt: Identifier
    revision: str = Field(pattern="^[a-f0-9]{40}$")
    origin_sha256: Digest
    session: Identifier
    artifact: Identifier
    sha256: Digest
    checks: list[str]
    mac: Digest


def validate_proof(data, state, token, db):
    proof = Proof.model_validate(data)
    require(hmac.compare_digest(proof.mac, signature(proof.model_dump(exclude={"mac"}), token)))
    require(
        proof.attempt == state["attempt"]
        and proof.revision == state["requested"]
        and proof.checks == list(CHECKS)
        and proof.sha256 == digest(proof.attempt)
    )
    # A client assertion alone is insufficient. Verify the lease, the object and
    # a full transfer that actually began after the lease was released.
    row = db.execute(
        """SELECT 1 FROM leases l JOIN objects o ON o.org=l.org AND o.sid=l.sid
        JOIN transfers t ON t.object=o.id AND t.org=o.org AND t.sid=l.sid
        JOIN credentials c ON c.id=l.agent AND c.org=l.org
        WHERE l.sid=? AND l.agent=? AND l.provider='vm' AND l.state='destroyed'
        AND o.id=? AND o.completed IS NOT NULL AND o.sha256=? AND o.bytes=32
        AND o.name='probe.txt' AND o.expires>? AND c.revoked IS NULL AND c.expires>?
        AND c.hash=? AND t.direction='download' AND t.started>=l.ended AND t.bytes=o.bytes""",
        (
            proof.session,
            state["probe"]["id"],
            proof.artifact,
            proof.sha256,
            time.time(),
            time.time(),
            digest(token),
        ),
    ).fetchone()
    require(row is not None)
    return {
        **dict.fromkeys(CHECKS, True),
        "origin_sha256": proof.origin_sha256,
        "result_sha256": proof.sha256,
    }


def check_origin(client, revision):
    identity = client.whoami()
    deployment = client.request("GET", "deployment")
    actual = deployment["observed"]
    require(
        deployment["can_probe"]
        and deployment["status"] == "testing"
        and deployment["requested"] == revision
        and actual["intact"]
        and actual["api"] == actual["console"] == actual["catalog"] == revision
        and actual["version"] == actual["kits_version"]
        and actual["kits"] == TARGETS
        and actual["catalog_sha256"]
        and identity["kind"] == "service"
        and identity["permissions"] == ["artifacts", "read", "run"]
    )
    with httpx.Client(
        base_url=client.origin, trust_env=False, follow_redirects=False, timeout=10
    ) as public:
        require(public.get("/v1/health").status_code == 401)
        home = public.get("/")
        require(
            home.status_code == 200
            and digest(home.content) == actual["index_sha256"]
            and f'name="tapirun-revision" content="{revision}"'.encode() in home.content
        )
    require(client.http.get("keys").status_code == 403)
    download = client.http.get("installers/catalog.json")
    require(download.status_code == 200 and digest(download.content) == actual["catalog_sha256"])
    catalog = download.json()
    require(
        catalog["revision"] == catalog["recipe_revision"] == revision
        and catalog["version"] == actual["kits_version"]
        and sorted(bundle["target"] for bundle in catalog["bundles"]) == TARGETS
    )
    health = client.health()
    require(
        health["ok"]
        and health["version"] == actual["version"]
        and "vm" in client.images()["images"]
    )
    return deployment["attempt"]


def run(client, revision):
    attempt = check_origin(client, revision)
    require(re.fullmatch("[0-9a-f]{32}", attempt))
    lease = client.create(
        Placement(provider="vm", project="Tapirun probe"), idempotency_key="probe-" + attempt
    )
    sid = lease["id"]
    try:
        vm = VM(client, sid)
        result = vm.run(
            ["/bin/sh", "-c", 'printf %s "$1" > /work/probe.txt', "probe", attempt],
            timeout_seconds=10,
        )
        require(not result.code and not result.timed_out and not result.cancelled)
        meta, data = vm.download("/work/probe.txt")
        require(data == attempt.encode() and meta.sha256 == digest(attempt))
    finally:
        require(client.destroy(sid)["state"] == "destroyed")
    require(not any(s["id"] == sid for s in client.sessions()["sessions"]))
    end = time.monotonic() + 45
    while True:
        candidates = [
            x for x in client.artifact_library(session=sid)["artifacts"] if x["name"] == "probe.txt"
        ]
        if candidates or time.monotonic() >= end:
            break
        time.sleep(0.5)
    require(len(candidates) == 1)
    item = candidates[0]
    response = client.http.get(f"artifacts/{item['id']}/download")
    require(
        response.status_code == 200
        and response.content == data
        and item["sha256"] == digest(response.content)
    )
    require(check_origin(client, revision) == attempt)
    receipt = {
        "attempt": attempt,
        "revision": revision,
        "origin_sha256": digest(client.origin),
        "session": sid,
        "artifact": item["id"],
        "sha256": hashlib.sha256(data).hexdigest(),
        "checks": list(CHECKS),
    }
    token = client.http.headers["authorization"].removeprefix("Bearer ")
    return Proof(**receipt, mac=signature(receipt, token))


def execute(args):
    os.umask(0o077)
    if not args.output:
        raise ReplayError("usage", "Provide a new private --output file for the probe.")
    # Reserve the file before any side effect. A partial receipt is not a
    # signal to start another VM, even after a timeout.
    with Path(args.output).open("x") as f, Client(args.url) as client:
        try:
            proof = run(client, args.revision)
            f.write(proof.model_dump_json() + "\n")
            f.flush()
            os.fsync(f.fileno())
        except (ValueError, TypeError, KeyError, httpx.HTTPError) as exc:
            raise ReplayError(
                "probe_failed", "Inspect the origin and live sessions before proceeding.", 409
            ) from exc
    return {"revision": proof.revision, "checks": proof.checks, "sha256": proof.sha256}
