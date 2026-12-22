"""Finish an approved browser connection in the signed, isolated MCP runtime."""

from __future__ import annotations

import json
import os
import shlex
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .. import __revision__
from ..client import check
from ..common import ReplayError
from ..config import endpoint
from . import join, profiles
from .cli import private_bytes, private_json
from .delegation import Invitation, invalid
from .pairing import TTL, Start, proof_message
from .protocol import digest
from .store import exclusive


def post(url, action, body):
    response = httpx.post(
        url + "/v1/agent-connect/" + action,
        json=body,
        timeout=15,
        follow_redirects=False,
        trust_env=False,
    )
    check(response)
    return response.json()


def connect(context):
    start = Start.model_validate(context["start"])
    pair = context["pair"]
    policy = pair["policy"]
    origin = endpoint(context["url"])
    device = serialization.load_pem_private_key(private_bytes(Path(context["device"])), None)
    if (
        start.revision != __revision__
        or origin != policy["origin"]
        or not policy["projects"]
        or pair["state"] != "approved"
        or pair["client"] != start.client
        or pair["target"] != start.target
        or pair["fingerprint"] != digest(start.public_key + pair["id"])[:12]
        or not time.time() < pair["expires_at"] <= time.time() + TTL + 60
        or not isinstance(device, ec.EllipticCurvePrivateKey)
        or device.public_key()
        .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        .hex()
        != start.public_key
    ):
        raise invalid()

    def sign(action, **fields):
        message = proof_message(action, pair["id"], start.model_dump(), **fields)
        signature = device.sign(message, ec.ECDSA(hashes.SHA256()))
        return {"id": pair["id"], "proof": signature.hex()}

    agent = start.client
    args = SimpleNamespace(agent=agent, url=origin, code_file=None)
    path = profiles.profile_path(agent, None)
    folder = profiles.location(agent, path)
    binary = Path(sys.executable).absolute().with_name("tapirun")
    server = profiles.entry(agent, binary, folder)
    with exclusive(folder):
        record = folder / "access.json"
        if record.exists():
            state = private_json(record)
            # Do not silently overwrite an existing profile or revoke a usable grant.
            receipt = state.get("receipt", {})
            if (
                receipt.get("expires_at", float("inf")) <= time.time()
                and receipt.get("origin") == origin
                and receipt.get("organization") == policy["organization"]
                and digest(f"stackbrd-pair-v1/{receipt['organization']}/{receipt['user']}")
                == start.scope
            ):
                join.leave(args, path, folder, state)
            else:
                raise ReplayError(
                    "profile_conflict",
                    "Profil Tapirun déjà présent. Pour le retirer explicitement, utilisez "
                    f"{shlex.quote(str(binary))} leave --agent {agent}.",
                    409,
                )
        profiles.update(agent, profiles.read(path), server)
        # Bind a fresh Ed25519 key to exactly the policy confirmed on this device.
        # The seed never enters a URL, a process argument, a file, or the server.
        seed = Ed25519PrivateKey.generate()
        public = seed.public_key().public_bytes_raw()
        expected = Invitation(
            **policy,
            name=agent,
            public_key=public.hex(),
            revision=start.revision,
            invitation=digest(public)[:32],
            expires_in=TTL,
            expires_at=pair["expires_at"],
        )
        proof = sign("accept", public_key=public.hex(), policy=policy)
        reply = post(origin, "accept", {**proof, "public_key": public.hex()})
        if Invitation.model_validate(reply) != expected:
            raise invalid()
        result = join.enroll(
            args,
            path,
            folder,
            None,
            expected,
            server,
            seed=seed,
            account=start.scope,
        )
    # The browser only claims success once the actual stdio probe and profile write succeeded.
    try:
        post(origin, "poll", {**sign("connected"), "connected": True})
    except (httpx.HTTPError, ReplayError, ValueError):
        print("Confirmation en ligne interrompue. Vérifiez les profils actifs.", file=sys.stderr)
    return result


if __name__ == "__main__":
    os.umask(0o077)
    try:
        info = connect(json.load(sys.stdin))
        print(f"Tapirun est connecté. Rouvrez {info['agent']} et lancez tapirun_first_result.")
    except ReplayError as exc:
        sys.exit(str(exc))
    except (httpx.HTTPError, OSError, ValueError, TypeError, KeyError):
        sys.exit("Connexion interrompue. Vérifiez le réseau et le profil avant de réessayer.")
