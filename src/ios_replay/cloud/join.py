"""Guest onboarding. The private invitation seed is never sent or persisted by the guest."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import platform
import shutil
import sys
import time
from pathlib import Path

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, utils
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .. import __revision__, __version__
from ..client import Client, check, network_error
from ..common import ReplayError
from . import profiles
from .cli import private_bytes, private_json, read_secret, save, write_json
from .delegation import RIGHTS, Acceptance, Invitation, Offer, Receipt, invalid
from .distribution import Distribution
from .protocol import digest, key
from .recovery import stage
from .store import exclusive, private


def invite(args):
    if not args.output or args.code_file.resolve().is_relative_to(args.output.resolve()):
        raise ReplayError("separate_code", "Choose --output and a separate private --code-file.")
    dist = Distribution(args.packages, args.fingerprint)
    catalog = dist.catalog
    if (
        not catalog["version"].startswith(("0.9.", "1.0."))
        or catalog["recipe_revision"] != catalog["revision"]
    ):
        raise ReplayError("release_mismatch", "Use a signed Tapirun agent release.")
    seed = Ed25519PrivateKey.generate()
    offer = Offer(
        name=args.name,
        origin=args.client_origin,
        public_key=seed.public_key().public_bytes_raw().hex(),
        lifetime=args.lifetime,
        expires_in=args.expires_in,
        revision=catalog["revision"],
    )
    files = ["tapirun.pub", "installer.py", "installer.py.sig", "catalog.json", "catalog.json.sig"]
    for item in catalog["bundles"]:
        if args.target is None or args.target == item["target"]:
            files.extend([item["file"], item["file"] + ".sig"])
    code = base64.urlsafe_b64encode(seed.private_bytes_raw()).decode().rstrip("=")
    ref = digest(seed.public_key().public_bytes_raw())[:32]
    with Client(args.url) as admin:
        submitted = acknowledged = False
        try:
            with stage(args.output.absolute()) as output:
                for name in files:
                    source, _, _ = dist.open(name)
                    target = output / name.replace("installer.py", "tapirun")
                    with source, target.open("xb") as dest:
                        shutil.copyfileobj(source, dest)
                (output / "tapirun").chmod(0o700)
                save(args.code_file, code)
                submitted = True
                result = admin.request("POST", "agent-invitations", json=offer.model_dump())
                acknowledged = True
                policy = Invitation.model_validate(result)
                if policy.invitation != ref or not offer.model_dump().items() <= result.items():
                    raise invalid()
                write_json(output / "invitation.json", result)
        except (ReplayError, OSError, ValueError) as exc:
            if not submitted:
                raise
            # Never withdraw a preexisting offer after an explicit conflict.
            rejected = not acknowledged and isinstance(exc, ReplayError) and 400 <= exc.status < 500
            if not rejected:
                message = withdraw_unpublished(admin, ref)
            try:
                if private_bytes(args.code_file) == (code + "\n").encode():
                    args.code_file.unlink()
            except (ReplayError, OSError):
                raise ReplayError(
                    "invitation_failed",
                    f"Check invitation {ref} and remove the private code before retrying.",
                    409,
                ) from exc
            if rejected:
                raise
            raise ReplayError("invitation_failed", message, 409) from exc
    return {
        "folder": str(args.output),
        "invitation": ref,
        "expires_at": policy.expires_at,
        "team": policy.team,
        "origin": policy.origin,
        "lifetime": policy.lifetime,
        "permissions": RIGHTS,
    }


def withdraw_unpublished(admin, ref):
    """The owner knows the new offer's ID even if the POST reply was lost."""
    try:
        result = admin.request("DELETE", "invitations/" + ref)
        if result == {"withdrawn": True}:
            return f"Invitation {ref} withdrawn. Prepare a new invitation."
    except (ReplayError, OSError, ValueError):
        pass
    return f"Check and withdraw invitation {ref} before retrying."


def verify_kit(folder: Path, pin: str, origin: str):
    """Also check a direct join from an already installed runtime."""
    try:
        pem = (folder / "tapirun.pub").read_bytes()
        if digest(pem) != pin:
            raise ValueError
        public = serialization.load_pem_public_key(pem)

        def signed(name):
            path = folder / name
            if path.is_symlink() or not path.is_file():
                raise ValueError
            with path.open("rb") as src:
                sha = hashlib.file_digest(src, "sha256")
            public.verify(
                (folder / (name + ".sig")).read_bytes(),
                sha.digest(),
                padding.PKCS1v15(),
                utils.Prehashed(hashes.SHA256()),
            )
            return sha.hexdigest()

        catalog = (folder / "catalog.json").read_bytes()
        if signed("catalog.json") != digest(catalog):
            raise ValueError
        data = json.loads(catalog)
        policy = Invitation.model_validate_json((folder / "invitation.json").read_bytes())
        system = {"Darwin": "macos", "Linux": "linux"}[platform.system()]
        arch = "arm64" if platform.machine() in ("arm64", "aarch64") else platform.machine()
        name = f"tapirun-{__version__}-{system}-{arch}.zip"
        if not (
            __revision__ == data["revision"] == data["recipe_revision"] == policy.revision
            and data["version"] == __version__
            and data["key_sha256"] == pin
            and signed("tapirun") == data["installer_sha256"]
            and any(b["file"] == name and b["sha256"] == signed(name) for b in data["bundles"])
        ):
            raise ValueError
    except (InvalidSignature, ValueError, TypeError, KeyError, OSError, AttributeError) as exc:
        raise ReplayError(
            "unverified_kit", "Verify the launcher, fingerprint and kit revision.", 409
        ) from exc
    if policy.origin != origin:
        raise ReplayError(
            "unexpected_origin", "Specify the confirmed client origin with --url.", 403
        )
    return policy


def activate(folder, url=None):
    """Select a single verified origin and credential, regardless of inherited agent variables."""
    state = private_json(private(folder) / "access.json")
    policy = Invitation.model_validate(state["policy"])
    if not state.get("receipt") or (url and url != policy.origin):
        raise ReplayError("profile_mismatch", "Check the guest profile and origin.", 403)
    os.environ.pop("IOS_REPLAY_TOKEN", None)
    os.environ.pop("IOS_REPLAY_SESSION", None)
    os.environ.update(
        IOS_REPLAY_URL=policy.origin,
        IOS_REPLAY_HOME=str(folder),
        IOS_REPLAY_TOKEN_FILE=str(folder / "service.key"),
        IOS_REPLAY_OUTPUT_DIR=str(folder / "results"),
    )


def prepare(policy, code_file, seed=None):
    print(
        f"{policy.team} · {policy.name} · {policy.origin}\n"
        f"Service · {', '.join(policy.permissions)} · {policy.lifetime} s\n"
        + (
            f"Accès limité à {len(policy.projects)} projet(s) approuvé(s)."
            if policy.projects
            else "Le droit run concerne les sessions de toute cette organisation."
        ),
        file=sys.stderr,
        flush=True,
    )
    if policy.expires_at <= time.time():
        raise invalid()
    try:
        if seed is None:
            text = read_secret(code_file, "Code privé de l’invitation")
            seed = Ed25519PrivateKey.from_private_bytes(base64.urlsafe_b64decode(text + "="))
            if base64.urlsafe_b64encode(seed.private_bytes_raw()).decode()[:-1] != text:
                raise invalid()
        if seed.public_key().public_bytes_raw().hex() != policy.public_key:
            raise invalid()
    except (ValueError, EOFError) as exc:
        raise invalid() from exc
    token = key()
    fingerprint = digest(token)
    request = Acceptance(
        invitation=policy.invitation,
        fingerprint=fingerprint,
        proof=seed.sign(policy.message(fingerprint)).hex(),
    )
    return token, request.model_dump()


def contact(policy, token, method, *, proof=None):
    path = "agent-invitations/accept" if proof else "agent-links/" + policy.invitation
    try:
        res = httpx.request(
            method,
            policy.origin + "/v1/" + path,
            headers={} if proof else {"Authorization": "Bearer " + token},
            json=proof,
            timeout=15,
            trust_env=False,
            follow_redirects=False,
        )
        check(res)
        return res.json()
    except httpx.HTTPError as exc:
        raise ReplayError(
            "join_interrupted",
            "Restore the client tunnel and repeat this command. Keep the guest directory.",
            503,
        ) from network_error(exc)


async def guest_catalog(session):
    """Only accept the complete, restricted interface of the signed guest client."""
    from .autopilot.tools import GUEST_TOOLS, GUIDE_URI, workspace_guide

    catalog = await session.list_tools()
    tools = [t.name for t in catalog.tools]
    if catalog.nextCursor or sorted(tools) != sorted(GUEST_TOOLS):
        raise ValueError
    resources = await session.list_resources()
    if resources.nextCursor or [str(r.uri) for r in resources.resources] != [GUIDE_URI]:
        raise ValueError
    guide = (await session.read_resource(resources.resources[0].uri)).contents
    if (
        len(guide) != 1
        or str(guide[0].uri) != GUIDE_URI
        or getattr(guide[0], "text", None) != workspace_guide()
    ):
        raise ValueError
    return len(tools)


async def probe(server):
    """Use the installed stdio command, including the actual guest credential selection."""
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    config = StdioServerParameters(command=server["command"], args=server["args"])
    async with (
        asyncio.timeout(45),
        stdio_client(config) as (read, write),
        ClientSession(read, write) as mcp,
    ):
        welcome = await mcp.initialize()
        if welcome.serverInfo.name != "tapirun":
            raise ValueError
        count = await guest_catalog(mcp)
        result = []
        for name in ("tapirun_identity", "tapirun_capacity"):
            call = await mcp.call_tool(name, {})
            if call.isError or not call.structuredContent:
                raise ValueError
            result.append(call.structuredContent)
        return *result, count


def enroll(args, path, folder, state, policy, server, *, seed=None, account=None):
    if state and state.get("revoked"):
        raise ReplayError("removal_pending", "Repeat leave to finish removing the profile.", 409)
    previous = profiles.read(path)
    after = profiles.update(args.agent, previous, server, owned=bool(state))
    if state and (state["policy"] != policy.model_dump(mode="json") or state["server"] != server):
        raise profiles.conflict()
    if not state:
        token, proof = prepare(policy, args.code_file, seed)
        map_name = "mcp_servers" if args.agent == "codex" else "mcpServers"
        state = {
            "policy": policy.model_dump(mode="json"),
            "server": server,
            "new_file": previous is None,
            "new_map": map_name not in profiles.parse(args.agent, previous),
            "pending": proof,
            "token": token,
        }
        # Persist both the fresh key and the signed request before sending. The
        # only retried write is bound to the exact same invitation and key.
        write_json(folder / "access.json", state)
    else:
        token = state.get("token") or read_secret(folder / "service.key", None)
    result = None
    if "receipt" in state or state.get("submitted"):
        try:
            result = contact(policy, token, "GET")
        except ReplayError as exc:
            if "pending" not in state or exc.status != 401:
                raise
    if result is None:
        state["submitted"] = True
        write_json(folder / "access.json", state)
        result = contact(policy, token, "POST", proof=state["pending"])
    receipt = Receipt.model_validate(result)
    if (
        receipt.invitation != policy.invitation
        or receipt.organization != policy.organization
        or receipt.origin != policy.origin
        or (
            account and digest(f"stackbrd-pair-v1/{receipt.organization}/{receipt.user}") != account
        )
        or receipt.revision != policy.revision
        or receipt.expires_at > time.time() + policy.lifetime + 60
        or ("receipt" in state and state["receipt"] != result)
    ):
        raise invalid()
    if not (folder / "service.key").exists():
        save(folder / "service.key", token)
    elif read_secret(folder / "service.key", None) != token:
        raise profiles.conflict()
    state.pop("token", None)
    state.pop("pending", None)
    state["receipt"] = result
    write_json(folder / "access.json", state)
    try:
        who, capacity, count = asyncio.run(probe(server))
        if (
            who["organization"] != policy.organization
            or who["user"] != receipt.user
            or who["key"] != receipt.key
            or who["kind"] != "service"
            or (account and not who.get("mission_only"))
            or sorted(who["permissions"]) != RIGHTS
        ):
            raise ValueError
    except Exception as exc:
        raise ReplayError(
            "mcp_unavailable",
            "Access saved. Restore the private tunnel and repeat join, or run leave to revoke.",
            409,
        ) from exc
    profiles.replace(path, previous, after)
    return {
        **result,
        "guest": str(folder),
        "agent": args.agent,
        "server": "tapirun",
        "team": policy.team,
        "tools": count,
        "capacity": capacity["by_provider"],
        "permissions": RIGHTS,
        "configured": True,
    }


def leave(args, path, folder, state):
    if not state:
        return {"removed": False, "reason": "not_configured"}
    policy = Invitation.model_validate(state["policy"])
    if args.url and args.url != policy.origin:
        raise profiles.conflict()
    if not state.get("revoked"):
        token = state.get("token") or read_secret(folder / "service.key", None)
        try:
            contact(policy, token, "DELETE")
        except ReplayError as exc:
            if exc.status != 401:
                raise
        # A retry after local I/O failure needs neither a live key nor the relay.
        state = {k: state[k] for k in ("policy", "server", "new_file", "new_map")}
        state["revoked"] = True
        write_json(folder / "access.json", state)
    (folder / "service.key").unlink(missing_ok=True)
    previous = profiles.read(path)
    after = profiles.update(
        args.agent,
        previous,
        state["server"],
        owned=True,
        remove=True,
        new_file=state["new_file"],
        new_map=state["new_map"],
    )
    profiles.replace(path, previous, after)
    (folder / "access.json").unlink()
    return {"removed": True, "revoked": True, "agent": args.agent}


def execute(args):
    os.umask(0o077)
    if args.command == "invite":
        return invite(args)
    if not args.agent:
        if not sys.stdin.isatty():
            raise ReplayError("agent_required", "Choose --agent codex or --agent claude.")
        args.agent = input("Agent (codex / claude) : ").strip().lower()
        if args.agent not in ("codex", "claude"):
            raise ReplayError("agent_required", "Choose codex or claude.")
    path = profiles.profile_path(args.agent, args.profile)
    folder = profiles.location(args.agent, path)
    policy = None
    if args.command == "join":
        policy = verify_kit(args.invitation, args.fingerprint, args.url)
    if policy and policy.projects and policy.name != args.agent:
        raise ReplayError("profile_mismatch", "Use the approved agent for this kit.", 403)
    with exclusive(folder):
        record = folder / "access.json"
        state = private_json(record) if record.exists() else None
        if args.command == "leave":
            return leave(args, path, folder, state)
        binary = Path(sys.executable).absolute().with_name("tapirun")
        server = profiles.entry(args.agent, binary, folder, args.mission_wait)
        return enroll(args, path, folder, state, policy, server)
