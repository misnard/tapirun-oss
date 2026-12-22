"""Private first-run review and resumable association for machine owners."""

from __future__ import annotations

import hmac
import json
import os
import plistlib
import re
import subprocess
import sys
import time
from pathlib import Path

import httpx
from pydantic import TypeAdapter

from ..client import check, network_error
from ..common import ReplayError
from ..compute import Digest, Identifier
from ..config import endpoint
from ..models import ProviderName
from . import vault
from .budget import Budget
from .cli import private_json, read_secret, write_json
from .protocol import PROTOCOL, Name, Token, digest

PERMISSIONS = [
    "Connexions sortantes vers le serveur privé. Aucun port de contrôle entrant.",
    "Inventaire des capacités, charge, versions et identifiant pseudonyme propre à ce serveur.",
    "Création et restitution de machines virtuelles dédiées. Applications mobiles de confiance uniquement.",
    "Envoi des résultats, captures et journaux à l’organisation. Le retrait local conserve les copies centrales.",
    "Le service utilisateur est facultatif. Aucun droit administrateur ni téléchargement automatique.",
]


def machine_tag(scope: str) -> str:
    """Never transmit the serial, the platform UUID or an unsalted machine ID."""
    TypeAdapter(Digest).validate_python(scope)
    try:
        if sys.platform == "darwin":
            reply = subprocess.run(
                ["/usr/sbin/ioreg", "-ard1", "-c", "IOPlatformExpertDevice"],
                check=True,
                capture_output=True,
                timeout=5,
            )
            raw = plistlib.loads(reply.stdout)[0]["IOPlatformUUID"]
        elif sys.platform.startswith("linux"):
            raw = Path("/etc/machine-id").read_text().strip()
        else:
            raise ValueError
        value = raw.lower().replace("-", "")
        if not re.fullmatch("[0-9a-f]{32}", value) or int(value, 16) == 0:
            raise ValueError
    except (
        OSError,
        KeyError,
        ValueError,
        IndexError,
        plistlib.InvalidFileException,
        subprocess.SubprocessError,
    ) as exc:
        raise ReplayError(
            "no_machine_id", "No stable OS identity available for deduplication."
        ) from exc
    return hmac.digest(
        bytes.fromhex(scope), b"stackbrd/worker/v1/" + bytes.fromhex(value), "sha256"
    ).hex()


def budget_file(path):
    if not path:
        return Budget()
    if not path.is_file() or path.stat().st_size > 16384:
        raise ReplayError("invalid_budget", "Choose a small JSON budget file.")
    return Budget.model_validate_json(path.read_bytes())


def owner_mark(root):
    st = root.stat()
    return {
        "format": 1,
        "uid": os.getuid(),
        "directory": st.st_ino,
        "path": digest(str(root.resolve())),
    }


def check_home(root, *, init=False):
    marker = root / "owner.json"
    if (
        init
        and not marker.exists()
        and not marker.is_symlink()
        and all(p.name == "service.lock" for p in root.iterdir())
    ):
        write_json(marker, owner_mark(root))
    if not marker.is_file() or private_json(marker) != owner_mark(root):
        raise ReplayError(
            "foreign_home",
            "Use a new private worker directory, separate from SDKs and existing workers.",
            409,
        )


def plan(root, args):
    check_home(root, init=True)
    if (root / "identity.json").exists():
        raise ReplayError("already_registered", "This worker is already registered.", 409)
    if (root / "registration.json").exists():
        raise ReplayError(
            "registration_pending",
            "Run worker connect again to check the pending registration.",
            409,
        )
    url = endpoint(args.url or os.getenv("IOS_REPLAY_URL") or "http://127.0.0.1:8770")
    code = read_secret(args.code_file, "Code d’association")
    budget = budget_file(args.budget)
    try:
        r = httpx.post(url + "/v1/worker/preview", json={"code": code}, trust_env=False)
        # A 0.5 server protects the unknown preview route as a worker-only
        # operation. A 0.6 expired invitation has the distinct invalid_code.
        if r.status_code in {404, 405} or (
            r.status_code == 401 and r.json().get("error", {}).get("code") == "unauthorized"
        ):
            raise ReplayError(
                "update_required",
                "Check the worker channel and use a controller with managed pairing (0.6 or later).",
                426,
            )
        check(r)
        info = r.json()
    except httpx.HTTPError as e:
        raise network_error(e) from e
    scope = info["scope"]
    device = machine_tag(scope)
    public = {
        "origin": url,
        "organization": TypeAdapter(Identifier).validate_python(info["organization"]),
        "organization_name": TypeAdapter(Name).validate_python(info["name"]),
        "name": TypeAdapter(Name).validate_python(args.name),
        "providers": TypeAdapter(list[ProviderName]).validate_python(info["providers"]),
        "capacity": TypeAdapter(int).validate_python(info["capacity"]),
        "retention_hours": TypeAdapter(int).validate_python(info["retention_hours"]),
        "expires_at": TypeAdapter(float).validate_python(info["expires_at"]),
        "budget": budget.model_dump(),
        "store": "keychain" if args.keychain else "file-0600",
        "permissions": PERMISSIONS,
    }
    if "policy_sha256" not in info:
        raise ReplayError(
            "update_required", "This controller cannot confirm the organization policy.", 426
        )
    receipt = {
        "review": public,
        "code": code,
        "scope": scope,
        "device": device,
        "policy_sha256": TypeAdapter(Digest).validate_python(info["policy_sha256"]),
    }
    write_json(root / "enrollment.json", receipt)
    return {**public, "confirmation": confirmation(receipt)}


def confirmation(receipt):
    return digest(json.dumps(receipt, sort_keys=True))[:12]


def connect(root, confirm):
    check_home(root)
    pending = root / "registration.json"
    invitation = root / "enrollment.json"
    identity = root / "identity.json"
    if identity.is_symlink() or identity.exists():
        raise ReplayError("already_registered", "Worker already registered.")
    receipt = private_json(invitation)
    if not confirm or not hmac.compare_digest(confirmation(receipt), confirm):
        raise ReplayError(
            "confirmation_required",
            "Review the organization and budget, then use --confirm with the displayed value.",
            409,
        )
    public = receipt["review"]
    device = machine_tag(receipt["scope"])
    if device != receipt["device"]:
        raise ReplayError(
            "identity_mismatch", "Complete registration on the original machine.", 409
        )
    fields = {
        "url": endpoint(public["origin"]),
        "organization": public["organization"],
        "protocol": PROTOCOL,
        "device": device,
        "scope": receipt["scope"],
        "budget": public["budget"],
    }
    staged = vault.candidate(pending, fields, public["store"] == "keychain")
    if any(staged.get(k) != v for k, v in fields.items()):
        raise ReplayError("identity_mismatch", "Complete the original registration first.", 409)
    token = vault.secret(staged)
    try:
        with httpx.Client(base_url=fields["url"] + "/v1/worker/", trust_env=False) as http:
            headers = {"Authorization": "Bearer " + token}
            probe = http.get("identity", headers=headers)
            if probe.status_code == 401:
                response = http.post(
                    "register",
                    json={
                        "code": TypeAdapter(Token).validate_python(receipt["code"]),
                        "name": public["name"],
                        "protocol": PROTOCOL,
                        "fingerprint": digest(token),
                        "hardware": {
                            "organization": fields["organization"],
                            "device": device,
                            "budget": fields["budget"],
                            "policy_sha256": receipt["policy_sha256"],
                        },
                    },
                )
                if response.status_code in (401, 409, 426) and response.json().get("error", {}).get(
                    "code"
                ) in (
                    "invalid_code",
                    "device_registered",
                    "organization_changed",
                    "update_required",
                ):
                    # Only discard a rejected candidate after checking for a lost commit.
                    probe = http.get("identity", headers=headers)
                    if probe.status_code == 401:
                        vault.erase(staged)
                        pending.unlink()
                        check(response)
                else:
                    check(response)
                    probe = http.get("identity", headers=headers)
            check(probe)
            who = probe.json()
    except httpx.HTTPError as e:
        raise network_error(e) from e
    if who.get("organization") != fields["organization"] or who.get("managed") is not True:
        raise ReplayError(
            "identity_mismatch", "The server did not confirm the requested association.", 409
        )
    wid = TypeAdapter(Identifier).validate_python(who["id"])
    write_json(identity, {**staged, "id": wid})
    invitation.unlink(missing_ok=True)
    pending.unlink(missing_ok=True)
    return {
        "id": wid,
        "organization": fields["organization"],
        "protocol": PROTOCOL,
        "managed": True,
    }


def describe(review):
    b = Budget.model_validate(review["budget"])
    days = ["lun", "mar", "mer", "jeu", "ven", "sam", "dim"]
    plan = " ".join(days[d - 1] for d in b.days)
    power = "sur secteur" if b.power == "ac" else f"batterie au-dessus de {b.battery_floor} %"
    vault_name = "trousseau système" if review["store"] == "keychain" else "fichier privé 0600"
    return "\n".join(
        [
            "",
            f"Associer {review['name']} à {review['organization_name']}",
            review["origin"] + " · " + review["organization"],
            f"Organisation · {review['capacity']} places · conservation {review['retention_hours']} h",
            "Moteurs autorisés · " + (", ".join(review["providers"]) or "aucun"),
            f"Clé locale · {vault_name}",
            "",
            "Plafonds de réservation sur ce poste",
            f"{b.sessions} session(s) · {b.cpu} cœurs · {b.memory_mib} Mio de RAM · {b.disk_mib} Mio de disque",
            f"Réserve libre {b.reserve_mib} Mio · transferts {b.network_mib_s} Mio/s",
            f"{plan} · {b.start} – {b.end} · {b.timezone}",
            f"{b.active_minutes} min actives par jour · {power}",
            "Une session commencée peut se terminer après la plage choisie.",
            "",
            *("• " + text for text in review["permissions"]),
            "",
            "Confirmation · " + review["confirmation"],
        ]
    )


def setup(root, args):
    review = plan(root, args)
    if args.json or not sys.stdin.isatty():
        return review
    print(describe(review))
    confirm = input(
        "Recopiez les 12 caractères pour autoriser le poste, ou Entrée pour quitter > "
    ).strip()
    if not confirm:
        return {"registered": False, "expires_at": review["expires_at"]}
    return connect(root, confirm)


def change_budget(root, path):
    check_home(root)
    identity = root / "identity.json"
    current = private_json(identity)
    if not current.get("device"):
        raise ReplayError("legacy_worker", "Re-enrol the worker with an owner policy first.")
    if path:
        vault.require_settled(root)
        current["budget"] = budget_file(path).model_dump()
        write_json(identity, current)
    return {"budget": current["budget"]}


def pause(root, stop):
    check_home(root)
    flag = root / "paused"
    if stop:
        write_json(flag, {"since": time.time()})
    else:
        flag.unlink(missing_ok=True)
    return {"paused": stop, "existing_leases": "continue", "server_drain": "unchanged"}


def redirect(root, url, confirm):
    """Move a paused worker to an independently authenticated private tunnel."""
    from urllib.parse import urlsplit

    from ..config import loopback

    check_home(root)
    vault.require_settled(root)
    path = root / "identity.json"
    current = private_json(path)
    if not url or not loopback(urlsplit(endpoint(url)).hostname):
        raise ReplayError("private_origin", "Provide --url for the verified local worker tunnel.")
    if not (root / "paused").is_file() or not confirm or current.get("id") != confirm:
        raise ReplayError(
            "confirmation_required",
            "Pause and stop this worker. Confirm its current ID with --confirm.",
            409,
        )
    if not current.get("device") or machine_tag(current["scope"]) != current["device"]:
        raise ReplayError(
            "identity_mismatch", "Use the original managed worker and its journal.", 409
        )
    if (root / "status.json").exists():
        state = private_json(root / "status.json")
        if any(state.get(field) for field in ("active", "starting", "pending_uploads")):
            raise ReplayError(
                "worker_busy", "Settle active leases and uploads before redirecting.", 409
            )
    origin = endpoint(url)
    try:
        with httpx.Client(
            base_url=origin + "/v1/", trust_env=False, follow_redirects=False, timeout=10
        ) as http:
            # Always check the channel *without* credentials first. This cannot
            # replace verifying the SSH host key or the private transport itself.
            if (
                http.get("health").status_code != 403
                or http.get("worker/identity").status_code != 401
            ):
                raise ReplayError("wrong_channel", "Verify the dedicated worker listener.", 403)
            res = http.get(
                "worker/identity", headers={"Authorization": "Bearer " + vault.secret(current)}
            )
            check(res)
            who = res.json()
    except httpx.HTTPError as exc:
        raise network_error(exc) from exc
    if who.get("managed") is not True or any(
        who.get(k) != current[k] for k in ("organization", "id")
    ):
        raise ReplayError("identity_mismatch", "The destination did not confirm this worker.", 409)
    write_json(path, {**current, "url": origin})
    return {
        "id": confirm,
        "organization": current["organization"],
        "origin": origin,
        "paused": True,
    }
