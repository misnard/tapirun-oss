"""Retire one owned worker. Never walk or erase a user's SDK, images or device registry."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import stat
from argparse import Namespace

import httpx

from ..client import check, network_error
from ..common import SESSION_ID, ReplayError
from ..config import endpoint
from . import service, vault
from .cli import private_json, write_json
from .setup import check_home, machine_tag
from .store import exclusive

ROOT_FILES = {
    "owner.json",
    "service.lock",
    "service.sha256",
    "status.json",
    "identity.json",
    "registration.json",
    "worker.log",
    "paused",
    "enrollment.json",
    "retired.json",
    "receipts.sqlite",
    "receipts.sqlite-shm",
    "receipts.sqlite-wal",
}
FOLDERS = {
    "outbox",
    "mobile",
    "mobile/sessions",
    "compute",
    "compute/machines",
    "compute/interrupted",
}
FILES = {"mobile/daemon.lock", "compute/identity.key", "compute/node.lock"}


def refused():
    return ReplayError(
        "foreign_data",
        "Unrecognized files or unfinished work. Nothing outside Tapirun will be removed.",
        409,
    )


def busy():
    return ReplayError(
        "worker_busy",
        "Pause admissions and finish all leases, receipts and uploads before removal.",
        409,
    )


def inventory(root, wid):
    """Return exact paths and inodes. Never recursively delete an entire directory."""
    entries = {}
    folders = {}
    device = root.stat().st_dev
    for p in root.rglob("*"):
        st = p.lstat()
        if st.st_uid != os.getuid() or st.st_dev != device or p.is_symlink():
            raise refused()
        rel = p.relative_to(root)
        if stat.S_ISDIR(st.st_mode):
            if not (
                str(rel) in FOLDERS
                or (
                    len(rel.parts) in (3, 4)
                    and rel.parts[:2] == ("mobile", "sessions")
                    and SESSION_ID.fullmatch(rel.parts[2])
                    and (len(rel.parts) == 3 or rel.name == "files")
                )
            ):
                raise refused()
            folders[p] = st.st_ino
        elif stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
            entries[p] = st.st_ino
        else:
            raise refused()
    known = set()
    journal = root / "receipts.sqlite"
    if journal in entries:
        with contextlib.closing(sqlite3.connect(journal.as_uri() + "?mode=ro", uri=True)) as db:
            if db.execute("SELECT worker FROM binding WHERE slot=1").fetchone() != (wid,):
                raise refused()
            if (
                db.execute("SELECT 1 FROM receipts WHERE acknowledged IS NULL").fetchone()
                or db.execute("SELECT 1 FROM publications WHERE uploaded IS NULL").fetchone()
            ):
                raise busy()
            known.update(
                db.execute("SELECT sid,name,sha FROM publications WHERE uploaded IS NOT NULL")
            )
    for p in entries:
        rel = p.relative_to(root)
        if str(rel) in FILES | ROOT_FILES:
            continue
        if rel.parent.parts == ("compute", "interrupted") and SESSION_ID.fullmatch(p.name):
            data = private_json(p)
            if data.get("owner", {}).get("session") == p.name:
                continue
        if rel.parts[:2] != ("mobile", "sessions") or len(rel.parts) < 4:
            raise refused()
        sid = rel.parts[2]
        if len(rel.parts) == 4 and p.name in ("state.json", "timeline.jsonl"):
            continue
        if len(rel.parts) == 5 and rel.parts[3] == "files":
            with p.open("rb") as stream:
                sha = hashlib.file_digest(stream, "sha256").hexdigest()
            if (sid, p.name, sha) in known:
                continue
        raise refused()
    receipt = root / "retired.json"
    retired = private_json(receipt) if receipt in entries else {}
    for p, inode in folders.items():
        if p.parent == root / "mobile/sessions":
            info = p / "state.json"
            if info not in entries:
                # The only time a destroyed session can lose its state file
                # is just before rmdir. Never infer ownership from an empty
                # directory or a matching session name alone.
                if (
                    wid
                    and retired.get("id") == wid
                    and retired.get("sessions", {}).get(p.name) == inode
                    and not any(p.iterdir())
                ):
                    continue
                raise refused()
            data = json.loads(info.read_bytes())
            if data["state"] != "destroyed" or data["id"] != p.name:
                raise busy()
    return entries, folders


def retire(identity):
    url = endpoint(identity["url"]) + "/v1/worker/"
    headers = {"Authorization": "Bearer " + vault.secret(identity)}
    try:
        with httpx.Client(base_url=url, headers=headers, trust_env=False) as http:
            response = http.post("retire")
            check(response)
            if (
                response.json() != {"id": identity["id"], "retired": True}
                or http.get("identity").status_code != 401
            ):
                raise ReplayError(
                    "retirement_pending", "Could not confirm revocation on this control plane.", 409
                )
    except httpx.HTTPError as e:
        raise network_error(e) from e


def remove(root, confirm):
    check_home(root)
    with exclusive(root):
        vault.require_settled(root)
        present = service.installed(root)
        if not present and (root / "service.sha256").exists():
            raise ReplayError(
                "foreign_service", "Check the original user service directory first.", 409
            )
        receipt = root / "retired.json"
        identity_path = root / "identity.json"
        identity = private_json(identity_path) if identity_path.exists() else {}
        wid = identity.get("id")
        if not wid and receipt.exists():
            wid = private_json(receipt)["id"]
        if not wid and (root / "registration.json").exists():
            raise ReplayError(
                "registration_pending", "Resolve the pending registration first.", 409
            )
        if confirm != (wid or "cancel"):
            raise ReplayError(
                "confirmation_required",
                "Use --confirm with the worker ID, or cancel for an unpaired setup.",
                409,
            )
        if identity and machine_tag(identity["scope"]) != identity["device"]:
            raise refused()
        _, folders = inventory(root, wid)
        if receipt.exists() and private_json(receipt).get("id") != wid:
            raise refused()
        if identity:
            # A local receipt alone cannot establish that a live credential
            # was revoked. The server can confirm the same retirement twice.
            retire(identity)
            sessions = {
                p.name: inode
                for p, inode in folders.items()
                if p.parent == root / "mobile/sessions"
            }
            write_json(
                receipt,
                {"id": wid, "keychain": identity.get("keychain"), "sessions": sessions},
            )
        if present:
            service.manage(root, Namespace(verb="uninstall"))
        if service.installed(root):
            raise refused()
        entries, folders = inventory(root, wid)
        if identity and "keychain" in identity:
            # Hand off the keychain reference before erasing the key. A restart
            # between the two steps can still finish removing the original item.
            if identity_path.lstat().st_ino != entries.pop(identity_path):
                raise refused()
            identity_path.unlink()
        if wid:
            vault.erase(private_json(receipt))
        # Delete children before parents. Keep the state file until all its
        # siblings are gone and the retirement receipt until the tree is empty.
        last = ["receipts.sqlite", "identity.json", "retired.json", "service.lock", "owner.json"]
        for p, inode in sorted(
            (entries | folders).items(),
            key=lambda item: (
                last.index(item[0].name)
                if item[0].parent == root and item[0].name in last
                else -len(item[0].parts),
                item[0].name == "state.json",
            ),
        ):
            if not p.exists() and p.name in {
                "service.sha256",
                "receipts.sqlite-shm",
                "receipts.sqlite-wal",
            }:
                continue
            if p.lstat().st_ino != inode:
                raise refused()
            if p in folders:
                p.rmdir()
            else:
                p.unlink()
        root.rmdir()
    return {
        "removed": True,
        "revoked": bool(wid),
        "service_removed": present,
        "local_files": len(entries),
        "central_results": "unchanged",
        "sdk_and_images": "unchanged",
    }
