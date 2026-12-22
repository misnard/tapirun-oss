"""One-way offline handover. Never publish live authority while the source can boot."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
import zipfile
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ...common import MIB, SESSION_ID, ReplayError, file_name
from ...config import endpoint, loopback
from ..cli import private_bytes, private_json, read_secret, write_json
from ..identity import principal
from ..ingress import Listeners
from ..protocol import digest, uid
from ..recovery import DATABASE, stage
from ..setup import machine_tag
from ..store import Store, exclusive, private
from . import volumes
from .operator import INSTANCE, STATE, Target
from .release import REVISION, Release, reopen

MAGIC = b"Tapirun/move/1\0"
RETIRED = "retired.json"
INCOMING = "incoming.json"
MOVE = "handover.json"


def check(ok, code="invalid_handover"):
    if not ok:
        raise ReplayError(
            code,
            "Keep admissions closed. Check the stopped source, recipient and fingerprints.",
            409,
        )


def sync(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def binding(root, nonce):
    return {
        "host": machine_tag(digest(nonce)),
        "path": digest(str(root.resolve())),
        "inode": root.stat().st_ino,
        "uid": os.getuid(),
    }


def check_binding(root, cfg):
    if cfg["format"] == 2:
        check(cfg["binding"] == binding(root, cfg["recipient"]), "different_target")
    else:
        check(cfg["format"] == 1, "different_target")


def output(root, path):
    check(
        path
        and not path.exists()
        and not path.is_symlink()
        and root.resolve() not in path.resolve().parents,
        "new_destination_required",
    )
    private(path.absolute().parent)
    return path


def prepare(root, args):
    """The recipient secret never leaves this private, host-bound destination."""
    origin = endpoint(args.client_origin) if args.client_origin else None
    check(origin and loopback(urlsplit(origin).hostname), "private_client_origin_required")
    check(args.release and args.revision and REVISION.fullmatch(args.revision) and args.key_sha256)
    out = output(root, args.output)
    ports = Listeners(args.port, args.worker_port, args.client_port)
    release = Release(args.release, args.key_sha256, args.revision)
    check(release.version.startswith("0.8."), "unsupported_release")
    if not root.exists():
        with stage(root) as tmp:
            for name in ("runtimes", "logs", "scratch", "receipts", "backups"):
                private(tmp / name)
            secret = X25519PrivateKey.generate()
            ticket = {
                "format": 1,
                "nonce": uid(),
                "key": secret.public_key().public_bytes_raw().hex(),
                "pin": release.pin,
                "revision": release.revision,
                "origin_sha256": digest(origin),
            }
            write_json(
                tmp / INCOMING,
                {
                    "binding": binding(tmp, ticket["nonce"])
                    | {"path": digest(str(root.resolve()))},
                    "ticket": ticket,
                    "secret": secret.private_bytes_raw().hex(),
                    "ports": asdict(ports),
                    "release": release.description,
                },
            )
    with exclusive(root), ports.bind():
        check(not (root / INSTANCE).exists() and not (root / RETIRED).exists())
        pending = private_json(root / INCOMING)
        ticket = pending["ticket"]
        check(
            binding(root, ticket["nonce"]) == pending["binding"]
            and pending["release"] == release.description
            and pending["ports"] == asdict(ports)
            and ticket["origin_sha256"] == digest(origin),
            "different_target",
        )
        release.install(root)
        with out.open("xb") as f:
            f.write(json.dumps(ticket, sort_keys=True).encode() + b"\n")
            f.flush()
            os.fsync(f.fileno())
        return {"recipient_sha256": digest(out.read_bytes()), "revision": release.revision}


def transport_key(secret, peer, ticket_hash):
    shared = secret.exchange(X25519PublicKey.from_public_bytes(peer))
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=bytes.fromhex(ticket_hash), info=MAGIC
    ).derive(shared)


def seal(archive, dest, ticket, ticket_hash):
    """Stream AES-GCM. The whole envelope is also pinned by the operator out of band."""
    secret = X25519PrivateKey.generate()
    nonce = os.urandom(12)
    header = MAGIC + secret.public_key().public_bytes_raw() + nonce
    key = transport_key(secret, bytes.fromhex(ticket["key"]), ticket_hash)
    enc = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    enc.authenticate_additional_data(header)
    archive.seek(0)
    with dest.open("x+b") as f:
        f.write(header)
        while chunk := archive.read(MIB):
            f.write(enc.update(chunk))
        f.write(enc.finalize() + enc.tag)
        f.flush()
        os.fsync(f.fileno())
        f.seek(0)
        sha = hashlib.file_digest(f, "sha256").hexdigest()
    sync(dest.parent)
    return sha


def unseal(src, expected, archive, pending):
    check(src and expected and src.is_file() and not src.is_symlink())
    with src.open("rb") as f:
        check(hashlib.file_digest(f, "sha256").hexdigest() == expected, "transfer_checksum")
        f.seek(0)
        header = f.read(len(MAGIC) + 44)
        check(header.startswith(MAGIC) and len(header) == len(MAGIC) + 44)
        size = f.seek(-16, 2) - len(header)
        check(size > 0)
        tag = f.read(16)
        f.seek(len(header))
        secret = X25519PrivateKey.from_private_bytes(bytes.fromhex(pending["secret"]))
        key = transport_key(secret, header[-44:-12], pending["recipient_sha256"])
        dec = Cipher(algorithms.AES(key), modes.GCM(header[-12:], tag)).decryptor()
        dec.authenticate_additional_data(header)
        while size:
            block = f.read(min(size, MIB))
            check(block)
            archive.write(dec.update(block))
            size -= len(block)
        archive.write(dec.finalize())
        archive.seek(0)


def objects(db):
    for row in db.execute("SELECT id,name FROM objects ORDER BY id"):
        check(SESSION_ID.fullmatch(row["id"]))
        yield "objects/" + row["id"] + "/" + file_name(row["name"])


def validate_owner(folder, cfg):
    token = read_secret(folder / "owner.key", None)
    db = Store(folder)
    try:
        who = principal(db, "hash", digest(token)).require("settings")
        check(who.kind == "user" and who.role == "owner" and who.org == cfg["org"])
        check(db.one("SELECT scope FROM controller")[0] == cfg["scope"])
    finally:
        db.db.close()


def pack(archive, folder, db, meta):
    with tempfile.TemporaryDirectory(dir=folder.parent / "scratch") as name:
        image = Path(name) / DATABASE
        with closing(sqlite3.connect(image)) as copy:
            db.backup(copy)
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr(MOVE, json.dumps(meta))
            bundle.write(image, DATABASE)
            for key in ("owner.key", "signing.key"):
                bundle.writestr(key, private_bytes(folder / key))
            for path in objects(db):
                bundle.write(folder / path, path)


def export(root, args):
    """Retiring instance.json also fences the unmodified signed 0.7 operator on reboot."""
    check(args.recipient and args.sha256 and args.revision)
    out = output(root, args.output)
    raw = args.recipient.read_bytes()
    check(len(raw) < 4096 and digest(raw) == args.sha256, "recipient_checksum")
    ticket = json.loads(raw)
    check(
        ticket["format"] == 1
        and SESSION_ID.fullmatch(ticket["nonce"])
        and REVISION.fullmatch(ticket["revision"])
        and re.fullmatch("[0-9a-f]{64}", ticket["origin_sha256"])
    )
    # Reject an invalid public key before fencing the source.
    transport_key(X25519PrivateKey.generate(), bytes.fromhex(ticket["key"]), args.sha256)
    check(root.is_dir() and not root.is_symlink())
    with exclusive(root), exclusive(root / "supervisor"):
        folder = root / "control"
        retired = root / RETIRED
        if retired.exists():
            check(not (root / INSTANCE).exists())
            cfg = private_json(retired)
            check_binding(root, cfg)
            check(cfg["inode"] == root.stat().st_ino)
            state = private_json(root / STATE)
            prior = private_json(root / MOVE)
            check(prior["recipient_sha256"] == args.sha256, "source_retired")
        else:
            target = Target(root)
            state, cfg = target.state, target.config
            check(not target.live() and target.proved(args.revision), "stop_verified_source")
        check(
            state["status"] == "stopped"
            and state["mode"] == "stopped"
            and state["step"] == "idle"
            and state["active"]
            and state["active"] == state.get("good")
            and state["active"]["revision"] == args.revision
            and cfg["pin"] == ticket["pin"],
            "stop_verified_source",
        )
        reopen(state["active"], cfg["pin"])
        check(private_json(folder / "managed.json")["scope"] == cfg["scope"])
        backup = volumes.checkpoint(folder, root / "backups" / state["attempt"])
        with (
            exclusive(folder),
            volumes.reader(folder) as db,
            tempfile.TemporaryFile(dir=root / "scratch") as archive,
        ):
            validate_owner(folder, cfg)
            meta = {
                "recipient_sha256": args.sha256,
                "source": args.revision,
                "org": cfg["org"],
                "scope": cfg["scope"],
                "audit": volumes.audit(folder, db),
                "events_sha256": volumes.signature(db, "SELECT * FROM events ORDER BY seq"),
                "backup_sha256": backup["sha256"],
            }
            pack(archive, folder, db, meta)
            if retired.exists():
                check(prior == meta, "source_changed")
            else:
                write_json(root / MOVE, meta)
                (root / INSTANCE).rename(retired)
                sync(root)
            sha = seal(archive, out, ticket, args.sha256)
    return {"source": "retired", "sha256": sha, "revision": args.revision, "backup": backup}


def unpack(bundle, dest, expected):
    names = bundle.namelist()
    check(
        len(names) == len(set(names))
        and all(f.compress_type == zipfile.ZIP_STORED for f in bundle.infolist())
    )
    meta = json.loads(bundle.read(MOVE))
    check(meta["recipient_sha256"] == expected and REVISION.fullmatch(meta["source"]))

    def extract(name):
        path = dest / name
        private(path.parent)
        with bundle.open(name) as src, path.open("xb") as out:
            shutil.copyfileobj(src, out, MIB)
            out.flush()
            os.fsync(out.fileno())

    for name in (DATABASE, "owner.key", "signing.key"):
        extract(name)
    with volumes.reader(dest) as db:
        paths = set(objects(db))
        check(set(names) == {DATABASE, MOVE, "owner.key", "signing.key", *paths})
        for name in paths:
            extract(name)
        check(volumes.audit(dest, db) == meta["audit"], "recovery_mismatch")
        check(volumes.signature(db, "SELECT * FROM events ORDER BY seq") == meta["events_sha256"])
    validate_owner(dest, meta)
    write_json(dest / "managed.json", {"scope": meta["scope"]})
    write_json(dest / MOVE, meta)
    return meta


def receive(root, args):
    check(root.is_dir() and not root.is_symlink() and args.archive and args.sha256)
    with exclusive(root):
        if (root / INSTANCE).exists():
            active = Target(root)
            check(active.config.get("transfer_sha256") == args.sha256, "different_target")
            (root / INCOMING).unlink(missing_ok=True)
            return active.view()
        check(not (root / RETIRED).exists(), "source_retired")
        pending = private_json(root / INCOMING)
        ticket = pending["ticket"]
        check(binding(root, ticket["nonce"]) == pending["binding"], "different_target")
        pending["recipient_sha256"] = digest(json.dumps(ticket, sort_keys=True).encode() + b"\n")
        ports = Listeners(**pending["ports"])
        with ports.bind():
            release = reopen(pending["release"], ticket["pin"])
            runtime = release.install(root)
            folder = root / "control"
            if not folder.exists():
                with stage(folder) as tmp, tempfile.TemporaryFile(dir=root / "scratch") as archive:
                    unseal(args.archive, args.sha256, archive, pending)
                    with zipfile.ZipFile(archive) as bundle:
                        meta = unpack(bundle, tmp, pending["recipient_sha256"])
                    write_json(tmp / MOVE, meta | {"transfer_sha256": args.sha256})
                sync(root)
            meta = private_json(folder / MOVE)
            check(
                meta["transfer_sha256"] == args.sha256
                and meta["recipient_sha256"] == pending["recipient_sha256"]
            )
            validate_owner(folder, meta)
            with volumes.reader(folder) as db:
                check(
                    volumes.signature(db, "SELECT * FROM events ORDER BY seq")
                    == meta["events_sha256"]
                )
            backup = volumes.checkpoint(folder, root / "backups" / "incoming")
            before = volumes.prove_compatible(folder, root / "scratch", runtime)
            check(before == meta["audit"], "recovery_mismatch")
            # No previous local proof or active release. The new origin must pass a new probe.
            write_json(
                root / STATE,
                {
                    "step": "idle",
                    "status": "ready",
                    "mode": "stopped",
                    "active": None,
                    "generation": uid(),
                    "backup": backup,
                    "comparison": before,
                },
            )
            write_json(
                root / INSTANCE,
                {
                    "format": 2,
                    "org": meta["org"],
                    "scope": meta["scope"],
                    "pin": release.pin,
                    "ports": asdict(ports),
                    "target": f"127.0.0.1:{ports.owner}",
                    "inode": root.stat().st_ino,
                    "binding": pending["binding"],
                    "recipient": ticket["nonce"],
                    "source": meta["source"],
                    "transfer_sha256": args.sha256,
                    "revision": ticket["revision"],
                    "origin_sha256": ticket["origin_sha256"],
                },
            )
            (root / INCOMING).unlink()
            sync(root)
    return Target(root).view()


def execute(args, root):
    try:
        return {"prepare-move": prepare, "export-move": export, "import-move": receive}[args.verb](
            root, args
        )
    except (InvalidTag, KeyError, ValueError, TypeError, zipfile.BadZipFile, sqlite3.Error) as exc:
        raise ReplayError(
            "invalid_handover", "Verify the recipient, encrypted file and stopped history.", 409
        ) from exc
