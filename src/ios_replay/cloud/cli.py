"""Private setup. Never take credentials on argv or print a permanent key."""

from __future__ import annotations

import asyncio
import getpass
import json
import os
import stat
import sys
import tempfile
from pathlib import Path

import httpx
from pydantic import TypeAdapter

from ..client import Client, check, network_error
from ..common import ReplayError
from ..compute import Identifier
from ..config import endpoint
from .protocol import PROTOCOL, Name, Token, digest, key


def configure(sub):
    invite = sub.add_parser("invite", help="prepare a one-use delegated invitation and signed kit")
    invite.add_argument("--name", required=True)
    invite.add_argument("--client-origin", required=True)
    invite.add_argument("--packages", type=Path, required=True)
    invite.add_argument("--fingerprint", required=True)
    invite.add_argument("--code-file", type=Path, required=True)
    invite.add_argument(
        "--lifetime", type=int, default=3600, help="delegation seconds, at most 86400"
    )
    invite.add_argument("--expires-in", type=int, default=3600, help="time to accept, in seconds")
    invite.add_argument("--target", choices=("linux-arm64", "linux-x86_64", "macos-arm64"))
    for action in ("join", "leave"):
        guest = sub.add_parser(action, help=f"{action} a private team with one MCP server")
        guest.add_argument("--agent", choices=("codex", "claude"))
        guest.add_argument("--profile", type=Path, help="agent configuration directory")
        if action == "join":
            guest.add_argument(
                "--mission-wait", type=int, default=40, help="MCP wait per call (0–480 seconds)"
            )
            guest.add_argument("--invitation", type=Path, default=Path("."))
            guest.add_argument("--code-file", type=Path)
            guest.add_argument("--fingerprint", required=True)
    beta = sub.add_parser("beta", help="operate a private, signed, isolated installation")
    beta.add_argument(
        "verb",
        choices=(
            "init",
            "adopt",
            "maintain",
            "publish",
            "deploy",
            "finish",
            "status",
            "abort",
            "resume",
            "rollback",
            "stop",
            "start",
            "supervise",
            "prepare-move",
            "export-move",
            "import-move",
        ),
    )
    mode = beta.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="preview beta maintain (default)")
    mode.add_argument("--apply", action="store_true", help="perform verified beta maintenance")
    beta.add_argument("--key-sha256", help="SHA-256 of the separately approved public PEM")
    beta.add_argument("--port", type=int, default=18770)
    beta.add_argument("--worker-port", type=int, default=18771)
    beta.add_argument("--client-port", type=int, default=18772)
    beta.add_argument("--organization", default="Studio")
    beta.add_argument("--owner", default="Owner")
    beta.add_argument("--release", type=Path, help="Extracted, signed release root")
    beta.add_argument("--revision", help="Full requested Git commit")
    beta.add_argument("--proof", type=Path, help="Private receipt returned by tapirun probe")
    beta.add_argument("--from-volume", type=Path, help="Drained, stopped 0.6.1 controller")
    beta.add_argument("--owner-key", type=Path, help="Current owner credential file for adoption")
    beta.add_argument(
        "--client-origin", help="Private loopback origin as seen by the remote client"
    )
    beta.add_argument("--recipient", type=Path, help="Public ticket from beta prepare-move")
    beta.add_argument("--archive", type=Path, help="Encrypted file from beta export-move")
    beta.add_argument("--sha256", help="Independently confirmed ticket or transfer SHA-256")
    probe = sub.add_parser("probe", help="check the candidate via the tester's private origin")
    probe.add_argument("--revision", required=True)
    control = sub.add_parser("control", help="initialize or run the private control plane")
    control.add_argument(
        "verb", choices=("init", "start", "backup", "restore", "rollback", "export-091")
    )
    control.add_argument("--from-backup", type=Path)
    control.add_argument("--sha256")
    control.add_argument("--port", type=int, default=8770)
    control.add_argument("--worker-port", type=int, help="Separate loopback port for workers")
    control.add_argument("--client-port", type=int, help="Separate loopback port for testers")
    control.add_argument("--approved-builds", type=Path, help="Approved mobile builds (JSON)")
    control.add_argument(
        "--console", type=Path, help="serve a compiled Tapirun console from this loopback origin"
    )
    control.add_argument("--packages", type=Path, help="Signed, private installer directory")
    control.add_argument("--key-sha256", help="Independent SHA-256 pin for the signing public key")
    control.add_argument("--organization", default="Studio")
    control.add_argument("--owner", default="Owner")
    worker = sub.add_parser("worker", help="manage one outbound worker")
    worker.add_argument(
        "verb",
        choices=(
            "inspect",
            "setup",
            "connect",
            "redirect",
            "budget",
            "pause",
            "resume",
            "support",
            "remove",
            "install",
            "login",
            "register",
            "rotate",
            "start",
            "status",
            "stop",
            "uninstall",
        ),
    )
    worker.add_argument("--name", default="Atelier")
    worker.add_argument("--budget", type=Path, help="Owner admission policy (JSON)")
    worker.add_argument(
        "--confirm", help="Confirmation displayed by setup, or worker ID for removal"
    )
    worker.add_argument(
        "--keychain", action="store_true", help="Require macOS Keychain or Secret Service"
    )
    worker.add_argument("--code-file", type=Path)
    worker.add_argument("--image", type=Path)
    worker.add_argument("--sha256")
    worker.add_argument("--no-mobile", action="store_true")
    worker.add_argument("--foreground", action="store_true")
    hosts = sub.add_parser("hosts")
    hosts.add_argument(
        "verb",
        nargs="?",
        choices=("list", "describe", "code", "pairing", "drain", "resume", "revoke"),
        default="list",
    )
    hosts.add_argument("id", nargs="?")
    invite_google = sub.add_parser("invite-google", help="prepare a single-use Google invitation")
    invite_google.add_argument("--email", required=True)
    invite_google.add_argument("--role", choices=("developer", "viewer"), default="developer")
    invite_google.add_argument("--code-file", type=Path, required=True)
    sub.add_parser("whoami")
    sub.add_parser("first-result", help="run a pilot VM and verify its retained file")
    sub.add_parser("login").add_argument("--token-file", type=Path)
    sub.add_parser("logout")
    sub.add_parser("incidents", help="worker interruptions and affected missions").add_argument(
        "--worker"
    )
    for cmd in ("capacity", "health", "images", "sessions", "history", "deployment"):
        sub.add_parser(cmd)
    for cmd in ("cancel", "job"):
        sub.add_parser(cmd).add_argument("id")
    execute = sub.add_parser("exec")
    execute.add_argument("id")
    execute.add_argument("line")
    execute.add_argument("--timeout", type=int, default=60)


def folder(kind):
    return (
        Path(os.getenv(f"TAPIRUN_{kind.upper()}_HOME", f"~/.stackbrd/{kind}"))
        .expanduser()
        .absolute()
    )


def save(path: Path, text):
    with path.open("x") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(text + "\n")
        f.flush()
        os.fsync(f.fileno())


def write_json(path: Path, data):
    prefix = ".tapirun-live-" if path.name == "live.json" else ".tapirun-"
    fd, filename = tempfile.mkstemp(dir=path.parent, prefix=prefix)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(data, stream, allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(filename, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(filename).unlink(missing_ok=True)


def private_bytes(path: Path) -> bytes:
    """Validate the open descriptor, including non-regular files and hard links."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise ReplayError("private_file", "Use a private 0600 file.") from exc
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_mode & 0o077
            or st.st_uid != os.getuid()
            or st.st_nlink != 1
        ):
            raise ReplayError("private_file", "Use a private 0600 file.")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read()
    finally:
        os.close(fd)


def read_secret(path: Path | None, label):
    if path:
        text = private_bytes(path).decode("utf-8").strip()
    elif sys.stdin.isatty():
        text = getpass.getpass(label + ": ")
    else:
        text = sys.stdin.readline().strip()
    return TypeAdapter(Token).validate_python(text)


def private_json(path):
    return json.loads(private_bytes(path))


def register_worker(root, args):
    # A lost 201 does not mean the invitation is still valid. Keep the candidate
    # key through a crash and check its identity before sending another request.
    identity = root / "identity.json"
    invitation = root / "enrollment.json"
    pending = root / "registration.json"
    if identity.is_symlink() or identity.exists():
        raise ReplayError("already_registered", "Worker already registered.")
    result = None
    try:
        if pending.exists() or pending.is_symlink():
            candidate = private_json(pending)
            url = endpoint(candidate["url"])
            token = TypeAdapter(Token).validate_python(candidate["token"])
            probe = httpx.get(
                url + "/v1/worker/identity",
                headers={"Authorization": "Bearer " + token},
                trust_env=False,
            )
            if probe.status_code != 401:
                check(probe)
                result = probe.json()
        else:
            url, token = None, key()
        if result is None:
            if args.code_file:
                origin = endpoint(
                    args.url or os.getenv("IOS_REPLAY_URL") or "http://127.0.0.1:8770"
                )
                code = read_secret(args.code_file, "Registration code")
            else:
                conf = private_json(invitation)
                origin = endpoint(conf["url"])
                code = TypeAdapter(Token).validate_python(conf["code"])
            if url is not None and origin != url:
                raise ReplayError(
                    "registration_pending",
                    "Complete the pending registration on its original control plane.",
                    409,
                )
            name = TypeAdapter(Name).validate_python(args.name)
            url = origin
            write_json(pending, {"url": url, "token": token})
            response = httpx.post(
                url + "/v1/worker/register",
                json={
                    "name": name,
                    "code": code,
                    "fingerprint": digest(token),
                    "protocol": PROTOCOL,
                },
                trust_env=False,
            )
            check(response)
            result = response.json()
    except httpx.HTTPError as error:
        raise network_error(error) from error
    public = {
        field: TypeAdapter(Identifier).validate_python(result.get(field))
        for field in ("id", "organization")
    }
    public["protocol"] = PROTOCOL
    write_json(identity, {**public, "url": url, "token": token})
    invitation.unlink(missing_ok=True)
    pending.unlink(missing_ok=True)
    return public


def execute(args):
    if args.command == "beta":
        from .beta import operator

        return operator.execute(args, folder("beta"))
    if args.command == "probe":
        from .beta import probe

        return probe.execute(args)
    if args.command in ("login", "logout"):
        from ..common import home

        os.umask(0o077)
        path = home() / "cloud-login.json"
        if args.command == "logout":
            path.unlink(missing_ok=True)
            return {"logged_out": True}
        url = endpoint(args.url or os.environ.get("IOS_REPLAY_URL") or "http://127.0.0.1:8770")
        value = read_secret(args.token_file, "Client key")
        try:
            response = httpx.get(
                url + "/v1/whoami", headers={"Authorization": "Bearer " + value}, trust_env=False
            )
            check(response)
            who = response.json()
        except httpx.HTTPError as e:
            raise network_error(e) from e
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_json(path, {"url": url, "token": value})
        return {"url": url, **who}
    if args.command == "whoami":
        with Client(args.url) as client:
            return client.request("GET", "whoami")
    if args.command == "hosts":
        with Client(args.url) as client:
            if args.verb in {"code", "pairing"}:
                r = client.request(
                    "POST", "hosts/pairing" if args.verb == "pairing" else "hosts/codes"
                )
                if args.output:
                    save(args.output, r.pop("code"))
                    r["file"] = str(args.output)
                return r
            if args.verb in ("drain", "resume", "revoke"):
                from ..client import session_id

                return client.request("POST", f"hosts/{session_id(args.id)}/{args.verb}")
            if args.verb == "describe":
                from ..client import session_id

                return client.request("GET", "hosts/" + session_id(args.id))
            return client.request("GET", "hosts")

    from .store import Store, exclusive, private

    os.umask(0o077)
    if args.command == "control" and args.verb in {"backup", "restore", "rollback", "export-091"}:
        from .recovery import backup, export_091, restore, rollback

        root = folder("control")
        if args.verb == "export-091" and args.output:
            return export_091(root, args.output)
        if args.verb == "rollback" and args.output:
            return rollback(root, args.output)
        if args.verb == "backup" and args.output:
            return backup(root, args.output)
        if args.verb == "restore" and args.from_backup and args.sha256:
            return restore(args.from_backup, root, args.sha256)
        raise ReplayError(
            "usage", "Backup and rollback need --output. Restore needs --from-backup and --sha256."
        )
    if args.command == "worker" and args.verb in ("inspect", "support"):
        from .inspection import inspect_host

        return inspect_host(
            folder("worker"), args.image, args.sha256, support=args.verb == "support"
        )
    if args.command == "worker" and args.verb == "status" and not folder("worker").exists():
        from .service import status

        return status(folder("worker"))
    root = private(folder(args.command))
    if args.command == "control":
        if args.verb == "start":
            from .api import serve
            from .ingress import Approved, Listeners

            listeners = None
            if args.worker_port is not None or args.client_port is not None:
                listeners = Listeners(args.port, args.worker_port, args.client_port)
            builds = (
                Approved.model_validate_json(args.approved_builds.read_bytes())
                if args.approved_builds
                else None
            )
            return serve(
                root,
                args.port,
                args.console,
                packages=args.packages,
                pin=args.key_sha256,
                listeners=listeners,
                approved=builds,
            )
        from .identity import organization

        with exclusive(root):
            db = Store(root)
            try:
                with db.write():
                    if db.one("SELECT 1 FROM organizations"):
                        raise ReplayError(
                            "already_initialized", "Control plane already initialized.", 409
                        )
                    org, value = organization(
                        db,
                        TypeAdapter(Name).validate_python(args.organization),
                        TypeAdapter(Name).validate_python(args.owner),
                    )
                    path = args.output or root / "owner.key"
                    save(path, value)
                return {"organization": org, "file": str(path)}
            finally:
                db.db.close()

    from . import setup, vault
    from .service import installed, manage

    if args.verb == "start":
        vault.require_settled(root)
    if args.verb in ("setup", "connect", "budget", "redirect"):
        with exclusive(root):
            if args.verb == "redirect":
                return setup.redirect(root, args.url, args.confirm)
            if args.verb == "setup":
                return setup.setup(root, args)
            if args.verb == "connect":
                return setup.connect(root, args.confirm)
            return setup.change_budget(root, args.budget)
    if args.verb in ("pause", "resume"):
        return setup.pause(root, args.verb == "pause")
    if args.verb == "remove":
        from .removal import remove

        return remove(root, args.confirm)
    if args.verb in ("login", "register") and (root / "owner.json").exists():
        raise ReplayError(
            "managed_worker", "Use worker setup and worker connect in this directory.", 409
        )

    if args.verb in {"install", "status", "stop", "uninstall"} or (
        args.verb == "start" and not args.foreground and installed(root)
    ):
        return manage(root, args)
    identity = root / "identity.json"
    code_file = root / "enrollment.json"
    if args.verb == "login":
        code = read_secret(args.code_file, "One-time registration code")

        write_json(
            code_file,
            {
                "code": code,
                "url": endpoint(args.url or os.getenv("IOS_REPLAY_URL") or "http://127.0.0.1:8770"),
            },
        )
        return {"ready": True}
    if args.verb == "register":
        with exclusive(root):
            return register_worker(root, args)
    if args.verb == "rotate":
        with exclusive(root):
            return vault.rotate(root, private_json(identity))
    from .worker import start

    return asyncio.run(start(root, args.image, args.sha256, not args.no_mobile))


def size(value):
    import re

    match = re.fullmatch(r"([1-9][0-9]{0,8})([MG](?:i?B)?)?", value, re.IGNORECASE)
    if not match:
        raise ReplayError("usage", "Use MiB or GiB, for example 1024MiB or 1GB.")
    return int(match[1]) * (1024 if (match[2] or "").lower().startswith("g") else 1)


def allocate_options(parser):
    for option in ("host", "arch", "image", "project", "idempotency-key"):
        parser.add_argument("--" + option)
    parser.add_argument("--cpu", type=int)
    parser.add_argument("--memory", type=size, dest="memory_mib")
    parser.add_argument("--disk", type=size, dest="disk_mib")
    parser.add_argument("--priority", type=int)
    parser.add_argument("--enqueue", action="store_true")


def create(client, args, spec):
    from .protocol import Placement

    extra = {
        k: getattr(args, k)
        for k in ("host", "arch", "image", "project", "cpu", "memory_mib", "disk_mib", "priority")
        if getattr(args, k) is not None
    }
    if not extra and not args.enqueue:
        return client.create(spec, idempotency_key=args.idempotency_key)
    payload = spec.model_dump(exclude_none=True) | extra
    if args.enqueue and not payload["wait_seconds"]:
        payload["wait_seconds"] = 300
    selection = Placement.model_validate(payload)
    if args.enqueue:
        return client.reserve(selection, idempotency_key=args.idempotency_key)
    return client.create(selection, idempotency_key=args.idempotency_key)
