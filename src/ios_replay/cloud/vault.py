"""Private credentials. macOS Keychain and Linux Secret Service are explicit opt-ins."""

from __future__ import annotations

import ctypes as c
import os
import shutil
import subprocess
import sys
from pathlib import Path

from pydantic import TypeAdapter

from ..common import ReplayError
from ..compute import Identifier
from .protocol import Token, key, uid

SERVICE = "dev.stackbrd.worker"


def denied():
    return ReplayError(
        "vault_unavailable",
        "Unlock the login keychain or Secret Service and allow access. No file fallback was used.",
        409,
    )


def mac(action, account, value, *, keychain=None):
    # The Security framework accepts bytes in memory. The security CLI would
    # expose the password in argv. Never update an existing item by name.
    sec = c.CDLL("/System/Library/Frameworks/Security.framework/Security")
    cf = c.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    service, name = SERVICE.encode(), account.encode()
    args = (keychain, len(service), service, len(name), name)
    if action == "put":
        secret = value.encode()
        if sec.SecKeychainAddGenericPassword(*args, len(secret), secret, None):
            raise denied()
        return
    item, data, size = c.c_void_p(), c.c_void_p(), c.c_uint32()
    result = sec.SecKeychainFindGenericPassword(*args, c.byref(size), c.byref(data), c.byref(item))
    if result == -25300 and action == "delete":
        return
    if result:
        raise denied()
    try:
        if action == "get":
            return c.string_at(data, size.value).decode("ascii")
        if sec.SecKeychainItemDelete(item):
            raise denied()
    finally:
        sec.SecKeychainItemFreeContent(None, data)
        cf.CFRelease(item)


def linux(action, account, value):
    binary = shutil.which("secret-tool")
    if not binary:
        raise denied()
    verbs = {"put": ["store", "--label=Tapirun worker"], "get": ["lookup"], "delete": ["clear"]}
    result = subprocess.run(
        [binary, *verbs[action], "service", SERVICE, "account", account],
        input=value.encode(),
        capture_output=True,
        timeout=30,
    )
    if result.returncode:
        # libsecret returns 1 without a message when no matching item remains.
        if action == "delete" and result.returncode == 1 and not result.stderr:
            return
        raise denied()
    if action == "get":
        return result.stdout.strip().decode("ascii")


def vault(action, account, value=""):
    TypeAdapter(Identifier).validate_python(account)
    try:
        if sys.platform == "darwin":
            return mac(action, account, value)
        if sys.platform.startswith("linux"):
            return linux(action, account, value)
    except (OSError, UnicodeError, subprocess.SubprocessError) as exc:
        raise denied() from exc
    raise denied()


def secret(data):
    value = vault("get", data["keychain"]) if "keychain" in data else data.get("token")
    return TypeAdapter(Token).validate_python(value)


def erase(data):
    if account := data.get("keychain"):
        vault("delete", account)


def stage(path: Path, fields: dict, secure: bool):
    from .cli import write_json

    value = key()
    if secure:
        record = {**fields, "keychain": uid()}
        # No request can use this candidate before the second durable write.
        write_json(path, {**record, "preparing": True})
        vault("put", record["keychain"], value)
        if secret(record) != value:
            raise denied()
    else:
        record = {**fields, "token": value}
    write_json(path, record)
    return record


def candidate(path: Path, fields, secure):
    from .cli import private_json

    if path.exists() or path.is_symlink():
        data = private_json(path)
        if not data.get("preparing"):
            return data
        erase(data)
        path.unlink()
    return stage(path, fields, secure)


def require_settled(root):
    pending = root / "rotation.json"
    if pending.exists() or pending.is_symlink():
        raise ReplayError(
            "rotation_pending",
            "Complete the interrupted key rotation with worker rotate before continuing.",
            409,
        )


def rotate(root, old):
    import httpx

    from ..client import check, network_error
    from ..config import endpoint
    from .protocol import digest

    pending = root / "rotation.json"
    fields = {k: v for k, v in old.items() if k not in ("token", "keychain")}
    newer = candidate(pending, fields, "keychain" in old)
    if any(newer.get(k) != v for k, v in fields.items()):
        raise ReplayError("identity_mismatch", "Check the staged worker identity.", 409)
    url = endpoint(old["url"]) + "/v1/worker/"
    try:
        with httpx.Client(base_url=url, trust_env=False) as http:
            value = secret(newer)
            auth = {"Authorization": "Bearer " + value}
            probe = http.get("identity", headers=auth)
            if probe.status_code == 401:
                check(
                    http.post(
                        "rotate",
                        headers={"Authorization": "Bearer " + secret(old)},
                        json={"fingerprint": digest(value)},
                    )
                )
                probe = http.get("identity", headers=auth)
            check(probe)
            if any(probe.json().get(k) != old[k] for k in ("id", "organization")):
                raise ReplayError("identity_mismatch", "Check the staged worker identity.", 409)
    except httpx.HTTPError as e:
        raise network_error(e) from e
    # A crash after retiring the old item can resume using the staged item.
    erase(old)
    os.replace(pending, root / "identity.json")
    return {"id": old["id"], "rotated": True}
