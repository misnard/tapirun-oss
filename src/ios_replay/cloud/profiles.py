"""Install exactly one user-scoped MCP entry and preserve the rest of the profile."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import tomllib
from pathlib import Path

from ..common import ReplayError
from .protocol import digest


def conflict():
    return ReplayError(
        "profile_conflict",
        "Existing or modified tapirun entry. Keep it or choose a separate agent profile.",
        409,
    )


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise conflict()
    return dict(pairs)


def profile_path(agent: str, folder: Path | None):
    if agent == "codex":
        root = folder or Path(os.environ.get("CODEX_HOME") or "~/.codex")
        name = "config.toml"
    else:
        root = folder or Path(os.environ.get("CLAUDE_CONFIG_DIR") or "~")
        name = ".claude.json"
    return root.expanduser().absolute() / name


def location(agent, profile):
    suffix = digest(str(profile))[:24]
    return Path.home() / ".tapirun" / "guests" / f"{agent}-{suffix}"


def check_parent(path):
    """Apply the same directory checks before accepting an invitation and at write time."""
    try:
        props = path.parent.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(props.st_mode) or props.st_uid != os.getuid() or props.st_mode & 0o022:
        raise ReplayError(
            "profile_conflict",
            "Choose a private agent directory you own, without links or shared write access.",
            409,
        )


def read(path):
    check_parent(path)
    if path.is_symlink():
        raise conflict()
    if not path.exists():
        return None
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        props = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(props.st_mode)
            or props.st_nlink != 1
            or props.st_mode & 0o022
            or props.st_uid != os.getuid()
            or props.st_size > 16 * 1024**2
        ):
            raise conflict()
        return stream.read()


def parse(agent, data):
    try:
        if data is None or not data.strip():
            return {}
        info = (
            tomllib.loads(data.decode())
            if agent == "codex"
            else json.loads(data, object_pairs_hook=unique)
        )
        servers = "mcp_servers" if agent == "codex" else "mcpServers"
        if not isinstance(info, dict) or not isinstance(info.get(servers, {}), dict):
            raise conflict()
        return info
    except (ValueError, RecursionError) as exc:
        raise conflict() from exc


def entry(agent, binary, guest, mission_wait=40):
    server = {"command": str(binary), "args": ["mcp", "--guest", str(guest)]}
    if not 0 <= mission_wait <= 480:
        raise ReplayError("invalid_wait", "Use a mission wait between 0 and 480 seconds.")
    if mission_wait != 40:
        server["args"].extend(["--mission-wait", str(mission_wait)])
        if agent == "codex" and mission_wait > 40:
            server["tool_timeout_sec"] = mission_wait + 60
    if agent == "claude":
        server.update(type="stdio", env={})
    return server


def update(agent, data, server, *, owned=False, remove=False, new_file=False, new_map=False):
    """Pure preflight. Compare parsed results before replacing any live file."""
    original = parse(agent, data)
    key = "mcp_servers" if agent == "codex" else "mcpServers"
    servers = original.get(key, {})
    if not remove:
        for name, value in servers.items():
            if name == "tapirun":
                continue
            if name.casefold() == "tapirun" or (
                isinstance(value, dict)
                and value.get("command") == server["command"]
                and value.get("args") == server["args"]
            ):
                raise conflict()
    if "tapirun" in servers:
        if not owned or servers["tapirun"] != server:
            raise conflict()
        if not remove:
            return data
    elif remove:
        return data
    before = data or b""
    if remove:
        del servers["tapirun"]
        if not servers and new_map:
            original.pop(key, None)
    else:
        original.setdefault(key, {})["tapirun"] = server
    if agent == "codex":
        block = (
            "\n[mcp_servers.tapirun]\n"
            f"command = {json.dumps(server['command'], ensure_ascii=False)}\n"
            f"args = {json.dumps(server['args'], ensure_ascii=False)}\n"
        ).encode()
        if "tool_timeout_sec" in server:
            block += f"tool_timeout_sec = {server['tool_timeout_sec']}\n".encode()
        if remove:
            if before.count(block) != 1:
                raise conflict()
            result = before.replace(block, b"", 1)
        else:
            result = before + block
    else:
        result = (
            json.dumps(original, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
        ).encode()
    if parse(agent, result) != original:
        raise conflict()
    if remove and new_file and not original and (agent != "codex" or not result):
        return None
    return result


def replace(path, before, after):
    if before == after:
        if read(path) != before:
            raise conflict()
        return
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    check_parent(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        staged = Path(stream.name)
        try:
            if after is not None:
                stream.write(after)
                stream.flush()
                os.fsync(stream.fileno())
            if read(path) != before:
                raise conflict()
            if after is None:
                path.unlink()
            elif before is None:
                os.link(staged, path)
            else:
                os.replace(staged, path)
        finally:
            staged.unlink(missing_ok=True)
