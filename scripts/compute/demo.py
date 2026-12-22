"""Reproduce the observed TrailTime repair twice through MCP on a native Linux client."""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[2]
PROJECT = ROOT / "examples/TrailTime"
FILES = ("Makefile", "main.c", "test.py", "vendor/Makefile", "vendor/ascent.c", "vendor/ascent.h")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


@asynccontextmanager
async def connect(via):
    if via == "codex":
        sys.path.insert(0, str(ROOT / "scripts"))
        from codex_mcp import codex_client

        async with codex_client(dict(os.environ)) as agent:
            yield agent, agent.metadata
    else:
        config = StdioServerParameters(
            command="tapirun",
            args=["mcp"],
            env={
                k: v
                for k, v in os.environ.items()
                if k.startswith("IOS_REPLAY_") or k in ("PATH", "HOME", "LANG")
            },
        )
        async with stdio_client(config) as (read, write), ClientSession(read, write) as client:
            await client.initialize()
            yield client, {"tools": len((await client.list_tools()).tools), "server": "tapirun"}


def acceptance(binary: Path) -> dict:
    # Separate user, PID, mount and network namespaces on the client. No home,
    # credentials, project, or running daemon is mounted into this environment.
    binary.chmod(0o500)
    cases = {"4001 11": 63, "5800 100": 97, "0 1": 1}
    for arguments, expected in cases.items():
        cmd = [
            "bwrap",
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib",
            "/lib",
            *(["--symlink", "usr/lib64", "/lib64"] if platform.machine() == "x86_64" else []),
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
            "--ro-bind",
            str(binary.resolve()),
            "/trail-time",
            "--chdir",
            "/tmp",
            "/trail-time",
            *arguments.split(),
        ]
        result = subprocess.run(
            cmd,
            check=True,
            capture_output=True,
            timeout=5,
            env={"PATH": "/usr/bin:/bin"},
            stdin=subprocess.DEVNULL,
        )
        require(
            result.stdout == f"{expected}\n".encode() and not result.stderr,
            "Binary acceptance failed",
        )
    return cases


async def journey(agent, folder, observe_seconds, *, before_release=None, project=None, host=None):
    folder.mkdir(mode=0o700)
    history = []

    async def call(tool, **params):
        result = await agent.call_tool("tapirun_" + tool, params)
        if result.isError:
            raise RuntimeError(str(result.structuredContent))
        history.append(tool)
        return result.structuredContent

    def before_result(data, name):
        require(sha(data) == inputs[name], "Source changed unexpectedly")

    async def put(name, data):
        meta = await call(
            "vm_upload", session=sid, path="/work/" + name, data_b64=base64.b64encode(data).decode()
        )
        require(
            meta["size"] == len(data) and meta["sha256"] == sha(data), "Upload integrity failure"
        )

    async def get(name):
        download = await call("vm_download", session=sid, path="/work/" + name)
        data = base64.b64decode(download["data_b64"], validate=True)
        require(
            len(data) == download["size"] and sha(data) == download["sha256"],
            "Download integrity failure",
        )
        return data

    async def run(*argv, success=True):
        reply = await call("vm_exec", session=sid, argv=list(argv), timeout_seconds=30)
        require(
            not any(reply[k] for k in ("cancelled", "timed_out", "truncated")), "Incomplete command"
        )
        require(
            (reply["code"] == 0) == success, "Unexpected exit: " + reply.get("stderr", "")[:400]
        )
        return reply

    inputs = {name: sha((PROJECT / name).read_bytes()) for name in FILES}
    start = time.monotonic()
    extras = {"project": project} if project else {}
    if host:
        extras["host"] = host
    lease = await call("create", provider="vm", wait_seconds=30, **extras)
    sid = lease["id"]
    try:
        status = await call("vm_status", session=sid)
        require(
            status["machine"]["network"] == {"egress": "deny", "guest_tcp_ports": []},
            "Unexpected network profile",
        )
        await asyncio.sleep(observe_seconds)
        require(not (await run("test", "!", "-e", "main.c"))["code"], "Lease was not fresh")
        for name in FILES:
            await put(name, (PROJECT / name).read_bytes())
        deps = await run("make", "deps")
        red = await run("make", "test", success=False)
        require(
            "expected=37 actual=36" in red["stdout"] and "2/5 passed" in red["stdout"],
            "Unexpected diagnostic. Do not patch.",
        )
        await asyncio.sleep(observe_seconds)
        (folder / "red.json").write_bytes(await get("report.json"))
        source = await get("main.c")
        before_result(source, "main.c")
        # This is the deterministic repair found by reading the failed cases.
        # It is scoped to the known source, never to the tests or their exit status.
        original = b"distance * 60 / 4000"
        require(source.count(original) == 1, "Review the changed formula first")
        fixed = source.replace(original, b"(distance * 60 + 3999) / 4000")
        await put("main.c", fixed)
        await run("make", "clean")
        green = await run("make", "test")
        require("5/5 passed" in green["stdout"], "Missing green tests")
        await asyncio.sleep(observe_seconds)
        for name in FILES:
            data = await get(name)
            if name == "main.c":
                require(data == fixed, "Repair was not preserved")
            else:
                before_result(data, name)
        (folder / "main.c").write_bytes(fixed)
        digests = {}
        for name in ("trail-time", "report.json"):
            data = await get(name)
            remote = (await run("sha256sum", name))["stdout"].split()[0]
            require(sha(data) == remote, "Guest/client SHA-256 mismatch")
            (folder / name).write_bytes(data)
            require(sha((folder / name).read_bytes()) == remote, "Local artifact changed")
            digests[name] = remote
        report = json.loads((folder / "report.json").read_bytes())
        require(
            report["success"]
            and len(report["tests"]) == 5
            and all(t["actual"] == t["expected"] for t in report["tests"]),
            "Unexpected report",
        )
        cases = acceptance(folder / "trail-time")
        evidence = {
            "tools": history,
            "session": sid,
            "boot": status["boot_id"],
            "ready_ms": lease["ready_ms"],
            "image": lease["image"],
            "test_sha256": inputs["test.py"],
            "dependencies": deps["stdout"],
            "red": red["stdout"],
            "green": green["stdout"],
            "digests": digests,
            "acceptance": cases,
        }
        if before_release:
            await before_release(evidence)
    finally:
        end = await call("destroy", session=sid)
        require(end["state"] == "destroyed", "Release not confirmed")
    stale = await agent.call_tool("tapirun_vm_status", {"session": sid})
    require(
        stale.isError and stale.structuredContent["error"]["code"] == "unknown_session",
        "Old handle still usable",
    )
    evidence["released"] = True
    evidence["elapsed_ms"] = round((time.monotonic() - start) * 1000)
    (folder / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")
    return evidence


async def demo(args):
    require(
        platform.system() == "Linux"
        and platform.machine() in ("aarch64", "x86_64")
        and shutil.which("bwrap"),
        "Use an isolated Debian client matching the VM architecture with bubblewrap",
    )
    args.output.mkdir(mode=0o700, parents=True)
    async with connect(args.via) as (agent, meta):
        results = []
        for i in [1, 2]:
            result = await journey(agent, args.output / str(i), args.observe_seconds)
            results.append(result)
            print(
                "Run",
                i,
                "2/5 -> 5/5, accepted and released",
                result["elapsed_ms"],
                "ms",
                flush=True,
            )
        require(
            results[0]["boot"] != results[1]["boot"]
            and results[0]["session"] != results[1]["session"],
            "Expected fresh VMs",
        )
        require(results[0]["digests"] == results[1]["digests"], "Builds differ")
        (args.output / "summary.json").write_text(
            json.dumps({"client": meta, "runs": results}, indent=2) + "\n"
        )
        print(meta, results[0]["digests"])


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--via", choices=["mcp", "codex"], default="mcp")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--observe-seconds",
        type=int,
        choices=range(0, 31),
        default=0,
        metavar="0–30",
        help="Pause on ready, failing and passing output in the console",
    )
    asyncio.run(demo(parser.parse_args()))
