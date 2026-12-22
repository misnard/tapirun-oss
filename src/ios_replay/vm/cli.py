"""CLI verbs for the private Linux node."""

import argparse
import sys
from pathlib import Path

from ..common import MIB, ReplayError
from ..compute import Command
from .client import MAX_FILE, VM, result_json


def configure(sub):
    vm = sub.add_parser("vm", help="control an existing Linux lease")
    verbs = vm.add_subparsers(dest="verb", required=True)
    verbs.add_parser("status")
    run = verbs.add_parser("exec", help="run an argument vector after -- in the guest")
    run.add_argument("--cwd", default="/work")
    run.add_argument("--env", action="append", default=[], metavar="NAME=VALUE")
    run.add_argument("--timeout", type=int, default=60)
    run.add_argument("--limit", type=int, default=MIB)
    run.add_argument("--stdin", action="store_true")
    run.add_argument("--detach", action="store_true")
    run.add_argument("argv", nargs=argparse.REMAINDER)
    for name in ("wait", "cancel", "output"):
        verb = verbs.add_parser(name)
        verb.add_argument("job")
        if name == "output":
            verb.add_argument("--out", type=int, default=0)
            verb.add_argument("--err", type=int, default=0)
    put = verbs.add_parser("upload")
    put.add_argument("source", type=Path)
    put.add_argument("path")
    get = verbs.add_parser("download")
    get.add_argument("path")
    get.add_argument("destination", type=Path)
    verbs.add_parser("snapshot")
    verbs.add_parser("restore").add_argument("checkpoint")


def execute(client, sid, args):
    vm = VM(client, sid)
    verb = args.verb
    if verb == "status":
        return vm.status()
    if verb == "upload":
        if (
            args.source.is_symlink()
            or not args.source.is_file()
            or args.source.stat().st_size > MAX_FILE
        ):
            raise ReplayError("invalid_file", "Select a regular local file up to 16 MiB.")
        with args.source.open("rb") as file:
            return vm.upload(args.path, file.read(MAX_FILE + 1)).model_dump()
    if verb == "download":
        return vm.save(args.path, args.destination).model_dump()
    if verb == "snapshot":
        return {"id": vm.snapshot()}
    if verb == "restore":
        return vm.restore(args.checkpoint)
    if verb == "cancel":
        return vm.cancel(args.job)
    if verb == "output":
        return vm.read(args.job, out=args.out, err=args.err)
    if verb == "wait":
        return result_json(args.job, vm.wait(args.job))
    if any("=" not in entry for entry in args.env):
        raise ReplayError("usage", "Use --env NAME=VALUE.")
    env = dict(entry.split("=", 1) for entry in args.env)
    argv = args.argv[1:] if args.argv[:1] == ["--"] else args.argv
    cmd = Command(
        argv=argv,
        cwd=args.cwd,
        env=env,
        stdin=sys.stdin.buffer.read(MIB + 1) if args.stdin else b"",
        timeout_seconds=args.timeout,
        output_limit=args.limit,
    )
    info = vm.start(cmd)
    if args.detach:
        return info
    return result_json(info["id"], vm.wait(info["id"]))
