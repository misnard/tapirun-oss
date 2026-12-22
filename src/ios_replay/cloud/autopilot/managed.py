"""Run one disposable agent CLI with a fixed deadline. Never send a mission action."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

from ...client import Client
from ...common import ReplayError
from ..join import activate
from .agent_events import Events
from .progress import INTERRUPTED
from .spec import fingerprint

CLIENT_SECONDS = 8100
READ_SECONDS = 1800
REFUSAL_LIMIT = 3
PROBE_SECONDS = 2
POLL_SECONDS = 0.1
TERMINATE_GRACE = 1
DENIED = {"unauthorized", "forbidden", "wrong_agent"}


class Monitor(Events):
    """Count semantically identical refusals only while the mission is unchanged."""

    def __init__(self):
        super().__init__()
        self.stop = None
        self.repetitions = 0
        self.refusals = 0
        self.counts = {}
        self.states = {}

    def completed(self, call):
        data = call.result
        error = data.get("error")
        code = error.get("code") if isinstance(error, dict) else None
        if data.get("state") == "outcome_unknown" or code == "outcome_unknown":
            self.stop = self.stop or "outcome_unknown"
        if not call.failed:
            if (
                call.tool in {"tapirun_mission", "tapirun_start_mission", "tapirun_repair"}
                and data.get("id")
                and data.get("state")
            ):
                state = data["state"], data.get("attempt")
                previous = self.states.get(data["id"])
                if previous != state and (previous or call.tool != "tapirun_mission"):
                    self.counts.clear()
                self.states[data["id"]] = state
            return
        self.refusals += 1
        if code in DENIED:
            self.stop = self.stop or "access_denied"
        # A transport failure may hide a successful write. A pending call,
        # idempotent acknowledgement or follow-up read isn't a rejected edit.
        if not code or code in INTERRUPTED or code in DENIED:
            return
        args = {k: v for k, v in call.args.items() if k not in ("reason", "wait_seconds")}
        key = fingerprint([call.tool, args, code])
        count = self.counts[key] = self.counts.get(key, 0) + 1
        if count > 1:
            self.repetitions += 1
        if count >= REFUSAL_LIMIT:
            self.stop = self.stop or "repeated_refusal"


def access_check(client, identity, timeout):
    try:
        who = client.request("GET", "whoami", timeout=timeout)
    except ReplayError as exc:
        if exc.status in (401, 403):
            return "access_denied"
        if exc.code not in INTERRUPTED:
            return "identity_unconfirmed"
        return None
    if any(who[k] != identity[k] for k in ("organization", "user", "key")) or not {
        "read",
        "run",
        "artifacts",
    } <= set(who["permissions"]):
        return "access_denied"
    return None


def supervise(command, folder, agent, phase, expires, probe, seconds):
    """Only signal the unreaped direct child. PID files are evidence, never authority."""
    monitor = Monitor()
    decode = monitor.codex if agent == "codex" else monitor.claude
    log = folder / f"agent-{phase}.jsonl"
    start = time.time()
    deadline = time.monotonic() + seconds
    next_probe = 0
    reason = None
    child = None
    tail = b""
    with (
        log.open("xb") as output,
        log.open("rb") as stream,
        (folder / f"agent-{phase}.log").open("xb") as errors,
    ):
        (folder / f"begin-{phase}").write_text(f"{start}\n")
        try:
            while True:
                now = time.monotonic()
                remaining = min(deadline - now, expires - time.time())
                if remaining <= 0:
                    reason = "expired" if time.time() >= expires else "client_timeout"
                    break
                if now >= next_probe:
                    reason = probe(min(1, remaining))
                    if reason:
                        break
                    next_probe = now + PROBE_SECONDS
                    continue
                if child is None:
                    child = subprocess.Popen(
                        command, stdin=subprocess.DEVNULL, stdout=output, stderr=errors
                    )
                    (folder / f"agent-{phase}.pid").write_text(f"{child.pid}\n")
                finished = child.poll() is not None
                chunk = stream.read(1024 * 1024)
                lines = (tail + chunk).split(b"\n")
                tail = lines.pop()
                if finished and not chunk and tail:
                    lines.append(tail)
                    tail = b""
                for line in lines:
                    if line.strip():
                        decode(json.loads(line))
                        if monitor.stop:
                            break
                if monitor.stop:
                    reason = monitor.stop
                    break
                if finished and not chunk:
                    break
                if not chunk:
                    time.sleep(min(POLL_SECONDS, remaining))
        except (ValueError, KeyError, TypeError, AttributeError, OSError):
            reason = "monitor_error"
        finally:
            if child and child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=TERMINATE_GRACE)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
    ended = time.time()
    status = child.returncode if child else 125
    status = 128 - status if status < 0 else status
    answered = bool(monitor.ended and monitor.reply.strip()) and not reason and status == 0
    if not answered and not reason:
        reason = "no_reply" if status == 0 else "client_exit"
    if reason:
        print(f"Tapirun · {phase} · {reason}", file=sys.stderr)
    record = {
        "phase": phase,
        "agent": agent,
        "started": start,
        "ended": ended,
        "exit": status,
        "reason": reason,
        "answered": answered,
        "limit_seconds": seconds,
        "refusal_limit": REFUSAL_LIMIT,
        "refusals": monitor.refusals,
        "repetitions": monitor.repetitions,
        "calls": len(monitor.calls),
    }
    (folder / f"monitor-{phase}.json").write_text(json.dumps(record) + "\n")
    (folder / f"ended-{phase}").write_text(f"{ended}\n")
    (folder / f"exit-{phase}").write_text(f"{status}\n")
    return status or (124 if reason else 0)


def main():
    os.umask(0o077)
    agent, phase, *command = sys.argv[1:]
    if (
        agent not in ("claude", "codex")
        or phase not in ("start", "resume", "read")
        or command[0] != agent
    ):
        raise SystemExit(2)
    folder = Path.home()
    identity = json.loads((folder / "join.json").read_bytes())
    guest = Path(identity["guest"])
    if identity["agent"] != agent or not guest.resolve().is_relative_to(folder.resolve()):
        raise SystemExit("Unrecognized guest profile.")
    activate(guest, identity["origin"])
    seconds = READ_SECONDS if phase == "read" else CLIENT_SECONDS
    if phase == "resume":
        seconds -= max(0, time.time() - float((folder / "begin-start").read_text()))
    with Client() as client:
        return supervise(
            command,
            folder,
            agent,
            phase,
            identity["expires_at"],
            lambda timeout: access_check(client, identity, timeout),
            seconds,
        )


if __name__ == "__main__":
    sys.exit(main())
