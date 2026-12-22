"""Portable VM state for source installs without the native module."""

import base64
from dataclasses import dataclass

from ..common import ReplayError
from .channel import CHUNK, MAX_FILE


@dataclass
class VmCapacity:
    waiting: int = 0
    pending: int = 0
    pending_cpu: int = 0
    pending_mib: int = 0

    def full(self, running, capacity):
        return running + self.pending >= capacity

    def enqueue(self, running, capacity, queue):
        if self.full(running, capacity) and self.waiting >= queue:
            return False
        self.waiting += 1
        return True

    def dequeue(self):
        self.waiting -= 1

    def fits(self, active, request, host):
        cpu, memory = request
        cores, available, free = host
        return (
            sum(active) + self.pending_cpu + cpu <= cores
            and 3072 + self.pending_mib + memory <= available
            and (4 + 3 * (len(active) + self.pending + 1)) * 1024 <= free
        )

    def start(self, cpu, memory):
        self.pending += 1
        self.pending_cpu += cpu
        self.pending_mib += memory

    def finish(self, cpu, memory):
        if not self.pending or self.pending_cpu < cpu or self.pending_mib < memory:
            raise ValueError("Unreserved VM boot")
        self.pending -= 1
        self.pending_cpu -= cpu
        self.pending_mib -= memory


@dataclass
class VmLease:
    organization: str
    session: str
    deadline: float
    idle: float
    last: float
    busy: str | None = None
    closing: bool = False

    def remaining(self, now):
        expires = self.deadline if self.busy else min(self.deadline, self.last + self.idle)
        return max(0, expires - now)

    def available(self, organization, session, now, internal):
        return (
            not self.closing
            and self.organization == organization
            and self.session == session
            and (internal or self.remaining(now) > 0)
        )

    def claim(self, operation):
        if self.busy or self.closing:
            return False
        self.busy = operation
        return True

    def finish(self, now):
        self.last = now
        self.busy = None

    def close(self, organization, session, now, internal):
        if not self.available(organization, session, now, internal):
            return False
        self.closing = True
        return True

    def retry(self):
        self.closing = False

    def expired(self, approved, live, now):
        return not self.closing and (
            not approved or self.remaining(now) <= 0 or (not self.busy and not live)
        )


class VmOutput:
    def __init__(self, limit):
        if not 1 <= limit <= MAX_FILE:
            raise ValueError("Invalid VM output limit")
        self.remaining = limit
        self.stdout = bytearray()
        self.stderr = bytearray()

    def append(self, kind, chunk):
        if kind not in ("stdout", "stderr") or len(chunk) > self.remaining:
            raise ValueError("Invalid VM output")
        getattr(self, kind).extend(chunk)
        self.remaining -= len(chunk)

    def at_end(self, out, err):
        return out == len(self.stdout) and err == len(self.stderr)

    def page(self, out, err):
        if not (0 <= out <= len(self.stdout) and 0 <= err <= len(self.stderr)):
            return None
        stdout = self.stdout[out : out + CHUNK]
        stderr = self.stderr[err : err + CHUNK]
        out += len(stdout)
        err += len(stderr)
        return (
            base64.b64encode(stdout).decode(),
            base64.b64encode(stderr).decode(),
            out,
            err,
            self.at_end(out, err),
        )


@dataclass
class _Job:
    info: dict
    streams: VmOutput
    cancel: object


class VmJobs:
    """The same two reconnectable command windows as the native node."""

    def __init__(self):
        self.history = {}
        self.displaced = None

    def _get(self, cmd, *, running=False):
        job = self.history.get(cmd)
        if not job or (running and job.info["status"] != "running"):
            raise ReplayError("unknown_command", "Command unavailable.", 404)
        return job

    def start(self, cmd, command, started, cancel):
        if cmd in self.history or any(j.info["status"] == "running" for j in self.history.values()):
            raise ValueError("Conflicting VM command")
        info = {
            "id": cmd,
            "argv": command.argv,
            "cwd": command.cwd,
            "started": started,
            "status": "running",
        }
        job = _Job(info, VmOutput(command.output_limit), cancel)
        if len(self.history) == 2:
            self.displaced = self.history.pop(next(iter(self.history)))
        self.history[cmd] = job

    def abort(self, cmd):
        self._get(cmd, running=True)
        del self.history[cmd]
        if self.displaced is not None:
            self.history = {self.displaced.info["id"]: self.displaced, **self.history}
            self.displaced = None

    def _started(self, cmd):
        job = self._get(cmd, running=True)
        self.displaced = None
        return job

    def append(self, cmd, stream, chunk):
        self._started(cmd).streams.append(stream, chunk)

    def finish(self, cmd, result, error):
        info = self._started(cmd).info
        info.update(status="unknown", error="outcome_unknown")
        if result is not None:
            info.update(
                status="exited",
                code=result.code,
                timed_out=result.timed_out,
                cancelled=result.cancelled,
                truncated=result.truncated,
            )
            del info["error"]
        elif error and error != "outcome_unknown":
            info.update(status="failed", error=error)

    def latest(self):
        return self.info(next(reversed(self.history))) if self.history else None

    def info(self, cmd):
        data = self._get(cmd).info
        return {**data, "argv": list(data["argv"])}

    def interrupt(self, cmd):
        job = self._get(cmd)
        if job.info["status"] == "running":
            job.cancel.set()
        return self.info(cmd)

    def cancel_latest(self):
        if self.history:
            self.interrupt(next(reversed(self.history)))

    def poll_timeout(self, cmd, out, err, wait, remaining):
        job = self._get(cmd)
        if job.info["status"] == "running" and job.streams.at_end(out, err):
            return max(0, min(wait, remaining))
        return 0

    def page(self, cmd, out, err):
        page = self._get(cmd).streams.page(out, err)
        if page is None:
            raise ReplayError("invalid_cursor", "Invalid output cursor.", 422)
        stdout, stderr, out_next, err_next, drained = page
        info = self.info(cmd)
        return {
            "command": info,
            "stdout_b64": stdout,
            "stderr_b64": stderr,
            "stdout_next": out_next,
            "stderr_next": err_next,
            "done": info["status"] != "running" and drained,
        }
