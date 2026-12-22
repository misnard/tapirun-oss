"""Portable worker admission and lease bookkeeping for kits without the Rust extension."""

import fcntl
import os
import stat


def worker_fits(slots, limit, usage):
    return len(usage) <= slots and all(
        sum(row[i] for row in usage) <= ceiling for i, ceiling in enumerate(limit)
    )


class WorkerLeases:
    def __init__(self):
        self.pending = {}
        self.live = {}

    def busy(self):
        return bool(self.pending or self.live)

    def starting(self):
        return len(self.pending)

    def snapshot(self):
        return set(self.live)

    def reserve(self, jid, request, slots, limit, host):
        cores, total, available, free = host
        cpu, memory, disk = limit
        capacity = (min(cores, cpu), min(total, memory), disk)
        starting = [*self.pending.values(), request]
        if (
            jid in self.pending
            or not worker_fits(slots, (cores, available, free), starting)
            or not worker_fits(slots, capacity, [*starting, *self.live.values()])
        ):
            return False
        self.pending[jid] = request
        return True

    def finish(self, jid, sid=None):
        reservation = self.pending.pop(jid)
        if sid:
            self.live[sid] = reservation

    def release(self, sid):
        self.live.pop(sid, None)

    def reconcile(self, actual, snapshot, limit):
        for sid in snapshot - actual:
            self.live.pop(sid, None)
        for sid in actual - snapshot - self.live.keys():
            self.live[sid] = limit


def marker_lock(root, stopping):
    fd = os.open(root / "owner.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    handle = os.fdopen(fd, "rb")
    try:
        info = os.fstat(fd)
        if (
            info.st_uid != os.getuid()
            or not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_mode & 0o077
        ):
            raise PermissionError
        mode = fcntl.LOCK_EX if stopping else fcntl.LOCK_SH
        fcntl.flock(fd, mode | fcntl.LOCK_NB)
        return handle
    except BaseException:
        handle.close()
        raise
