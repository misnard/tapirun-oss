"""Single-threaded Linux launch monitor. Bound the exact child even on worker death."""

import ctypes
import os
import select
import signal
import sys

try:
    # This file is also run directly via python -IB, without a package path.
    from ios_replay._native import backend
except ModuleNotFoundError as exc:
    if exc.name != "ios_replay":
        raise
    backend = None


def supervise(parent, ttl, argv):
    if (
        sys.platform != "linux"
        or os.geteuid() == 0
        or parent <= 1
        or not 1 <= ttl <= 3600
        or not argv
    ):
        return 2
    # The worker may launch from a short-lived thread. Monitor its process,
    # not that thread, and bind QEMU to this single-threaded supervisor.
    if backend is not None:
        if not backend.vm_kvm_supervisor(parent):
            return 2
        bind = backend.vm_kvm_bind
    else:
        libc = ctypes.CDLL(None, use_errno=True)
        if os.getppid() != parent or libc.prctl(15, b"tapirun-kvm", 0, 0, 0):
            return 2

        def bind(pid):
            # PR_SET_PDEATHSIG, then recheck the PID to close the fork race.
            return not libc.prctl(1, signal.SIGKILL, 0, 0, 0) and os.getppid() == pid

    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.alarm(ttl)
    own = os.getpid()
    child = os.fork()
    if child == 0:
        if not bind(own):
            os._exit(1)
        os.execve(argv[0], argv, {})
    # Watch the input pipe without consuming a single byte of guest data.
    os.close(1)
    if backend is not None:
        return backend.vm_kvm_watch(parent, child)
    events = select.poll()
    events.register(0, select.POLLHUP | select.POLLERR)
    while os.getppid() == parent:
        pid, status = os.waitpid(child, os.WNOHANG)
        if pid:
            return 0 if os.waitstatus_to_exitcode(status) == 0 else 1
        if events.poll(100):
            break
    # The child is still ours (not reaped). Its parent-death signal covers
    # abrupt monitor termination, including the independent lease alarm.
    os.kill(child, signal.SIGTERM)
    os.waitpid(child, 0)
    return 0


if __name__ == "__main__":
    sys.exit(supervise(int(sys.argv[1]), int(sys.argv[2]), sys.argv[3:]))
