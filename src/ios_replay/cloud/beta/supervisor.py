"""Restart a verified service after a crash, never advance an operator's cutover."""

from __future__ import annotations

import signal
import threading
import time

from ...common import ReplayError
from .. import telemetry
from ..store import exclusive
from .operator import INSTANCE, Target
from .release import require


def recover(root):
    """Reopen the current WAL, even with live leases. No new rollout, probe or work."""
    if not (root / INSTANCE).is_file():
        raise ReplayError("unmanaged_volume", "Check the installation and handover status.", 409)
    with exclusive(root):
        target = Target(root)
        state = target.state
        if target.live() or state["step"] != "idle" or state["mode"] != "open":
            return None
        require(
            state["status"] in ("verified", "rolled_back", "published", "failed"),
            "no_verified_release",
        )
        # Publishing a request or rejecting a candidate doesn't replace the
        # proven active version. Keep its status and receipt exactly as they are.
        return target.reopen_verified()


def supervise(root):
    """Foreground service. The operator lock is held only during a cold start."""
    telemetry.configure()
    stop = threading.Event()
    child = None
    if not (root / INSTANCE).is_file():
        raise ReplayError("unmanaged_volume", "Use beta init and verify the release first.", 409)
    with exclusive(root / "supervisor"):
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_: stop.set())
        try:
            while not stop.is_set():
                if child is None or child.poll() is not None:
                    started = time.monotonic()
                    try:
                        child = recover(root)
                    except ReplayError as exc:
                        if exc.code != "already_running":
                            raise
                        # Local deploy, stop or handover in progress.
                    if child is not None and child.poll() is None:
                        telemetry.emit(
                            "control.ready", seconds=round(time.monotonic() - started, 3)
                        )
                stop.wait(2)
        finally:
            # Only signal a subprocess this supervisor created, never a PID from disk.
            if child is not None and child.poll() is None:
                child.terminate()
                child.wait(timeout=35)
