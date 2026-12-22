"""A single, unleased CoreSimulator seed for explicit iOS prewarms."""

import os
import threading
import time
import uuid
from pathlib import Path

from .common import ReplayError
from .session import Session
from .simctl import Device


class IOSTemplate:
    @staticmethod
    def enabled() -> bool:
        value = os.getenv("TAPIRUN_IOS_CLONE", "0")
        if value not in ("0", "1"):
            raise ReplayError("invalid_config", "Use 0 or 1 for TAPIRUN_IOS_CLONE.")
        return value == "1"

    def __init__(self, base: Path):
        self.base = base
        self.lock = threading.Lock()
        self.seed: Session | None = None
        self.profile: tuple[str, str] | None = None

    def _discard(self) -> None:
        if self.seed is not None:
            self.seed.destroy()
            self.seed = None
            self.profile = None

    def clear(self, *, idle: float = 0) -> None:
        # A sweep must not wait behind a potentially slow first boot.
        if not self.lock.acquire(blocking=not idle):
            return
        try:
            if self.seed and time.monotonic() - self.seed.last_use >= idle:
                self._discard()
        finally:
            self.lock.release()

    def clone(self, sid: str, model_id: str, runtime_id: str) -> Device:
        with self.lock:
            profile = (model_id, runtime_id)
            if self.profile != profile:
                self._discard()
                # Persist ownership in the normal recovery tree but never register
                # this session for admission, app installation or driver commands.
                seed = self.seed = Session(self.base, uuid.uuid4().hex)
                try:
                    seed.device = Device.create(seed.id, model_id, runtime_id)
                    seed.save()
                    seed.device.boot()
                    seed.device.shutdown()
                    seed.state = "shutdown"
                    seed.save()
                    self.profile = profile
                except BaseException:
                    self._discard()
                    raise
            seed = self.seed
            assert seed is not None and seed.device is not None
            clone = seed.device.clone(sid)
            seed.last_use = time.monotonic()
            return clone
