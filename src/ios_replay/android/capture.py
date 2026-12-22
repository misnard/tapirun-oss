"""Host-side WebM capture. Android screencap remains independent of recording."""

from __future__ import annotations

import contextlib
import time

from ..common import ReplayError
from ..video import Recorder


class AndroidRecorder(Recorder):
    def start(self) -> dict:
        requested = time.monotonic()
        self.raw = self.raw.with_suffix(".webm")
        try:
            response = self.device.console(
                "screenrecord",
                "start",
                "--fps",
                "30",
                "--bit-rate",
                "6M",
                "--time-limit",
                # The emulator console rejects values above 1800 even for short clips.
                "1800",
                str(self.raw),
            )
            if not response.endswith("OK"):
                raise ReplayError("capture_failed", "Emulator rejected screen recording.", 502)
            self.start_time = time.monotonic()
            while time.monotonic() - requested < 15:
                if self.raw.is_file():
                    self.journal.record("record_start", requested, recording=self.tag)
                    self.event_index = len(self.journal.events)
                    return {"recording": self.tag, **self.options.model_dump()}
                time.sleep(0.08)
            raise ReplayError("capture_timeout", "Emulator did not start recording.", 504)
        except BaseException:
            self.abort()
            raise

    def abort(self) -> None:
        with contextlib.suppress(ReplayError):
            self.device.console("screenrecord", "stop")
        self.raw.unlink(missing_ok=True)

    def finish(self) -> dict:
        start = time.monotonic()
        duration = start - self.start_time
        try:
            if not self.device.console("screenrecord", "stop").endswith("OK"):
                raise ReplayError("capture_failed", "Emulator did not finalize the WebM.", 502)
            if not self.raw.is_file() or not self.raw.stat().st_size:
                raise ReplayError("capture_failed", "Emulator returned an empty WebM.", 502)
            return self.publish(start, duration)
        finally:
            self.raw.unlink(missing_ok=True)
