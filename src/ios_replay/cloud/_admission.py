"""Portable per-controller traffic accounting for Python-only installations."""

from collections import defaultdict, deque

from ..common import ReplayError


class Admission:
    def __init__(self):
        self.traffic = defaultdict(deque)
        self.inflight = [0, 0]

    def throttle(self, bucket, maximum, now):
        calls = self.traffic[bucket]
        while calls and calls[0] <= now - 60:
            calls.popleft()
        if len(calls) >= maximum:
            raise ReplayError("rate_limit", "Per-minute request limit reached.", 429)
        calls.append(now)

    def reserve(self, worker, length, limit, maximum):
        if length > limit:
            raise ReplayError("body_too_large", "Request too large.", 413)
        if self.inflight[worker] + length > maximum:
            raise ReplayError("body_capacity", "Request byte budget reached.", 429)
        self.inflight[worker] += length

    def release(self, worker, length):
        if self.inflight[worker] < length:
            raise RuntimeError("Unreserved bytes.")
        self.inflight[worker] -= length
