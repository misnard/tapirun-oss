"""Emit only route templates and local identifiers. Never log argv, headers or query strings."""

from __future__ import annotations

import json
import logging
import time

log = logging.getLogger("tapirun")


def configure():
    if not log.handlers:
        log.addHandler(logging.StreamHandler())
    log.propagate = False
    log.setLevel(logging.INFO)


def emit(event: str, *, level=logging.INFO, **fields):
    log.log(level, json.dumps({"at": time.time(), "event": event, **fields}, separators=(",", ":")))


def request_finished(request, response, start):
    template = getattr(request.state, "native_route", None) or getattr(
        request.scope.get("route"), "path", None
    )
    emit(
        "http",
        request_id=request.state.correlation,
        method=request.method,
        route=template,
        status=response.status_code,
        job=getattr(request.state, "job", None),
        elapsed_ms=round((time.perf_counter() - start) * 1000, 3),
    )
