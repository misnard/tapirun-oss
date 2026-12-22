"""Reconnect a read-only mission observer without repeating an action."""

import time

from ...common import ReplayError

INTERRUPTED = {"connection_failed", "connection_interrupted", "network_timeout"}


def interrupted(error):
    return error.code in INTERRUPTED and error.status in (503, 504)


def read_progress(client, path, *, after_event=None, deadline=None, notify=None):
    params = {} if after_event is None else {"after_event": after_event}
    for delay in (1, 2, 4, None):
        timeout = 15
        if deadline is not None:
            timeout = min(timeout, deadline - time.monotonic())
            if timeout <= 0:
                raise ReplayError("network_timeout", "Mission tracking time elapsed.", 504)
        try:
            detail = client.request("GET", path, params=params, timeout=timeout)
            if not isinstance(detail, dict) or detail.get("id") != path.rsplit("/", 1)[-1]:
                raise ReplayError("mission_mismatch", "Check the selected mission.", 409)
            return detail
        except ReplayError as exc:
            if not interrupted(exc) or delay is None:
                raise
            if deadline is not None and time.monotonic() + delay >= deadline:
                raise
            if notify:
                notify(delay)
            time.sleep(delay)
