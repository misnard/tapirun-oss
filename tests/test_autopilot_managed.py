"""Disposable client processes. No model, personal profile or external connection."""

import json
import sys
import time

import pytest

from ios_replay.cloud.autopilot import managed
from ios_replay.common import ReplayError


def emit(agent, i, result, tool="tapirun_repair"):
    args = {"mission": "1" * 32, "attempt": 1, "reason": f"explanation {i}"}
    if agent == "codex":
        item = {
            "type": "mcp_tool_call",
            "id": str(i),
            "server": "tapirun",
            "tool": tool,
            "arguments": args,
        }
        return [
            {"type": "item.started", "item": item},
            {
                "type": "item.completed",
                "item": item | {"status": "completed", "result": {"structured_content": result}},
            },
        ]
    return [
        {
            "message": {
                "content": [
                    {
                        "type": "tool_use",
                        "id": str(i),
                        "name": "mcp__tapirun__" + tool,
                        "input": args,
                    }
                ]
            }
        },
        {
            "message": {
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": str(i),
                        "content": [{"type": "text", "text": json.dumps(result)}],
                    }
                ]
            }
        },
    ]


@pytest.mark.parametrize("agent", ["codex", "claude"])
@pytest.mark.parametrize(
    "case",
    [
        "repeated_refusal",
        "expired",
        "access_denied",
        "client_timeout",
        "outcome_unknown",
        "no_reply",
        "ok",
    ],
)
def test_client_stops_without_a_model_response(tmp_path, monkeypatch, case, agent):
    monkeypatch.setattr(managed, "PROBE_SECONDS", 0.15)
    monkeypatch.setattr(managed, "POLL_SECONDS", 0.02)
    monkeypatch.setattr(managed, "TERMINATE_GRACE", 0.1)
    events = []
    if case == "repeated_refusal":
        for i in range(3):
            events += emit(agent, i, {"error": {"code": "missing_literal"}})
            events += emit(
                agent,
                i + 10,
                {"state": "needs_repair", "attempt": 1, "id": "1" * 32},
                "tapirun_mission",
            )
    if case == "outcome_unknown":
        events += emit(agent, 1, {"state": case}, "tapirun_mission")
    if case in ("no_reply", "ok"):
        events += emit(
            agent, 1, {"id": "1" * 32, "state": "succeeded", "clean": True}, "tapirun_mission"
        )
    if case == "ok":
        if agent == "codex":
            events += [
                {"type": "item.completed", "item": {"type": "agent_message", "text": "done"}},
                {"type": "turn.completed"},
            ]
        else:
            events += [{"type": "result", "result": "done"}]
    lines = "".join(json.dumps(e) + "\n" for e in events)
    program = (
        "import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);print("
        + repr(lines)
        + ",flush=True)"
    )
    if case not in ("ok", "no_reply"):
        program += ";time.sleep(20)"
    probes = []

    def probe(timeout):
        assert 0 < timeout <= 1
        probes.append(timeout)
        if case == "access_denied" and len(probes) == 2:
            return "access_denied"
        return None

    started = time.monotonic()
    expires = time.time() + (0.25 if case == "expired" else 60)
    status = managed.supervise(
        [sys.executable, "-c", program],
        tmp_path,
        agent,
        "start",
        expires,
        probe,
        0.3 if case == "client_timeout" else 3,
    )
    assert time.monotonic() - started < 2
    record = json.loads((tmp_path / "monitor-start.json").read_bytes())
    assert record["reason"] == (None if case == "ok" else case)
    assert record["answered"] == (case == "ok") == (status == 0)
    assert record["repetitions"] == (2 if case == "repeated_refusal" else 0)
    assert "explanation" not in json.dumps(record)
    assert (tmp_path / "agent-start.jsonl").read_text().startswith(lines)


@pytest.mark.parametrize("agent", ["codex", "claude"])
def test_recovery_and_state_changes_are_not_refusal_loops(agent):
    monitor = managed.Monitor()

    def event(i, result, tool="tapirun_repair"):
        for row in emit(agent, i, result, tool):
            getattr(monitor, agent)(row)

    for i in range(5):
        event(i, {"error": {"code": "connection_interrupted"}})
    for i in range(5, 9):
        event(i, {"state": "needs_repair", "attempt": 1, "id": "1" * 32}, "tapirun_mission")
    for i in (9, 10):
        event(i, {"error": {"code": "invalid_arguments"}})
    event(11, {"state": "needs_repair", "attempt": 2, "id": "1" * 32})
    event(12, {"error": {"code": "invalid_arguments"}})
    assert monitor.stop is None and monitor.repetitions == 1
    event(13, {"error": {"code": "unauthorized"}})
    assert monitor.stop == "access_denied"


@pytest.mark.parametrize(
    ("code", "status", "result"),
    [
        ("unauthorized", 401, "access_denied"),
        ("forbidden", 403, "access_denied"),
        ("network_timeout", 504, None),
    ],
)
def test_access_monitor_is_read_only(code, status, result):
    class Client:
        def request(self, method, path, timeout):
            assert (method, path, timeout) == ("GET", "whoami", 0.5)
            raise ReplayError(code, "denied", status)

    assert managed.access_check(Client(), {}, 0.5) == result
