"""Decode the two managed client streams for both live supervision and offline review."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from .tools import GUEST_TOOLS


@dataclass
class Call:
    tool: str
    done: bool = False
    failed: bool = False
    args: dict = field(default_factory=dict, repr=False)
    result: dict = field(default_factory=dict, repr=False)


DISCOVERY = {
    "list_mcp_resources",
    "list_mcp_resource_templates",
    "read_mcp_resource",
    "ListMcpResourcesTool",
    "ReadMcpResourceTool",
    "ToolSearch",
}


@dataclass
class Events:
    digest: str = ""
    sessions: set = field(default_factory=set, repr=False)
    calls: dict = field(default_factory=dict, repr=False)
    reply: str = field(default="", repr=False)
    ended: bool = False
    incomplete_tail: bool = False

    def add(self, key, name, args):
        if name.startswith("mcp__tapirun__"):
            name = name.removeprefix("mcp__tapirun__")
        if name not in GUEST_TOOLS:
            name = "discovery" if name in DISCOVERY else "other"
        if not key or key in self.calls:
            raise ValueError("Repeated tool event.")
        self.calls[key] = Call(name, args=args if isinstance(args, dict) else {})

    def complete(self, key, failed, result):
        if key not in self.calls or self.calls[key].done:
            raise ValueError("Unpaired tool result.")
        call = self.calls[key]
        call.done = True
        call.failed = bool(failed)
        if isinstance(result, list):
            result = next(
                (
                    part.get("text")
                    for part in result
                    if isinstance(part, dict) and part.get("type") == "text"
                ),
                None,
            )
        if isinstance(result, str):
            try:
                result = json.loads(result)
            except ValueError:
                result = {}
        if isinstance(result, dict):
            call.result = result
            call.failed |= "error" in result
        self.completed(call)

    def completed(self, call):
        """Observe one paired receipt, including when several arrive in a single event."""

    def codex(self, event):
        kind = event.get("type")
        if kind == "thread.started":
            self.sessions.add(event.get("thread_id"))
        if kind == "turn.completed":
            self.ended = True
        item = event.get("item") or {}
        if item.get("type") == "agent_message" and kind == "item.completed":
            self.reply = item.get("text", "")
        if item.get("type") == "mcp_tool_call" and kind == "item.started":
            self.reply = ""
        if item.get("type") != "mcp_tool_call":
            return
        if kind == "item.started":
            name = item["tool"]
            if item.get("server") != "tapirun" and name not in DISCOVERY:
                name = "other"
            self.add(item["id"], name, item.get("arguments"))
        if kind == "item.completed":
            result = item.get("result") or {}
            self.complete(
                item["id"],
                item["status"] != "completed",
                result.get("structured_content") or result.get("content"),
            )

    def claude(self, event):
        if event.get("session_id"):
            self.sessions.add(event["session_id"])
        if event.get("type") == "result":
            self.ended = not event.get("is_error", False)
            self.reply = event.get("result") or ""
        message = event.get("message")
        if not isinstance(message, dict):
            return
        for part in message.get("content", []):
            if not isinstance(part, dict):
                continue
            if part.get("type") == "tool_use":
                self.add(part["id"], part["name"], part.get("input"))
            if part.get("type") == "tool_result":
                self.complete(part["tool_use_id"], part.get("is_error", False), part.get("content"))
