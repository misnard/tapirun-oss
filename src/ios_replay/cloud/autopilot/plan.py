"""Translate a frozen test plan to bounded provider calls and check their individual receipts."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field

from ..._native import backend
from ...accessibility import matches
from ...common import SESSION_ID, ReplayError
from ...models import Selector
from ...responses import Movie
from ..protocol import digest
from .spec import CONFIRMED_TAP, Assertion, canonical, filtered

APK = "application/vnd.android.package-archive"
ZIP = "application/zip"
BINARY = "application/octet-stream"


@dataclass(frozen=True)
class Call:
    label: str
    path: str
    method: str = "POST"
    data: bytes = b""
    media: str = "application/json"
    params: dict = field(default_factory=dict)


def mobile_call(target, provider, step, binary):
    plan = target.mobile
    if backend is not None:
        return backend.mission_mobile_call(plan, provider, step, binary)
    if step == 0:
        return Call("install", "install", data=binary, media=APK if provider == "android" else ZIP)
    if step == 1:
        return Call("launch", "launch", data=canonical({"bundle": plan.bundle}).encode())
    if step == 2:
        return Call("record", "record/start", data=b'{"touches":true}')
    index = step - 3
    if index < len(plan.steps):
        action = plan.steps[index]
        if isinstance(action, Assertion):
            return Call("assert", "inspect", "GET", params={"limit": "500"})
        return Call(action.op, "actions", data=action.model_dump_json(exclude_none=True).encode())
    if index == len(plan.steps):
        return Call("encode", "record/stop")
    if index == len(plan.steps) + 1:
        return Call("report", "report")
    return None


def compute_call(target, files, step, ctx):
    if backend is not None:
        return backend.mission_compute_call(target.compute, files, step, ctx)
    if step < len(files):
        name = sorted(files)[step]
        payload = files[name].encode()
        return Call(
            "upload",
            "vm/files",
            data=payload,
            media=BINARY,
            params={"path": "/work/" + name, "sha256": digest(payload)},
        )
    if "command" not in ctx:
        return Call(
            "execute", "vm/commands", data=target.compute.command.model_dump_json().encode()
        )
    if "exit" not in ctx:
        return Call(
            "observe",
            "vm/commands/" + ctx["command"],
            "GET",
            params={"out": str(ctx.get("out", 0)), "err": str(ctx.get("err", 0)), "wait": "2"},
        )
    for name in target.compute.outputs:
        if name not in ctx.get("required", {}):
            return Call("download", "vm/files", "GET", params={"path": "/work/" + name})
    return None


def check(ok, code="invalid_receipt"):
    if not ok:
        raise ReplayError(code, "Inspect the recorded operation before continuing.", 409)


def expectation(step, ctx):
    return {
        "label": step.label,
        "expected": step.model_dump(exclude_none=True, exclude={"label", "op", "observe"}),
        **{k: ctx[k] for k in ("last_tap", "last_wait") if k in ctx},
    }


def assess(step, tree, ctx=None):
    if backend is not None:
        return backend.mission_assess(step, tree, ctx or {})
    check(
        tree.get("truncated") is False and isinstance(tree.get("nodes"), list),
        "incomplete_snapshot",
    )
    candidates = [node for node in tree["nodes"] if matches(node, step.target)]
    match = next(
        (
            node
            for node in candidates
            if (step.value is None or node.get("value") == step.value)
            and (step.selected is None or node.get("selected", False) == step.selected)
        ),
        None,
    )
    # A diagnostic selector may describe a different value when the expected
    # label isn't present. It must never be able to make an assertion pass.
    observed = match or next(iter(candidates), None)
    if observed is None and step.observe:
        observed = next((node for node in tree["nodes"] if matches(node, step.observe)), None)
    actual = "absent"
    if observed:
        actual = filtered(str(observed.get("value") or observed.get("label") or "present"))
        if step.selected is not None:
            actual += " · selected=" + str(observed.get("selected", False))
    return {
        **expectation(step, ctx or {}),
        "observation": "present" if candidates else "alternative" if observed else "absent",
        "actual": actual,
        "passed": bool(match) == step.present,
    }


def mobile_receipt(call, target, step, data, ctx):
    value = json.loads(data)
    if backend is not None:
        return backend.mission_mobile_receipt(call, target.mobile, step, value, ctx)
    if call.label in ("install", "launch"):
        check(value["bundle"] == target.mobile.bundle, "wrong_application")
    elif call.path == "actions":
        check(value["op"] == call.label)
        if call.label != "wait":
            ctx.pop("last_wait", None)
        if call.label in ("tap", "wait"):
            # Only name a completed tap from the approved test. Never copy
            # typed text, coordinates or worker response data into the journal.
            selector = target.mobile.steps[step - 3].target
            if isinstance(selector, Selector):
                label = filtered(selector.text or selector.identifier)[:96]
                if label:
                    ctx["last_" + call.label] = label
                    if call.label == "tap":
                        return CONFIRMED_TAP + label
    elif call.label == "assert":
        result = assess(target.mobile.steps[step - 3], value, ctx)
        ctx.pop("pending_assertion", None)
        assertions = ctx.setdefault("assertions", [])
        assertions.append(result)
        ctx["counts"] = {"passed": sum(a["passed"] for a in assertions), "total": len(assertions)}
        return ("passed" if result["passed"] else "failed") + " · " + result["label"]
    elif call.label == "encode":
        movie = Movie.model_validate(value)
        check(movie.frames > 0 and movie.duration > 0 and movie.video.bytes > 0, "invalid_movie")
        ctx["video"] = {
            "name": movie.video.name,
            "sha256": movie.sha256,
            "frames": movie.frames,
            "duration": movie.duration,
        }
        ctx.setdefault("required", {})[movie.video.name] = movie.sha256
    elif call.label == "report":
        name = value["artifact"]["name"]
        check(name.endswith(".html") and value["errors"] == 0, "report_error")
        ctx.setdefault("required", {})[name] = None
    return "confirmed"


def command_state(ctx, value):
    command = value["command"]
    check(command["id"] == ctx["command"])
    for stream, key in (("stdout", "out"), ("stderr", "err")):
        data = base64.b64decode(value[stream + "_b64"], validate=True)
        check(value[stream + "_next"] == ctx.get(key, 0) + len(data))
        ctx[key] = value[stream + "_next"]
    if value["done"]:
        check(command["status"] == "exited", "outcome_unknown")
        check(
            not any(command[k] for k in ("timed_out", "cancelled", "truncated")),
            "incomplete_command",
        )
        ctx["exit"] = command["code"]
        return f"exit {command['code']}"
    return "running"


def test_report(ctx, data, expected):
    value = json.loads(data)
    check(len(value["tests"]) == len(expected))
    assertions = []
    for i, (case, want) in enumerate(zip(value["tests"], expected, strict=True), 1):
        check(type(case["actual"]) is int and case["expected"] == want)
        passed = case["actual"] == want
        check(case["passed"] is passed)
        assertions.append(
            {"label": f"Test {i}", "expected": want, "actual": case["actual"], "passed": passed}
        )
    count = sum(row["passed"] for row in assertions)
    check((ctx["exit"] == 0) == (count == len(assertions)) == value["success"])
    ctx["assertions"] = assertions
    ctx["counts"] = {"passed": count, "total": len(assertions)}
    return f"{count}/{len(assertions)}"


def compute_receipt(call, target, data, sha, ctx):
    if backend is not None:
        return backend.mission_compute_receipt(call, target.compute, data, sha, ctx)
    if call.label == "upload":
        result = json.loads(data)
        check(
            result["path"] == call.params["path"]
            and result["sha256"] == digest(call.data)
            and result["size"] == len(call.data),
            "checksum_mismatch",
        )
    elif call.label == "execute":
        command = json.loads(data)["id"]
        check(SESSION_ID.fullmatch(command))
        ctx["command"] = command
        return "started"
    elif call.label == "observe":
        return command_state(ctx, json.loads(data))
    elif call.label == "download":
        name = call.params["path"].split("/")[-1]
        check(sha == digest(data) and len(data) > 0, "checksum_mismatch")
        ctx.setdefault("required", {})[name] = sha
        if target.compute.checksums:
            want = target.compute.checksums[name]
            ctx.setdefault("assertions", []).append(
                {
                    "label": name,
                    "expected": want,
                    "actual": sha,
                    "passed": sha == want and ctx["exit"] == 0,
                }
            )
        elif name == "report.json":
            return test_report(ctx, data, target.compute.expected)
        else:
            ctx["binary_sha"] = sha
    return "confirmed"
