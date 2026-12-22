"""Normalize a single XCTest snapshot. No per-element calls across the bridge."""

from __future__ import annotations

import math
import time
import unicodedata
from collections.abc import Iterator
from typing import Any

from .common import ReplayError
from .models import Key, Motion, Point, Selector, Text, Touch, Wait
from .xcui import Driver

# XCUIElementType raw values are public, stable SDK constants.
ROLES = [
    "any",
    "other",
    "application",
    "group",
    "window",
    "sheet",
    "drawer",
    "alert",
    "dialog",
    "button",
    "radioButton",
    "radioGroup",
    "checkBox",
    "disclosureTriangle",
    "popUpButton",
    "comboBox",
    "menuButton",
    "toolbarButton",
    "popover",
    "keyboard",
    "key",
    "navigationBar",
    "tabBar",
    "tabGroup",
    "toolbar",
    "statusBar",
    "table",
    "tableRow",
    "tableColumn",
    "outline",
    "outlineRow",
    "browser",
    "collectionView",
    "slider",
    "pageIndicator",
    "progressIndicator",
    "activityIndicator",
    "segmentedControl",
    "picker",
    "pickerWheel",
    "switch",
    "toggle",
    "link",
    "image",
    "icon",
    "searchField",
    "scrollView",
    "scrollBar",
    "staticText",
    "textField",
    "secureTextField",
    "datePicker",
    "textView",
    "menu",
    "menuItem",
    "menuBar",
    "menuBarItem",
    "map",
    "webView",
    "incrementArrow",
    "decrementArrow",
    "timeline",
    "ratingIndicator",
    "valueIndicator",
    "splitGroup",
    "splitter",
    "relevanceIndicator",
    "colorWell",
    "helpTag",
    "matte",
    "dockItem",
    "ruler",
    "rulerMarker",
    "grid",
    "levelIndicator",
    "cell",
    "layoutArea",
    "layoutItem",
    "handle",
    "stepper",
    "tab",
    "touchBar",
    "statusItem",
]
CONTROLS = {
    "button",
    "link",
    "textField",
    "secureTextField",
    "switch",
    "toggle",
    "key",
    "searchField",
    "slider",
    "stepper",
    "textView",
}
KEYS = {"return": "\n", "delete": "\b", "space": " "}


def normalize(raw: dict) -> dict:
    i = raw.get("elementType", 1)
    role = ROLES[i] if 0 <= i < len(ROLES) else f"role{i}"
    box = raw.get("frame") or {}
    node: dict[str, Any] = {
        "role": role,
        "frame": [round(box.get(k, 0), 2) for k in ("X", "Y", "Width", "Height")],
    }
    for key, name in (
        ("identifier", "id"),
        ("label", "label"),
        ("title", "title"),
        ("placeholderValue", "placeholder"),
        ("value", "value"),
    ):
        if (value := raw.get(key)) not in (None, "") and not (
            key == "value" and role == "secureTextField"
        ):
            node[name] = str(value)[:4096]
    if not raw.get("enabled", True):
        node["enabled"] = False
    if raw.get("selected"):
        node["selected"] = True
    if raw.get("hasFocus"):
        node["focused"] = True
    if raw.get("children"):
        node["children"] = [normalize(child) for child in raw["children"]]
    return node


def walk(root: dict) -> Iterator[dict]:
    yield root
    for child in root.get("children", []):
        yield from walk(child)


def viewport(root: dict) -> tuple[float, float]:
    w, h = root["frame"][2:]
    if w <= 0 or h <= 0:
        raise ReplayError("empty_screen", "No application window is visible.", 409)
    return w, h


def center(node: dict) -> Point:
    x, y, w, h = node["frame"]
    return Point(x=round(x + w / 2, 1), y=round(y + h / 2, 1))


def on_screen(node: dict, size: tuple[float, float]) -> bool:
    x, y, w, h = node["frame"]
    return w > 0 and h > 0 and 0 <= x + w / 2 < size[0] and 0 <= y + h / 2 < size[1]


def compact(root: dict, limit: int = 80) -> dict:
    size = viewport(root)
    nodes = []
    seen = set()
    for node in walk(root):
        role = node["role"]
        if not on_screen(node, size) or role in {
            "application",
            "window",
            "image",
            "scrollBar",
            "key",
            "other",
        }:
            continue
        if (
            not any(k in node for k in ("label", "value", "id", "placeholder", "title"))
            and role not in CONTROLS
        ):
            continue
        label = node.get("label")
        if role == "staticText" and label in seen and not node.get("id"):
            continue
        if role in CONTROLS or role == "cell":
            seen.add(label)
        entry = {
            k: v[:200] if isinstance(v, str) else v
            for k, v in node.items()
            if k not in ("children", "frame")
        }
        entry["at"] = list(center(node).model_dump().values())
        if len(nodes) == limit:
            return {"size": size, "nodes": nodes, "truncated": True}
        nodes.append(entry)
    return {"size": size, "nodes": nodes, "truncated": False}


def matches(node: dict, target: Selector) -> bool:
    if target.role and node["role"].casefold() != target.role.casefold():
        return False
    if target.identifier is not None:
        return target.identifier == node.get("id")

    def norm(text: str) -> str:
        return unicodedata.normalize("NFC", text.strip()).casefold()

    query = norm(target.text or "")
    return any(
        query in norm(node[k]) if target.contains else query == norm(node[k])
        for k in ("label", "value", "title", "placeholder")
        if k in node
    )


def find(root: dict, selector: Selector) -> dict:
    size = viewport(root)
    candidates = [n for n in walk(root) if on_screen(n, size) and matches(n, selector)]
    # A SwiftUI button can repeat its label in a nested static text or table cell.
    # Prefer controls, but never silently guess between two same-labelled buttons.
    if not selector.role:
        candidates = [n for n in candidates if n["role"] in CONTROLS] or candidates
    if not candidates or (selector.index or 0) >= len(candidates):
        raise ReplayError(
            "not_found", "No matching element on screen. Inspect or scroll first.", 404
        )
    if len(candidates) > 1 and selector.index is None:
        raise ReplayError(
            "ambiguous", f"{len(candidates)} elements match. Provide role or zero-based index.", 409
        )
    return candidates[selector.index or 0]


def check_bounds(point: Point, size: tuple[float, float]) -> None:
    if point.x >= size[0] or point.y >= size[1]:
        raise ReplayError("outside_screen", f"Point outside {size[0]} x {size[1]} screen.", 422)


def endpoints(step: Motion, size: tuple[float, float]) -> tuple[Point, Point]:
    if step.start and step.end:
        return step.start, step.end
    portrait = step.direction in ("up", "down")
    distance = 0.30 if step.op == "swipe" else 0.18
    sign = 1 if step.direction in ("up", "left") else -1

    def point(factor):
        offset = sign * distance * factor
        return Point(
            x=round(size[0] * (0.5 if portrait else 0.5 + offset), 1),
            y=round(size[1] * (0.5 + offset if portrait else 0.5), 1),
        )

    return point(1), point(-1)


class UI:
    def __init__(self, driver: Driver, bundle: str):
        self.driver = driver
        self.bundle = bundle

    def snapshot(self) -> dict:
        return normalize(self.driver.call(self.bundle, "inspect")["root"])

    def resolve(self, selector: Selector, timeout: float) -> tuple[dict, tuple[float, float]]:
        end = time.monotonic() + timeout
        while True:
            try:
                root = self.snapshot()
                return find(root, selector), viewport(root)
            except ReplayError as exc:
                # A transition can briefly leave Android without an active
                # window. Retry only the read, never the gesture itself.
                if exc.code not in {"not_found", "empty_screen"} or time.monotonic() >= end:
                    raise
                time.sleep(0.15)

    def perform(self, step: Touch | Motion | Key | Text | Wait) -> dict:
        if isinstance(step, (Text, Key)):
            if isinstance(step, Key) and step.key not in KEYS:
                raise ReplayError(
                    "unsupported_action", "Use Android for system navigation keys.", 422
                )
            text = step.text if isinstance(step, Text) else KEYS[step.key]
            return self.driver.call(self.bundle, "type", text=text)
        native = {}
        if isinstance(step, (Touch, Wait)) and isinstance(step.target, Selector):
            node, size = self.resolve(step.target, step.timeout)
            if isinstance(step, Wait):
                return {"match": {k: v for k, v in node.items() if k != "children"}}
            if node.get("enabled") is False:
                raise ReplayError("disabled", "The matching control is disabled.", 409)
            point = center(node)
            if node["role"] in CONTROLS and step.target.index is None:
                native = {
                    "role": ROLES.index(node["role"]),
                    "identifier": node.get("id"),
                    "label": node.get("label"),
                }
        else:
            size = viewport(self.snapshot())
            if isinstance(step, Motion):
                point, end = endpoints(step, size)
            else:
                point = step.target
        check_bounds(point, size)
        data = point.model_dump()
        if isinstance(step, Motion):
            check_bounds(end, size)
            velocity = step.velocity or (1500 if step.op == "swipe" else 650)
            result = self.driver.call(
                self.bundle, "drag", **data, x2=end.x, y2=end.y, velocity=velocity
            )
            data.update(
                x2=end.x,
                y2=end.y,
                duration=math.dist((point.x, point.y), (end.x, end.y)) / velocity,
            )
        elif step.op == "long_press":
            result = self.driver.call(
                self.bundle, "press", **data, **native, duration=step.duration
            )
            data["duration"] = step.duration
        else:
            result = self.driver.call(self.bundle, "tap", **data, **native)
        for axis in ("x", "y"):
            if axis in result:
                data[axis] = result.pop(axis)
        return {**result, "touch": {**data, "size": size}}
