"""An append-only session timeline plus a public, downloadable artifact directory."""

from __future__ import annotations

import json
import time
from pathlib import Path

from .common import ReplayError, file_name, write_json

CONTENT_TYPES = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".mp4": "video/mp4",
    ".json": "application/json",
    ".html": "text/html",
    ".txt": "text/plain",
}


def artifact(folder: Path, name: str) -> Path:
    path = folder / file_name(name)
    if path.suffix not in CONTENT_TYPES or path.is_symlink() or not path.is_file():
        raise ReplayError("artifact_missing", "No such artifact.", 404)
    return path


def describe(path: Path) -> dict:
    return {"name": path.name, "bytes": path.stat().st_size, "type": CONTENT_TYPES[path.suffix]}


def listing(folder: Path) -> list[dict]:
    return [
        describe(p)
        for p in sorted(folder.glob("*"))
        if not p.name.startswith(".")
        and p.suffix in CONTENT_TYPES
        and p.is_file()
        and not p.is_symlink()
    ]


class Journal:
    def __init__(self, path: Path):
        self.path = path
        self.files = path / "files"
        self.files.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.start = time.monotonic()
        self.events: list[dict] = []
        self.history = path / "timeline.jsonl"

    def record(self, operation: str, start: float | None = None, **details) -> dict:
        now = time.monotonic()
        if start is None:
            start = now
        event = {
            "op": operation,
            "at_ms": round((start - self.start) * 1000),
            "duration_ms": round((now - start) * 1000),
            **details,
        }
        self.events.append(event)
        with self.history.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False, allow_nan=False) + "\n")
        return event

    def flush(self) -> None:
        write_json(self.files / "timeline.json", self.events)
