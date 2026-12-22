from __future__ import annotations

import json
import os
import re
import secrets
from pathlib import Path
from typing import Any

DEFAULT_URL = "http://127.0.0.1:8765"
BUNDLE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}")
SESSION_ID = re.compile(r"[0-9a-f]{32}")
FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,126}")
DRIVER_ID = "dev.iosreplay.Driver.xctrunner"
MIB = 1024**2


class ReplayError(Exception):
    """Stable machine code, public message and corresponding HTTP status."""

    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code, self.status = code, status

    def payload(self) -> dict:
        return {"error": {"code": self.code, "message": str(self)}}


def home() -> Path:
    return Path(os.environ.get("IOS_REPLAY_HOME", "~/.ios-replay")).expanduser().resolve()


def bundle_id(value: str) -> str:
    if not BUNDLE.fullmatch(value) or value.lower() == DRIVER_ID.lower():
        raise ReplayError("invalid_bundle", "Invalid or reserved application identifier.")
    return value


def file_name(value: str) -> str:
    if not FILENAME.fullmatch(value):
        raise ReplayError("invalid_filename", "Expected an artifact name without a path.")
    return value


def write_json(path: Path, value: Any) -> None:
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(6)}")
    try:
        temporary.write_text(
            json.dumps(value, ensure_ascii=False, allow_nan=False), encoding="utf-8"
        )
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
