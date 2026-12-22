"""Public Python interface for the loopback daemon or its SSH tunnel."""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .client import Client
from .cloud.protocol import Placement
from .common import ReplayError
from .compute import Command, Exit, File
from .journey import run_journey
from .models import Canvas, Create, Recording, Replay, Scenario, action_adapter
from .vm.client import VM

__all__ = [
    "VM",
    "Client",
    "Command",
    "Create",
    "Exit",
    "File",
    "Placement",
    "Recording",
    "Replay",
    "ReplayError",
    "Scenario",
    "action_adapter",
    "run",
    "session",
]


@contextmanager
def session(client: Client, device: Create | None = None) -> Iterator[str]:
    sid = client.create(device or Create())["id"]
    try:
        yield sid
    finally:
        client.destroy(sid)


def run(
    app: str | Path,
    scenario: str | Path,
    video: str | Path,
    *,
    url: str | None = None,
    device: Create | None = None,
    canvas: Canvas = "native",
    touches: bool = False,
    trim_idle: bool = False,
    settle_seconds: float = 0,
) -> dict:
    plan = Replay(
        scenario=Scenario.model_validate_json(Path(scenario).read_bytes()),
        canvas=canvas,
        touches=touches,
        trim_idle=trim_idle,
    )
    with Client(url) as client:
        return run_journey(
            client,
            plan=plan,
            device=device or Create(),
            app=Path(app),
            video=Path(video),
            settle_seconds=settle_seconds,
        )
