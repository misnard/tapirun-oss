import pytest
from pydantic import ValidationError

from ios_replay.cli import parse_step, parser
from ios_replay.models import action_adapter


@pytest.mark.parametrize(
    ("words", "payload"),
    [
        ("rotate left", {"op": "rotate", "orientation": "left"}),
        ("location clear", {"op": "location"}),
        ("location 48 -2.35", {"op": "location", "latitude": 48, "longitude": -2.35}),
        ("appearance dark", {"op": "appearance", "mode": "dark"}),
        (
            "permission grant photos com.example.demo",
            {
                "op": "permission",
                "action": "grant",
                "service": "photos",
                "bundle": "com.example.demo",
            },
        ),
    ],
)
def test_command_roundtrip(words, payload):
    step = parse_step(parser().parse_args(words.split()))
    assert step.model_dump(exclude_defaults=True) == payload
    assert step == action_adapter.validate_python(payload)


@pytest.mark.parametrize(
    "payload",
    [
        {"op": "location", "longitude": 2},
        {"op": "location", "latitude": 95, "longitude": 4},
        {"op": "rotate", "orientation": "unknown"},
        {"op": "permission", "action": "reset", "service": "all", "bundle": "fr.example"},
        {"op": "permission", "action": "grant", "service": "photos", "bundle": "*"},
    ],
)
def test_invalid(payload):
    with pytest.raises(ValidationError):
        action_adapter.validate_python(payload)
