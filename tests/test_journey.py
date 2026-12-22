from pathlib import Path
from unittest.mock import Mock

import pytest

from ios_replay.client import Client
from ios_replay.common import ReplayError
from ios_replay.journey import run_journey
from ios_replay.models import Create, Replay, Scenario


@pytest.fixture
def journey(tmp_path):
    client = Mock(spec=Client)
    client.create.return_value = {"id": "owned"}
    client.install_product.return_value = {"bundle": "fr.sentiers.carnet"}
    client.post.return_value = {"artifact": {"name": "report.html"}, "errors": []}
    client.replay.return_value = {
        "video": {"name": "v.mp4"},
        "sha256": "abc",
        "steps": 24,
        "duration": 20,
    }
    scenario = Scenario.model_validate_json(Path("examples/Sentiers/scenario.json").read_bytes())
    return client, {
        "plan": Replay(scenario=scenario),
        "device": Create(),
        "video": tmp_path / "demo.mp4",
        "product": "Sentiers.app",
    }


def test_complete(journey):
    client, options = journey
    result = run_journey(client, **options)
    assert result["steps"] == 24
    client.download.assert_any_call("owned", "v.mp4", options["video"], sha256="abc")
    client.download.assert_any_call("owned", "report.html", options["video"].with_suffix(".html"))
    client.destroy.assert_called_once_with("owned")


@pytest.mark.parametrize("reason", ["wrong_application", "missing_element", "cleanup_failed"])
def test_failed_run(journey, reason):
    client, options = journey
    if reason == "wrong_application":
        client.install_product.return_value = {"bundle": "other.app"}
    elif reason == "missing_element":
        client.replay.side_effect = ReplayError(reason, "missing")
    else:
        client.destroy.side_effect = OSError("offline")
    with pytest.raises(ReplayError) as error:
        run_journey(client, **options)
    assert error.value.code == reason and "owned" in str(error.value)
    client.download.assert_any_call("owned", "report.html", options["video"].with_suffix(".html"))
    client.destroy.assert_called_once_with("owned")


def test_existing_report(journey):
    client, options = journey
    options["video"].with_suffix(".html").touch()
    with pytest.raises(ReplayError, match="already exists"):
        run_journey(client, **options)
    client.create.assert_not_called()
