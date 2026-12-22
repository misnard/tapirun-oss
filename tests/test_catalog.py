from unittest.mock import Mock, patch

import pytest

from ios_replay.catalog import Registry, host_doctor
from ios_replay.common import ReplayError
from ios_replay.config import Limits
from ios_replay.models import Create
from ios_replay.provider import Provider


def test_registry_legacy_defaults():
    backend = Mock(return_value={"provider": "ios"})
    registry = Registry({"ios": backend})
    assert registry.create(Create()) == registry.create(Create(provider="ios"))
    assert backend.call_count == 2
    with pytest.raises(ValueError):
        Registry({})


def test_targeted_ios_does_not_probe_android_or_expose_tool_output(monkeypatch):
    monkeypatch.setattr("ios_replay.catalog.platform.system", lambda: "Darwin")
    with (
        patch("ios_replay.catalog.sdk.doctor") as android,
        patch("ios_replay.simctl.doctor", side_effect=ReplayError("tool_failed", "private log")),
        pytest.raises(ReplayError) as error,
    ):
        host_doctor("ios")
    assert error.value.code == "provider_unavailable"
    assert "private log" not in str(error.value)
    android.assert_not_called()


def test_targeted_android_skips_xcode_even_on_mac(monkeypatch):
    monkeypatch.setattr("ios_replay.catalog.platform.system", lambda: "Darwin")
    with (
        patch("ios_replay.catalog.sdk.doctor", return_value={"ok": True, "images": ["test"]}),
        patch("ios_replay.simctl.doctor") as ios,
    ):
        result = host_doctor("android")
    assert result["provider"] == "android" and result["images"] == ["test"]
    ios.assert_not_called()


@pytest.mark.parametrize("name", ["android", "vm"])
@pytest.mark.parametrize("reserve", [True, False])
def test_unavailable_never_allocates(tmp_path, name, reserve, monkeypatch):
    monkeypatch.setenv("TAPIRUN_PROVIDERS", "ios")
    monkeypatch.setattr("ios_replay.catalog.ios_available", lambda: True)
    provider = Provider(tmp_path, Limits())
    with patch("ios_replay.provider.catalog") as catalog, pytest.raises(ReplayError) as err:
        provider.create(Create(provider=name), reserve=reserve)
    assert err.value.code == "provider_unavailable"
    catalog.assert_not_called()
    assert not list(tmp_path.iterdir())
    assert not provider.sessions and not provider.queue
