import json
import uuid
from unittest.mock import patch

import psutil
import pytest

from ios_replay.common import ReplayError
from ios_replay.diagnostics import Launch, find_report, tail
from ios_replay.report import report
from ios_replay.session import Session
from ios_replay.simctl import Device


def test_reports_correlate_device_pid_and_bundle(tmp_path):
    app = "demo.app"
    data = {
        "coalitionName": "com.apple.CoreSimulator.SimDevice.abc",
        "bundleInfo": {"CFBundleIdentifier": app},
        "pid": 321,
        "exception": {"type": "EXC_BREAKPOINT", "signal": "SIGTRAP"},
        "other": "not returned",
    }
    path = tmp_path / "test.ips"
    path.write_text(app + "\n" + json.dumps(data))
    assert find_report("abc", app, 321, 0, tmp_path)["signal"] == "SIGTRAP"
    assert "other" not in find_report("abc", app, 321, 0, tmp_path)
    assert not find_report("def", app, 321, 0, tmp_path)
    assert not find_report("abc", app, 123, 0, tmp_path)
    assert not find_report("abc", "other", 321, 0, tmp_path)
    assert not find_report("abc", app, 321, path.stat().st_mtime + 2, tmp_path)


def test_exit_vs_crash_vs_stop(tmp_path):
    run = Launch("abc", "demo.app", 321, 0, tmp_path / "stdout", tmp_path / "stderr")
    with (
        patch("psutil.Process", side_effect=psutil.NoSuchProcess(321)),
        patch("ios_replay.diagnostics.find_report", return_value=None),
    ):
        assert run.status()["state"] == "unexpected_exit"
        run.stderr.write_text("Fatal error: deliberate test\n")
        assert run.logs(1, False)["state"] == "crashed"
        run.stopped = True
        assert run.status()["state"] == "stopped"


def test_late_ips_updates_one_reported_exit(tmp_path):
    s = Session(tmp_path, uuid.uuid4().hex)
    s.active = Launch("abc", "demo.app", 321, 0, s.work / "stdout", s.work / "stderr")
    page = s.files / "report.html"
    with (
        patch("psutil.Process", side_effect=psutil.NoSuchProcess(321)),
        patch("ios_replay.diagnostics.find_report", return_value=None) as diagnosis,
    ):
        assert report(s)["errors"] == 1
        assert "Arrêt inattendu" in page.read_text()
        s.active.stderr.write_text("Fatal error: deliberate test\n")
        assert report(s)["errors"] == 1
        assert "erreur fatale sur stderr" in page.read_text()
        diagnosis.return_value = {"source": "ips", "type": "EXC_BREAKPOINT", "signal": "SIGTRAP"}
        assert s.logs()["state"] == "crashed"
        assert report(s)["errors"] == 1
        assert "Rapport iOS · EXC_BREAKPOINT · SIGTRAP" in page.read_text()
        assert "unexpected_exit" not in page.read_text()
        timeline = json.loads((s.files / "timeline.json").read_text())
        assert [e["op"] for e in timeline] == ["exit", "diagnosis", "diagnosis"]
        assert timeline[0]["error"]["code"] == "crashed"
        assert timeline[0]["crash"]["signal"] == "SIGTRAP"
        s.destroy()


def test_simulator_streams_are_private_counted_and_scoped(tmp_path):
    device = Device(uuid.uuid4().hex, str(uuid.uuid4()).upper())
    data = tmp_path / device.udid / "data"
    data.mkdir(parents=True)
    identity = {"name": device.name, "udid": device.udid, "dataPath": str(data)}
    s = Session(tmp_path, device.session)
    with patch("ios_replay.simctl.inventory", return_value=[identity]):
        assert device.data_path() == data
        s.device = device
        s.state = "ready"
        with (
            patch("ios_replay.session.sim", return_value="demo.app: 321"),
            patch.object(s, "driver") as driver,
        ):
            driver.call.return_value = {"name": "Demo"}
            s.launch("demo.app")
            before = s.usage()
            assert s.active.stderr.parent == data
            assert s.active.stderr.stat().st_mode & 0o777 == 0o600
            s.active.stderr.write_text("Fatal error")
            assert s.usage() == before + 11
        identity["dataPath"] = str(tmp_path)
        with pytest.raises(ReplayError, match="data path"):
            device.data_path()
        identity["name"] = "Some other device"
        with pytest.raises(ReplayError, match="name changed"):
            device.data_path()


def test_log_reader_rejects_replaced_streams(tmp_path):
    stream = tmp_path / "source"
    stream.write_text("only last bytes")
    assert tail(stream, 5) == "bytes"
    alias = tmp_path / "link"
    alias.symlink_to(stream)
    assert tail(alias) == ""
    alias.unlink()
    alias.hardlink_to(stream)
    assert tail(alias) == ""
