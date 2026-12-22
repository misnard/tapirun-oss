import base64
import hashlib
import re
import uuid

import pytest

from ios_replay.common import ReplayError
from ios_replay.report import render, report
from ios_replay.session import Session


def test_standalone_report_escapes_all_app_text(tmp_path):
    malicious = '</script><script>alert("x")</script>{{players}}'
    info = {"id": "a" * 32, "name": malicious, "bundle": "org.test", "created": 1700000000}
    events = [
        {"op": "tap", "step": {"target": {"text": malicious}}, "at_ms": 12},
        {"op": "error", "at_ms": 14, "error": {"code": "oops", "message": malicious}},
        {"op": "type", "at_ms": 15, "step": {"text": "sensitive test value"}},
    ]
    target = tmp_path / "report.html"
    (tmp_path / "screen-0001.png").write_bytes(b"fixture")
    render(tmp_path, info, events, target)
    html = target.read_text()
    assert "sensitive test value" not in html
    assert malicious not in html
    assert html.count("<script>") == 1 and html.count("</script>") == 1
    assert "data:image/png;base64," + base64.b64encode(b"fixture").decode() in html
    assert 'class="event bad"' in html
    script = re.search(r"<script>(.*?)</script>", html, re.S)[1]
    assert base64.b64encode(hashlib.sha256(script.encode()).digest()).decode() in html
    assert "http://" not in html and "https://" not in html


def test_empty_report_and_quota(tmp_path):
    s = Session(tmp_path, uuid.uuid4().hex)
    assert report(s)["errors"] == 0
    assert "Aucune vidéo" in (s.files / "report.html").read_text()
    s.byte_limit = 10
    with pytest.raises(ReplayError, match="quota"):
        report(s)
    s.destroy()
