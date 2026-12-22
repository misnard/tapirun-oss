"""Portable, native and cross-client artifact transfers, with no external service."""

import asyncio
import hashlib
import json
import os
import subprocess
import threading
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from ios_replay._native import backend
from ios_replay.client import Client
from ios_replay.cloud import _transfers, download
from ios_replay.common import MIB, ReplayError

AID = "a" * 32
PART = f".tapirun-{AID}.part"
CLI = os.environ.get("TAPIRUN_TEST_CLI")


def sha(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture(params=["portable", "native"])
def storage(request):
    if request.param == "portable":
        return _transfers
    if not backend:
        pytest.skip("native extension not installed")
    return backend


def test_crash_recovery_and_bad_block(storage, tmp_path):
    path = tmp_path / "report"
    assert storage.artifact_write(path, 0, b"one", sha(b"one"), False) is None
    with path.open("ab") as file:
        file.write(b"uncommitted")
    with pytest.raises(ReplayError, match="SHA-256"):
        storage.artifact_write(path, 3, b"two", sha(b"bad"), True)
    assert path.read_bytes() == b"oneuncommitted"
    assert storage.artifact_write(path, 3, b"two", sha(b"two"), True) == sha(b"onetwo")
    with pytest.raises(ReplayError, match="behind"):
        storage.artifact_write(path, 7, b"two", sha(b"two"), True)
    assert storage.artifact_checksum(path) == sha(b"onetwo")


@pytest.mark.parametrize("link", ["symlink_to", "hardlink_to"])
def test_do_not_modify_linked_files(storage, tmp_path, link):
    protected = tmp_path / "private"
    protected.write_bytes(b"keep")
    protected.chmod(0o600)
    path = tmp_path / PART
    getattr(path, link)(protected)
    with pytest.raises(ReplayError, match="Invalid object path"):
        storage.artifact_write(path, 0, b"two", sha(b"two"), True)
    with pytest.raises((ReplayError, OSError)):
        storage.PartialDownload(tmp_path / "report", AID, 4)
    assert protected.read_bytes() == b"keep"


def test_private_resume_and_exclusive_publication(storage, tmp_path):
    dest = tmp_path / "report"
    with pytest.raises(ReplayError, match="Reserved"):
        storage.PartialDownload(tmp_path / PART, AID, 4)
    with closing(storage.PartialDownload(dest, AID, 4)) as partial:
        partial.write(b"ab")
        with pytest.raises(ReplayError, match="already running"):
            _transfers.PartialDownload(dest, AID, 4)
    with closing(storage.PartialDownload(dest, AID, 4)) as partial:
        assert partial.tell() == 2
        for status, header in [(200, None), (206, "bytes 1-3/4"), (206, "bytes 2-3/7")]:
            with pytest.raises(ReplayError, match="range"):
                partial.check_range(status, header)
        partial.check_range(206, "bytes 2-3/4")
        with pytest.raises(ReplayError, match="length"):
            partial.write(b"cde")
        partial.write(b"cd")
        dest.write_text("protected")
        with pytest.raises(FileExistsError):
            partial.publish(sha(b"abcd"))
    assert dest.read_text() == "protected"
    with (
        closing(storage.PartialDownload(tmp_path / "other", AID, 4)) as partial,
        pytest.raises(ReplayError, match="verification"),
    ):
        partial.publish(sha(b"abcd!"))
    assert not (tmp_path / PART).exists()


def test_replaced_partial_not_published_or_deleted(storage, tmp_path):
    dest = tmp_path / "report"
    part = tmp_path / PART
    with closing(storage.PartialDownload(dest, AID, 4)) as partial:
        partial.write(b"abcd")
        part.unlink()
        part.write_bytes(b"keep")
        with pytest.raises(ReplayError, match="changed"):
            partial.publish(sha(b"abcd"))
    assert not dest.exists() and part.read_bytes() == b"keep"


def test_adaptive_upload_rejects_bad_receipts(storage, tmp_path):
    path = tmp_path / "report"
    size = 100_000
    path.write_bytes(bytes(size))
    with closing(storage.UploadBlocks(path, size, 1, MIB, 1)) as blocks:
        assert blocks.block_bytes == 32768
        offset, data, digest = blocks.next_block()
        assert (offset, data, digest) == (1, bytes(32768), sha(bytes(32768)))
        with pytest.raises(ValueError, match="receipt"):
            blocks.next_block()
        for bad in [(32768, False), (32769, True)]:
            with pytest.raises(ReplayError, match="receipt"):
                blocks.acknowledge(*bad, 0.1)
        blocks.acknowledge(32769, False, 0.1)
        assert blocks.block_bytes == 65536
        assert blocks.next_block()[0] == 32769
        blocks.acknowledge(98305, False, 1.1)
        assert blocks.block_bytes == 32768
        assert len(blocks.next_block()[1]) == size - 98305
        blocks.acknowledge(size, True, 0.5)


def test_empty_artifact(storage, tmp_path):
    source, dest = tmp_path / "source", tmp_path / "dest"
    source.touch()
    with closing(storage.UploadBlocks(source, 0, 0, MIB, 0)) as blocks:
        assert blocks.next_block() == (0, b"", sha(b""))
        blocks.acknowledge(0, True, 0.1)
    with closing(storage.PartialDownload(dest, AID, 0)) as partial:
        partial.publish(sha(b""))
    assert dest.read_bytes() == b"" and not (tmp_path / PART).exists()


@pytest.mark.asyncio
async def test_cancellation_keeps_writer_alive_until_disk_io_finishes():
    started = asyncio.Event()
    release = threading.Event()
    loop = asyncio.get_running_loop()

    def write():
        loop.call_soon_threadsafe(started.set)
        release.wait(5)

    task = asyncio.create_task(_transfers.disk_io(write))
    await asyncio.wait_for(started.wait(), 2)
    try:
        for _ in range(2):
            task.cancel()
            await asyncio.sleep(0)
            assert not task.done()
    finally:
        release.set()
    with pytest.raises(asyncio.CancelledError):
        await task


@pytest.mark.skipif(not CLI, reason="set TAPIRUN_TEST_CLI to the native binary")
@pytest.mark.parametrize("native_first", [False, True])
def test_resume_between_standalone_binary_and_portable_client(tmp_path, monkeypatch, native_first):
    body = bytes(range(256)) * 2048
    cut = 274_041
    item = {"id": AID, "sid": "b" * 32, "name": "clip.mp4", "bytes": len(body), "sha256": sha(body)}
    ranges = []
    dest = tmp_path / "output"
    part = tmp_path / PART
    monkeypatch.setattr(download, "storage", _transfers)
    monkeypatch.setenv("IOS_REPLAY_HOME", str(tmp_path))
    monkeypatch.setenv("IOS_REPLAY_TOKEN", "T" * 48)
    monkeypatch.delenv("IOS_REPLAY_TOKEN_FILE", raising=False)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == f"/v1/artifacts/{AID}":
                self.send_response(200)
                data = json.dumps(item).encode()
            elif self.path == f"/v1/artifacts/{AID}/download":
                ranges.append(self.headers.get("Range"))
                if len(ranges) == 1:
                    self.send_response(200)
                    data = body[:cut]
                else:
                    self.send_response(206)
                    self.send_header("Content-Range", f"bytes {cut}-{len(body) - 1}/{len(body)}")
                    data = body[cut:]
            else:
                self.send_error(404)
                return
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    def cli():
        result = subprocess.run(
            [CLI, "--json", "--output", dest, "artifacts", "download", AID],
            capture_output=True,
            timeout=10,
        )
        return json.loads(result.stdout)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        monkeypatch.setenv("IOS_REPLAY_URL", f"http://127.0.0.1:{server.server_port}")
        try:
            with Client() as client:
                if native_first:
                    assert cli()["error"]["code"] == "incomplete_download"
                else:
                    with pytest.raises(ReplayError, match="continue"):
                        client.download_artifact(AID, dest)
                assert not dest.exists() and part.read_bytes() == body[:cut]
                assert part.stat().st_mode & 0o777 == 0o600
                if native_first:
                    assert client.download_artifact(AID, dest) == dest
                assert cli() == {"path": str(dest)}
                assert dest.read_bytes() == body and not part.exists()
                dest.write_text("protected")
                assert cli()["error"]["code"] == "file_exists"
                assert dest.read_text() == "protected"
                assert ranges == [None, f"bytes={cut}-"]
        finally:
            server.shutdown()
            thread.join()


@pytest.mark.asyncio
@pytest.mark.skipif(not CLI, reason="set TAPIRUN_TEST_CLI to the native binary")
async def test_worker_to_private_controller_to_cli(tmp_path, monkeypatch):
    """Only the lease is synthetic. Use a real local controller, HTTP and SQLite journals."""
    import socket

    import httpx
    import uvicorn
    from test_cloud_access import file_session, headers

    from ios_replay.cloud.api import create_control
    from ios_replay.cloud.identity import organization
    from ios_replay.cloud.publisher import Publisher
    from ios_replay.cloud.worker import open_journal

    app = create_control(tmp_path / "control")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{sock.getsockname()[1]}"
        server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_config=None))
        running = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            async with asyncio.timeout(10):
                while not server.started:
                    assert not running.done()
                    await asyncio.sleep(0.01)
            db = app.state.db
            with db.write():
                org, token = organization(db, "Local", "Owner")
            monkeypatch.setenv("IOS_REPLAY_HOME", str(tmp_path / "client"))
            monkeypatch.setenv("IOS_REPLAY_URL", url)
            monkeypatch.setenv("IOS_REPLAY_TOKEN", token)
            monkeypatch.delenv("IOS_REPLAY_TOKEN_FILE", raising=False)
            async with httpx.AsyncClient(
                base_url=url + "/v1/", headers=headers(token), trust_env=False
            ) as api:
                api.db, api.org = db, org
                sid, worker = await file_session(api)
                wid = db.one("SELECT worker FROM leases WHERE sid=?", sid)[0]
                config = {"id": wid, "organization": org}
                offsets = []

                async def call(method, route, **options):
                    options["headers"] = worker | options.get("headers", {})
                    response = await api.request(method, "worker/" + route, **options)
                    response.raise_for_status()
                    if method == "PUT":
                        offsets.append(options["params"]["offset"])
                        if len(offsets) == 1:
                            raise httpx.ReadError("Lost first receipt")
                    return response

                data = bytes(range(256)) * 8192 + b"end"
                with closing(open_journal(tmp_path, config)) as journal:
                    publisher = Publisher(tmp_path, journal, call, None)
                    publisher.stage(sid, "result.bin", sha(data), data=data)
                    await publisher.flush()
                    assert publisher.pending() == 1
                    journal.execute("UPDATE publications SET retry=0")
                with closing(open_journal(tmp_path, config)) as journal:
                    publisher = Publisher(tmp_path, journal, call, None)
                    await publisher.flush()
                    assert not publisher.pending()
                assert offsets[:2] == [0, 65536]
                assert offsets == sorted(set(offsets))
                aid = db.one("SELECT id FROM objects WHERE sid=? AND completed IS NOT NULL", sid)[0]
                dest = tmp_path / "download"
                part = tmp_path / f".tapirun-{aid}.part"
                part.write_bytes(data[:12345])
                part.chmod(0o600)
                result = await asyncio.to_thread(
                    subprocess.run,
                    [CLI, "--json", "--output", dest, "artifacts", "download", aid],
                    capture_output=True,
                    timeout=10,
                )
                assert result.returncode == 0, result.stdout
                assert json.loads(result.stdout) == {"path": str(dest)}
                assert dest.read_bytes() == data and not part.exists()
                async with asyncio.timeout(2):
                    while db.one("SELECT count(*) FROM transfers WHERE sid=?", sid)[0] < 2:
                        await asyncio.sleep(0.01)
                assert dict(db.all("SELECT direction,bytes FROM transfers WHERE sid=?", sid)) == {
                    "upload": len(data),
                    "download": len(data) - 12345,
                }
        finally:
            server.should_exit = True
            await asyncio.wait_for(running, 10)
