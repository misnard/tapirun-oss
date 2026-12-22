"""Exercise both host transports with real pipes and an isolated protocol peer."""

import hashlib
import io
import json
import os
import select
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from ios_replay.common import ReplayError
from ios_replay.compute import Command, Exit, File
from ios_replay.vm import channel
from ios_replay.vm.driver import GuestDriver, Instance


@pytest.fixture(params=["portable", "native"], autouse=True)
def transport(request, monkeypatch):
    if request.param == "portable":
        monkeypatch.setattr(channel, "backend", None)
    elif channel.backend is None:
        pytest.skip("Install ./native for VM transport parity tests")


def frame(kind, **fields):
    return json.dumps({"type": kind, **fields}).encode() + b"\n"


@contextmanager
def exchange(peer, ttl=5):
    """The guest only speaks the boot protocol. No guest program is executed."""
    incoming, stdin = os.pipe()
    stdout, outgoing = os.pipe()
    with (
        os.fdopen(incoming, "rb") as reader,
        os.fdopen(outgoing, "wb", buffering=0) as writer,
        os.fdopen(stdin, "wb", buffering=0) as send,
        os.fdopen(stdout, "rb", buffering=0) as receive,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        proc = SimpleNamespace(stdin=send, stdout=receive)
        wire = channel.Channel(proc, time.monotonic() + ttl)
        if channel.backend:
            assert isinstance(wire._wire, channel.backend.VmTransport)

        def reply(data):
            view = memoryview(data)
            while view:
                view = view[writer.write(view) :]

        def run():
            with writer:
                peer(reader, reply)

        task = pool.submit(run)
        try:
            yield wire
        finally:
            wire.close()
            send.close()
            receive.close()
            task.result(timeout=5)


def test_exec_preserves_binary_boundaries_and_session_continuity():
    block = bytes(range(256)) * 256
    stdin = block * 3 + b"\x03\n"
    command = Command(argv=["demo", "été"], stdin=stdin)

    def guest(reader, reply):
        reply(frame("hello", protocol=1))
        request = json.loads(reader.readline())
        assert request["op"] == "exec" and request["argv"] == list(command.argv)
        assert reader.read(request["stdin_size"]) == stdin
        reply(frame("started") + frame("stdout", size=len(block)) + block[:3])
        reply(block[3:] + frame("stderr", size=2) + b"\0\n")
        reply(frame("stdout", size=3) + b"end" + frame("exit", code=7))
        assert json.loads(reader.readline()) == {"op": "stop"}
        reply(frame("stopped"))

    received = []
    with exchange(guest) as wire:
        assert wire.header("hello")["protocol"] == 1
        result = wire.execute(command, threading.Event(), lambda *pair: received.append(pair))
        assert result == Exit(code=7, stdout=block + b"end", stderr=b"\0\n")
        assert received == [("stdout", block), ("stderr", b"\0\n"), ("stdout", b"end")]
        wire.begin(op="stop")
        wire.header("stopped")


def test_interrupt_mid_frame_only_once():
    cancel = threading.Event()

    def guest(reader, reply):
        assert json.loads(reader.readline())["op"] == "exec"
        reply(frame("started") + frame("stdout", size=3) + b"a")
        time.sleep(0.03)
        cancel.set()
        assert select.select([reader], [], [], 2)[0] and reader.read(1) == b"\x03"
        reply(b"bc" + frame("stderr", size=1) + b"d" + frame("exit", code=-9, cancelled=True))
        assert json.loads(reader.readline()) == {"op": "stop"}

    with exchange(guest) as wire:
        result = wire.execute(Command(argv=["demo"]), cancel, lambda *_: None)
        assert result == Exit(code=-9, stdout=b"abc", stderr=b"d", cancelled=True)
        wire.begin(op="stop")


def test_invalid_reply_closes_process_input_without_replay(tmp_path):
    # Keep the traceback alive. Even then the child must see EOF on stdin
    # during _stop, without a second request or a fallback kill after one second.
    code = """
import select
import sys
sys.stdin.buffer.readline()
print('{"type":"started"}')
print('{"type":"stdout","size":0}', flush=True)
if not select.select([sys.stdin], [], [], 3)[0]:
    sys.exit(2)
sys.exit(1 if sys.stdin.buffer.read(1) else 0)
"""
    interrupted = []
    state = SimpleNamespace(
        verify=lambda _: None,
        save=lambda _: None,
        interrupted=lambda record: interrupted.append(record.operation),
    )
    driver = GuestDriver(state, SimpleNamespace(intact=lambda: True))
    owner = SimpleNamespace(session="test")
    record = SimpleNamespace(owner=owner)
    with subprocess.Popen(
        [sys.executable, "-IBc", code],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        bufsize=0,
    ) as proc:
        deadline = time.monotonic() + 5
        vm = Instance(record, tmp_path, None, deadline, proc, channel.Channel(proc, deadline))
        driver.instances[owner.session] = vm
        with pytest.raises(ReplayError) as error:
            driver.execute(owner, Command(argv=["demo"]), operation="one")
        assert error.value.code == "outcome_unknown"
        assert interrupted == ["one"] and record.operation is None
        assert not vm.live and proc.returncode == 0


@pytest.mark.parametrize("size", [0, channel.CHUNK + 23, channel.MAX_FILE])
def test_file_round_trip(size):
    data = bytes(range(256)) * (size // 256) + bytes(range(size % 256))
    sha = hashlib.sha256(data).hexdigest()
    file = File(path="/work/été", size=size, sha256=sha)
    receipt = frame("ok", size=size, sha256=sha)

    def guest(reader, reply):
        assert json.loads(reader.readline()) == {"op": "put", **file.model_dump()}
        reply(frame("accept"))
        assert reader.read(size) == data
        reply(receipt)
        assert json.loads(reader.readline()) == {"op": "get", "path": file.path}
        reply(frame("file", size=size))
        reply(data)
        reply(receipt)

    with exchange(guest) as wire:
        wire.upload(file, io.BytesIO(data))
        target = io.BytesIO()
        assert wire.download(file.path, target) == file
        assert target.getvalue() == data


@pytest.mark.parametrize(
    "message",
    [
        frame("stdout", size=0),
        frame("stderr", size=True),
        frame("stdout", size=1.5),
        frame("stdout", size=channel.CHUNK + 1),
        frame("stdout", size=2) + b"ab" + frame("stderr", size=2),
        frame("unknown"),
        frame("error", code="unknown"),
        frame("exit"),
        frame("exit", code=True),
        frame("exit", code=2**63),
        frame("exit", code="0"),
        frame("exit", code=0, cancelled=1),
        frame("exit", code=0, stdout="forged"),
        b"not-json\n",
    ],
)
def test_invalid_output_frame_or_total_limit(message):
    with (
        exchange(lambda _, reply: reply(frame("started") + message)) as wire,
        pytest.raises(ValueError),
    ):
        wire.execute(Command(argv=["demo"], output_limit=3), threading.Event(), lambda *_: None)


def test_guest_error_and_corrupt_file():
    def guest(reader, reply):
        assert json.loads(reader.readline())["op"] == "exec"
        reply(frame("started") + frame("error", code="exec_failed"))
        assert json.loads(reader.readline())["op"] == "get"
        reply(frame("file", size=1) + b"a" + frame("ok", size=1, sha256="0" * 64))

    with exchange(guest) as wire:
        with pytest.raises(ReplayError) as error:
            wire.execute(Command(argv=["demo"]), threading.Event(), lambda *_: None)
        assert (error.value.code, error.value.status) == ("exec_failed", 422)
        with pytest.raises(ReplayError) as error:
            wire.download("/work/a", io.BytesIO())
        assert (error.value.code, error.value.status) == ("checksum_mismatch", 502)


def test_bad_sizes_and_incomplete_transfers():
    file = File(path="/work/a", size=2, sha256="a" * 64)
    with exchange(lambda _, reply: reply(frame("accept"))) as wire, pytest.raises(EOFError):
        wire.upload(file, io.BytesIO(b"a"))
    with (
        exchange(lambda _, reply: reply(frame("file", size=channel.MAX_FILE + 1))) as wire,
        pytest.raises(ValueError),
    ):
        wire.download(file.path, io.BytesIO())
    with (
        exchange(lambda _, reply: reply(frame("file", size=2) + b"a")) as wire,
        pytest.raises(EOFError),
    ):
        wire.download(file.path, io.BytesIO())
    with (
        exchange(lambda _, reply: reply(frame("file", size=2) + b"ab")) as wire,
        pytest.raises(OSError, match="Incomplete download"),
    ):
        wire.download(file.path, SimpleNamespace(write=lambda _: 1))


@pytest.mark.parametrize("padding", [0, 1])
def test_header_limit_includes_fragmented_prefix(padding):
    hello = frame("hello")
    packet = b" " * (channel.CHUNK - len(hello) + 1 + padding) + hello
    with exchange(lambda _, reply: reply(packet)) as wire:
        if padding:
            with pytest.raises(ValueError):
                wire.header("hello")
        else:
            assert wire.header("hello") == {"type": "hello"}


@pytest.mark.parametrize("writing", [False, True])
def test_expiry_against_stalled_pipe(writing):
    release = threading.Event()

    def stalled(reader, reply):
        release.wait(2)

    with exchange(stalled, ttl=0.1) as wire:
        try:
            with pytest.raises(TimeoutError):
                wire.begin(timeout=20, op="get")
                if writing:
                    wire.send(bytes(2 * 1024**2))
                else:
                    wire.header("hello")
            assert time.monotonic() >= wire.expires - 0.01
        finally:
            release.set()


def test_rejected_handshakes_keep_request_boundaries():
    def guest(reader, reply):
        for op, code in [
            ("put", "guest_access_denied"),
            ("get", "file_too_large"),
            ("exec", "exec_failed"),
        ]:
            assert json.loads(reader.readline())["op"] == op
            reply(frame("error", code=code))
        assert json.loads(reader.readline()) == {"op": "stop"}
        reply(frame("stopped"))

    with exchange(guest) as wire:
        requested = File(path="/work/private", size=3, sha256="a" * 64)
        source = io.BytesIO(b"abc")
        with pytest.raises(ReplayError) as rejected:
            wire.upload(requested, source)
        assert rejected.value.code == "guest_access_denied"
        assert source.tell() == 0
        with pytest.raises(ReplayError) as oversized:
            wire.download(requested.path, io.BytesIO())
        assert oversized.value.code == "file_too_large"
        with pytest.raises(ReplayError) as failed:
            wire.execute(Command(argv=("missing",)), threading.Event(), lambda *_: None)
        assert failed.value.code == "exec_failed"
        wire.begin(op="stop")
        wire.header("stopped")


@pytest.mark.parametrize("kind", ["get", "put"])
def test_receipt_requires_integer_length(kind):
    data = b"x"
    spec = File(path="/work/data", size=1, sha256=hashlib.sha256(data).hexdigest())

    def guest(reader, reply):
        assert json.loads(reader.readline())["op"] == kind
        if kind == "put":
            reply(frame("accept"))
            assert reader.read(1) == data
        else:
            reply(frame("file", size=1) + data)
        reply(frame("ok", size=True, sha256=spec.sha256))

    with exchange(guest) as wire:
        if kind == "put":
            with pytest.raises(ValueError):
                wire.upload(spec, io.BytesIO(data))
        else:
            with pytest.raises(ReplayError) as invalid:
                wire.download(spec.path, io.BytesIO())
            assert (invalid.value.code, invalid.value.status) == ("checksum_mismatch", 502)
