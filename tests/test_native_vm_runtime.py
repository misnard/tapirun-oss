"""Private Compute lifecycle with a controlled hypervisor and both VM backends."""

import base64
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from ios_replay._native import backend
from ios_replay.common import ReplayError
from ios_replay.compute import Command, Exit, Lease
from ios_replay.config import Limits
from ios_replay.models import Create
from ios_replay.vm import _runtime, driver, kvm, node


@pytest.fixture(params=["portable", "native"])
def runtime(request, monkeypatch):
    native = backend if request.param == "native" else None
    if request.param == "native" and native is None:
        pytest.skip("native VM module unavailable")
    monkeypatch.setattr(node, "runtime", native or _runtime)
    monkeypatch.setattr(driver, "backend", native)
    return node.runtime


def test_lease_deadlines_and_retries(runtime):
    state = runtime.VmLease("north", "session", 100, 20, 10)
    assert state.remaining(20) == 10
    assert state.claim("exec") and not state.claim("upload")
    assert not state.expired(True, False, 50)
    assert state.expired(True, True, 100)
    state.finish(60)
    assert state.remaining(70) == 10
    assert state.expired(True, False, 70)
    assert state.expired(False, True, 70)
    assert not state.close("north", "session", 80, False)
    assert not state.close("south", "session", 80, True)
    assert state.close("north", "session", 80, True)
    assert not state.close("north", "session", 80, True)
    state.retry()
    assert state.close("north", "session", 80, True)


def test_capacity_accounts_for_all_pending_resources(runtime):
    capacity = runtime.VmCapacity()
    capacity.start(2, 1024)
    for host in [(4, 5120, 13312), (5, 5119, 13312), (5, 5120, 13311)]:
        assert not capacity.fits([2], (1, 1024), host)
    assert capacity.fits([2], (1, 1024), (5, 5120, 13312))
    capacity.finish(2, 1024)
    with pytest.raises(ValueError):
        capacity.finish(2, 1024)


def test_shared_stream_limit(runtime):
    output = runtime.VmOutput(2)
    output.append("stdout", b"a")
    with pytest.raises(ValueError):
        output.append("stderr", b"xx")
    with pytest.raises(ValueError):
        output.append("other", b"x")
    output.append("stderr", b"b")
    assert output.page(0, 0) == ("YQ==", "Yg==", 1, 1, True)


def test_boot_race_cancellation_and_release(runtime, tmp_path):
    image = SimpleNamespace(sha256="a" * 64, arch="aarch64", model=node.MODEL, intact=lambda: True)
    service = node.Node(tmp_path, image, Limits(capacity=1, queue=0))
    service.probe = True
    service.state = SimpleNamespace(unknown=lambda *_: False)
    service.headroom = lambda *_: None
    started, resume, streaming = (threading.Event() for _ in range(3))
    instances = {}

    def boot(owner, machine):
        started.set()
        assert resume.wait(3)
        instances[owner.session] = SimpleNamespace(
            machine=machine,
            deadline=time.monotonic() + 60,
            record=SimpleNamespace(created=time.time()),
            boot={"boot_id": str(uuid.uuid4())},
            snapshot=None,
            live=True,
        )

    def run(_owner, _cmd, *, operation, cancel, output):
        output("stdout", bytes(65536))
        output("stderr", b"\xff")
        output("stdout", b"more")
        streaming.set()
        assert cancel.wait(3)
        return Exit(code=-9, stdout=b"", stderr=b"", cancelled=True)

    def fail(_owner):
        raise OSError("retry")

    service.driver = SimpleNamespace(
        create=boot,
        instances=instances,
        instance=lambda owner: instances[owner.session],
        execute=run,
        destroy=fail,
    )
    spec = Create(provider="vm")
    with pytest.raises(ValueError):
        service.create("../invalid", spec)
    assert service.inventory()["reserved"] == 0
    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(service.create, "north", spec)
        try:
            assert started.wait(3)
            assert service.inventory()["reserved"] == 1
            with pytest.raises(ReplayError) as err:
                service.create("north", spec)
            assert err.value.code == "queue_full"
        finally:
            resume.set()
        owner = Lease(organization="north", session=future.result()["id"])
    assert service.inventory()["reserved"] == 0
    with pytest.raises(ReplayError) as err:
        service.release(Lease(organization="south", session=owner.session))
    assert err.value.code == "unknown_session"
    cmd = service.execute(owner, Command(argv=("true",)))
    assert streaming.wait(3)
    assert service.status(owner).operation == "exec"
    with pytest.raises(ReplayError) as err:
        service.execute(owner, Command(argv=("true",)))
    assert err.value.code == "vm_busy"
    first = service.read(owner, cmd.id, 0, 0, 0)
    assert base64.b64decode(first.stdout_b64) == bytes(65536)
    assert base64.b64decode(first.stderr_b64) == b"\xff"
    assert not first.done
    for cursor in (-1, 65541, 2**128):
        with pytest.raises(ReplayError) as err:
            service.read(owner, cmd.id, cursor, 0, 1)
        assert err.value.code == "invalid_cursor"
    with pytest.raises(OSError):
        service.release(owner)
    last = service.read(owner, cmd.id, first.stdout_next, first.stderr_next, 0)
    assert base64.b64decode(last.stdout_b64) == b"more"
    assert last.done and last.command.cancelled
    service.driver.destroy = lambda owner: instances.pop(owner.session)
    assert service.release(owner)["state"] == "destroyed"
    assert not service.inventory()["sessions"]


def test_boot_attestation(runtime):
    image = SimpleNamespace(sha256="a" * 64, arch="aarch64")
    machine = driver.profile(image)
    options = {"/": "ro,nosuid,nodev", "/work": "rw,nosuid,nodev", "/proc": "hidepid=invisible"}
    mounts = [
        [device, path, kind, options.get(path, "rw")]
        for path, (device, kind) in driver.MOUNTS.items()
    ]
    hello = {
        "protocol": 1,
        "boot_id": str(uuid.uuid4()),
        "arch": image.arch,
        "links": ["lo"],
        "worker": 1000,
        "cpus": 2,
        "memory_kib": 1024**2,
        "disk_bytes": 1 << 30,
        "pids": 128,
        "cgroup_kill": True,
        "mounts": mounts,
    }
    driver.attest(hello, machine, None)
    with pytest.raises(ReplayError):
        driver.attest(hello, machine, hello["boot_id"])
    for changed in [
        {"cpus": 1},
        {"memory_kib": 800000},
        {"links": ["lo", "eth0"]},
        {"cgroup_kill": False},
        {"mounts": [*mounts[:-1], mounts[0]]},
        {"mounts": [[*mounts[0][:3], "ro,nosuid"], *mounts[1:]]},
    ]:
        with pytest.raises(ReplayError) as err:
            driver.attest(hello | changed, machine, None)
        assert err.value.code == "isolation_failed"


@pytest.mark.parametrize("arch", ["aarch64", "x86_64"])
@pytest.mark.parametrize("mode", ["new", "restore"])
def test_kvm_argv_equivalence(monkeypatch, arch, mode, tmp_path):
    if backend is None:
        pytest.skip("native VM module unavailable")
    image = SimpleNamespace(arch=arch, folder=tmp_path / 'image "example",a=b')
    limits = SimpleNamespace(cpus=4, memory_mib=2048)
    monkeypatch.setattr(kvm, "backend", None)
    expected = kvm.command(image, limits, 300, mode)
    monkeypatch.setattr(kvm, "backend", backend)
    assert kvm.command(image, limits, 300, mode) == expected


@pytest.mark.parametrize(
    ("error", "status"),
    [("exec_failed", "failed"), ("outcome_unknown", "unknown"), (None, "unknown")],
)
def test_command_receipt_and_private_history(runtime, error, status):
    jobs = runtime.VmJobs()
    cmd = "1" * 32
    command = Command(argv=("pwd",), env={"SECRET": "private"}, stdin=b"private")
    assert jobs.latest() is None
    jobs.start(cmd, command, 123.5, threading.Event())
    assert jobs.latest() == {
        "argv": ["pwd"],
        "id": cmd,
        "started": 123.5,
        "status": "running",
        "cwd": "/work",
    }
    # Readers can safely edit their own snapshot.
    jobs.latest()["argv"].append("extra")
    assert jobs.info(cmd)["argv"] == ["pwd"]
    jobs.append(cmd, "stderr", b"failure")
    jobs.finish(cmd, None, error)
    receipt = node.Output(**jobs.page(cmd, 0, 0))
    assert receipt.done and base64.b64decode(receipt.stderr_b64) == b"failure"
    assert receipt.command.status == status
    assert receipt.command.error == (error or "outcome_unknown")
    assert receipt.command.code is None
    for attempt in (
        lambda: jobs.append(cmd, "stdout", b"late"),
        lambda: jobs.finish(cmd, None, None),
    ):
        with pytest.raises(ReplayError) as exc:
            attempt()
        assert exc.value.code == "unknown_command"


def test_reconnect_poll_and_interrupt_are_scoped_to_one_command(runtime):
    jobs = runtime.VmJobs()
    first, second, third = ("1" * 32, "2" * 32, "3" * 32)
    command = Command(argv=("cat",), output_limit=65537)
    previous = threading.Event()
    jobs.start(first, command, 1, previous)
    assert jobs.poll_timeout(first, 0, 0, 10, 0.1) == 0.1
    assert jobs.poll_timeout(first, 0, 0, 0.2, 1) == 0.2
    jobs.append(first, "stdout", bytes(65536))
    jobs.append(first, "stdout", b"x")
    assert jobs.poll_timeout(first, 0, 0, 5, 5) == 0
    assert jobs.poll_timeout(first, 65537, 0, 5, 5) == 5
    with pytest.raises(ValueError):
        jobs.append(first, "stderr", b"y")
    jobs.finish(first, Exit(code=-9, stdout=b"", stderr=b"", truncated=True, timed_out=True), None)
    assert jobs.poll_timeout(first, 65537, 0, 5, 5) == 0
    current = threading.Event()
    jobs.start(second, command, 2, current)
    assert jobs.interrupt(first)["status"] == "exited"
    assert not previous.is_set() and not current.is_set()
    page = node.Output(**jobs.page(first, 0, 0))
    assert not page.done and page.stdout_next == 65536
    tail = node.Output(**jobs.page(first, page.stdout_next, 0))
    assert tail.done and base64.b64decode(tail.stdout_b64) == b"x"
    assert tail.command.code == -9 and tail.command.truncated and tail.command.timed_out
    assert jobs.interrupt(second)["status"] == "running" and current.is_set()
    jobs.finish(second, Exit(code=-9, stdout=b"", stderr=b"", cancelled=True), None)
    jobs.start(third, command, 3, threading.Event())
    with pytest.raises(ReplayError) as exc:
        jobs.page(first, 0, 0)
    assert exc.value.code == "unknown_command"
    assert jobs.info(second)["cancelled"]
    jobs.abort(third)
    assert jobs.latest() == jobs.info(second)


@pytest.mark.parametrize("history", [(), ("1" * 32, "2" * 32)])
def test_failed_thread_start_preserves_results_and_releases_lease(
    runtime, monkeypatch, tmp_path, history
):
    image = SimpleNamespace(sha256="a" * 64, arch="aarch64", model=node.MODEL, intact=lambda: True)
    service = node.Node(tmp_path, image, Limits())
    service.probe = True
    owner = Lease(organization="north", session="a" * 32)
    slot = node.Slot(owner, time.time(), time.monotonic() + 10, 1, 10)
    service.slots[owner.session] = slot
    service.state = SimpleNamespace(unknown=lambda *_: False)
    receipts = []
    for cmd in history:
        slot.jobs.start(cmd, Command(argv=("pwd",)), time.time(), threading.Event())
        slot.jobs.append(cmd, "stdout", cmd.encode())
        slot.jobs.finish(cmd, Exit(code=0, stdout=cmd.encode(), stderr=b""), None)
        receipts.append(service.read(owner, cmd, 0, 0, 0))
    latest = slot.jobs.latest()

    def unavailable(_thread):
        raise RuntimeError("no threads")

    monkeypatch.setattr(threading.Thread, "start", unavailable)
    with pytest.raises(RuntimeError, match="no threads"):
        service.execute(owner, Command(argv=("pwd",)))
    assert not slot.busy and slot.jobs.latest() == latest
    assert [service.read(owner, cmd, 0, 0, 0) for cmd in history] == receipts


def test_long_poll_rechecks_ownership_after_wakeup(runtime, monkeypatch, tmp_path):
    image = SimpleNamespace(sha256="a" * 64, arch="aarch64")
    service = node.Node(tmp_path, image, Limits())
    service.state = SimpleNamespace(unknown=lambda *_: False)
    owner = Lease(organization="north", session="a" * 32)
    slot = node.Slot(owner, time.time(), time.monotonic() + 10, 1, 10)
    service.slots[owner.session] = slot
    cmd = "1" * 32
    assert slot.state.claim("exec")
    slot.jobs.start(cmd, Command(argv=("pwd",)), time.time(), threading.Event())

    def wake_after_release(timeout):
        assert 0 < timeout <= 10
        slot.jobs.append(cmd, "stdout", b"private")
        assert slot.state.close(owner.organization, owner.session, time.monotonic(), True)

    monkeypatch.setattr(service.lock, "wait", wake_after_release)
    with pytest.raises(ReplayError) as exc:
        service.read(owner, cmd, 0, 0, 30)
    assert exc.value.code == "unknown_session"
