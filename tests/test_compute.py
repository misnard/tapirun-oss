"""Contract tests only. A 0.3 registry must never schedule a VM."""

import pytest
from pydantic import ValidationError

from ios_replay.catalog import Registry, describe
from ios_replay.compute import Command, File, Forward, Isolation, Lease, Machine, Network, Snapshot

SHA = "0" * 64


def test_vm_has_no_mobile_backend():
    assert describe({"ios", "android", "vm"}).providers[-1].model_dump() == {
        "id": "vm",
        "kind": "vm",
        "status": "planned",
        "capabilities": (),
    }
    with pytest.raises(ValueError):
        Registry({"vm": dict})


def test_ephemeral_compute_contract():
    lease = Lease(organization="atelier", session="1" * 32)
    machine = Machine(arch="aarch64", image_sha256=SHA)
    assert machine.network == Network(egress="deny", guest_tcp_ports=())
    assert machine.isolation.disk == "ephemeral" and not machine.isolation.host_mounts
    snap = Snapshot(owner=lease, id="2" * 32, image_sha256=machine.image_sha256)
    assert snap.owner == lease
    assert File(path="/work/out/rapport.txt", size=16, sha256=SHA).size == 16
    command = Command(argv=["cat", "-"], cwd="/work/src", env={"LANG": "C"}, stdin=b"hello")
    assert command.argv == ("cat", "-")
    assert "hello" not in repr(command) and "LANG" not in repr(command)


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/work",
        "/workspace/x",
        "a",
        "/work/../x",
        "/work/a/./b",
        "/work//x",
        "/work/x/",
        "/work/a\\b",
        "/work/a\x00b",
    ],
)
def test_guest_paths(path):
    with pytest.raises(ValidationError):
        File(path=path, size=1, sha256=SHA)
    if path != "/work":
        with pytest.raises(ValidationError):
            Command(argv=["ls"], cwd=path)


@pytest.mark.parametrize(
    ("model", "fields"),
    [
        (Machine, {"image_sha256": "latest", "arch": "x86_64"}),
        (Network, {"guest_tcp_ports": [22, 22]}),
        (Network, {"guest_tcp_ports": [65536]}),
        (Network, {"egress": "https://example.test/"}),
        (Forward, {"address": "0.0.0.0", "guest_port": 80, "host_port": 8080}),
        (Isolation, {"host_mounts": True}),
        (Isolation, {"user": "root"}),
        (Isolation, {"ttl_seconds": 0}),
        (Command, {"argv": [""]}),
        (Command, {"argv": ["a\x00b"]}),
        (Command, {"argv": ["ls"], "env": {"a=b": "c"}}),
        (Command, {"argv": ["ls"], "timeout_seconds": 0}),
    ],
)
def test_reject_unsafe_or_unbounded_options(model, fields):
    with pytest.raises(ValidationError):
        model(**fields)
