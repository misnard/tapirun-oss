"""Private clients over real loopback sockets. No access to a user's running node."""

import base64
import hashlib
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import psutil
import pytest

from ios_replay.config import keygen
from ios_replay.vm.api import create_compute


def test_compute_openapi():
    app = create_compute(None, secrets.token_urlsafe(34))
    contract = Path(__file__).resolve().parents[1] / "docs" / "openapi-compute.json"
    assert app.openapi() == json.loads(contract.read_bytes())
    for resource in app.openapi()["paths"].values():
        assert all(route["security"] == [{"HTTPBearer": []}] for route in resource.values())
    pytest.importorskip("openapi_spec_validator").validate(app.openapi())


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_until(predicate, timeout=20):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.1)
    raise AssertionError("Deadline expired")


class Lab:
    def __init__(self, path):
        self.home = path
        self.proc = {}
        self.node = free_port()
        self.gateway = free_port()
        self.users = {}
        self.environment = {k: v for k, v in os.environ.items() if not k.startswith("IOS_REPLAY_")}
        self.environment.update(
            IOS_REPLAY_HOME=str(path / "host"),
            IOS_REPLAY_MAX_SESSIONS="2",
            IOS_REPLAY_IDLE_SECONDS="8",
            IOS_REPLAY_LIFETIME_SECONDS="60",
        )
        self.directory = path / "host/compute/machines"
        (path / "host").mkdir(mode=0o700)
        keygen(path / "host/token")
        nodes = {"mac": {"token_file": str(path / "host/token"), "port": self.node}}
        tenants = {}
        for name in ["north", "south", "west"]:
            key = path / (name + ".key")
            keygen(key)
            tenants[name] = {
                "keys": [str(key)],
                "nodes": ["mac"],
                "capacity": 1,
                "queue": 1,
                "cents_per_minute": 7,
            }
            self.users[name] = httpx.Client(
                base_url=f"http://127.0.0.1:{self.gateway}/v1/",
                headers={"Authorization": "Bearer " + key.read_text().strip()},
                timeout=20,
                trust_env=False,
            )
        (path / "fleet.json").write_text(json.dumps({"nodes": nodes, "organizations": tenants}))

    def start(self, name):
        args = (
            [
                "--image",
                os.environ["TAPIRUN_TEST_IMAGE"],
                "--sha256",
                os.environ["TAPIRUN_TEST_SHA256"],
            ]
            if name == "compute"
            else [str(self.home / "fleet.json")]
        )
        port = self.node if name == "compute" else self.gateway
        log = self.home / (name + ".log")
        with log.open("ab") as output:
            proc = subprocess.Popen(
                [sys.executable, "-m", "ios_replay", name, *args, "--port", str(port)],
                env=self.environment,
                stdout=output,
                stderr=subprocess.STDOUT,
            )
        self.proc[name] = proc

        def ready():
            assert proc.poll() is None, log.read_text()[-3000:]
            try:
                return (
                    httpx.get(
                        f"http://127.0.0.1:{port}/v1/providers", timeout=1, trust_env=False
                    ).status_code
                    == 401
                )
            except httpx.HTTPError:
                return False

        wait_until(ready)

    def close(self):
        for client in self.users.values():
            client.close()
        for proc in reversed(self.proc.values()):
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=15)


@pytest.fixture
def lab(tmp_path):
    if not os.getenv("TAPIRUN_TEST_IMAGE"):
        pytest.skip("Use a qualified VZ or KVM image.")
    group = Lab(tmp_path)
    try:
        group.start("compute")
        group.start("fleet")
        yield group
    finally:
        group.close()
        assert not list(group.directory.iterdir())


def create(user, wait=0):
    return (
        user.post("sessions", json={"provider": "vm", "wait_seconds": wait})
        .raise_for_status()
        .json()["id"]
    )


def test_cli_round_trip(lab, tmp_path):
    environment = {
        **lab.environment,
        "IOS_REPLAY_HOME": str(tmp_path / "client"),
        "IOS_REPLAY_URL": f"http://127.0.0.1:{lab.gateway}",
        "IOS_REPLAY_TOKEN_FILE": str(tmp_path / "north.key"),
    }

    def cli(*words, stdin=b"", error=False):
        result = subprocess.run(
            [sys.executable, "-m", "ios_replay", "--json", *words],
            input=stdin,
            capture_output=True,
            env=environment,
            timeout=30,
        )
        assert bool(result.returncode) == error, (result.stdout, result.stderr)
        assert not result.stderr
        return json.loads(result.stdout)

    with httpx.Client(
        base_url=f"http://127.0.0.1:{lab.node}/v1/",
        headers={"Authorization": "Bearer " + (tmp_path / "host/token").read_text().strip()},
        trust_env=False,
    ) as direct:
        stats = direct.get("stats").raise_for_status().json()
        assert stats["cpu_count"] >= 1 and stats["disk_free_mib"] > 0
    data = bytes(range(256)) * 65
    source = tmp_path / "source.bin"
    target = tmp_path / "target.bin"
    source.write_bytes(data)
    path = "/work/dir/file"
    lease = cli("create", "vm")
    sid = lease["id"]
    try:
        boot = cli("vm", "status")["boot_id"]
        response = cli(
            "vm",
            "exec",
            "--stdin",
            "--env",
            "MODE=demo",
            "--",
            "sh",
            "-c",
            'cat; printf "%s %s" "$MODE" "$1" >&2; exit 7',
            "_",
            "--json",
            stdin=data,
        )
        assert response["code"] == 7 and response["stderr"] == "demo --json"
        assert base64.b64decode(response["stdout_b64"]) == data
        assert cli("vm", "upload", source, path)["sha256"] == hashlib.sha256(data).hexdigest()
        checkpoint = cli("vm", "snapshot")["id"]
        assert cli("vm", "exec", "--", "rm", path)["code"] == 0
        assert cli("vm", "restore", checkpoint)["boot_id"] != boot
        assert cli("vm", "download", path, target)["size"] == len(data)
        assert target.read_bytes() == data
        job = cli("vm", "exec", "--detach", "--", "sleep", "30")["id"]
        assert cli("session", "list")["sessions"][0]["state"] == "busy"
        assert not cli("vm", "output", job)["done"]
        assert cli("vm", "cancel", job)["id"] == job
        assert cli("vm", "wait", job)["cancelled"]
        assert cli("vm", "exec", "--", "id", "-un")["stdout"] == "worker\n"
    finally:
        result = cli("destroy", "--session", sid)
        assert result["state"] == "destroyed" and result["created"] == lease["created"]
    stale = cli("vm", "status", "--session", sid, error=True)
    assert stale["error"]["code"] == "unknown_session"


def test_two_organizations_and_queue(lab):
    a, b, c = lab.users.values()
    assert a.get("providers").json()["providers"][-1]["status"] == "enabled"
    assert a.post("sessions", json={"provider": "vm", "organization": "south"}).status_code == 422
    with ThreadPoolExecutor(2) as pool:
        first, second = pool.map(create, (a, b))
        x, y = "sessions/" + first, "sessions/" + second
        assert first != second and len(list(lab.directory.iterdir())) == 2
        assert a.get("sessions").json()["sessions"][0]["id"] == first
        assert a.post("sessions", json={"provider": "vm"}).json()["error"]["code"] == "quota"
        assert c.post("sessions", json={"provider": "vm"}).status_code == 429
        for method, path in (
            ("GET", x + "/vm"),
            ("DELETE", x),
            ("POST", x + "/vm/commands"),
            ("GET", x + "/vm/files?path=/work/x"),
            ("POST", x + "/vm/snapshots"),
        ):
            assert (
                b.request(method, path, headers={"X-Stackbrd-Tenant": "north"}).status_code == 404
            )
        assert (
            a.post(x + "/vm/commands", json={"argv": ["id"], "organization": "south"}).status_code
            == 422
        )
        content = os.urandom(2**20 + 527)
        meta = {"path": "/work/src/transfer", "sha256": hashlib.sha256(content).hexdigest()}
        assert a.post(x + "/vm/files", params=meta, content=content).raise_for_status().json()[
            "size"
        ] == len(content)
        assert (
            a.post(x + "/vm/files", params=meta | {"sha256": "0" * 64}, content=content).status_code
            == 422
        )
        for bad in ["/etc/passwd", "/work/../etc/passwd", "/work//src/transfer"]:
            assert a.get(x + "/vm/files", params={"path": bad}).status_code == 422
        snap = a.post(x + "/vm/snapshots").raise_for_status().json()["id"]
        assert b.post(y + f"/vm/snapshots/{snap}/restore").status_code == 404
        assert b.post(x + f"/vm/snapshots/{snap}/restore").status_code == 404
        assert a.post(x + f"/vm/snapshots/{snap}/restore").status_code == 200
        response = a.get(x + "/vm/files", params={"path": meta["path"]}).raise_for_status()
        assert response.content == content and response.headers["x-sha256"] == meta["sha256"]
        waiting = pool.submit(create, a, 8)
        wait_until(lambda: a.get("usage").json()["queued"] == 1)
        assert a.delete(x).status_code == 200
        fresh = waiting.result()
        assert fresh != first
        assert a.get(x + "/vm").status_code == 404
        assert (
            a.get("sessions/" + fresh + "/vm/files", params={"path": meta["path"]}).status_code
            == 422
        )
        assert a.delete("sessions/" + fresh).status_code == 200
        assert b.delete(y).status_code == 200
        usage = a.get("usage").json()
        assert usage["active"] == 0 and usage["minutes"] == 2 and usage["estimated_cents"] == 14
        assert b.get("usage").json()["minutes"] == 1


def test_live_cancel_expiry_and_revocation(lab):
    a = lab.users["north"]
    sid = create(a)
    vm = f"sessions/{sid}/vm"
    start = a.post(vm + "/commands", json={"argv": ["sh", "-c", "echo starting; sleep 40"]}).json()
    path = vm + "/commands/" + start["id"]
    result = a.get(path, params={"wait": 2}).json()
    assert not result["done"] and base64.b64decode(result["stdout_b64"]) == b"starting\n"
    assert a.post(vm + "/commands", json={"argv": ["true"]}).status_code == 409
    assert a.delete(path).status_code == 200
    wait_until(lambda: a.get(path, params={"out": 9}).json()["command"]["cancelled"])
    new = a.post(vm + "/commands", json={"argv": ["printf", "ok"]}).json()
    wait_until(lambda: a.get(vm + "/commands/" + new["id"]).json()["done"])
    assert a.get(path, params={"out": 99}).status_code == 422
    (lab.home / "north.key").unlink()
    assert a.get(path).status_code == 401 and a.delete(path).status_code == 401
    wait_until(lambda: not (lab.directory / sid).exists(), 12)


def test_service_loss_no_replay(lab):
    a = lab.users["north"]
    sid = create(a)
    vm = f"sessions/{sid}/vm"
    cmd = a.post(
        vm + "/commands", json={"argv": ["sh", "-c", "echo once >> count; cat count; sleep 50"]}
    ).json()
    path = vm + "/commands/" + cmd["id"]
    assert base64.b64decode(a.get(path, params={"wait": 2}).json()["stdout_b64"]) == b"once\n"
    node = lab.proc["compute"]
    children = psutil.Process(node.pid).children()
    launcher = {"darwin": "tapirun-vz", "linux": "tapirun-kvm"}[sys.platform]
    assert any(
        p.name() == launcher and Path(p.cwd()).resolve() == (lab.directory / sid).resolve()
        for p in children
    )
    node.kill()
    node.wait(timeout=5)
    assert a.get(path).status_code == 503
    assert a.get("providers").json()["providers"][-1]["status"] == "unavailable"
    wait_until(lambda: not any(p.is_running() for p in children))
    lab.start("compute")
    lost = a.get(path)
    assert lost.status_code == 503 and lost.json()["error"]["code"] == "outcome_unknown"
    assert not list(lab.directory.iterdir())
    assert a.get("usage").json()["active"] == 0
    assert a.get(vm).status_code == 404
    assert a.get("sessions").json()["sessions"] == []


def test_revoked_admission_never_reaches_host(lab):
    a, b, waiting = lab.users.values()
    with ThreadPoolExecutor(2) as pool:
        first, second = pool.map(create, (a, b))
        pending = pool.submit(waiting.post, "sessions", json={"provider": "vm", "wait_seconds": 6})
        wait_until(lambda: waiting.get("usage").json()["queued"] == 1)
        (lab.home / "west.key").unlink()
        a.delete("sessions/" + first).raise_for_status()
        assert pending.result().status_code == 401
        assert {file.name for file in lab.directory.iterdir()} == {second}
        b.delete("sessions/" + second).raise_for_status()
        assert not list(lab.directory.iterdir())


def test_large_verified_files_and_output_window(lab):
    # Use the same credential as the isolated fixture, never the default operator token.
    user = lab.users["north"]
    sid = create(user)
    vm_path = "sessions/" + sid + "/vm"
    maximum = 16 * 1024**2
    try:
        for content in [b"", os.urandom(maximum)]:
            sha = hashlib.sha256(content).hexdigest()
            meta = {"path": "/work/blob", "sha256": sha}
            receipt = user.post(vm_path + "/files", params=meta, content=content)
            assert receipt.raise_for_status().json() == {**meta, "size": len(content)}
            reply = user.get(vm_path + "/files", params={"path": meta["path"]})
            assert reply.raise_for_status().content == content
            assert reply.headers["x-sha256"] == sha
            assert int(reply.headers["content-length"]) == len(content)
        command = (
            user.post(
                vm_path + "/commands",
                json={
                    "argv": ["sh", "-c", "cat blob"],
                    "output_limit": 131073,
                },
            )
            .raise_for_status()
            .json()
        )
        path = vm_path + "/commands/" + command["id"]
        data = bytearray()
        while True:
            page = user.get(path, params={"out": len(data), "wait": 1}).raise_for_status().json()
            piece = base64.b64decode(page["stdout_b64"], validate=True)
            assert len(piece) <= 65536
            data.extend(piece)
            assert page["stdout_next"] == len(data) and page["stderr_next"] == 0
            if page["done"]:
                break
        assert data == content[:131073] and page["command"]["truncated"]
        assert page["command"]["code"] == 0
        for _ in range(2):
            new = user.post(vm_path + "/commands", json={"argv": ["true"]}).json()
            endpoint = vm_path + "/commands/" + new["id"]
            wait_until(lambda endpoint=endpoint: user.get(endpoint).json()["done"])
        assert user.get(path).json()["error"]["code"] == "unknown_command"
        assert user.get(vm_path).json()["command"]["id"] == new["id"]
    finally:
        user.delete("sessions/" + sid).raise_for_status()
