"""Owner protections without any personal devices or platform keyring."""

import datetime as dt
import json
import sqlite3
from contextlib import closing
from types import SimpleNamespace

import httpx
import pytest
from pydantic import ValidationError

from ios_replay.cloud import setup, vault
from ios_replay.cloud.broker import Broker
from ios_replay.cloud.budget import Budget, OwnerGuard, OwnerState, PacedStream, Pacer
from ios_replay.cloud.identity import (
    enroll,
    enrollment_code,
    organization,
    preview,
    principal,
    worker,
)
from ios_replay.cloud.protocol import (
    Capacity,
    Enroll,
    Hardware,
    Heartbeat,
    Placement,
    digest,
    key,
    uid,
)
from ios_replay.cloud.removal import remove
from ios_replay.cloud.store import Store, exclusive, private
from ios_replay.common import MIB, ReplayError


@pytest.fixture
def controller(tmp_path):
    db = Store(tmp_path / "control")
    with db.write():
        _, value = organization(db, "A", "Owner")
    try:
        yield db, principal(db, "hash", digest(value))
    finally:
        db.db.close()


def claim(db, owner, device, token, budget=None):
    value = enrollment_code(db, owner, hardware=True)["code"]
    return Enroll(
        name="Atelier",
        code=value,
        fingerprint=digest(token),
        protocol=1,
        hardware=Hardware(
            organization=owner.org,
            device=device,
            budget=budget or Budget(),
            policy_sha256=preview(db, value)["policy_sha256"],
        ),
    )


@pytest.mark.parametrize(
    "column,setting", [("name", "B"), ("retention", 1), ("capacity", 7), ("providers", '["vm"]')]
)
def test_changed_terms_need_a_new_review_without_burning_code(controller, column, setting):
    db, owner = controller
    body = claim(db, owner, digest("host"), key())
    with db.write():
        db.run(f"UPDATE organizations SET {column}=? WHERE id=?", setting, owner.org)
    with pytest.raises(ReplayError, match="policy changed"):
        enroll(db, body)
    assert not db.one("SELECT 1 FROM workers") and not db.one("SELECT 1 FROM hardware")
    body.hardware.policy_sha256 = preview(db, body.code)["policy_sha256"]
    assert enroll(db, body)["organization"] == owner.org


def test_console_tracks_only_invited_host(controller):
    db, owner = controller
    invitation = enrollment_code(db, owner, hardware=True)
    other = enroll(db, claim(db, owner, digest("other"), key()))
    first = claim(db, owner, digest("local"), key())
    paired = enroll(db, first.model_copy(update={"code": invitation["code"]}))
    assert other["id"] != invitation["worker"] == paired["id"]
    assert "worker" not in enrollment_code(db, owner)


def test_confirmed_organization_one_time_and_cross_org_duplicates(controller):
    db, owner = controller
    device = digest("local")
    body = claim(db, owner, device, key())
    assert preview(db, body.code)["organization"] == owner.org
    assert not db.one("SELECT 1 FROM workers")
    with pytest.raises(ReplayError, match="Confirm"):
        enroll(db, body.model_copy(update={"hardware": None}))
    with pytest.raises(ReplayError, match="organization"):
        enroll(
            db,
            body.model_copy(
                update={"hardware": body.hardware.model_copy(update={"organization": uid()})}
            ),
        )
    wid = enroll(db, body)["id"]
    with pytest.raises(ReplayError, match="expired"):
        preview(db, body.code)
    with db.write():
        _, secret = organization(db, "B", "Owner")
    b = principal(db, "hash", digest(secret))
    second = claim(db, b, device, key())
    with pytest.raises(ReplayError, match="already associated"):
        enroll(db, second)
    assert db.one("SELECT count(*) FROM workers")[0] == 1
    db.run("UPDATE workers SET revoked=1 WHERE id=?", wid)
    assert enroll(db, second)["organization"] == b.org


def heartbeat(db, owner, budget):
    value = key()
    enroll(db, claim(db, owner, digest(uid()), value, budget))
    w = worker(db, digest(value))
    capacity = Capacity(
        system="Linux",
        arch="x86_64",
        cores=16,
        cpu_percent=1,
        memory_mib=32768,
        available_mib=20000,
        disk_mib=40000,
        free_mib=24000,
        virtualization=["kvm"],
        xcode=[],
        providers=[{"id": "vm", "kind": "vm", "status": "enabled", "capabilities": ["exec"]}],
        devices={
            "vm": {
                "runtimes": [
                    {"id": "boot", "version": "13", "models": [{"id": "test", "name": "test"}]}
                ]
            }
        },
        inventory={"capacity": 8, "sessions": [], "queued": 0},
        version="test",
        health="healthy",
        owner=OwnerState(budget=budget, paused=False, active_seconds=0),
        supports_prewarm=True,
    )
    message = Heartbeat(boot=uid(), capacity=capacity, protocol=1)
    Broker(db).heartbeat(w, message)
    return worker(db, digest(value)), message


def reserve(db, owner):
    spec = Placement(provider="vm")
    return Broker(db).submit(
        owner,
        "POST",
        "sessions",
        {},
        "application/json",
        spec.model_dump_json().encode(),
        None,
        spec,
    )


@pytest.mark.parametrize("factor", ["cpu", "memory_mib", "disk_mib", "sessions"])
def test_cumulative_budget_accounts_for_reservations(controller, factor):
    db, owner = controller
    values = {"cpu": 8, "memory_mib": 8192, "disk_mib": 8192, "sessions": 4}
    values[factor] = {"cpu": 2, "memory_mib": 1024, "disk_mib": 1024, "sessions": 1}[factor]
    w, msg = heartbeat(db, owner, Budget(**values))
    assert json.loads(w["info"])["inventory"]["capacity"] == values["sessions"]
    assert not json.loads(w["info"])["supports_prewarm"]
    reserve(db, owner)
    with pytest.raises(ReplayError, match="resources"):
        reserve(db, owner)
    assert db.one("SELECT count(*) FROM leases")[0] == 1
    msg.capacity.owner = None
    with pytest.raises(ReplayError, match="negotiation"):
        Broker(db).heartbeat(w, msg)


def test_pause_between_offer_and_dispatch(controller):
    db, owner = controller
    w, msg = heartbeat(db, owner, Budget())
    jid = reserve(db, owner)
    db.run("UPDATE jobs SET state='offered' WHERE id=?", jid)
    msg.capacity.owner.paused = True
    Broker(db).heartbeat(w, msg)
    with pytest.raises(ReplayError, match="admitting"):
        Broker(db).begin(worker(db, w["hash"]), msg.boot, jid)
    assert db.one("SELECT state FROM jobs WHERE id=?", jid)[0] == "cancelled"


@pytest.mark.parametrize(
    "data",
    [
        {"days": [0]},
        {"days": [7, 7]},
        {"cpu": True},
        {"timezone": "Bogus/Timezone"},
        {"timezone": "../foo"},
        {"start": "24:00"},
        {"start": "08:00", "end": "08:00"},
        {"end": "24:05"},
        {"sessions": 0},
        {"network_mib_s": 0},
        {"battery_floor": 101},
        {"max_sessions": 1},
    ],
)
def test_bad_budgets_fail_closed(data):
    with pytest.raises(ValidationError):
        Budget.model_validate(data)


def test_overnight_and_dst():
    budget = Budget(start="22:00", end="06:00", days=[1], timezone="Europe/Paris")

    def allowed(stamp):
        return budget.open_at(dt.datetime.fromisoformat(stamp + "+00:00").timestamp())

    assert not allowed("2026-12-14T20:59")
    assert allowed("2026-12-14T21:00")
    assert allowed("2026-12-15T04:59")
    assert not allowed("2026-12-15T05:00")
    assert not allowed("2026-12-14T01:00")
    assert allowed("2026-07-13T20:00")
    budget = Budget(start="02:00", end="03:00", days=[7], timezone="Europe/Paris")
    assert allowed("2026-10-25T00:15") and allowed("2026-10-25T01:15")


def test_local_veto_sleep_disk_power_and_restart(tmp_path, monkeypatch):
    setup.check_home(tmp_path, init=True)
    clock = [dt.datetime(2026, 1, 1, 12, tzinfo=dt.UTC).timestamp()]
    battery = SimpleNamespace(power_plugged=False, percent=31)
    disk = SimpleNamespace(free=12 * 1024 * MIB)
    monkeypatch.setattr("psutil.sensors_battery", lambda: battery)
    monkeypatch.setattr("os.cpu_count", lambda: 4)
    monkeypatch.setattr(
        "psutil.virtual_memory", lambda: SimpleNamespace(total=8192 * MIB, available=4096 * MIB)
    )
    monkeypatch.setattr("ios_replay.cloud.budget.time.time", lambda: clock[0])
    monkeypatch.setattr("ios_replay.cloud.budget.shutil.disk_usage", lambda _: disk)
    budget = Budget(active_minutes=1)
    with closing(sqlite3.connect(tmp_path / "db", isolation_level=None)) as db:
        db.row_factory = sqlite3.Row
        guard = OwnerGuard(tmp_path, budget, db)
        assert guard.state().reason == "battery"
        budget.power = "battery"
        assert not guard.state().reason
        battery.percent = 30
        assert guard.state().reason == "battery"
        battery.power_plugged = True
        disk.free = 3072 * MIB
        assert guard.state().reason == "disk"
        disk.free = 12 * 1024 * MIB
        guard.reserve("first", (2, 1024, 1024))
        with pytest.raises(ReplayError, match="limit"):
            guard.reserve("overlap", (2, 1024, 1024))
        guard.finish("first", "sid")
        clock[0] += 900
        assert guard.state().reason == "energy"
        assert OwnerGuard(tmp_path, budget, db).state().active_seconds == 900
        clock[0] += 86400
        assert guard.state().active_seconds == 0
        (tmp_path / "paused").touch()
        assert guard.state().reason == "paused"
        guard.close()


def test_local_checks_include_unreported_boot_cost(tmp_path, monkeypatch):
    setup.check_home(tmp_path, init=True)
    free = SimpleNamespace(free=6000 * MIB)
    memory = SimpleNamespace(available=6000 * MIB, total=10000 * MIB)
    monkeypatch.setattr("psutil.virtual_memory", lambda: memory)
    monkeypatch.setattr("psutil.sensors_battery", lambda: None)
    monkeypatch.setattr("os.cpu_count", lambda: 4)
    monkeypatch.setattr("ios_replay.cloud.budget.shutil.disk_usage", lambda _: free)
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as db:
        db.row_factory = sqlite3.Row
        guard = OwnerGuard(tmp_path, Budget(sessions=2, cpu=8, memory_mib=8192), db)
        guard.reserve("first", (2, 1024, 1024))
        with pytest.raises(ReplayError, match="limit"):
            guard.reserve("disk", (2, 1024, 1024))
        free.free = 12000 * MIB
        memory.available = 1500 * MIB
        with pytest.raises(ReplayError, match="limit"):
            guard.reserve("memory", (2, 1024, 1024))
        memory.available = 4000 * MIB
        with pytest.raises(ReplayError, match="limit"):
            guard.reserve("cpu", (4, 1024, 1024))
        guard.reserve("second", (2, 1024, 1024))
        assert set(guard.pending) == {"first", "second"}
        guard.close()


@pytest.mark.asyncio
async def test_network_budget_splits_stream_and_paces_actual_bytes(monkeypatch):
    waits = []

    async def record(s):
        waits.append(s)

    monkeypatch.setattr("ios_replay.cloud.budget.asyncio.sleep", record)
    source = b"x" * (MIB + 1)
    stream = PacedStream(httpx.ByteStream(source), Pacer(2))
    parts = [chunk async for chunk in stream]
    assert b"".join(parts) == source and max(map(len, parts)) <= 65536
    assert sum(waits) == pytest.approx(len(source) / (2 * MIB))


@pytest.mark.parametrize("secure", [False, True])
def test_lost_registration_commits_a_single_identity(tmp_path, controller, monkeypatch, secure):
    db, owner = controller
    root = private(tmp_path / "worker")
    vault_items = {}

    def backend(op, account, value=""):
        if op == "put":
            vault_items[account] = value
        if op == "get":
            return vault_items[account]
        if op == "delete":
            vault_items.pop(account, None)

    monkeypatch.setattr(vault, "vault", backend)
    monkeypatch.setattr(setup, "machine_tag", lambda _: digest("host"))
    code = enrollment_code(db, owner, hardware=True)["code"]
    codefile = tmp_path / "pair"
    codefile.write_text(code)
    codefile.chmod(0o600)
    monkeypatch.setattr(
        setup.httpx,
        "post",
        lambda *a, **kw: httpx.Response(200, json=preview(db, kw["json"]["code"])),
    )
    args = SimpleNamespace(
        name="Machine",
        url="http://127.0.0.1:8770",
        code_file=codefile,
        budget=None,
        keychain=secure,
    )
    plan = setup.plan(root, args)
    assert code not in str(plan) and digest("host") not in str(plan)
    review = setup.describe(plan)
    assert "Associer Machine à A" in review and "4096 Mio de RAM" in review
    assert plan["confirmation"] in review and code not in review
    assert "trousseau" in review if secure else "0600" in review
    with pytest.raises(ReplayError, match="confirm"):
        setup.connect(root, "wrong")

    class Server:
        def __init__(self, **kw):
            assert not kw["trust_env"]

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def get(self, path, headers):
            assert path == "identity"
            try:
                w = worker(db, digest(headers["Authorization"].split()[1]))
                return httpx.Response(
                    200, json={"id": w["id"], "organization": w["org"], "managed": True}
                )
            except ReplayError:
                return httpx.Response(401)

        def post(self, path, json):
            assert path == "register"
            enroll(db, Enroll.model_validate(json))
            raise httpx.ReadTimeout("Response lost")

    monkeypatch.setattr(setup.httpx, "Client", Server)
    with pytest.raises(ReplayError, match="interrupted"):
        setup.connect(root, plan["confirmation"])
    data = json.loads((root / "registration.json").read_bytes())
    original = vault.secret(data)
    if secure:
        assert original not in str(data)
    assert setup.connect(root, plan["confirmation"])["organization"] == owner.org
    assert vault.secret(json.loads((root / "identity.json").read_bytes())) == original
    assert db.one("SELECT count(*) FROM workers")[0] == 1
    assert not (root / "enrollment.json").exists()


def test_refuse_foreign_data_and_busy_home(tmp_path):
    root = private(tmp_path / "worker")
    other = tmp_path / "private"
    other.write_text("personal")
    setup.check_home(root, init=True)
    (root / "identity.json").symlink_to(other)
    with pytest.raises(ReplayError):
        remove(root, "cancel")
    (root / "identity.json").unlink()
    with exclusive(root), pytest.raises(ReplayError, match="already in use"):
        remove(root, "cancel")
    (root / "foreign").write_text("private")
    with pytest.raises(ReplayError, match="Unrecognized"):
        remove(root, "cancel")
    assert (root / "foreign").read_text() == "private"
    (root / "foreign").unlink()
    (root / "mobile").symlink_to(tmp_path)
    with pytest.raises(ReplayError, match="Unrecognized"):
        remove(root, "cancel")
    (root / "mobile").unlink()
    assert remove(root, "cancel")["removed"]
    assert other.read_text() == "personal" and not root.exists()


def test_rollback_requires_retirement_and_preserves_legacy_keys(tmp_path, controller):
    from ios_replay.cloud.recovery import rollback
    from ios_replay.cloud.store import MIGRATIONS, connect

    db, owner = controller
    legacy = key()
    enroll(
        db,
        Enroll(
            name="Fleet",
            code=enrollment_code(db, owner)["code"],
            fingerprint=digest(legacy),
            protocol=1,
        ),
    )
    w, _ = heartbeat(db, owner, Budget())
    dest = tmp_path / "rollback"
    with pytest.raises(ReplayError, match="Retire"):
        rollback(db.folder, dest)
    assert not dest.exists()
    db.run("UPDATE workers SET revoked=1 WHERE id=?", w["id"])
    enrollment_code(db, owner, hardware=True)
    assert rollback(db.folder, dest)["schema"] == 6
    with closing(connect(dest / "control.sqlite", MIGRATIONS[:6])) as old:
        assert old.execute("PRAGMA user_version").fetchone()[0] == 6
        assert old.execute("SELECT COUNT(*) FROM codes").fetchone()[0] == 0
        assert (
            old.execute(
                "SELECT COUNT(*) FROM workers WHERE hash=? AND revoked IS NULL", (digest(legacy),)
            ).fetchone()[0]
            == 1
        )
        assert old.execute("SELECT revoked FROM workers WHERE id=?", (w["id"],)).fetchone()[0]
    assert db.one("PRAGMA user_version")[0] == len(MIGRATIONS)
    assert db.one("SELECT COUNT(*) FROM hardware")[0] == 1


def test_secret_reader_rejects_non_regular_or_shared_files(tmp_path):
    import os

    from ios_replay.cloud.cli import read_secret

    secret = tmp_path / "key"
    secret.write_text(key())
    secret.chmod(0o600)
    assert read_secret(secret, "") == secret.read_text()
    link = tmp_path / "link"
    link.symlink_to(secret)
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe, mode=0o600)
    (tmp_path / "hardlink").hardlink_to(secret)
    for path in (secret, link, pipe, tmp_path):
        with pytest.raises(ReplayError, match="private 0600"):
            read_secret(path, "")


def test_interrupted_rotation_blocks_budget_and_removal(tmp_path):
    root = private(tmp_path / "host")
    setup.check_home(root, init=True)
    identity = {"id": uid(), "device": digest("local"), "token": key()}
    setup.write_json(root / "identity.json", identity)
    setup.write_json(root / "rotation.json", {"preparing": True})
    setup.write_json(tmp_path / "budget", {"cpu": 1})
    with pytest.raises(ReplayError, match="worker rotate"):
        setup.change_budget(root, tmp_path / "budget")
    with pytest.raises(ReplayError, match="worker rotate"):
        remove(root, identity["id"])
    assert json.loads((root / "identity.json").read_bytes()) == identity


def test_support_includes_admission_cause_without_raw_state(tmp_path, monkeypatch):
    from ios_replay.cloud import inspection

    root = private(tmp_path / "worker")
    setup.write_json(root / "rotation.json", {"token": key()})
    secret = key()
    status = {
        "owner": OwnerState(
            budget=Budget(timezone="Europe/Paris"), paused=True, reason="paused", active_seconds=87
        ).model_dump(),
        "id": uid(),
        "token": secret,
        "active": secret,
        "registered": True,
    }
    monkeypatch.setattr(inspection, "command", lambda *args: None)
    monkeypatch.setattr(inspection, "inventory", lambda: {"hypervisor": False, "kvm_access": False})
    monkeypatch.setattr(inspection.SDK, "detect", lambda: (_ for _ in ()).throw(OSError()))
    monkeypatch.setattr(inspection.service, "status", lambda root: status)
    result = inspection.inspect_host(root, support=True)
    assert result["worker"] == {
        "registered": True,
        "paused": True,
        "admission_block": "paused",
        "active_seconds": 87,
        "rotation_pending": True,
    }
    assert all(
        v not in json.dumps(result) for v in (secret, status["id"], "Europe/Paris", str(root))
    )


def test_vault_failure_never_falls_back_to_plaintext(tmp_path, monkeypatch):
    def refused(*args):
        raise vault.denied()

    monkeypatch.setattr(vault, "vault", refused)
    path = tmp_path / "registration.json"
    with pytest.raises(ReplayError, match="No file fallback"):
        vault.stage(path, {"url": "http://127.0.0.1:8770"}, True)
    data = json.loads(path.read_bytes())
    assert data["preparing"] and "token" not in data and not path.stat().st_mode & 0o077


@pytest.mark.asyncio
async def test_boot_refuses_legacy_controller_and_different_worker(tmp_path):
    from ios_replay.cloud.worker import Worker

    node = Worker(tmp_path, None)
    node.config = {"organization": uid(), "id": uid()}

    async def serve(method, path):
        assert (method, path) == ("GET", "identity")
        return httpx.Response(200, json=who)

    node.call = serve
    who = dict(node.config)
    with pytest.raises(ReplayError, match=r"0[.]6"):
        await node.check_controller()
    who["managed"] = True
    await node.check_controller()
    who["id"] = uid()
    with pytest.raises(ReplayError, match="association"):
        await node.check_controller()


def test_never_trust_local_retirement_alone(tmp_path, monkeypatch):
    from ios_replay.cloud import removal

    root = private(tmp_path / "host")
    setup.check_home(root, init=True)
    identity = {"id": uid(), "device": digest("host"), "scope": digest("scope"), "token": key()}
    monkeypatch.setattr(removal, "machine_tag", lambda scope: identity["device"])
    setup.write_json(root / "identity.json", identity)
    setup.write_json(root / "retired.json", {"id": uid()})
    with pytest.raises(ReplayError, match="Unrecognized"):
        remove(root, identity["id"])
    setup.write_json(root / "retired.json", {"id": identity["id"]})

    def offline(identity):
        raise ReplayError("offline", "Disconnected")

    monkeypatch.setattr(removal, "retire", offline)
    with pytest.raises(ReplayError, match="Disconnected"):
        remove(root, identity["id"])
    assert (root / "identity.json").is_file()
    seen = []
    monkeypatch.setattr(removal, "retire", seen.append)
    assert remove(root, identity["id"])["removed"]
    assert seen == [identity]


def test_resumable_keychain_erasure(tmp_path, monkeypatch):
    from ios_replay.cloud import removal

    root = private(tmp_path / "host")
    setup.check_home(root, init=True)
    record = {"id": uid(), "device": digest("local"), "scope": digest("scope"), "keychain": uid()}
    setup.write_json(root / "identity.json", record)
    monkeypatch.setattr(removal, "machine_tag", lambda scope: record["device"])
    seen = []
    monkeypatch.setattr(removal, "retire", seen.append)

    def interrupted(data):
        raise ReplayError("interrupted", "Try again")

    monkeypatch.setattr(removal.vault, "erase", interrupted)
    with pytest.raises(ReplayError, match="Try again"):
        remove(root, record["id"])
    assert seen == [record]
    assert not (root / "identity.json").exists()
    assert (root / "retired.json").is_file()
    monkeypatch.setattr(removal.vault, "erase", lambda data: seen.append(data["keychain"]))
    assert remove(root, record["id"])["removed"]
    assert seen == [record, record["keychain"]]


def test_removal_resumes_only_the_same_empty_destroyed_session(tmp_path, monkeypatch):
    from pathlib import Path

    from ios_replay.cloud import removal

    root = private(tmp_path / "host")
    setup.check_home(root, init=True)
    record = {"id": uid(), "device": digest("local"), "scope": digest("scope"), "token": key()}
    setup.write_json(root / "identity.json", record)
    monkeypatch.setattr(removal, "machine_tag", lambda scope: record["device"])
    monkeypatch.setattr(removal, "retire", lambda record: None)
    session = root / "mobile" / "sessions" / uid()
    (session / "files").mkdir(parents=True)
    setup.write_json(session / "state.json", {"state": "destroyed", "id": session.name})
    (session / "timeline.jsonl").touch()
    original = Path.rmdir

    def interrupt(path):
        if path == session:
            assert not list(path.iterdir())
            raise OSError("interrupted")
        original(path)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "rmdir", interrupt)
        with pytest.raises(OSError, match="interrupted"):
            remove(root, record["id"])
    session.rename(tmp_path / "held")
    session.mkdir()
    with pytest.raises(ReplayError, match="Unrecognized"):
        remove(root, record["id"])
    assert session.is_dir()
    session.rmdir()
    (tmp_path / "held").rename(session)
    assert remove(root, record["id"])["removed"]
    assert not root.exists()


def test_status_never_recreates_a_removed_home(tmp_path, monkeypatch):
    from ios_replay.cloud import service

    root = tmp_path / "absent"
    monkeypatch.setattr(service, "unit_path", lambda _: tmp_path / "absent.unit")
    assert service.status(root)["registered"] is False
    assert not root.exists()


def test_refuse_foreign_lock_or_service_stamp(tmp_path, monkeypatch):
    from ios_replay.cloud import service

    root = private(tmp_path / "host")
    foreign = tmp_path / "unrelated"
    foreign.write_bytes(b"keep")
    (root / "service.lock").symlink_to(foreign)
    with pytest.raises(ReplayError, match="lock"), exclusive(root):
        pytest.fail()
    monkeypatch.setattr(service, "unit_path", lambda _: tmp_path / "agent")
    (root / "service.sha256").symlink_to(foreign)
    with pytest.raises(ReplayError, match="already installed"):
        service.manage(root, SimpleNamespace(verb="install"))
    assert foreign.read_bytes() == b"keep"


def test_managed_stop_with_leases_or_uploads_is_refused(tmp_path, monkeypatch):
    from ios_replay.cloud import service

    root = private(tmp_path / "host")
    setup.check_home(root, init=True)
    monkeypatch.setattr(service, "process", lambda root: object())
    for name in ("active", "pending_uploads"):
        monkeypatch.setattr(service, "status", lambda root, field=name: {field: 1})
        for action in ("stop", "uninstall"):
            with pytest.raises(ReplayError, match="Pause admissions"):
                service.manage(root, SimpleNamespace(verb=action))


def test_stop_excludes_boot_and_live_leases_between_heartbeats(tmp_path, monkeypatch):
    from ios_replay.cloud import service
    from ios_replay.cloud.budget import lease_lock

    root = private(tmp_path / "host")
    setup.check_home(root, init=True)
    monkeypatch.setattr("psutil.sensors_battery", lambda: None)
    monkeypatch.setattr("os.cpu_count", lambda: 4)
    monkeypatch.setattr(
        "psutil.virtual_memory", lambda: SimpleNamespace(total=8192 * MIB, available=6144 * MIB)
    )
    monkeypatch.setattr(
        "ios_replay.cloud.budget.shutil.disk_usage", lambda _: SimpleNamespace(free=12288 * MIB)
    )
    operations = []
    monkeypatch.setattr(service, "_manage", lambda root, args: operations.append(args.verb))
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as db:
        db.row_factory = sqlite3.Row
        limits = Budget(cpu=4, sessions=2)
        with closing(OwnerGuard(root, limits, db)) as guard:
            with lease_lock(root, stopping=True), pytest.raises(ReplayError, match="stopping"):
                guard.reserve("late", (2, 1024, 1024))
            assert not guard.pending
            guard.reserve("one", (2, 1024, 1024))
            with pytest.raises(ReplayError, match="starting"):
                service.manage(root, SimpleNamespace(verb="stop"))
            guard.reserve("two", (2, 1024, 1024))
            guard.finish("one", "live")
            guard.finish("two")
            with pytest.raises(ReplayError, match="active"):
                service.manage(root, SimpleNamespace(verb="uninstall"))
            guard.reconcile([], set())  # Earlier inventory could not yet see this lease.
            with pytest.raises(ReplayError, match="active"):
                service.manage(root, SimpleNamespace(verb="stop"))
            guard.release("live")
            service.manage(root, SimpleNamespace(verb="stop"))
            guard.reserve("three", (2, 1024, 1024))
            guard.finish("three", "expired")
            guard.reconcile([], {"expired"})
            service.manage(root, SimpleNamespace(verb="uninstall"))
    assert operations == ["stop", "uninstall"]
