"""Exercise rollout invariants on private directories. No user service or device is touched."""

from __future__ import annotations

import io
import json
import socket
import sys
import time
import zipfile
from contextlib import ExitStack, closing
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from ios_replay.cloud.api import create_control
from ios_replay.cloud.beta import operator, probe, volumes
from ios_replay.cloud.beta.release import Release
from ios_replay.cloud.beta.service import Gate
from ios_replay.cloud.beta.status import Installation, take_notice, view
from ios_replay.cloud.cli import private_json
from ios_replay.cloud.distribution import TARGETS
from ios_replay.cloud.protocol import digest, uid
from ios_replay.cloud.store import Store, exclusive
from ios_replay.common import ReplayError

REV = "a" * 40
NEXT = "b" * 40


@pytest.fixture(scope="module")
def signer():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def sign(root, keys):
    with (root / "SHA256SUMS").open("xb") as dst:
        for f in sorted(root.rglob("*")):
            if f.is_file() and f != root / "SHA256SUMS":
                dst.write(f"{digest(f.read_bytes())}  {f.relative_to(root)}\n".encode())
    (root / "SHA256SUMS.sig").write_bytes(
        keys.sign((root / "SHA256SUMS").read_bytes(), padding.PKCS1v15(), hashes.SHA256())
    )


def build(root, keys, rev=REV, site=None, *, version="0.7.0", installer=b"fixture"):
    pkg = root / "packages"
    pkg.mkdir(mode=0o700, parents=True)
    pub = keys.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    (pkg / "tapirun.pub").write_bytes(pub)

    def signed(name, raw):
        (pkg / name).write_bytes(raw)
        (pkg / (name + ".sig")).write_bytes(keys.sign(raw, padding.PKCS1v15(), hashes.SHA256()))
        return digest(raw)

    header = {"format": 1, "version": version, "revision": rev, "recipe_revision": rev}
    items = []
    for target in TARGETS:
        python = "3.12" if target == "macos-arm64" else "3.13"
        name = f"tapirun-{version}-" + target
        raw = json.dumps({**header, "target": target, "python": python}).encode()
        with io.BytesIO() as tmp:
            with zipfile.ZipFile(tmp, "w") as z:
                z.writestr("manifest.json", raw)
            data = tmp.getvalue()
        signed(name + ".json", raw)
        items.append(
            {
                "target": target,
                "inventory": name + ".json",
                "file": name + ".zip",
                "bytes": len(data),
                "sha256": signed(name + ".zip", data),
                "python": python,
            }
        )
    signed(
        "catalog.json",
        json.dumps(
            {
                **header,
                "bundles": items,
                "installer_sha256": signed("installer.py", installer),
                "key_sha256": digest(pub),
            }
        ).encode(),
    )
    sign(pkg, keys)
    for name, value in {
        "REVISION": rev,
        "site/dist/index.html": f'<meta name="tapirun-revision" content="{site or rev}">',
        "site/dist/assets/site.js": "script",
        "examples/Sentiers/scenario.json": '{"bundle":"fr.sentiers.carnet"}',
        "out/Sentiers.apk": "android",
        "out/Sentiers.zip": "ios",
    }.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(value)
    sign(root, keys)
    return digest(pub)


@pytest.fixture
def target(tmp_path, signer):
    root = tmp_path / "operator"
    pin = build(tmp_path / "release", signer)
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(3)]
        for s in sockets:
            s.bind(("127.0.0.1", 0))
        owner, worker, client = [s.getsockname()[1] for s in sockets]
    args = SimpleNamespace(
        key_sha256=pin,
        port=owner,
        worker_port=worker,
        client_port=client,
        organization="Studio",
        owner="Owner",
        verb="init",
    )
    for _ in range(2):
        assert operator.init(root, args)["status"] == "ready"
    args.verb = "publish"
    args.revision = REV
    assert operator.execute(args, root)["status"] == "published"
    t = operator.Target(root)
    with volumes.reader(t.folder) as db:
        assert db.execute("SELECT COUNT(*) FROM organizations").fetchone()[0] == 1
    return t


def test_reject_signed_but_stale_console(tmp_path, signer):
    pin = build(tmp_path / "mix", signer, site=NEXT)
    with pytest.raises(ReplayError) as err:
        Release(tmp_path / "mix", pin)
    assert err.value.code == "stale_console"


def test_release_covers_extra_files_and_manifest(target, tmp_path):
    root = tmp_path / "release"
    extra = root / "injected.py"
    extra.write_text("foreign")
    with pytest.raises(ReplayError):
        Release(root, target.pin)
    extra.unlink()
    release = Release(root, target.pin)
    assert release.serves("") and release.serves("assets/site.js")
    (root / "site/dist/assets/new.js").write_text("extra")
    assert not release.serves("assets/new.js")
    assert not release.serves("../REVISION")
    (root / "site/dist/assets/site.js").write_text("changed")
    assert not release.serves("assets/site.js")
    assert not release.intact()
    (root / "site/dist/assets/new.js").unlink()
    (root / "site/dist/assets/site.js").write_text("script")
    release = Release(root, target.pin)
    (root / "SHA256SUMS.sig").write_bytes(b"changed")
    assert not release.intact()
    with pytest.raises(ReplayError):
        Release(root, target.pin)


def test_invalid_release_records_one_sanitized_failure(target, tmp_path):
    root = tmp_path / "release"
    release = Release(root, target.pin)
    assert release.intact()
    with pytest.raises(ReplayError):
        Release(root, "0" * 64)
    with pytest.raises(ReplayError):
        Release(root, target.pin, NEXT)
    (root / "site/dist/assets/site.js").write_text("stale")
    assert not release.intact()
    with pytest.raises(ReplayError):
        target.deploy(root, REV)
    target.resume()
    (record,) = list((target.root / "receipts").glob("*"))
    assert private_json(record)["result"] == "failed"
    assert str(tmp_path) not in record.read_text()
    assert (target.folder / "owner.key").read_text().strip() not in record.read_text()


def test_occupied_target_and_foreign_directory(target, tmp_path):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", target.ports.client))
        sock.listen()
        with pytest.raises(ReplayError) as exc:
            target.deploy(tmp_path / "release", REV)
        assert exc.value.code == "port_busy"
    assert not list((target.root / "runtimes").iterdir())
    unknown = tmp_path / "qa"
    unknown.mkdir()
    with pytest.raises(ReplayError):
        operator.Target(unknown)
    assert not list(unknown.iterdir())


def test_one_notification_per_owner_even_across_reconnections(target):
    user = uid()
    assert take_notice(target.root, target.state, user) is None
    for result in ("failed", "rolled_back", "verified"):
        target.start_attempt("deploy", NEXT)
        target.complete(result, "stopped")
    for result in ("failed", "rolled_back", "verified"):
        state = operator.Target(target.root).state
        assert take_notice(target.root, state, user).result == result
    assert take_notice(target.root, state, user) is None
    assert take_notice(target.root, state, uid()).result == "failed"


@pytest.mark.asyncio
async def test_managed_volume_cannot_start_without_filter(target):
    app = create_control(target.folder)
    with pytest.raises(ReplayError, match="beta"):
        async with app.router.lifespan_context(app):
            pytest.fail("A managed control plane must always be split")


def test_missing_or_changed_journal_fails_closed(target, tmp_path):
    release = Release(tmp_path / "release", target.pin)
    target.update(active=release.description, mode="open")
    gate = Gate(target.root, target.config, release, target.state["generation"])
    assert gate.allows("user")
    target.update(mode="drain")
    assert not gate.allows("user")
    target.update(generation=uid(), mode="open")
    with pytest.raises(ReplayError):
        gate.allows("user")
    (target.root / "rollout.json").unlink()
    with pytest.raises(ReplayError):
        gate.allows("user")


def test_no_false_success():
    fields = {
        "version": "0.7.0",
        "api": REV,
        "console": REV,
        "catalog": REV,
        "kits_version": "0.7.0",
        "kits": sorted(TARGETS),
        "intact": True,
    }
    cfg = {"target": "local"}
    state = {"status": "verified", "requested": REV}
    assert view(cfg, state, Installation(**fields), {}).reason == "missing_proof"
    state["proofs"] = {REV: dict.fromkeys(probe.CHECKS, True)}
    assert view(cfg, state, Installation(**fields), {}).status == "verified"
    for bad in ({"console": NEXT}, {"catalog": NEXT}, {"kits": []}, {"kits_version": "0.6.1"}):
        assert view(cfg, state, Installation(**(fields | bad)), {}).status == "failed"
    assert view(cfg, state | {"mode": "testing"}, Installation(**fields), {}).status != "verified"
    assert view(cfg, state, None, {}).status == "maintenance"
    assert view(cfg, state, Installation(**(fields | {"intact": False})), {}).status == "failed"
    assert view(cfg, state | {"requested": NEXT}, Installation(**fields), {}).status != "verified"
    assert (
        view(cfg, state | {"status": "published"}, Installation(**fields), {}).status == "published"
    )


def add_history(target):
    org = target.config["org"]
    sid, wid, aid = uid(), uid(), uid()
    with closing(Store(target.folder).db) as db:
        now = time.time()
        db.execute(
            "INSERT INTO workers(id,org,name,hash,created) VALUES(?,?,?,?,?)",
            (wid, org, "Worker", digest(uid()), now),
        )
        db.execute(
            """INSERT INTO leases(id,sid,org,worker,provider,state,spec,project,agent,cpu,memory,disk,
        priority,queued,ready,ended,rate,pricing) VALUES(?,?,?,?,'vm','destroyed','{}','Test',?,2,1024,1024,0,?,?,?,0,'personal')""",
            (uid(), sid, org, wid, target.state["probe"]["id"], now - 75, now - 71, now),
        )
        db.execute(
            "INSERT INTO objects VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                aid,
                org,
                sid,
                wid,
                "probe.txt",
                "file",
                digest(target.state["attempt"]),
                32,
                32,
                now,
                now,
                now + 3600,
            ),
        )
    path = target.folder / "objects" / aid / "probe.txt"
    path.parent.mkdir(parents=True)
    path.write_text(target.state["attempt"])
    return sid, aid, path


def test_probe_binds_real_receipts_to_attempt_and_current_credential(target):
    target.start_attempt("deploy", REV)
    target.update(probe=target.make_probe())
    assert target.make_probe() == target.state["probe"]
    sid, aid, _ = add_history(target)
    key = (target.root / "probe.key").read_text().strip()
    body = {
        "attempt": target.state["attempt"],
        "revision": REV,
        "origin_sha256": digest("origin"),
        "session": sid,
        "artifact": aid,
        "sha256": digest(target.state["attempt"]),
        "checks": list(probe.CHECKS),
    }
    data = {**body, "mac": probe.signature(body, key)}
    with closing(Store(target.folder).db) as db:
        with pytest.raises(ReplayError):
            probe.validate_proof(data, target.state, key, db)
        now = time.time()
        db.execute(
            "INSERT INTO transfers VALUES(?,?,?,?,?,?,?,?)",
            (uid(), target.config["org"], sid, aid, "download", 32, now, now),
        )
        assert probe.validate_proof(data, target.state, key, db)["download"] is True
        with pytest.raises(ReplayError):
            probe.validate_proof(data | {"revision": NEXT}, target.state, key, db)
        db.execute(
            "UPDATE credentials SET revoked=? WHERE id=?", (now, target.state["probe"]["id"])
        )
        with pytest.raises(ReplayError):
            probe.validate_proof(data, target.state, key, db)


def test_current_copy_proof_backup_and_busy_barriers(target, tmp_path):
    target.start_attempt("deploy", REV)
    target.update(probe=target.make_probe())
    _sid, _aid, path = add_history(target)
    with closing(Store(target.folder).db) as db:
        db.execute("UPDATE leases SET ended=NULL")
        with pytest.raises(ReplayError, match="leases"):
            volumes.idle(db)
        db.execute("UPDATE leases SET ended=?", (time.time(),))
        db.execute("UPDATE objects SET completed=NULL")
        with pytest.raises(ReplayError, match="leases"):
            volumes.idle(db)
        db.execute("UPDATE objects SET completed=?", (time.time(),))
        db.execute("UPDATE workers SET info=?", ('{"pending_uploads":1}',))
        with pytest.raises(ReplayError, match="transfers"):
            volumes.idle(db)
        db.execute("UPDATE workers SET info=NULL")
        db.execute(
            "UPDATE credentials SET revoked=? WHERE id=?",
            (time.time(), target.state["probe"]["id"]),
        )
    dest = target.root / "backups" / "stopped"
    with exclusive(target.folder), pytest.raises(ReplayError, match="already"):
        volumes.checkpoint(target.folder, dest)
    backup = volumes.checkpoint(target.folder, dest)
    assert backup["objects"] == 1 and backup["minutes"] == 2
    assert volumes.checkpoint(target.folder, dest)["sha256"] == backup["sha256"]
    proof = volumes.prove_compatible(target.folder, target.root / "scratch", sys.executable)
    assert proof["revoked"] == 1 and proof["minutes"] == 2 and proof["objects"] == 1
    with pytest.raises(ReplayError, match="verified"):
        volumes.prove_compatible(target.folder, target.root / "scratch", tmp_path / "missing")
    path.write_text("changed")
    with pytest.raises(ReplayError, match="altered"):
        volumes.prove_compatible(target.folder, target.root / "scratch", sys.executable)
    assert path.read_text() == "changed"


def test_stopped_adoption_preserves_live_roles_objects_revocations_and_links(
    target, tmp_path, signer
):
    source = target.folder
    with pytest.raises(ReplayError, match="separate"):
        volumes.import_stopped(source, tmp_path / "reject")
    # Simulate the predecessor, which had no beta ownership marker.
    (source / "managed.json").unlink()
    (source / "signing.key").write_text("a" * 48)
    (source / "signing.key").chmod(0o600)
    target.start_attempt("deploy", REV)
    target.update(probe=target.make_probe())
    _, _, item = add_history(target)
    with closing(Store(source).db) as db:
        db.execute("UPDATE credentials SET revoked=? WHERE kind='service'", (time.time(),))
        before = volumes.audit(source, db)
    old = tmp_path / "legacy"
    pin = build(old, signer, version="0.6.1")
    destination = tmp_path / "adopted"
    args = SimpleNamespace(
        verb="adopt",
        from_volume=source,
        release=old,
        revision=REV,
        owner_key=None,
        key_sha256=pin,
        port=target.ports.owner,
        worker_port=target.ports.worker,
        client_port=target.ports.client,
    )
    with exclusive(source), pytest.raises(ReplayError, match="already in use"):
        operator.init(destination, args)
    assert not destination.exists()
    result = operator.init(destination, args)
    assert result["backup"]["restored"] and result["mode"] == "stopped"
    successor = operator.Target(destination)
    assert successor.config["scope"] == target.config["scope"]
    assert successor.state["comparison"] == before
    with volumes.reader(successor.folder) as db:
        assert volumes.audit(successor.folder, db) == before
    for path in (source / "owner.key", source / "signing.key", item):
        copy = successor.folder / path.relative_to(source)
        assert path.read_bytes() == copy.read_bytes()
        assert not path.samefile(copy)
    assert operator.init(destination, args) == result


def test_activation_compares_authority_after_issuing_probe(target):
    with volumes.reader(target.folder) as db:
        before = volumes.audit(target.folder, db)
    target.start_attempt("deploy", REV)
    issued = target.make_probe()
    with closing(Store(target.folder).db) as db:
        assert volumes.audit(target.folder, db) != before
        assert volumes.audit(target.folder, db, issued_probe=issued["id"]) == before
        db.execute("UPDATE members SET role='viewer'")
        assert volumes.audit(target.folder, db, issued_probe=issued["id"]) != before


def test_stopped_recovery_retires_probe_if_heartbeat_was_interrupted(target):
    target.start_attempt("deploy", NEXT)
    probe_key = target.make_probe()
    target.update(probe=probe_key, step="drain", mode="drain", action="recover")
    target.drain()
    with volumes.reader(target.folder) as db:
        assert volumes.audit(target.folder, db)["revoked"] == 1
    target.drain()
    with volumes.reader(target.folder) as db:
        assert volumes.audit(target.folder, db)["revoked"] == 1


def test_rollback_cannot_reopen_after_copy_rejects_current_writes(target, tmp_path, monkeypatch):
    old = Release(tmp_path / "release", target.pin).description
    active = dict(old, revision=NEXT)
    target.update(previous=old, active=active, good=active)
    monkeypatch.setattr(Release, "install", lambda self, root: tmp_path / "missing-interpreter")
    with pytest.raises(ReplayError) as err:
        target.rollback()
    assert err.value.code == "incompatible_volume"
    after = operator.Target(target.root)
    assert after.state["active"] == after.state["good"] == active
    assert after.state["mode"] == "locked"
    assert after.view()["status"] == "maintenance"
    assert after.view()["reason"] == "incompatible_volume"
    assert after.view()["backup"]["restored"]
    assert after.state["step"] == "stopped"
    assert not after.live()


def test_receipt_counts_only_stopped_windows_on_recovery(target, monkeypatch):
    target.start_attempt("deploy", NEXT)
    target.update(good={"revision": REV}, step="probe", mode="testing", stopped_at=10, ready_at=15)
    monkeypatch.setattr(target, "resume", lambda: None)
    target.abort("probe_failed")
    assert target.state["stopped_at"] is None
    target.update(stopped_at=90, ready_at=93)
    target.complete("rolled_back", "open", "probe_failed")
    assert target.state["receipt"]["downtime_seconds"] == 8


@pytest.mark.asyncio
async def test_low_disk_blocks_new_intents_and_explains_capacity(tmp_path, monkeypatch):
    import httpx

    from ios_replay.cloud.beta import status
    from ios_replay.cloud.identity import organization

    app = create_control(tmp_path / "fresh")
    async with app.router.lifespan_context(app):
        db = app.state.db
        with db.write():
            _, key = organization(db, "Studio", "Owner")
        monkeypatch.setattr(status, "low_space", lambda _folder: True)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1/v1/",
            headers={"Authorization": "Bearer " + key},
        ) as client:
            for path in ("sessions", "prewarm", "reservations"):
                assert (await client.post(path, json={"provider": "ios"})).status_code == 507
            result = (await client.get("deployment")).json()
            assert result["reason"] == "storage_unavailable"
            assert all(item["available"] == 0 for item in result["engines"])
            assert not db.one("SELECT 1 FROM leases") and not db.one("SELECT 1 FROM jobs")


@pytest.mark.parametrize("version", ["1.0.0-rc.5", "1.0.0", "1.0.1", "1.0.12-rc.1"])
def test_accept_signed_patch_releases(tmp_path, signer, version):
    pin = build(tmp_path / "patch", signer, version=version)
    assert Release(tmp_path / "patch", pin).version == version


@pytest.mark.parametrize("version", ["1.0.01", "1.1.0"])
def test_reject_unsupported_patch_releases(tmp_path, signer, version):
    pin = build(tmp_path / "patch", signer, version=version)
    with pytest.raises(ReplayError) as err:
        Release(tmp_path / "patch", pin)
    assert err.value.code == "unsupported_release"
