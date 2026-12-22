"""Autopilot enrollment, recovery and reversible profile integration."""

import base64
import io
import json
import time
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest
import test_beta_access as access
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_beta_access import PORTS

from ios_replay.cloud import join, profiles
from ios_replay.cloud.delegation import RIGHTS, Invitation
from ios_replay.cloud.protocol import digest, key, uid
from ios_replay.common import ReplayError

lab = access.lab

ORIGIN = "http://127.0.0.1:17772"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "event", ["missing", "extra", "duplicate", "more", "empty", "wrong", "modified"]
)
async def test_guest_catalog_rejects_an_incomplete_or_unexpected_interface(event):
    from unittest.mock import AsyncMock

    from ios_replay.cloud.autopilot.tools import GUEST_TOOLS, GUIDE_URI, workspace_guide

    names = sorted(GUEST_TOOLS)
    if event == "missing":
        names.remove("tapirun_projects")
    if event == "extra":
        names.append("tapirun_create")
    if event == "duplicate":
        names.append(names[0])
    tools = [SimpleNamespace(name=name) for name in names]
    uri = "file:///untrusted" if event == "wrong" else GUIDE_URI
    resources = [] if event == "empty" else [SimpleNamespace(uri=uri)]
    page = SimpleNamespace(uri=uri, text="unexpected" if event == "modified" else workspace_guide())
    session = SimpleNamespace(
        list_tools=AsyncMock(return_value=SimpleNamespace(tools=tools, nextCursor=None)),
        list_resources=AsyncMock(
            return_value=SimpleNamespace(resources=resources, nextCursor=event == "more")
        ),
        read_resource=AsyncMock(return_value=SimpleNamespace(contents=[page])),
    )
    with pytest.raises(ValueError):
        await join.guest_catalog(session)
    if event == "modified":
        session.read_resource.assert_awaited_once_with(GUIDE_URI)
    else:
        session.read_resource.assert_not_awaited()


@pytest.mark.asyncio
async def test_join_probes_the_guest_catalog_and_guide_over_stdio():
    import sys

    import ios_replay

    script = """
import sys
from types import SimpleNamespace
sys.path.insert(0, sys.argv[1])
from ios_replay.mcp_server import create_server
client = SimpleNamespace(whoami=lambda: {"kind": "service"}, capacity=lambda: {"available": 3})
create_server(client, name="tapirun", guest=True).run(transport="stdio")
"""
    server = {
        "command": sys.executable,
        "args": ["-IB", "-c", script, str(Path(ios_replay.__file__).resolve().parents[1])],
    }
    assert await join.probe(server) == ({"kind": "service"}, {"available": 3}, 11)


@pytest.mark.parametrize("name", ["kit", "kit/secret"])
def test_invitation_code_must_be_separate_from_delivery(tmp_path, name):
    args = SimpleNamespace(output=tmp_path / "kit", code_file=tmp_path / name)
    with pytest.raises(ReplayError, match="separate"):
        join.invite(args)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("event", ["lost", "disk", "collision", "rejection", "offline"])
def test_unpublished_offer_withdraws_only_its_own_code(tmp_path, monkeypatch, event):
    args = SimpleNamespace(
        name="Alice",
        output=tmp_path / "kit",
        code_file=tmp_path / "secret",
        url=None,
        packages=tmp_path,
        fingerprint="0" * 64,
        client_origin=ORIGIN,
        lifetime=900,
        expires_in=600,
        target=None,
    )
    dist = SimpleNamespace(
        catalog={
            "version": "0.9.0",
            "recipe_revision": "a" * 40,
            "revision": "a" * 40,
            "bundles": [],
        },
        open=lambda name: (io.BytesIO(b"kit"), 3, ""),
    )
    monkeypatch.setattr(join, "Distribution", lambda *_: dist)
    calls = []

    def request(method, path, **kwargs):
        calls.append((method, path))
        if method == "DELETE":
            if event == "offline":
                raise ReplayError("connection_failed", "network", 503)
            return {"withdrawn": True}
        offer = kwargs["json"]
        invitation = digest(bytes.fromhex(offer["public_key"]))[:32]
        if event == "rejection":
            raise ReplayError("key_reused", "Prepare a fresh invitation.", 409)
        if event in ("lost", "offline"):
            raise ReplayError("connection_interrupted", "network", 504)
        if event == "collision":
            args.output.write_bytes(b"other")
        return {
            **offer,
            "invitation": invitation,
            "organization": uid(),
            "team": "Studio",
            "expires_at": int(time.time()) + 600,
        }

    monkeypatch.setattr(join, "Client", lambda *_: nullcontext(SimpleNamespace(request=request)))
    if event == "disk":

        def fail(*_):
            raise OSError("no space")

        monkeypatch.setattr(join, "write_json", fail)
    with pytest.raises(ReplayError) as raised:
        join.invite(args)
    assert not args.code_file.exists()
    assert not args.output.exists() or args.output.read_bytes() == b"other"
    assert calls[0] == ("POST", "agent-invitations")
    if event == "rejection":
        assert len(calls) == 1 and raised.value.code == "key_reused"
    else:
        assert len(calls) == 2 and calls[1][0] == "DELETE"
        assert calls[1][1].startswith("invitations/") and calls[1][1].split("/")[1] in str(
            raised.value
        )
        assert ("withdrawn" in str(raised.value)) == (event != "offline")


async def offer(lab, **overrides):
    seed = Ed25519PrivateKey.generate()
    policy = {
        "name": "Alice",
        "origin": ORIGIN,
        "lifetime": 86400,
        "expires_in": 900,
        "public_key": seed.public_key().public_bytes_raw().hex(),
        "revision": "b" * 40,
    } | overrides
    return seed, await lab.call(PORTS.owner, "POST", "agent-invitations", lab.owner, json=policy)


def sign(seed, policy, token):
    claim = Invitation.model_validate(policy)
    return {
        "invitation": claim.invitation,
        "fingerprint": digest(token),
        "proof": seed.sign(claim.message(digest(token))).hex(),
    }


@pytest.mark.asyncio
async def test_only_the_owner_can_delegate_and_only_the_client_can_claim(lab):
    seed, res = await offer(lab)
    assert res.status_code == 201
    policy = res.json()
    assert policy["permissions"] == RIGHTS and policy["role"] == "developer"
    token = key()
    proof = sign(seed, policy, token)
    accept = "agent-invitations/accept"
    for channel in (PORTS.owner, PORTS.worker):
        assert (await lab.call(channel, "POST", accept, json=proof)).status_code == 403
    for tamper in ({"fingerprint": digest(key())}, {"proof": "a" * 128}):
        assert (
            await lab.call(PORTS.client, "POST", accept, json=proof | tamper)
        ).status_code == 401
    first = await lab.call(PORTS.client, "POST", accept, json=proof)
    assert first.status_code == 201 and token not in first.text
    receipt = first.json()
    assert (await lab.call(PORTS.client, "POST", accept, json=proof)).status_code == 401
    assert len((await lab.admin("GET", "members"))["members"]) == 2
    assert not (await lab.admin("GET", "invitations"))["invitations"]
    assert not lab.db.one("SELECT 1 FROM agent_offers")
    endpoint = "agent-links/" + receipt["invitation"]
    assert (await lab.call(PORTS.client, "GET", endpoint, token)).json() == receipt
    identity = (await lab.call(PORTS.client, "GET", "whoami", token)).json()
    assert identity["permissions"] == RIGHTS and identity["kind"] == "service"
    assert identity["key"] == receipt["key"]
    assert receipt["expires_at"] <= time.time() + 86400
    assert (await lab.call(PORTS.client, "GET", "keys", token)).status_code == 403
    other = await lab.admin("POST", "organizations", json={"name": "Sud", "owner": "Sud"})
    outsider = (
        await lab.call(
            PORTS.owner,
            "POST",
            "keys",
            other["token"],
            json={"name": "Agent", "kind": "service", "permissions": RIGHTS, "expires_in": 300},
        )
    ).json()
    for method in ("GET", "DELETE"):
        assert (
            await lab.call(PORTS.client, method, endpoint, outsider["token"])
        ).status_code == 404
    assert (await lab.call(PORTS.client, "DELETE", endpoint, token)).json()["revoked"]
    assert (await lab.call(PORTS.client, "GET", "whoami", token)).status_code == 401
    audit = json.dumps(await lab.admin("GET", "audit"))
    assert not any(v in audit for v in (token, proof["proof"], proof["fingerprint"]))


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", ["expired", "withdrawn", "issuer_revoked", "wrong_origin"])
async def test_invalid_invitation_is_not_a_legacy_user_invitation(lab, reason):
    seed, res = await offer(lab)
    policy = res.json()
    ref = policy["invitation"]
    if reason == "withdrawn":
        await lab.admin("DELETE", "invitations/" + ref)
    elif reason == "issuer_revoked":
        lab.db.run("UPDATE credentials SET revoked=1 WHERE hash=?", digest(lab.owner))
    elif reason == "expired":
        lab.db.run("UPDATE codes SET expires=0 WHERE purpose='agent'")
    else:
        policy["origin"] = "http://127.0.0.1:1234"
    raw = base64.urlsafe_b64encode(seed.private_bytes_raw()).decode().strip("=")
    assert (
        await lab.call(PORTS.client, "POST", "invitations/accept", json={"code": raw})
    ).status_code == 401
    assert (
        await lab.call(
            PORTS.client, "POST", "agent-invitations/accept", json=sign(seed, policy, key())
        )
    ).status_code == 401
    assert lab.db.one("SELECT count(*) FROM members")[0] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad",
    [
        {"lifetime": 86401},
        {"lifetime": 0},
        {"role": "owner"},
        {"permissions": ["keys"]},
        {"origin": ORIGIN + "/foo"},
        {"origin": "http://localhost:77"},
        {"origin": "http://127.0.0.1:65536"},
        {"origin": "https://example.com"},
    ],
)
async def test_delegation_policy(lab, bad):
    _, res = await offer(lab, **bad)
    assert res.status_code == 422
    assert not lab.db.one("SELECT 1 FROM codes")


@pytest.mark.parametrize("agent", ["codex", "claude"])
@pytest.mark.parametrize("custom", [True, False])
@pytest.mark.parametrize("wait", [40, 420])
def test_profile_preserves_custom_servers_and_settings(tmp_path, agent, custom, wait):
    path = profiles.profile_path(agent, tmp_path)
    server = profiles.entry(agent, tmp_path / 'né "1"' / "tapirun", tmp_path, wait)
    assert ("--mission-wait" in server["args"]) == (wait != 40)
    if agent == "codex" and wait == 420:
        assert server["tool_timeout_sec"] == 480
    with pytest.raises(ReplayError, match="480"):
        profiles.entry(agent, tmp_path / "tapirun", tmp_path, 481)
    original = None
    if custom:
        original = (
            b'# keep\nmodel="m"\n[mcp_servers.extra]\ncommand="test"'
            if agent == "codex"
            else b'{"a":42, "mcpServers":{"extra":{"command":"test"}}}'
        )
        path.write_bytes(original)
    new = profiles.update(agent, original, server)
    profiles.replace(path, original, new)
    assert profiles.update(agent, profiles.read(path), server, owned=True) == new
    with pytest.raises(ReplayError, match="Existing"):
        profiles.update(agent, new, server)
    assert path.read_bytes() == new
    with pytest.raises(ReplayError):
        profiles.update(agent, new, server | {"command": "other"}, owned=True, remove=True)
    restored = profiles.update(
        agent, new, server, owned=True, remove=True, new_file=not custom, new_map=not custom
    )
    profiles.replace(path, new, restored)
    assert profiles.parse(agent, restored) == profiles.parse(agent, original)
    assert path.exists() == custom
    if agent == "codex":
        assert restored == original


@pytest.mark.parametrize("agent", ["codex", "claude"])
def test_preflight_refuses_unsafe_profile_before_acceptance(tmp_path, monkeypatch, agent):
    path = profiles.profile_path(agent, tmp_path / "shared")
    path.parent.mkdir()
    path.parent.chmod(0o770)
    guest = tmp_path / "guest"
    server = profiles.entry(agent, tmp_path / "tapirun", guest)
    monkeypatch.setattr(join, "prepare", lambda *_: pytest.fail("Asked for the code"))
    with pytest.raises(ReplayError, match="private agent directory"):
        join.enroll(SimpleNamespace(agent=agent), path, guest, None, None, server)
    assert not guest.exists() and not path.exists()


@pytest.mark.parametrize("agent", ["codex", "claude"])
def test_rejoin_checks_duplicates_and_profile_changes_during_probe(tmp_path, agent):
    path = profiles.profile_path(agent, tmp_path)
    server = profiles.entry(agent, tmp_path / "tapirun", tmp_path)
    owned = profiles.update(agent, None, server)
    extra = (
        owned + owned.replace(b"[mcp_servers.tapirun]", b"[mcp_servers.another]")
        if agent == "codex"
        else json.dumps({"mcpServers": {"tapirun": server, "another": server}}).encode()
    )
    path.write_bytes(extra)
    with pytest.raises(ReplayError, match="Existing"):
        profiles.update(agent, extra, server, owned=True)
    with pytest.raises(ReplayError, match="Existing"):
        profiles.replace(path, owned, owned)
    assert path.read_bytes() == extra
    cleaned = profiles.update(agent, extra, server, owned=True, remove=True)
    key = "mcp_servers" if agent == "codex" else "mcpServers"
    assert profiles.parse(agent, cleaned)[key] == {"another": server}


@pytest.mark.parametrize("agent", ["codex", "claude"])
def test_enrollment_resumes_after_lost_accept_without_seed(tmp_path, monkeypatch, agent):
    monkeypatch.setenv("HOME", str(tmp_path))
    path = profiles.profile_path(agent, tmp_path / "profile")
    guest = profiles.location(agent, path)
    guest.mkdir(parents=True, mode=0o700)
    server = profiles.entry(agent, tmp_path / "tapirun", guest)
    seed = Ed25519PrivateKey.generate()
    policy = Invitation(
        name="Alice",
        origin=ORIGIN,
        team="Studio",
        organization=uid(),
        invitation=uid(),
        lifetime=900,
        expires_in=600,
        expires_at=int(time.time()) + 600,
        public_key=seed.public_key().public_bytes_raw().hex(),
        revision="f" * 40,
    )
    code = tmp_path / "invite.code"
    code.write_bytes(base64.urlsafe_b64encode(seed.private_bytes_raw()).rstrip(b"="))
    code.chmod(0o600)
    args = SimpleNamespace(agent=agent, code_file=code, url=ORIGIN)
    calls = []
    receipt = {
        "invitation": policy.invitation,
        "organization": policy.organization,
        "user": uid(),
        "key": uid(),
        "expires_at": time.time() + 900,
        "origin": ORIGIN,
        "revision": policy.revision,
    }

    def contact(policy, token, method, proof=None):
        calls.append((method, digest(token)))
        if method == "POST":
            assert not path.exists()
            assert proof["fingerprint"] == digest(token)
            raise ReplayError("join_interrupted", "offline", 503)
        return receipt

    async def probe(entry):
        return receipt | {"kind": "service", "permissions": RIGHTS}, {"by_provider": {"vm": 1}}, 70

    monkeypatch.setattr(join, "contact", contact)
    monkeypatch.setattr(join, "probe", probe)

    def execute():
        f = guest / "access.json"
        return join.enroll(
            args, path, guest, join.private_json(f) if f.exists() else None, policy, server
        )

    with pytest.raises(ReplayError, match="offline"):
        execute()
    assert code.read_bytes() not in (guest / "access.json").read_bytes()
    code.unlink()
    assert execute()["configured"] and execute()["key"] == receipt["key"]
    assert [k for k, _ in calls] == ["POST", "GET", "GET"] and len({v for _, v in calls}) == 1
    assert (guest / "service.key").read_text().strip() not in path.read_text()
    original_unlink = Path.unlink

    def interrupt(file, *args, **kwargs):
        if file == guest / "service.key":
            raise OSError("interrupted")
        return original_unlink(file, *args, **kwargs)

    with monkeypatch.context() as context:
        context.setattr(Path, "unlink", interrupt)
        with pytest.raises(OSError, match="interrupted"):
            join.leave(args, path, guest, join.private_json(guest / "access.json"))
    assert calls[-1][0] == "DELETE"
    with pytest.raises(ReplayError, match="leave"):
        execute()
    assert join.leave(args, path, guest, join.private_json(guest / "access.json"))["revoked"]
    assert [k for k, _ in calls].count("DELETE") == 1
    assert calls[-1][0] == "DELETE" and not path.exists()
    assert not (guest / "service.key").exists()
    assert not (guest / "access.json").exists()
