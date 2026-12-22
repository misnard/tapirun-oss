"""Cross-language checks for signed ID tokens and atomic account changes."""

import json
import time
from contextlib import closing
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from ios_replay._native import backend
from ios_replay.cloud import google
from ios_replay.cloud.identity import organization
from ios_replay.cloud.protocol import PERMISSIONS, digest, key
from ios_replay.cloud.store import Store
from ios_replay.common import ReplayError

pytestmark = pytest.mark.skipif(backend is None, reason="optional native controller")
CLIENT = "qa.apps.googleusercontent.com"


def test_google_exchange_contract_without_network(monkeypatch):
    provider = google.Google(
        google.Config(origin="https://qa.example.org", client_id=CLIENT, client_secret="local")
    )
    args = (key(), key(), key())
    native = urlsplit(provider.authorize(*args))
    with monkeypatch.context() as m:
        m.setattr(google, "backend", None)
        portable = urlsplit(provider.authorize(*args))
    assert native[:3] == portable[:3]
    assert parse_qs(native.query) == parse_qs(portable.query)
    assert args[2] not in native.query

    signing = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(signing.public_key()))
    public.update(kid="local", use="sig", alg="RS256")
    now = int(time.time())
    claims = {
        "iss": google.ISSUER,
        "aud": CLIENT,
        "sub": "123",
        "nonce": args[1],
        "iat": now,
        "exp": now + 120,
        "email": "Test@qa.invalid",
        "email_verified": True,
    }

    def verify(changes, keys=None, signer=signing):
        token = jwt.encode(
            {k: v for k, v in (claims | changes).items() if v is not None},
            signer,
            algorithm="RS256",
            headers={"kid": "local"},
        )
        return backend.google_verify(
            token, json.dumps({"keys": [public] if keys is None else keys}), CLIENT, digest(args[1])
        )

    assert verify({}) == ("123", "Test@qa.invalid")
    assert verify({"iss": "accounts.google.com", "azp": CLIENT}) == ("123", "Test@qa.invalid")
    for field in claims:
        with pytest.raises(ReplayError, match="Check the account"):
            verify({field: None})
    for change in (
        {"iss": "https://not.google.invalid"},
        {"aud": [CLIENT]},
        {"azp": "elsewhere"},
        {"email_verified": "true"},
        {"exp": now},
        {"iat": now + 120},
        {"nbf": now + 120},
        {"sub": ""},
        {"email": "one@two..invalid"},
        {"nonce": "wrong"},
    ):
        with pytest.raises(ReplayError):
            verify(change)
    for keys in ([], [public, public], [public | {"kid": "other"}], [public | {"use": "enc"}]):
        with pytest.raises(ReplayError):
            verify({}, keys)
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(ReplayError):
        verify({}, signer=other)


def test_native_identity_changes_are_atomic_and_tenant_scoped(tmp_path):
    store = Store(tmp_path / "identity")
    with closing(store.db):
        with store.write():
            org, token = organization(store, "First", "A")
            _, second = organization(store, "Second", "B")

        def call(op, value, credential=token, channel="owner"):
            return json.loads(
                backend.control_access(
                    store.db,
                    op,
                    json.dumps(value),
                    digest(credential),
                    channel,
                    time.time(),
                    PERMISSIONS,
                )
            )

        policy = {"capacity": 12, "rates": {"ios": 5, "android": 0, "vm": 9}}
        with pytest.raises(RuntimeError, match="write transaction"):
            call("policy", policy)
        with pytest.raises(ReplayError), store.write():
            call("policy", {"capacity": 15, "rates": {"ios": 0}})
        assert store.one("select capacity from organizations where id=?", org)[0] == 3
        with store.write():
            assert call("policy", policy)["rates"] == policy["rates"]
            invite = call("invite", {"role": "admin", "name": "Test", "expires_in": 90})
        code = {"code": invite["code"]}
        with pytest.raises(ReplayError), store.write():
            call("accept", code, channel="client")
        with store.write():
            member = call("accept", code)
        with pytest.raises(ReplayError), store.write():
            call("accept", code)
        with pytest.raises(ReplayError), store.write():
            call("role", {"user": member["user"], "role": "owner"}, second)
        with pytest.raises(ReplayError), store.write():
            call("delete_account", {})
        with store.write():
            call("role", {"user": member["user"], "role": "viewer"})
        with pytest.raises(ReplayError), store.write():
            call("invite", {"role": "viewer", "name": "Test", "expires_in": 90}, member["token"])
        events = call("audit", {"limit": 30})
        assert not any(
            secret in json.dumps(events) for secret in (token, member["token"], invite["code"])
        )
        assert all(e["org"] == org for e in events["events"])
