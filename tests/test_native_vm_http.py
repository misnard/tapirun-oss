"""The Compute HTTP envelope and response checks have two interoperable engines."""

import hashlib
from types import SimpleNamespace

import httpx
import pytest
from starlette.requests import Request

from ios_replay._native import backend
from ios_replay.common import MIB, ReplayError
from ios_replay.vm import api, client


@pytest.fixture(params=["portable", "native"], autouse=True)
def runtime(request, monkeypatch):
    native = backend if request.param == "native" else None
    if request.param == "native" and native is None:
        pytest.skip("native VM module unavailable")
    for module in (api, client):
        monkeypatch.setattr(module, "backend", native)


def request(resource="files", length="1024", *, method="POST", tenant="direct", transfer=False):
    headers = [
        (b"authorization", b"Bearer test"),
        (b"content-length", length.encode()),
        (b"x-stackbrd-tenant", tenant.encode()),
    ]
    if transfer:
        headers.append((b"transfer-encoding", b"chunked"))
    return Request(
        {
            "type": "http",
            "method": method,
            "path": "/vm/" + resource,
            "headers": headers,
            "query_string": b"",
        }
    )


def test_authentication_and_body_limits():
    credential = b"Bearer test"
    with pytest.raises(ReplayError) as err:
        api.request_size(request(length="bad"), b"Bearer other")
    assert err.value.code == "unauthorized"
    assert api.request_size(request(method="GET", length="bad"), credential) is None
    assert api.request_size(request(length="0"), credential) == 0
    for resource, limit in [("files", 16 * MIB), ("commands", 3 * MIB), ("snapshots", 8192)]:
        assert api.request_size(request(resource, str(limit)), credential) == limit
        with pytest.raises(ReplayError) as err:
            api.request_size(request(resource, str(limit + 1)), credential)
        assert err.value.status == 413
    for malformed in [
        request(length=""),
        request(length="+1"),
        request(length="1_0"),
        request(transfer=True),
    ]:
        with pytest.raises(ReplayError) as err:
            api.request_size(malformed, credential)
        assert err.value.status == 411


def test_tenant_shape():
    for tenant in ("direct", "org-" + "1a" * 24):
        assert api.organization(request(tenant=tenant)) == tenant
    for tenant in ("", "org-" + "A" * 48, "org-" + "0" * 47, "org-" + "g" * 48):
        with pytest.raises(ReplayError) as err:
            api.organization(request(tenant=tenant))
        assert err.value.code == "invalid_tenant"


def page(**updates):
    return {
        "command": {
            "id": "a" * 32,
            "status": "exited",
            "code": 7,
            "truncated": False,
            "timed_out": False,
            "cancelled": False,
        },
        "stdout_next": 1,
        "stderr_next": 1,
        "stdout_b64": "/w==",
        "stderr_b64": "AA==",
        "done": True,
    } | updates


def test_poll_delivers_binary_pages_in_order():
    vm = client.VM(None, "b" * 32)
    offsets = []
    output = []

    def poll(_command, *, out, err, wait):
        offsets.append((out, err, wait))
        if not out:
            return page(done=False)
        return page(stdout_next=2, stderr_next=1, stderr_b64="")

    vm.read = poll
    result = vm.wait("a" * 32, output=lambda *item: output.append(item))
    assert offsets == [(0, 0, 1), (1, 1, 1)]
    assert output == [("stdout", b"\xff"), ("stderr", b"\0"), ("stdout", b"\xff")]
    assert (result.stdout, result.stderr, result.code) == (b"\xff\xff", b"\0", 7)


@pytest.mark.parametrize(
    "bad",
    [
        {"stderr_b64": "?"},
        {"stderr_next": 2},
        {"stdout_next": True},
        {"done": "true"},
        {"command": {"id": "b" * 32}},
    ],
)
def test_bad_page_cannot_deliver_partial_output(bad):
    vm = client.VM(None, "b" * 32)
    events = []
    vm.read = lambda *_args, **_kwargs: page(**bad)
    with pytest.raises(ReplayError) as err:
        vm.wait("a" * 32, output=lambda *item: events.append(item))
    assert err.value.code == "invalid_response"
    assert not events


def test_download_length_digest_and_output():
    payload = b"hello\0world"
    digest = hashlib.sha256(payload).hexdigest()
    for stated, sha, error in [
        ("11", digest, None),
        ("10", digest, "invalid_length"),
        ("12", digest, "checksum_mismatch"),
        ("11", "1" * 64, "checksum_mismatch"),
    ]:

        def respond(_request, size=stated, checksum=sha):
            return httpx.Response(
                200, headers={"content-length": size, "x-sha256": checksum}, content=payload
            )

        with httpx.Client(
            base_url="http://test/v1/", transport=httpx.MockTransport(respond)
        ) as http:
            vm = client.VM(SimpleNamespace(http=http), "b" * 32)
            if error:
                with pytest.raises(ReplayError) as err:
                    vm.download("/work/data")
                assert err.value.code == error
            else:
                meta, data = vm.download("/work/data")
                assert data == payload and meta.sha256 == digest
