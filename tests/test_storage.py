"""No cloud credentials, internet access or billable resources used here."""

import hashlib
import os
import secrets
import shutil
import subprocess
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from ios_replay.common import ReplayError
from ios_replay.models import Share
from ios_replay.storage import R2, S3, Local, share


@pytest.fixture
def local_file(tmp_path, monkeypatch):
    for k in ("AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN", "CLOUDFLARE_API_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    for k, v in {
        "IOS_REPLAY_S3_ACCESS_KEY_ID": secrets.token_hex(16),
        "IOS_REPLAY_S3_SECRET_ACCESS_KEY": secrets.token_hex(32),
        "IOS_REPLAY_S3_BUCKET": "local-roundtrip",
        "IOS_REPLAY_S3_REGION": "us-east-1",
        "CLOUDFLARE_ACCOUNT_ID": secrets.token_hex(16),
        "IOS_REPLAY_R2_LOCAL": str(tmp_path / "r2-data"),
        "IOS_REPLAY_STORAGE": "s3",
        "AWS_EC2_METADATA_DISABLED": "true",
    }.items():
        monkeypatch.setenv(k, v)
    path = tmp_path / "result.mp4"
    path.write_bytes(os.urandom(8192))
    return path


def test_s3_signed_download(local_file, monkeypatch):
    moto = pytest.importorskip("moto.server")
    server = moto.ThreadedMotoServer(ip_address="127.0.0.1", port=0, verbose=False)
    server.start()
    try:
        addr, port = server.get_host_and_port()
        monkeypatch.setenv("IOS_REPLAY_S3_ENDPOINT", f"http://{addr}:{port}")
        store = S3()
        store.s3.create_bucket(Bucket=store.bucket)
        data = share(
            Local(secrets.token_hex(16)), "a" * 32, local_file, Share(target="s3", expires=77)
        )
        signed = urlsplit(data["url"])
        assert signed.hostname == "127.0.0.1"
        assert parse_qs(signed.query)["X-Amz-Expires"] == ["77"]
        assert parse_qs(signed.query)["X-Amz-Signature"]
        response = httpx.get(data["url"], trust_env=False)
        assert response.content == local_file.read_bytes()
        assert response.headers["content-type"] == "video/mp4"
    finally:
        server.stop()


def test_cloudflare_requires_cf(local_file, monkeypatch):
    monkeypatch.setenv("IOS_REPLAY_S3_ENDPOINT", "https://example.r2.cloudflarestorage.com")
    with pytest.raises(ReplayError, match="use target r2"):
        S3()
    store = R2()
    with pytest.raises(ReplayError, match="local test mode"):
        store.share("a" * 32, local_file, 180)
    # This operation signs offline, never contacting R2.
    signed = urlsplit(
        store.s3.generate_presigned_url(
            "get_object", Params={"Bucket": store.bucket, "Key": "result.mp4"}, ExpiresIn=180
        )
    )
    assert signed.hostname == os.environ["CLOUDFLARE_ACCOUNT_ID"] + ".r2.cloudflarestorage.com"
    assert "/auto/s3/" in parse_qs(signed.query)["X-Amz-Credential"][0]


@pytest.mark.skipif(os.getenv("IOS_REPLAY_CF_TESTS") != "1", reason="requires cf 1.x --local")
def test_cf_local_binary_roundtrip(local_file, monkeypatch, tmp_path):
    cf = shutil.which("cf")
    assert cf
    path = os.environ["PATH"]
    for k in list(os.environ):
        if not k.startswith("IOS_REPLAY_") and k != "CLOUDFLARE_ACCOUNT_ID":
            monkeypatch.delenv(k)
    monkeypatch.setenv("PATH", path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("CI", "1")
    monkeypatch.setenv("CF_CLI_TELEMETRY_DISABLED", "1")
    store = R2()
    digest = hashlib.sha256(local_file.read_bytes()).hexdigest()
    key = f"ios-replay/{'0' * 32}/{digest}/result.mp4"
    store.upload(local_file, key)
    data = subprocess.check_output(
        [
            cf,
            "r2",
            "objects",
            "get",
            key,
            "--bucket-name",
            store.bucket,
            "--local",
            "--persist-to",
            os.environ["IOS_REPLAY_R2_LOCAL"],
        ],
        cwd=tmp_path,
        timeout=30,
    )
    assert data == local_file.read_bytes()
