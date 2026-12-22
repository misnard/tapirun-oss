"""Range requests with local resume, exclusive publication and end-to-end verification."""

from __future__ import annotations

from contextlib import closing
from pathlib import Path

import httpx

from .._native import backend
from ..client import check, network_error, output_dir
from ..common import ReplayError, file_name
from . import _transfers

storage = backend or _transfers


def retrieve(client, aid: str, destination: Path | None, *, expected: dict | None = None) -> Path:
    route = "artifacts/" + aid
    item = client.request("GET", route)
    if expected is not None and (
        item.get("id") != aid
        or any(
            field not in expected or expected[field] != item.get(field)
            for field in ("id", "sid", "name", "kind", "bytes", "sha256")
        )
    ):
        raise ReplayError(
            "artifact_mismatch", "The library object differs from the mission receipt.", 409
        )
    name = file_name(item["name"])
    size, sha = item["bytes"], item["sha256"]
    dest = (destination or output_dir(item["sid"]) / name).expanduser().absolute()
    if dest.is_dir():
        dest /= name
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if dest.exists() or dest.is_symlink():
        if (
            not dest.is_symlink()
            and dest.is_file()
            and dest.stat().st_size == size
            and storage.artifact_checksum(dest) == sha
        ):
            return dest
        if destination is None:
            return retrieve(
                client, aid, dest.with_stem(dest.stem + "-" + aid[:12]), expected=expected
            )
        raise ReplayError("file_exists", "Choose a new output file.", 409)
    with closing(storage.PartialDownload(dest, aid, size)) as output:
        offset = output.tell()
        if offset < size:
            headers = {"Range": f"bytes={offset}-"} if offset else {}
            try:
                with client.http.stream("GET", route + "/download", headers=headers) as res:
                    if not res.is_success:
                        res.read()
                        check(res)
                    output.check_range(res.status_code, res.headers.get("content-range"))
                    for block in res.iter_bytes(256 * 1024):
                        output.write(block)
            except httpx.HTTPError as exc:
                raise network_error(exc) from exc
        output.publish(sha)
    return dest
