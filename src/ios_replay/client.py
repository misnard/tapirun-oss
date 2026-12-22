"""Portable synchronous REST client shared by the CLI and the stdio MCP server."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from .apps import MAX_ARCHIVE, archive
from .common import SESSION_ID, ReplayError, file_name, home, write_json
from .config import endpoint, loopback, token
from .models import Action, Create, Product, ProviderName, Recording, Replay, Share


def session_id(sid: str | None) -> str:
    if not sid or not SESSION_ID.fullmatch(sid):
        raise ReplayError("session_required", "Create a session or provide a valid session ID.")
    return sid


def output_dir(sid: str) -> Path:
    return Path(os.environ.get("IOS_REPLAY_OUTPUT_DIR", "out")).expanduser() / session_id(sid)


def check(response: httpx.Response) -> None:
    if response.is_success:
        return
    try:
        error = response.json()["error"]
        code = error["code"]
        message = error["message"]
    except (ValueError, TypeError, KeyError):
        code = "http_error"
        message = f"Server returned HTTP {response.status_code}."
    raise ReplayError(code, message, response.status_code)


def network_error(exc: httpx.HTTPError) -> ReplayError:
    if isinstance(exc, httpx.ConnectError):
        return ReplayError(
            "connection_failed", "Cannot reach the host. Check the daemon, URL and SSH tunnel.", 503
        )
    code = (
        "network_timeout" if isinstance(exc, httpx.TimeoutException) else "connection_interrupted"
    )
    return ReplayError(
        code,
        "Connection interrupted. The server may have completed the command. Inspect the session before retrying.",
        504,
    )


class Client:
    def __init__(self, url: str | None = None, *, remember: bool = False, timeout: float = 600):
        profile = home() / "cloud-login.json"
        login = None
        if (
            not (os.environ.get("IOS_REPLAY_TOKEN") or os.environ.get("IOS_REPLAY_TOKEN_FILE"))
            and profile.exists()
        ):
            if profile.is_symlink() or profile.stat().st_mode & 0o077:
                raise ReplayError("token_permissions", "Restrict the client profile to mode 0600.")
            login = json.loads(profile.read_bytes())
        self.origin = endpoint(url or os.environ.get("IOS_REPLAY_URL") or (login and login["url"]))
        if login and self.origin != login["url"]:
            raise ReplayError(
                "profile_mismatch", "Log in to this origin or specify a matching token file."
            )
        if (
            not login
            and not loopback(urlsplit(self.origin).hostname)
            and not (os.environ.get("IOS_REPLAY_TOKEN") or os.environ.get("IOS_REPLAY_TOKEN_FILE"))
        ):
            raise ReplayError(
                "missing_token", "Configure a specific token file before using a remote HTTPS host."
            )
        self.remember = remember
        suffix = hashlib.sha256(self.origin.encode()).hexdigest()[:16]
        self.pointer = home() / f"session-{suffix}.json"
        self.active: str | None = None
        self.http = httpx.Client(
            base_url=self.origin + "/v1/",
            headers={"Authorization": "Bearer " + (login["token"] if login else token())},
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(timeout, connect=min(10, timeout)),
        )

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *args):
        self.http.close()

    def request(self, method: str, path: str, **kwargs) -> dict:
        if path.startswith(("/", "\\")) or ":" in path or ".." in path.split("/"):
            raise ReplayError("invalid_path", "Expected an API path relative to v1.")
        try:
            response = self.http.request(method, path, **kwargs)
            check(response)
            return response.json()
        except httpx.HTTPError as e:
            raise network_error(e) from e
        except ValueError as e:
            raise ReplayError("invalid_response", "The host did not return valid JSON.", 502) from e

    def selected(self, explicit: str | None = None) -> str:
        value = explicit or os.environ.get("IOS_REPLAY_SESSION") or self.active
        if not value and self.remember and self.pointer.is_file():
            try:
                value = json.loads(self.pointer.read_text()).get("id")
            except (ValueError, AttributeError) as e:
                raise ReplayError(
                    "invalid_state", "Invalid local session record. Pass --session explicitly."
                ) from e
        return session_id(value)

    def providers(self) -> dict:
        return self.request("GET", "providers")

    def devices(self, provider: ProviderName = "ios") -> dict:
        return self.request("GET", "devices", params={"provider": provider})

    def prewarm(self, spec: Create) -> dict:
        return self.request("POST", "prewarm", json=spec.model_dump(exclude_none=True))

    def cool(self) -> dict:
        """Release unclaimed mobile reservations on a host or connected private fleet."""
        return self.request("DELETE", "prewarm")

    def whoami(self) -> dict:
        return self.request("GET", "whoami")

    def hosts(self, host: str | None = None) -> dict:
        return self.request("GET", "hosts/" + session_id(host) if host is not None else "hosts")

    def incidents(self, worker: str | None = None) -> dict:
        params = {"worker": session_id(worker)} if worker is not None else {}
        return self.request("GET", "incidents", params=params)

    def projects(self) -> dict:
        return self.request("GET", "projects")

    def missions(self, *, mine: bool = False) -> dict:
        return self.request("GET", "missions", params={"mine": True} if mine else {})

    def mission(self, mid: str) -> dict:
        """Recover a mission and its retained results without scheduling another run."""
        return self.request("GET", "missions/" + session_id(mid))

    def proposal(self, mid: str, attempt: int) -> dict:
        """Verify the saved proposal's identity and bytes, independently of its test verdict."""
        from .cloud.autopilot.spec import Proposal

        if type(attempt) is not int or not 2 <= attempt <= 5:
            raise ReplayError("invalid_attempt", "Choose a repair attempt between 2 and 5.")
        data = self.request("GET", f"missions/{session_id(mid)}/proposals/{attempt}")
        try:
            item = Proposal.model_validate(data, strict=True)
            body = item.diff.encode()
        except ValueError as exc:
            raise ReplayError("invalid_response", "Invalid proposal receipt.", 502) from exc
        if (
            item.mission != mid
            or item.attempt != attempt
            or item.bytes != len(body)
            or item.sha256 != hashlib.sha256(body).hexdigest()
        ):
            raise ReplayError(
                "checksum_mismatch", "Check the proposed revision and its SHA-256.", 502
            )
        return item.model_dump()

    def capacity(self) -> dict:
        return self.request("GET", "capacity")

    def images(self) -> dict:
        return self.request("GET", "images")

    def health(self) -> dict:
        return self.request("GET", "health")

    def sessions(self) -> dict:
        return self.request("GET", "sessions")

    def history(self, limit: int = 50) -> dict:
        return self.request("GET", "history", params={"limit": limit})

    def usage(self, *, statement: bool = False) -> dict:
        return self.request("GET", "usage/statement" if statement else "usage")

    def estimate(self, spec: Create) -> dict:
        return self.request("POST", "estimate", json=spec.model_dump(exclude_none=True))

    def reserve(self, spec: Create, *, idempotency_key: str | None = None) -> dict:
        return self.request(
            "POST",
            "reservations",
            json=spec.model_dump(exclude_none=True),
            headers={"Idempotency-Key": idempotency_key} if idempotency_key else {},
        )

    def job(self, jid: str) -> dict:
        return self.request("GET", "jobs/" + session_id(jid))

    def cancel(self, jid: str) -> dict:
        return self.request("DELETE", "jobs/" + session_id(jid))

    def artifact_library(
        self, *, session: str | None = None, kind: str | None = None, q: str = "", limit: int = 200
    ) -> dict:
        filters: dict[str, str | int] = {"q": q, "limit": limit}
        if session is not None:
            filters["session"] = session_id(session)
        if kind is not None:
            filters["kind"] = kind
        return self.request("GET", "artifacts", params=filters)

    def download_artifact(
        self, aid: str, destination: Path | None = None, *, expected: dict | None = None
    ) -> Path:
        """Verify the complete object, optionally against metadata from a mission receipt."""
        from .cloud.download import retrieve

        return retrieve(self, session_id(aid), destination, expected=expected)

    def create(self, spec: Create, *, idempotency_key: str | None = None) -> dict:
        data = self.request(
            "POST",
            "sessions",
            json=spec.model_dump(exclude_none=True),
            headers={"Idempotency-Key": idempotency_key} if idempotency_key else {},
        )
        self.active = session_id(data["id"])
        if self.remember:
            self.pointer.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            write_json(self.pointer, {"id": self.active})
        return data

    def destroy(self, sid: str) -> dict:
        sid = session_id(sid)
        result = self.request("DELETE", f"sessions/{sid}")
        if self.active == sid:
            self.active = None
        if (
            self.remember
            and self.pointer.is_file()
            and json.loads(self.pointer.read_text()).get("id") == sid
        ):
            self.pointer.unlink(missing_ok=True)
        return result

    def get(self, sid: str, part: str = "", **params) -> dict:
        return self.request(
            "GET", f"sessions/{session_id(sid)}" + ("/" + part if part else ""), params=params
        )

    def post(self, sid: str, part: str, body: dict | None = None) -> dict:
        return self.request("POST", f"sessions/{session_id(sid)}/{part}", json=body)

    def install_product(self, sid: str, name: str) -> dict:
        return self.post(sid, "install-product", Product(name=name).model_dump())

    def install(self, sid: str, path: Path) -> dict:
        path = path.expanduser()
        apk = path.suffix.lower() == ".apk"
        if apk and (
            path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_ARCHIVE
        ):
            raise ReplayError("invalid_apk", "Choose a regular APK file up to 512 MiB.")
        content_type = "application/vnd.android.package-archive" if apk else "application/zip"
        with path.open("rb") if apk else archive(path) as f:
            size = os.fstat(f.fileno()).st_size
            return self.request(
                "POST",
                f"sessions/{session_id(sid)}/install",
                content=f,
                headers={"Content-Type": content_type, "Content-Length": str(size)},
            )

    def launch(self, sid: str, bundle: str) -> dict:
        return self.post(sid, "launch", {"bundle": bundle})

    def stop(self, sid: str, bundle: str | None = None) -> dict:
        return self.post(sid, "stop", {"bundle": bundle} if bundle else None)

    def reset(self, sid: str, bundle: str | None = None) -> dict:
        return self.post(sid, "reset", {"bundle": bundle} if bundle else None)

    def uninstall(self, sid: str, bundle: str) -> dict:
        return self.post(sid, "uninstall", {"bundle": bundle})

    def inspect(self, sid: str, *, full: bool = False, limit: int = 80) -> dict:
        return self.get(sid, "inspect", full=full, limit=limit)

    def action(self, sid: str, step: Action) -> dict:
        return self.post(sid, "actions", step.model_dump(exclude_none=True, exclude_defaults=True))

    def logs(self, sid: str, *, lines: int = 100, unified: bool = False) -> dict:
        return self.get(sid, "logs", lines=lines, unified=unified)

    def start_recording(self, sid: str, options: Recording | None = None) -> dict:
        return self.post(sid, "record/start", (options or Recording()).model_dump())

    def stop_recording(self, sid: str) -> dict:
        return self.post(sid, "record/stop")

    def report(self, sid: str) -> dict:
        return self.post(sid, "report")

    def artifacts(self, sid: str) -> dict:
        return self.get(sid, "artifacts")

    def replay(self, sid: str, options: Replay) -> dict:
        return self.post(sid, "replay", options.model_dump(exclude_none=True))

    def share(self, sid: str, name: str, spec: Share) -> dict:
        data = self.post(sid, f"artifacts/{file_name(name)}/share", spec.model_dump())
        if data["target"] == "local":
            data["url"] = self.origin + data["url"]
        return data

    def download(
        self, sid: str, name: str, destination: Path | None = None, *, sha256: str | None = None
    ) -> Path:
        name = file_name(name)
        dest = (destination or output_dir(sid) / name).expanduser().absolute()
        if dest.is_dir():
            dest = dest / name
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        digest = hashlib.sha256()
        temporary = None
        try:
            with self.http.stream(
                "GET", f"sessions/{session_id(sid)}/artifacts/{name}"
            ) as response:
                if not response.is_success:
                    response.read()
                    check(response)
                with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as f:
                    temporary = Path(f.name)
                    for chunk in response.iter_bytes(256 * 1024):
                        digest.update(chunk)
                        f.write(chunk)
                    if "content-length" in response.headers and f.tell() != int(
                        response.headers["content-length"]
                    ):
                        raise ReplayError("incomplete_download", "Download was truncated.", 502)
            if sha256 and sha256 != digest.hexdigest():
                raise ReplayError("hash_mismatch", "Downloaded file failed its SHA-256 check.", 502)
            # Reports and logs may be regenerated while the session is active.
            # Keep older downloads and deduplicate unchanged revisions.
            candidates = [dest]
            if destination is None and name in {"report.html", "logs.json", "timeline.json"}:
                candidates.append(dest.with_stem(f"{dest.stem}-{digest.hexdigest()[:12]}"))
            for path in candidates:
                try:
                    os.link(temporary, path)
                    return path
                except FileExistsError:
                    if not path.is_symlink() and path.is_file():
                        with path.open("rb") as f:
                            if hashlib.file_digest(f, "sha256").digest() == digest.digest():
                                return path
            raise ReplayError(
                "file_exists", f"Choose a new output path. {dest} already exists.", 409
            )
        except httpx.HTTPError as e:
            raise network_error(e) from e
        finally:
            if temporary:
                temporary.unlink(missing_ok=True)

    def save_media(self, sid: str, result: dict, destination: Path | None = None) -> dict:
        if "video" in result:
            keys = ["video", "thumbnail", "actions", "metadata"]
        elif "artifact" in result:
            keys = ["artifact"]
        else:
            return result
        files = {}
        for index, key in enumerate(keys):
            name = result[key]["name"]
            dest = destination
            if index and destination and not destination.is_dir():
                dest = destination.parent / name
            files[key] = str(
                self.download(
                    sid, name, dest, sha256=result.get("sha256") if key == "video" else None
                )
            )
        return {**result, "local": files}
