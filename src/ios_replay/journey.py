"""One disposable session per run, with local evidence even on failed assertions."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from .client import Client
from .common import ReplayError
from .models import Create, Replay


def run_journey(
    client: Client,
    *,
    plan: Replay,
    device: Create,
    video: Path,
    app: Path | None = None,
    product: str | None = None,
    settle_seconds: float = 0,
) -> dict:
    if not 0 <= settle_seconds <= 120:
        raise ReplayError("usage", "Allow 0 to 120 seconds for first-boot notices.")
    video = video.expanduser().absolute()
    report = video.with_suffix(".html")
    if video.suffix.lower() != ".mp4":
        raise ReplayError("usage", "Choose a .mp4 output file.")
    if bool(app) == bool(product):
        raise ReplayError("usage", "Choose one application source.")
    if app and not app.expanduser().exists():
        raise ReplayError("invalid_app", "Application not found.")
    for path in (video, report):
        if path.exists() or path.is_symlink():
            raise ReplayError(
                "file_exists", f"Choose a new output path. {path} already exists.", 409
            )
    video.parent.mkdir(parents=True, exist_ok=True)
    sid = client.create(device)["id"]
    failure = None
    try:
        installation = client.install_product(sid, product) if product else client.install(sid, app)
        if plan.scenario.bundle and plan.scenario.bundle != installation["bundle"]:
            raise ReplayError("wrong_application", "The scenario targets another bundle.", 409)
        if settle_seconds:
            time.sleep(settle_seconds)
        client.post(sid, "launch", {"bundle": installation["bundle"]})
        result = client.replay(sid, plan)
        client.download(sid, result["video"]["name"], video, sha256=result["sha256"])
        summary = client.post(sid, "report")
        client.download(sid, summary["artifact"]["name"], report)
        if summary["errors"]:
            raise ReplayError("run_errors", f"See {report} for errors.", 409)
        return {
            "session": sid,
            "bundle": installation["bundle"],
            "video": str(video),
            "report": str(report),
            **{k: result[k] for k in ("duration", "steps", "sha256")},
        }
    except (ReplayError, OSError) as exc:
        failure = ReplayError(
            getattr(exc, "code", "local_error"),
            f"{exc} (session {sid})",
            getattr(exc, "status", 500),
        )
        if not report.exists():
            with contextlib.suppress(ReplayError, OSError):
                info = client.post(sid, "report")
                client.download(sid, info["artifact"]["name"], report)
        if report.exists():
            failure.args = (f"{failure} Report: {report}",)
        raise failure from exc
    finally:
        try:
            client.destroy(sid)
        except (ReplayError, OSError) as exc:
            if failure is None:
                raise ReplayError("cleanup_failed", f"Check session {sid}: {exc}", 503) from exc
            failure.args = (f"{failure} Could not release {sid}: {exc}",)
