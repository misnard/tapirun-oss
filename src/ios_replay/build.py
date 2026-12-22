"""Build only with explicit operator permissions, outside the daemon."""

import re
import shlex
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .common import ReplayError


@contextmanager
def compiled(
    project: Path, scheme: str | None, host: str | None, log: Path, *, android: bool = False
) -> Iterator[Path]:
    worker = Path(__file__).with_name("android_build_worker.py" if android else "build_worker.py")
    params = [str(project), scheme or ""]
    if host:
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]*", host):
            raise ReplayError("usage", "Use an SSH host alias.")
        remote = shlex.join(["/usr/bin/python3", "-", *params])
        args = ["ssh", "-T", "-oBatchMode=yes", "-oConnectTimeout=15", host, remote]
    elif android or sys.platform == "darwin":
        args = [sys.executable, "-", *params]
    else:
        raise ReplayError("mac_required", "Specify --build-host with your SSH alias.")
    log.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ios-replay-project-") as tmp:
        archive = Path(tmp) / ("build.apk" if android else "build.zip")
        with log.open("xb") as err, archive.open("wb") as out:
            log.chmod(0o600)
            try:
                subprocess.run(
                    args, input=worker.read_bytes(), stdout=out, stderr=err, timeout=990, check=True
                )
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                raise ReplayError(
                    "build_failed", f"Check build or SSH diagnostics in {log}."
                ) from exc
        yield archive
