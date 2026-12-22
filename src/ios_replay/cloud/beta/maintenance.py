"""Bounded local housekeeping, serialized with rollout, restore and supervisor startup."""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import time
from itertools import islice
from pathlib import Path

import psutil

from ...common import MIB, ReplayError
from .. import telemetry
from ..cli import private_json
from . import volumes
from .release import REVISION, reopen, require

MAX_TEMP = 16
MAX_INSPECTIONS = 8
MAX_PREFIXES = 2
MIN_AGE = 86400
LOW_SPACE_MIB = 12 * 1024
LIVE_TEMP = re.compile(r"\.tapirun-live-[a-z0-9_]{8}")


def idle(target):
    """The operator lock excludes transitions. A live controller owns its own DB lock."""
    state = target.state
    require(
        state["step"] == "idle"
        and state["mode"] == "open"
        and state["status"] in ("verified", "rolled_back")
        and state["active"]
        and state["active"] == state.get("good")
        and target.proved(state["active"]["revision"]),
        "maintenance_unsafe",
    )
    with volumes.reader(target.folder) as db:
        volumes.idle(db)
    if target.live():
        status = target.view()
        current = status.get("observed")
        require(
            current and current["intact"] and current["api"] == state["active"]["revision"],
            "unreachable",
        )
        require(not any(status["blockers"].values()), "busy")


def in_use(prefix):
    """Only inspect the operator's own processes. Never retain or log process data."""
    if Path(sys.prefix).resolve().is_relative_to(prefix):
        return True
    marker = str(prefix)
    for process in psutil.process_iter():
        try:
            if process.uids().effective != os.geteuid():
                continue
            if (
                marker in process.exe()
                or marker in process.cwd()
                or any(marker in arg for arg in process.cmdline())
            ):
                return True
        except (psutil.ZombieProcess, psutil.NoSuchProcess):
            continue
        except (OSError, psutil.AccessDenied):
            # An inaccessible process cannot be ruled out as an old supervisor.
            return True
    return False


def directory(path, device):
    st = path.lstat()
    require(
        stat.S_ISDIR(st.st_mode)
        and not st.st_mode & 0o077
        and st.st_uid == os.getuid()
        and st.st_dev == device,
        "foreign_runtime",
    )
    return st.st_ino


def installer(target, release, revision, *, remove=False):
    """Do not execute the old interpreter. Reuse the current signed installer's tree checks."""
    require(REVISION.fullmatch(revision) and target.proved(revision), "missing_proof")
    root = target.root
    prefix = root / "runtimes" / revision
    device = root.stat().st_dev
    directory(prefix.parent, device)
    inode = directory(prefix, device)
    worker = root / "unused-worker"
    require(not worker.exists() and not worker.is_symlink(), "worker_present")
    require(
        {p.name for p in prefix.iterdir()} == {"current", "state.json", revision}
        and os.readlink(prefix / "current") == revision,
        "foreign_runtime",
    )
    state = private_json(prefix / "state.json")
    require(
        state["format"] == 1
        and state["inode"] == inode
        and state["worker"] == str(worker)
        and state["fingerprint"] == target.pin
        and list(state["releases"]) == [revision],
        "foreign_runtime",
    )
    entry = state["releases"][revision]
    require(
        entry["previous"] is None and entry["inode"] == (prefix / revision).lstat().st_ino,
        "foreign_runtime",
    )
    require(release.intact(), "release_mismatch")
    result = subprocess.run(
        [
            sys.executable,
            "-IB",
            release.dist.root / "installer.py",
            "--prefix",
            prefix,
            "--worker-home",
            worker,
            "remove" if remove else "status",
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=90,
    )
    require(result.returncode == 0, "runtime_mismatch")
    expected = (
        {"removed": True, "releases": 1}
        if remove
        else {"verified": True, "active": revision, "releases": {revision: entry["version"]}}
    )
    require(json.loads(result.stdout) == expected, "runtime_mismatch")


def expired_files(root):
    """Only the live snapshot writer uses this namespace. Never descend into scratch."""
    cutoff = time.time() - MIN_AGE
    for path in islice(root.iterdir(), 256):
        if not LIVE_TEMP.fullmatch(path.name):
            continue
        try:
            st = path.lstat()
        except FileNotFoundError:
            continue
        if (
            stat.S_ISREG(st.st_mode)
            and st.st_uid == os.getuid()
            and st.st_nlink == 1
            and not st.st_mode & 0o077
            and st.st_mtime < cutoff
            and st.st_size <= MIB
        ):
            yield path, st


def maintain(target, *, apply):
    """Caller holds exclusive(target.root). No API endpoint can invoke this operation."""
    idle(target)
    root = target.root
    state = target.state
    active = state["active"]
    previous = state.get("previous")
    protected = {state.get("requested")}
    for key in ("active", "good", "proposal", "previous", "source"):
        if info := state.get(key):
            protected.add(info["revision"])
    report = {
        "dry_run": not apply,
        "protected": sorted(filter(None, protected)),
        "paths": [],
        "skipped": [],
        "removed": [],
        "free_before_mib": shutil.disk_usage(root).free // MIB,
    }
    temps = list(islice(expired_files(root), MAX_TEMP))
    runtime_root = root / "runtimes"
    directory(runtime_root, root.stat().st_dev)
    candidates = sorted(
        p
        for p in islice(runtime_root.iterdir(), 128)
        if REVISION.fullmatch(p.name) and p.name not in protected
    )
    release = None
    if candidates and previous and previous["revision"] != active["revision"]:
        release = reopen(active, target.pin)
        for saved in (active, previous):
            installer(target, release, saved["revision"])
        for prefix in candidates[:MAX_INSPECTIONS]:
            if len(report["paths"]) >= MAX_PREFIXES:
                break
            path = str(prefix.relative_to(root))
            try:
                installer(target, release, prefix.name)
                require(not in_use(prefix), "runtime_in_use")
            except (
                ReplayError,
                OSError,
                ValueError,
                TypeError,
                KeyError,
                subprocess.SubprocessError,
            ) as exc:
                reason = exc.code if isinstance(exc, ReplayError) else "unverified_runtime"
                report["skipped"].append({"path": path, "reason": reason})
                continue
            report["paths"].append(path)
            if apply:
                idle(target)
                installer(target, release, prefix.name, remove=True)
                report["removed"].append(path)
    elif candidates:
        report["skipped"].append({"path": "runtimes", "reason": "no_previous_release"})
    if temps and apply:
        idle(target)
    for path, before in temps:
        report["paths"].append(path.name)
        if apply:
            current = path.lstat()
            require(
                os.path.samestat(before, current) and before.st_ctime_ns == current.st_ctime_ns,
                "changed_temporary",
            )
            path.unlink()
            report["removed"].append(path.name)
    report["free_after_mib"] = shutil.disk_usage(root).free // MIB
    return report


def after_deploy(target):
    """Housekeeping cannot invalidate an already committed release decision."""
    try:
        if shutil.disk_usage(target.root).free < LOW_SPACE_MIB * MIB:
            report = maintain(target, apply=True)
            telemetry.emit(
                "maintenance.complete",
                removed=len(report["removed"]),
                skipped=len(report["skipped"]),
            )
    except (
        OSError,
        KeyError,
        ValueError,
        TypeError,
        AttributeError,
        sqlite3.Error,
        psutil.Error,
        ReplayError,
        subprocess.SubprocessError,
    ) as exc:
        telemetry.emit(
            "maintenance.skipped",
            reason=exc.code if isinstance(exc, ReplayError) else "unverified_storage",
        )
