"""Run a locally approved XcodeGen or Gradle recipe on a private mission copy.

Run this process under a dedicated build account. It is not a sandbox for
untrusted repositories. Only source contents, never paths or commands, are
taken from the assignment. The HTTP key is not passed to subprocesses.
"""

from __future__ import annotations

import io
import os
import pwd
import re
import selectors
import shutil
import signal
import subprocess
import threading
import time
import zipfile
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import closing
from pathlib import Path

import httpx
import psutil

from ..._native import backend
from ...client import check, network_error, session_id
from ...common import MIB, ReplayError
from ...config import endpoint
from ..cli import read_secret
from ..protocol import digest, uid
from .build_cache import Workspace, checked_file, invalid
from .builds import MAX_BUILD, location_in
from .spec import Project, fingerprint


def sources(project, provider, assignment):
    if (
        provider not in ("ios", "android")
        or provider not in project.targets
        or assignment["provider"] != provider
        or assignment["template"] != project.identity()
    ):
        raise invalid()
    target = project.targets[provider]
    edits = assignment["files"]
    if (
        set(edits) != set(target.editable)
        or target.tests() != assignment["test_sha256"]
        or any(
            not isinstance(s, str) or "\0" in s or len(s.encode()) > 180000 for s in edits.values()
        )
    ):
        raise invalid()
    files = target.files | edits
    if fingerprint(files) != assignment["source_sha256"]:
        raise invalid()
    return files


def environment(home):
    # No inherited session, service, developer or signing credentials.
    env = {
        k: os.environ[k]
        for k in (
            "PATH",
            "LANG",
            "DEVELOPER_DIR",
            "JAVA_HOME",
            "ANDROID_HOME",
            "ANDROID_SDK_ROOT",
        )
        if k in os.environ
    }
    account = pwd.getpwuid(os.getuid()).pw_name
    env.update(
        USER=account,
        LOGNAME=account,
        HOME=str(home),
        CFFIXED_USER_HOME=str(home),
        TMPDIR=str(home / "tmp") + "/",
        ANDROID_USER_HOME=str(home / ".android"),
        ANDROID_SDK_HOME=str(home),
        GRADLE_USER_HOME=str(home / ".gradle"),
        GIT_TERMINAL_PROMPT="0",
    )
    seed = os.environ.get("GRADLE_RO_DEP_CACHE")
    if not seed and os.environ.get("GRADLE_USER_HOME"):
        seed = Path(os.environ["GRADLE_USER_HOME"]) / "caches"
    if seed and (Path(seed) / "modules-2").is_dir():
        env["GRADLE_RO_DEP_CACHE"] = str(Path(seed).resolve())
    for name in ("tmp", ".android", ".gradle"):
        path = home / name
        if path.resolve() != path:
            raise invalid()
        path.mkdir(parents=True, exist_ok=True)
    return env


class BuildFailure(ReplayError):
    def __init__(self, location=None, category=None):
        super().__init__("build_failed", "Approved build recipe failed.", 409)
        self.location = location
        self.category = category


def category_for(message):
    """Match only known prefixes on the same error line. Never copy a log fragment."""
    prefixes = {
        "syntax_error": (b"syntax error:", b"expecting ", b"expected ", b"unexpected token"),
        "unknown_symbol": (b"unresolved reference", b"cannot find ", b"unresolved identifier"),
        "type_mismatch": (
            b"cannot convert value of type ",
            b"type mismatch:",
            b"argument type mismatch:",
            b"assignment type mismatch:",
            b"initializer type mismatch:",
            b"return type mismatch:",
            b"cannot assign value of type ",
            b"cannot convert return expression of type ",
        ),
        "type_inference": (
            b"cannot infer type",
            b"cannot infer contextual base",
            b"not enough information to infer",
        ),
        "immutable_value": (
            b"val cannot be reassigned",
            b"cannot assign to value: ",
            b"cannot mutate immutable value:",
        ),
        "argument_mismatch": (
            b"no value passed for parameter",
            b"too many arguments",
            b"missing argument for parameter",
            b"extra argument ",
        ),
        "redeclaration": (
            b"invalid redeclaration",
            b"redeclaration:",
            b"conflicting declarations:",
        ),
    }
    value = message.partition(b"\n")[0].strip().lower()
    return next((name for name, options in prefixes.items() if value.startswith(options)), None)


def diagnostic(output, folder, editable) -> tuple[str | None, str | None]:
    """Reduce Swift/Kotlin errors to an approved location and an optional category."""
    for index, name in enumerate(sorted(editable)):
        # Xcode can print /var/... for a resolved /private/var/... temporary folder.
        absolute = os.fsencode(folder / name)
        if absolute.startswith((b"/private/var/", b"/private/tmp/")):
            file = rb"(?:/private)?" + re.escape(absolute.removeprefix(b"/private"))
        else:
            file = re.escape(absolute)
        swift = rb"(?:^|[ \t])" + file + rb":(\d{1,6}):(\d{1,6}): (?:fatal )?error:"
        kotlin = rb"^e: (?:file://)?" + file + rb":(\d{1,6}):(\d{1,6})\b"
        match = re.search(swift, output, re.MULTILINE) or re.search(kotlin, output, re.MULTILINE)
        if match:
            line, column = (int(value) for value in match.groups())
            location = f"{index}:{line}:{column}"
            try:
                location_in(editable, location)
            except ReplayError:
                continue
            return location, category_for(output[match.end() : match.end() + 256])
    return None, None


def drain(process, deadline):
    # Keep only a bounded tail in memory. An unbounded communicate() could hold an entire
    # build log. A subprocess that stops writing must still respect the build deadline.
    tail = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            left = deadline - time.time()
            if left <= 0:
                raise subprocess.TimeoutExpired(process.args, 0)
            if not selector.select(min(0.5, left)):
                if process.poll() is not None:
                    break
                continue
            data = os.read(process.stdout.fileno(), 65536)
            if not data:
                break
            tail.extend(data)
            del tail[:-MIB]
    return tail


def run(argv, folder, env, deadline, editable=None):
    left = deadline - time.time()
    if left <= 0:
        raise ReplayError("duration_budget", "Build deadline reached.", 409)
    with subprocess.Popen(
        argv,
        cwd=folder,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE if editable else subprocess.DEVNULL,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    ) as process:
        try:
            if backend is not None:
                try:
                    status, output = backend.supervise_build(process, deadline)
                except TimeoutError as exc:
                    raise subprocess.TimeoutExpired(process.args, 0) from exc
            else:
                output = drain(process, deadline) if editable else None
                status = process.wait(timeout=max(0, deadline - time.time()))
        except BaseException:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            raise
    if status:
        if output:
            raise BuildFailure(*diagnostic(output, folder, editable))
        raise BuildFailure()


def archive(app):
    output = io.BytesIO()
    size = 0
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for path in sorted(app.rglob("*")):
            if path.is_symlink():
                raise invalid()
            if path.is_file():
                size += path.stat().st_size
                if size > 4 * MAX_BUILD:
                    raise invalid()
                z.write(path, path.relative_to(app.parent))
    return output.getvalue()


def compile_project(project, provider, assignment, *, cache=None):
    if cache is None:
        with closing(Workspace()) as fresh:
            return compile_project(project, provider, assignment, cache=fresh)
    files = sources(project, provider, assignment)
    deadline = min(time.time() + 600, assignment["expires"])
    if deadline <= time.time():
        raise ReplayError("duration_budget", "Build deadline reached.", 409)
    try:
        root, previous = cache.stage(assignment, files)
        if previous is not None:
            return previous
        source = root / "source"
        env = environment(root / "home")
        if provider == "ios":
            scheme = project.targets[provider].mobile.scheme
            products = root / "derived"
            destination = products / "Build/Products/Debug-iphonesimulator"
            if destination.resolve() != destination:
                raise invalid()
            if cache.binary is None:
                run(["xcodegen", "generate", "--spec", "project.yml"], source, env, deadline)
            else:
                # Preserve intermediates, never mistake an old product for a new build.
                for app in destination.glob("*.app"):
                    if app.is_symlink():
                        raise invalid()
                    shutil.rmtree(app)
            run(
                [
                    "xcrun",
                    "xcodebuild",
                    "-jobs",
                    "3",
                    "-scheme",
                    scheme,
                    "-configuration",
                    "Debug",
                    "-destination",
                    "generic/platform=iOS Simulator",
                    "-derivedDataPath",
                    str(products),
                    "-disableAutomaticPackageResolution",
                    "-skipPackageUpdates",
                    "CODE_SIGNING_ALLOWED=NO",
                    "build",
                ],
                source,
                env,
                deadline,
                assignment["files"],
            )
            apps = list(destination.glob("*.app"))
            if len(apps) != 1 or apps[0].resolve() != apps[0]:
                raise invalid()
            data = archive(apps[0])
        else:
            apk = source / "app/build/outputs/apk/debug/app-debug.apk"
            if cache.binary is not None:
                checked_file(root, apk)
                apk.unlink()
            run(
                [
                    "gradle",
                    "--offline",
                    "--no-daemon",
                    "--max-workers=3",
                    "--no-build-cache",
                    "-Pkotlin.incremental=true",
                    "-Pkotlin.compiler.execution.strategy=in-process",
                    ":app:assembleDebug",
                ],
                source,
                env,
                deadline,
                assignment["files"],
            )
            if checked_file(root, apk).st_size > MAX_BUILD:
                raise invalid()
            data = apk.read_bytes()
        if not (0 < len(data) <= MAX_BUILD and data.startswith(b"PK\x03\x04")):
            raise invalid()
        cache.files = files
        cache.binary = data
        return data
    except BaseException:
        cache.close()
        raise


def exchange(client, method, path, **options):
    # Same ticket and same bytes on a lost response. No rebuild or second claim.
    for delay in (0, 1, 2, 4, 8):
        if delay:
            time.sleep(delay)
        try:
            response = client.request(method, path, **options)
            check(response)
            return response.json()
        except httpx.HTTPError as error:
            last = network_error(error)
    raise last


def lane(client, project, available, once, stop):
    caches = {provider: Workspace() for provider in available}
    template = project.identity()
    try:
        while not stop.is_set():
            for provider in available:
                if stop.is_set():
                    return
                cache = caches[provider]
                cache.expire()
                ticket = uid()
                task = exchange(
                    client,
                    "POST",
                    "claim",
                    json={"template": template, "provider": provider, "ticket": ticket},
                )
                if not task:
                    continue
                rid = session_id(task["id"])
                location = category = None
                try:
                    data = compile_project(project, provider, task, cache=cache)
                except BuildFailure as exc:
                    location = exc.location
                    category = exc.category
                    data = b""
                except (OSError, ReplayError, subprocess.TimeoutExpired):
                    data = b""
                headers = {"X-SHA256": digest(data), "Content-Type": "application/octet-stream"}
                if location:
                    headers["X-Build-Location"] = location
                    if category:
                        headers["X-Build-Category"] = category
                try:
                    receipt = exchange(
                        client,
                        "PUT",
                        "jobs/" + rid,
                        params={"ticket": ticket},
                        headers=headers,
                        content=data,
                    )
                except ReplayError as exc:
                    # A sibling compiler may have already closed this attempt.
                    if not once and exc.code in ("build_closed", "mission_stopped"):
                        cache.close()
                        continue
                    raise
                if data and (receipt.get("sha256") != digest(data) or receipt.get("id") != rid):
                    raise invalid()
                if once:
                    return receipt
            # At most 120 idle claims/minute for the two mobile providers.
            stop.wait(1)
    finally:
        for cache in caches.values():
            cache.close()


def parallel_builds():
    """Keep single-CPU and low-memory build accounts serial. Operators can opt out."""
    return (
        os.environ.get("TAPIRUN_SERIAL_BUILDS") != "1"
        and (os.cpu_count() or 1) >= 8
        and psutil.virtual_memory().available >= 8 * 1024 * MIB
    )


def serve(args):
    project = Project.model_validate_json(args.template.read_bytes())
    if project.identity() != args.fingerprint:
        raise invalid()
    token = read_secret(args.key_file, "Builder")
    origin = endpoint(args.url or os.environ.get("IOS_REPLAY_URL"))
    available = [
        p
        for p, t in project.targets.items()
        if t.mobile and (not args.provider or p == args.provider)
    ]
    if not available:
        raise invalid()
    with httpx.Client(
        base_url=origin + "/v1/builder/",
        headers={"Authorization": "Bearer " + token},
        timeout=httpx.Timeout(120, connect=5),
        trust_env=False,
        follow_redirects=False,
    ) as client:
        stop = threading.Event()
        if args.once or len(available) == 1 or not parallel_builds():
            return lane(client, project, available, args.once, stop)
        with ThreadPoolExecutor(max_workers=2, thread_name_prefix="builder") as pool:
            tasks = [pool.submit(lane, client, project, [p], False, stop) for p in available]
            try:
                done, _ = wait(tasks, return_when=FIRST_COMPLETED)
                for task in done:
                    task.result()
            finally:
                stop.set()
