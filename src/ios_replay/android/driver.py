"""Build a standalone UiAutomation instrumentation and use a private ADB tunnel."""

from __future__ import annotations

import contextlib
import hashlib
import json
import secrets
import socket
import subprocess as sp
import tempfile
import threading
import time
import zipfile
from pathlib import Path

from ..accessibility import UI
from ..common import ReplayError
from ..models import Key, Text
from .emulator import LOOPBACK, Emulator, checked, owned_process
from .sdk import SDK

PACKAGE = "dev.tapirun.driver"
KEYS = {"return": 66, "delete": 67, "space": 62, "back": 4, "home": 3, "recents": 187}
_BUILD = threading.Lock()


def build(sdk: SDK, cache: Path) -> Path:
    source = Path(__file__).with_name("Bridge.java")
    return build_standalone(sdk, cache, source)


def build_standalone(sdk: SDK, cache: Path, source: Path) -> Path:
    """Compile a local, trusted, single-file driver or test fixture with the installed SDK."""
    manifest = source.with_name("AndroidManifest.xml")
    tools = sdk.build_tools
    fingerprint = hashlib.sha256(
        source.read_bytes()
        + manifest.read_bytes()
        + tools.name.encode()
        + sdk.platform_jar.parent.name.encode()
    ).hexdigest()[:20]
    dest = cache / f"android-{fingerprint}.apk"
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    with _BUILD:
        if dest.is_file() and not dest.is_symlink():
            return dest
        with tempfile.TemporaryDirectory(dir=cache) as tmp:
            directory = Path(tmp)
            env = sdk.env(directory)

            def run(*args):
                return checked(list(args), env, timeout=90)

            run(
                sdk.java / "bin/javac",
                "-encoding",
                "UTF-8",
                "-source",
                "8",
                "-target",
                "8",
                "-bootclasspath",
                f"{sdk.platform_jar}:{tools / 'core-lambda-stubs.jar'}",
                "-d",
                directory,
                source,
            )
            run(
                tools / "d8",
                "--min-api",
                "30",
                "--lib",
                sdk.platform_jar,
                "--output",
                directory,
                *sorted(directory.rglob("*.class")),
            )
            unsigned = directory / "unsigned.apk"
            run(
                tools / "aapt2",
                "link",
                "-I",
                sdk.platform_jar,
                "--manifest",
                manifest,
                "-o",
                unsigned,
            )
            with zipfile.ZipFile(unsigned, "a") as apk:
                apk.write(directory / "classes.dex", "classes.dex")
            aligned = directory / "aligned.apk"
            run(tools / "zipalign", "4", unsigned, aligned)
            key = directory / "test.jks"
            env["SIGN_PASSWORD"] = secrets.token_urlsafe(24)
            run(
                sdk.java / "bin/keytool",
                "-genkeypair",
                "-noprompt",
                "-keystore",
                key,
                "-storepass:env",
                "SIGN_PASSWORD",
                "-alias",
                "tapirun",
                "-keyalg",
                "RSA",
                "-keysize",
                "2048",
                "-dname",
                "CN=Tapirun local driver",
                "-validity",
                "3650",
            )
            signed = directory / "driver.apk"
            run(
                tools / "apksigner",
                "sign",
                "--ks",
                key,
                "--ks-pass",
                "env:SIGN_PASSWORD",
                "--out",
                signed,
                aligned,
            )
            signed.replace(dest)
    return dest


class Driver:
    def __init__(self, device: Emulator, cache: Path):
        self.device = device
        self.cache = cache
        self.process: sp.Popen | None = None
        self.connection = None
        self.stream = None
        self.port = None

    def start(self) -> None:
        self.close()
        apk = build(self.device.sdk, self.cache)
        self.device.adb("install", "-r", "-t", apk, timeout=90)
        nonce = secrets.token_hex(24)
        try:
            self.port = int(self.device.adb("forward", "tcp:0", "localabstract:tapirun." + nonce))
            self.device.require_owned()
            with (self.device.work / "instrumentation.log").open("ab") as log:
                self.process = sp.Popen(
                    [
                        self.device.sdk.adb,
                        "-P",
                        str(self.device.record["server_port"]),
                        "-t",
                        self.device.transport,
                        "shell",
                        "am",
                        "instrument",
                        "-w",
                        "-e",
                        "nonce",
                        nonce,
                        PACKAGE + "/.Bridge",
                    ],
                    stdin=sp.DEVNULL,
                    stdout=log,
                    stderr=sp.STDOUT,
                    env=self.device.env,
                    start_new_session=True,
                )
            deadline = time.monotonic() + 45
            while self.process.poll() is None and time.monotonic() < deadline:
                try:
                    sock = socket.create_connection((LOOPBACK, self.port), timeout=2)
                    try:
                        sock.sendall(nonce.encode() + b"\n")
                        if sock.recv(32) == b"ready\n":
                            sock.settimeout(35)
                            self.stream = sock.makefile("rb")
                            self.connection = sock
                            return
                    finally:
                        if not self.connection:
                            sock.close()
                except OSError:
                    pass
                time.sleep(0.15)
            raise ReplayError(
                "runner_failed",
                "Android UI driver did not respond. Check instrumentation.log.",
                502,
            )
        except BaseException:
            self.close()
            raise

    @property
    def running(self) -> bool:
        return bool(
            self.process
            and self.process.poll() is None
            and self.connection
            and owned_process(self.device.record, "emulator")
            and owned_process(self.device.record, "server")
        )

    def call(self, bundle: str, op: str, **data) -> dict:
        if not self.running:
            raise ReplayError("runner_stopped", "Restart this session's emulator.", 503)
        # This connection is established once via the verified ADB transport.
        # It cannot silently reconnect to a different device on a recycled port.
        started = time.time()
        try:
            self.connection.sendall(json.dumps({"op": op, **data}).encode() + b"\n")
            reply = json.loads(self.stream.readline(12 * 1024 * 1024))
        except (OSError, ValueError) as exc:
            self.close()
            raise ReplayError(
                "runner_failed", "Android UI connection lost. Check state before retrying.", 502
            ) from exc
        if "error" in reply:
            raise ReplayError("ui_failed", reply["error"], 409)
        if op in ("tap", "press", "drag"):
            reply["started"] = started
        return reply

    def close(self) -> None:
        if self.connection:
            with contextlib.suppress(OSError):
                self.connection.sendall(b'{"op":"close"}\n')
            self.stream.close()
            self.connection.close()
            self.connection = self.stream = None
        if self.process and self.process.poll() is None:
            try:
                self.process.wait(timeout=3)
            except sp.TimeoutExpired:
                self.process.terminate()
                self.process.wait(timeout=5)
        if self.port:
            with contextlib.suppress(ReplayError):
                self.device.adb("forward", "--remove", f"tcp:{self.port}")
            self.port = None
        self.process = None


def label_controls(node: dict) -> dict:
    """Compose may publish a control, its label and its role as separate children."""
    children = node.get("children", [])
    for child in children:
        label_controls(child)
    if node["role"] in (
        "textField",
        "secureTextField",
        "button",
        "switch",
        "checkBox",
    ) and not node.get("label"):
        labels = [
            c["label"] for c in children if c.get("label") and c["role"] in ("group", "staticText")
        ]
        unique = list(dict.fromkeys(labels))
        if len(unique) == 1:
            node["label"] = unique[0]
    return node


class AndroidUI(UI):
    def snapshot(self) -> dict:
        for _ in range(10):
            response = self.driver.call(self.bundle, "inspect")
            if response.get("root"):
                return label_controls(response["root"])
            time.sleep(0.1)
        raise ReplayError("empty_screen", "No active Android window.", 409)

    def perform(self, step) -> dict:
        if isinstance(step, Key):
            self.driver.device.shell("input", "keyevent", KEYS[step.key])
            return {}
        if isinstance(step, Text):
            return self.driver.call(self.bundle, "text", text=step.text)
        return super().perform(step)
