"""Run the qualified 0.4 applications over in-process ASGI, with no worker socket."""

from __future__ import annotations

import asyncio
import contextlib
import io
import os
import platform
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import httpx
import psutil
from PIL import Image as Screen

from .. import __version__
from ..api import create_app
from ..catalog import Descriptor
from ..common import MIB, ReplayError
from ..config import Limits
from ..provider import Provider
from ..responses import Catalog, Leases
from ..simctl import sim
from ..vm import kvm
from ..vm.api import create_compute
from ..vm.image import Image
from ..vm.node import Node
from .protocol import MAX_FRAME, Capacity, Work, digest, key

# SDK probes shell out to Xcode / Android tooling. They must not block live leases.
CATALOG_PERIOD = 20
CATALOG_MAX_AGE = 45


def graphical_session():
    if platform.system() != "Darwin":
        return None
    try:
        return Path("/dev/console").stat().st_uid == os.getuid()
    except OSError:
        return False


def system_info():
    virtualization = []
    xcode = []
    if platform.system() == "Darwin":
        if (
            subprocess.run(
                ["/usr/sbin/sysctl", "-n", "kern.hv_support"], capture_output=True
            ).stdout.strip()
            == b"1"
        ):
            virtualization.append("vz")
        for app in Path("/Applications").glob("Xcode*.app"):
            import plistlib

            with contextlib.suppress(OSError, ValueError, KeyError):
                xcode.append(
                    plistlib.loads((app / "Contents/Info.plist").read_bytes())[
                        "CFBundleShortVersionString"
                    ]
                )
    elif kvm.available():
        virtualization.append("kvm")
    return {
        "system": platform.system() + " " + (platform.mac_ver()[0] or platform.release()),
        "arch": platform.machine(),
        "cores": os.cpu_count() or 1,
        "virtualization": virtualization,
        "xcode": xcode,
    }


class Runtime:
    def __init__(
        self, folder: Path, image: Path | None = None, sha256: str | None = None, mobile=True
    ):
        self.folder = folder
        self.limits = Limits.from_env()
        self.image = image
        self.sha256 = sha256
        self.mobile = mobile
        self.clients = {}
        self.system = system_info()
        self.capabilities = None
        self.graphical_session = None

    async def open(self, stack: contextlib.AsyncExitStack):
        async def add(app, token):
            await stack.enter_async_context(app.router.lifespan_context(app))
            return await stack.enter_async_context(
                httpx.AsyncClient(
                    base_url="http://local/v1/",
                    transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
                    trust_env=False,
                    headers={"Authorization": "Bearer " + token},
                )
            )

        if self.mobile:
            token = key()
            provider = self.provider = Provider(
                self.folder / "mobile",
                self.limits,
                session_builds=(self.folder / "owner.json").is_file(),
            )
            self.clients["mobile"] = await add(create_app(provider, token), token)
        if self.image:
            if not self.sha256:
                raise ReplayError("missing_digest", "Provide the approved boot image SHA-256.")
            token = key()
            node = Node(self.folder / "compute", Image.verify(self.image, self.sha256), self.limits)
            self.clients["vm"] = await add(create_compute(node, token), token)

    async def refresh_catalog(self):
        providers, devices = [], {}
        for client in self.clients.values():
            data = (await client.get("providers")).raise_for_status().json()
            for item in data["providers"]:
                if item["status"] != "enabled":
                    continue
                reply = await client.get("devices", params={"provider": item["id"]})
                if reply.is_success:
                    devices[item["id"]] = Catalog.model_validate_json(reply.content)
                    providers.append(Descriptor.model_validate(item))
        # Publish only a complete snapshot. Session IDs are never cached here.
        self.capabilities = time.monotonic(), providers, devices

    async def inventory(self):
        if self.capabilities is None:
            await self.refresh_catalog()
        sessions, warm = [], []
        for client in self.clients.values():
            inv = Leases.model_validate_json(
                (await client.get("sessions")).raise_for_status().content
            )
            sessions.extend(inv.sessions)
            warm.extend(inv.warm_profiles)
        refreshed, providers, devices = self.capabilities
        stale = time.monotonic() - refreshed > CATALOG_MAX_AGE
        diagnostics = []
        self.graphical_session = graphical_session()
        if self.graphical_session is False and self.mobile:
            providers = [p for p in providers if p.id != "ios"]
            devices = {k: v for k, v in devices.items() if k != "ios"}
            diagnostics.append("Open the worker's macOS graphical session for iOS.")
        if stale:
            diagnostics.append("Provider discovery is overdue. New placements are paused.")
        if "ios" not in devices and self.mobile and self.graphical_session is not False:
            diagnostics.append(
                "Check Xcode and compatible iOS runtimes."
                if platform.system() == "Darwin"
                else "iOS requires macOS."
            )
        if "android" not in devices and self.mobile:
            diagnostics.append("Check Android SDK, native images, JDK and acceleration.")
        if "vm" not in devices:
            diagnostics.append(
                "Compute requires an approved KVM image and QEMU."
                if platform.system() == "Linux"
                else "Compute requires an operator-approved VZ image on Apple Silicon."
            )
        if platform.system() == "Linux" and "kvm" not in self.system["virtualization"]:
            diagnostics.append("No accessible KVM device. Nested virtualization is not assumed.")
        memory = psutil.virtual_memory()
        disk = shutil.disk_usage(self.folder)
        return Capacity(
            **self.system,
            cpu_percent=psutil.cpu_percent(),
            memory_mib=memory.total // MIB,
            available_mib=memory.available // MIB,
            disk_mib=disk.total // MIB,
            free_mib=disk.free // MIB,
            providers=providers,
            devices=devices,
            version=__version__,
            health="unavailable"
            if not providers
            else "degraded"
            if stale or disk.free < 3 * 1024 * MIB
            else "healthy",
            diagnostics=diagnostics,
            inventory=Leases(
                capacity=self.limits.capacity,
                queued=0,
                reserved=len(warm),
                warm_profiles=warm,
                sessions=sessions,
            ),
        )

    async def perform(self, job: Work, body):
        if len(body) != job.size or digest(body) != job.sha256:
            raise ReplayError("checksum_mismatch", "Invalid worker input.", 422)
        if job.path.endswith("/preview"):
            return await asyncio.to_thread(self.preview, job.path.split("/")[1])
        client = self.clients["vm" if job.provider == "vm" else "mobile"]
        return await client.request(
            job.method,
            job.path,
            params=job.params,
            content=body,
            headers={
                "Content-Type": job.media_type,
                "X-Stackbrd-Tenant": "org-" + digest(job.org)[:48],
            },
        )

    def live_preview(self, sid, provider):
        """Read a leased display independently of the scenario driver and its action lock."""
        session = self.provider.get(sid)
        active = session.active
        device = session.device
        if (
            session.provider_name != provider
            or session.state != "ready"
            or not active
            or not device
        ):
            return None
        # The private adb transport verifies emulator ownership. The simulator is addressed
        # by its provisioned UDID, never by the operator's currently booted device.
        if provider == "android":
            raw = device.adb("exec-out", "screencap", "-p", timeout=1.5)
        elif provider == "ios":
            with tempfile.TemporaryDirectory(dir=session.work) as folder:
                capture = Path(folder) / "screen.jpg"
                sim(
                    "io",
                    device.udid,
                    "screenshot",
                    "--type=jpeg",
                    "--mask=ignored",
                    capture,
                    timeout=1.5,
                )
                if capture.stat().st_size > 16 * MIB:
                    return None
                raw = capture.read_bytes()
        else:
            return None
        if len(raw) > 16 * MIB:
            return None
        with Screen.open(io.BytesIO(raw), formats=["PNG", "JPEG"]) as image:
            if image.width > 4096 or image.height > 4096:
                return None
            if (
                provider == "ios"
                and image.height > image.width
                and session.orientation in ("left", "right")
            ):
                turn = (
                    Screen.Transpose.ROTATE_90
                    if session.orientation == "left"
                    else Screen.Transpose.ROTATE_270
                )
                image = image.transpose(turn)
            image.thumbnail((480, 1200), Screen.Resampling.BILINEAR)
            out = io.BytesIO()
            image.convert("RGB").save(out, "JPEG", quality=74)
        # Discard captures that raced a relaunch, return or host reconciliation.
        if (
            self.provider.get(sid) is session
            and session.active is active
            and session.device is device
            and session.state == "ready"
            and out.tell() <= MAX_FRAME
        ):
            return out.getvalue()
        return None

    def preview(self, sid):
        # A passive observer must not add scenario steps, files, idle time or block a running command.
        try:
            session = self.provider.get(sid)
        except ReplayError:
            return httpx.Response(204)
        if not session.lock.acquire(blocking=False):
            return httpx.Response(204)
        try:
            if session.state != "ready" or not session.active:
                return httpx.Response(204)
            if session.provider_name == "android":
                data = session._preview(480)
            else:
                file = session.work / "cloud-preview.jpg"
                try:
                    session.driver.preview(session.active.bundle, 480, file)
                    data = file.read_bytes()
                finally:
                    file.unlink(missing_ok=True)
            if not data:
                return httpx.Response(204)
            return httpx.Response(200, content=data, headers={"X-SHA256": digest(data)})
        except (OSError, ReplayError):
            return httpx.Response(204)
        finally:
            session.lock.release()

    async def release(self, sid, provider, org):
        """Close a locally owned lease missing from the control plane after reconciliation."""
        client = self.clients["vm" if provider == "vm" else "mobile"]
        return await client.delete(
            "sessions/" + sid, headers={"X-Stackbrd-Tenant": "org-" + digest(org)[:48]}
        )
