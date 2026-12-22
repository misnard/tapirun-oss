"""Read the installed SDK, never the operator's AVD registry."""

from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess as sp
from dataclasses import asdict, dataclass
from pathlib import Path

from ..common import ReplayError

# Display profiles only. No claim to simulate the physical cameras or SoCs.
PROFILES = {
    "Pixel 8": ("pixel_8", 1080, 2400, 420),
    "Pixel 6a": ("pixel_6a", 1080, 2400, 420),
    "Pixel 5": ("pixel_5", 1080, 2340, 440),
    "Pixel 4a": ("pixel_4a", 1080, 2340, 440),
    "Pixel Tablet": ("pixel_tablet", 2560, 1600, 320),
}
TAGS = ("default", "google_apis", "google_apis_playstore", "aosp_atd", "google_atd")


def gpu_mode() -> str:
    """Only the host operator can choose a renderer. Keep guest arguments closed."""
    apple = platform.system() == "Darwin" and platform.machine() == "arm64"
    mode = os.getenv("TAPIRUN_ANDROID_GPU", "host" if apple else "swiftshader")
    if mode not in {"swiftshader", "host"}:
        raise ReplayError(
            "invalid_config", "Use swiftshader or host for TAPIRUN_ANDROID_GPU.", 503
        )
    return mode


@dataclass(frozen=True)
class EmulatorSettings:
    """Requested AVD configuration. The emulator may raise the default RAM size."""

    gpu: str
    ram_mib: int
    lowram: bool
    vulkan: str

    @classmethod
    def from_env(cls) -> EmulatorSettings:
        ram = os.getenv("TAPIRUN_ANDROID_RAM_MIB")
        if ram is not None and ram not in {"1024", "1280", "1536", "2048"}:
            raise ReplayError(
                "invalid_config",
                "Use 1024, 1280, 1536 or 2048 for TAPIRUN_ANDROID_RAM_MIB.",
                503,
            )
        vulkan = os.getenv("TAPIRUN_ANDROID_VULKAN", "auto")
        if vulkan not in {"auto", "off"}:
            raise ReplayError("invalid_config", "Use auto or off for TAPIRUN_ANDROID_VULKAN.", 503)
        # Without -lowram the emulator can raise 2048 MiB to the image minimum.
        return cls(
            gpu=gpu_mode(),
            ram_mib=int(ram) if ram is not None else 2048,
            lowram=ram is not None,
            vulkan=vulkan,
        )


def revision(path: Path) -> tuple[int, ...]:
    return tuple(map(int, re.findall(r"\d+", path.name)))


def property_value(path: Path, key: str) -> str:
    if path.is_file():
        for line in path.read_text(errors="replace").splitlines():
            if line.startswith(key + "="):
                return line.partition("=")[2].strip()
    return ""


@dataclass(frozen=True)
class SDK:
    root: Path
    java: Path
    build_tools: Path
    platform_jar: Path

    @property
    def adb(self) -> Path:
        return self.root / "platform-tools/adb"

    @property
    def emulator(self) -> Path:
        return self.root / "emulator/emulator"

    def env(self, home: Path) -> dict[str, str]:
        prefs = home / ".android"
        return {
            "PATH": os.pathsep.join([str(self.java / "bin"), str(self.adb.parent), os.defpath]),
            "HOME": str(home),
            "LANG": "en_US.UTF-8",
            "JAVA_HOME": str(self.java),
            "ANDROID_HOME": str(self.root),
            "ANDROID_SDK_ROOT": str(self.root),
            "ANDROID_USER_HOME": str(prefs),
            "ANDROID_EMULATOR_HOME": str(prefs),
            "ANDROID_AVD_HOME": str(prefs / "avd"),
            "ANDROID_SDK_HOME": str(home),
            "ADB_MDNS_AUTO_CONNECT": "0",
            "ADB_LOCAL_TRANSPORT_MAX_PORT": "1",
        }

    @classmethod
    def detect(cls) -> SDK:
        EmulatorSettings.from_env()
        root = os.getenv("ANDROID_HOME") or os.getenv("ANDROID_SDK_ROOT")
        if not root:
            root = "~/Library/Android/sdk" if platform.system() == "Darwin" else "~/Android/Sdk"
        path = Path(root).expanduser().resolve()
        java = os.getenv("JAVA_HOME")
        if not java and (javac := shutil.which("javac")):
            java = str(Path(javac).resolve().parents[1])
        jars = sorted(
            (
                j
                for j in (path / "platforms").glob("android-*/android.jar")
                if revision(j.parent) >= (34,)
            ),
            key=lambda j: revision(j.parent),
        )
        builds = sorted(
            (
                b
                for b in (path / "build-tools").glob("*")
                if revision(b) >= (33,)
                and all(
                    os.access(b / name, os.X_OK)
                    for name in ("aapt2", "d8", "zipalign", "apksigner")
                )
            ),
            key=revision,
        )
        if not java or not jars or not builds:
            raise ReplayError(
                "android_sdk",
                "Set ANDROID_HOME and JAVA_HOME. Install a JDK, Android platform 34+ and build-tools.",
                503,
            )
        sdk = cls(path, Path(java).expanduser().resolve(), builds[-1], jars[-1])
        for binary in (
            sdk.adb,
            sdk.emulator,
            *(sdk.java / "bin" / k for k in ("java", "javac", "keytool")),
        ):
            if not os.access(binary, os.X_OK):
                raise ReplayError("android_sdk", f"Missing Android host tool: {binary.name}.", 503)
        return sdk

    def acceleration(self) -> str:
        # Do not advertise a Linux host on the strength of an SDK installation alone.
        if platform.system() == "Linux":
            from ..vm.kvm import available

            if not available():
                raise ReplayError(
                    "acceleration_unavailable", "Android requires working KVM on Linux.", 503
                )
        try:
            result = sp.run(
                [self.emulator, "-accel-check"], timeout=8, capture_output=True, text=True
            )
            version = sp.run(
                [self.java / "bin/javac", "-version"], timeout=8, capture_output=True, text=True
            )
        except (OSError, sp.TimeoutExpired) as exc:
            raise ReplayError(
                "android_sdk", "Cannot start emulator or Java compiler.", 503
            ) from exc
        if (
            version.returncode
            or not (found := re.search(r"javac (\d+)", version.stdout))
            or int(found[1]) < 17
        ):
            raise ReplayError("android_sdk", "Select JDK 17+ with JAVA_HOME.", 503)
        if result.returncode or not re.search(r"(?m)^0\s*$", result.stdout):
            raise ReplayError(
                "acceleration_unavailable",
                "Android requires a usable KVM or Hypervisor.framework.",
                503,
            )
        return next(
            (
                line
                for line in result.stdout.splitlines()
                if "hypervisor" in line.lower() or "kvm" in line.lower()
            ),
            "available",
        )

    def inventory(self) -> list[dict]:
        abi = {"arm64": "arm64-v8a", "aarch64": "arm64-v8a", "x86_64": "x86_64"}.get(
            platform.machine()
        )
        images = self.root / "system-images"
        result = []
        if not abi:
            return []
        for image in images.glob(f"android-*/*/{abi}"):
            release, tag, _ = image.relative_to(images).parts
            if (
                tag not in TAGS
                or not re.fullmatch(r"android-\d+", release)
                or int(release[8:]) < 30
            ):
                continue
            if not all(
                (image / k).is_file() for k in ("system.img", "ramdisk.img", "kernel-ranchu")
            ):
                continue
            api = release[8:]
            version = (
                property_value(image / "build.prop", "ro.build.version.release") or f"API {api}"
            )
            result.append(
                {
                    "version": version,
                    "id": f"system-images;{release};{tag};{abi}",
                    "api": int(api),
                    "abi": abi,
                    "tag": tag,
                    "models": [{"name": name, "id": p[0]} for name, p in PROFILES.items()],
                }
            )
        return sorted(result, key=lambda r: (-r["api"], TAGS.index(r["tag"])))

    def choose(self, model: str | None, version: str | None) -> tuple[dict, dict]:
        return choose_image(self.inventory(), model, version)


def choose_image(
    inventory: list[dict], model: str | None, version: str | None
) -> tuple[dict, dict]:
    for runtime in inventory:
        if version and version not in (
            runtime["version"],
            runtime["id"],
            f"android-{runtime['api']}",
            str(runtime["api"]),
        ):
            continue
        for profile in runtime["models"]:
            if not model or model in (profile["name"], profile["id"]):
                return runtime, profile
    raise ReplayError(
        "device_unavailable",
        "No compatible Android image or profile. See tapirun devices --provider android.",
        422,
    )


def doctor() -> dict:
    try:
        sdk = SDK.detect()
        acceleration = sdk.acceleration()
        images = sdk.inventory()
        if not images:
            raise ReplayError(
                "android_image", "Install a native Android phone image (API 30+).", 503
            )
        return {
            "ok": True,
            "acceleration": acceleration,
            **asdict(EmulatorSettings.from_env()),
            "images": [r["id"] for r in images],
            "emulator": property_value(sdk.emulator.parent / "source.properties", "Pkg.Revision"),
            "adb": property_value(sdk.adb.parent / "source.properties", "Pkg.Revision"),
            "build_tools": sdk.build_tools.name,
        }
    except (OSError, ReplayError) as exc:
        return {
            "ok": False,
            "reason": str(exc) if isinstance(exc, ReplayError) else "SDK not readable.",
        }
