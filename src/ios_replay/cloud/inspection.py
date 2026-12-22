"""Read-only, allow-listed installation and support reports. No host paths or secret values."""

from __future__ import annotations

import contextlib
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

import psutil

from .. import __version__
from ..android.sdk import SDK, property_value
from ..common import MIB, ReplayError
from ..vm.image import Image, inventory
from . import service
from .budget import Budget, OwnerState, power_blocked
from .setup import PERMISSIONS


def command(*args):
    try:
        result = subprocess.run(args, capture_output=True, timeout=10)
        if result.returncode == 0:
            return result.stdout.decode("utf8", errors="replace").strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def version(value):
    match = re.search(r"(?<![\w.])[0-9]+(?:\.[0-9]+){0,3}(?![\w.])", value or "")
    return match[0] if match else None


def inspect_host(root, image=None, sha256=None, *, support=False):
    mac = sys.platform == "darwin"
    linux = sys.platform.startswith("linux")
    disk = shutil.disk_usage(next(d for d in (root, *root.parents) if d.is_dir()))
    hardware = inventory()
    checks = []

    def add(name, ok, reason, action, link=None):
        checks.append(
            {
                "id": name,
                "ok": bool(ok),
                "reason": reason,
                "action": None if ok else action,
                "guide": None if ok else link,
            }
        )

    gui = bool(mac and Path("/dev/console").stat().st_uid == os.getuid())
    manager = None
    if mac:
        if gui and command("/bin/launchctl", "print", f"gui/{os.getuid()}") is not None:
            manager = "launchd"
        add(
            "graphical_session",
            gui,
            "CoreSimulator utilise la session graphique du compte.",
            "Ouvrir une session sur le Mac avec le compte dédié.",
        )
    if linux and command("systemctl", "--user", "show", "--property=Version") is not None:
        manager = "systemd"
    add(
        "service",
        manager,
        "Le service utilisateur permet le redémarrage après ouverture de session.",
        "Garder le worker au premier plan avec worker start --foreground ou préparer le gestionnaire utilisateur.",
    )
    add(
        "disk",
        disk.free >= 7 * 1024 * MIB,
        "Compute garde une réserve de 4 Gio et prévoit 3 Gio par VM.",
        "Choisir un volume disposant d’au moins 7 Gio libres. Aucun fichier ne sera effacé.",
    )
    add(
        "power",
        not power_blocked(Budget()),
        "Le réglage initial autorise les départs sur secteur uniquement.",
        "Brancher le poste ou revoir la politique de batterie dans les plafonds du propriétaire.",
    )
    accel = hardware["hypervisor"] if mac else hardware["kvm_access"]
    add(
        "acceleration",
        accel,
        "La virtualisation native est nécessaire à Android et à Compute.",
        "Vérifier Hypervisor.framework."
        if mac
        else "Utiliser un hôte KVM autorisé. Ce poste peut rester client ou worker d’inventaire.",
        None if mac else "https://developer.android.com/studio/run/emulator-acceleration",
    )
    xcode = None
    runtimes = []
    if mac:
        xcode = version(command("xcodebuild", "-version"))
        add(
            "xcode",
            xcode,
            "Xcode fournit les outils du simulateur et de test.",
            "Installer Xcode et examiner sa licence dans l’application.",
            "https://developer.apple.com/xcode/",
        )
        if xcode:
            from ..simctl import catalog

            with contextlib.suppress(ReplayError, OSError, ValueError):
                runtimes = sorted({v for r in catalog() if (v := version(r["version"]))})
        add(
            "ios_image",
            runtimes,
            "Une image iOS démarre le simulateur privé.",
            "Choisir une version iOS dans Xcode, Settings, Components.",
        )
    java = os.getenv("JAVA_HOME")
    jdk = version(command(str(Path(java) / "bin/javac") if java else "javac", "-version"))
    add(
        "jdk",
        jdk and int(jdk.split(".")[0]) >= 17,
        "Java 17 ou plus compile le pilote Android.",
        "Sélectionner un JDK 17+ avec JAVA_HOME.",
        "https://adoptium.net/temurin/releases/",
    )
    android, images, android_accel = {}, [], False
    with contextlib.suppress(OSError, ReplayError):
        sdk = SDK.detect()
        android = {
            "platform": version(sdk.platform_jar.parent.name),
            "build_tools": version(sdk.build_tools.name),
            "adb": version(property_value(sdk.adb.parent / "source.properties", "Pkg.Revision")),
            "emulator": version(
                property_value(sdk.emulator.parent / "source.properties", "Pkg.Revision")
            ),
        }
        images = [item["id"] for item in sdk.inventory()]
        android_accel = bool(sdk.acceleration()) and accel
    add(
        "android_sdk",
        android,
        "Le SDK contient adb, l’émulateur, une plateforme 34+ et les outils de build.",
        "Ouvrir le gestionnaire de SDK, lire les licences puis définir ANDROID_HOME.",
        "https://developer.android.com/studio",
    )
    add(
        "android_image",
        images,
        "L’émulateur requiert une image native API 30 ou plus.",
        "Sélectionner une image compatible avec l’architecture dans SDK Manager.",
    )
    add(
        "android_acceleration",
        android_accel,
        "L’émulateur doit confirmer lui-même l’accélération.",
        "Contrôler le SDK, le JDK et l’accélération sur cet hôte.",
    )
    verified = False
    if image and sha256:
        with contextlib.suppress(OSError, ReplayError):
            verified = bool(Image.verify(image, sha256))
    add(
        "compute_image",
        verified,
        "Compute vérifie la chaîne d’amorçage puis exécute une qualification au démarrage.",
        "Préparer une image approuvée et fournir son SHA-256 par un canal indépendant.",
    )
    result = {
        "version": __version__,
        "system": platform.system(),
        "arch": platform.machine(),
        "os_version": version(platform.mac_ver()[0] or platform.release()),
        "python": platform.python_version(),
        "cores": os.cpu_count(),
        "memory_mib": psutil.virtual_memory().total // MIB,
        "free_mib": disk.free // MIB,
        "service": manager,
        "gui": gui,
        "acceleration": ("vz" if mac else "kvm") if accel else None,
        "xcode": xcode,
        "ios": runtimes,
        "jdk": jdk,
        "android": android,
        "images": images,
        "checks": checks,
        "ready_for_probe": [
            k
            for k, ok in {
                "ios": gui and runtimes,
                "android": images and android_accel,
                "vm": verified,
            }.items()
            if ok
        ],
        "qualified": False,
    }
    if support:
        result["worker"] = {}
        if root.is_dir() and not root.is_symlink() and root.stat().st_uid == os.getuid():
            try:
                status = service.status(root)
                result["worker"] = {
                    k: status[k]
                    for k in (
                        "registered",
                        "running",
                        "online",
                        "installed",
                        "draining",
                        "pending_uploads",
                        "starting",
                        "active",
                    )
                    if type(status.get(k)) in (bool, int)
                }
                if status.get("owner"):
                    owner = OwnerState.model_validate(status["owner"])
                    result["worker"].update(
                        paused=owner.paused,
                        admission_block=owner.reason,
                        active_seconds=owner.active_seconds,
                    )
                result["worker"]["rotation_pending"] = (root / "rotation.json").is_file()
            except (ReplayError, OSError, ValueError):
                result["worker"] = {"unrecognized": True}
    else:
        result.update(
            permissions=PERMISSIONS,
            suggested_budget=Budget().model_dump(),
            keychain=mac or bool(linux and shutil.which("secret-tool")),
        )
    return result


def describe(result):
    """Concise interactive output. The JSON form remains available for scripts."""
    header = f"Tapirun {result['version']} · {result['system']} {result['arch']}"
    lines = [
        header,
        f"{result['cores']} cœurs · {result['memory_mib']} Mio de RAM · {result['free_mib']} Mio libres",
        f"Python {result['python']} · {result['service'] or 'premier plan'}",
    ]
    tools = [
        f"{name} {value}"
        for name, value in (
            ("Xcode", result["xcode"]),
            ("iOS", ", ".join(result["ios"])),
            ("JDK", result["jdk"]),
            ("Android SDK", result["android"].get("platform")),
            ("Émulateur", result["android"].get("emulator")),
        )
        if value
    ]
    if tools:
        lines.append(" · ".join(tools))
    ready = ", ".join(
        {"ios": "iOS", "android": "Android", "vm": "Compute"}[p] for p in result["ready_for_probe"]
    )
    lines.extend(["", f"Moteurs à tester au démarrage · {ready or 'aucun'}"])
    if not ready:
        lines.append("Le poste peut être utilisé comme client ou pour l’inventaire.")
    missing = [c for c in result["checks"] if not c["ok"]]
    if missing:
        lines.extend(["", "À vérifier pour les moteurs et services choisis"])
        for check in missing:
            lines.extend(["• " + check["reason"], "  " + check["action"]])
            if check["guide"]:
                lines.append("  " + check["guide"])
    lines.extend(
        [
            "",
            "Aucun téléchargement automatique. La qualification a lieu au démarrage.",
            "Dans la console, ouvrez Flotte → Ajouter une machine pour choisir les plafonds.",
        ]
    )
    return "\n".join(lines)
