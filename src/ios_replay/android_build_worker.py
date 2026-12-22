"""Standalone trusted Gradle worker for a local project or a fixed SSH build host."""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


def build(project: Path, module: str) -> None:
    root = project.expanduser().resolve(strict=True)
    module = module or "app"
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]*", module):
        raise ValueError("Use a single Gradle module name.")
    if not root.is_dir() or not any(
        (root / name).is_file() for name in ("settings.gradle", "settings.gradle.kts")
    ):
        raise ValueError("Pass the trusted directory containing settings.gradle[.kts].")
    wrapper = root / "gradlew"
    if wrapper.exists():
        if not wrapper.is_file() or wrapper.is_symlink():
            raise ValueError("Invalid Gradle wrapper.")
        command = [str(wrapper)] if os.access(wrapper, os.X_OK) else ["/bin/sh", str(wrapper)]
    else:
        command = ["gradle"]
    env = {k: v for k, v in os.environ.items() if not k.startswith(("IOS_REPLAY_", "TAPIRUN_"))}
    subprocess.run(
        [*command, "--no-daemon", "--console=plain", f":{module}:assembleDebug"],
        cwd=root,
        stdout=sys.stderr,
        stderr=sys.stderr,
        stdin=subprocess.DEVNULL,
        timeout=900,
        check=True,
        env=env,
    )
    folder = root / module / "build/outputs/apk/debug"
    files = list(folder.glob("*.apk"))
    if len(files) != 1 or files[0].is_symlink() or not files[0].resolve().is_relative_to(root):
        raise ValueError(
            "Expected one standalone debug APK. For flavors, use --app with the built APK."
        )
    with files[0].open("rb") as apk:
        shutil.copyfileobj(apk, sys.stdout.buffer)


if __name__ == "__main__":
    build(Path(sys.argv[1]), sys.argv[2])
