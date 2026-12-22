"""Standalone Mac worker. Receives only explicit, trusted project paths over SSH."""

import os
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path


def select(project: Path) -> Path:
    project = project.expanduser().resolve()
    if project.is_dir() and project.suffix in (".xcworkspace", ".xcodeproj"):
        return project
    for suffix in (".xcworkspace", ".xcodeproj"):
        found = [p for p in project.glob("*" + suffix) if p.is_dir()]
        if len(found) == 1:
            return found[0]
        if found:
            raise ValueError("Multiple projects. Specify an exact path.")
    raise ValueError("Expected an Xcode project or workspace on the Mac.")


def build(project: Path, scheme: str) -> None:
    project = select(project)
    os.environ.setdefault("DEVELOPER_DIR", "/Applications/Xcode.app/Contents/Developer")
    with tempfile.TemporaryDirectory(prefix="ios-replay-build-") as tmp:
        flag = "-workspace" if project.suffix == ".xcworkspace" else "-project"
        args = [
            "xcrun",
            "xcodebuild",
            flag,
            str(project),
            "-scheme",
            scheme or project.stem,
            "-configuration",
            "Debug",
            "-destination",
            "generic/platform=iOS Simulator",
            "-derivedDataPath",
            tmp,
            "CODE_SIGNING_ALLOWED=NO",
            "build",
        ]
        subprocess.run(args, cwd=project.parent, check=True, stdout=sys.stderr, timeout=900)
        apps = list((Path(tmp) / "Build/Products/Debug-iphonesimulator").glob("*.app"))
        if len(apps) != 1:
            raise ValueError("Expected exactly one simulator app in Debug products.")
        app = apps[0]
        with zipfile.ZipFile(sys.stdout.buffer, "w", zipfile.ZIP_DEFLATED) as output:
            for file in app.rglob("*"):
                if file.is_symlink():
                    raise ValueError("Symlinks are unsupported in simulator uploads.")
                if file.is_file():
                    output.write(file, file.relative_to(app.parent))


if __name__ == "__main__":
    build(Path(sys.argv[1]), sys.argv[2])
