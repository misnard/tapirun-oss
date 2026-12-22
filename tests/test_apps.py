import io
import plistlib
import stat
from zipfile import ZipFile, ZipInfo

import pytest

from ios_replay.apps import archive, extract, inspect_app
from ios_replay.common import ReplayError


def product(path, platform="iPhoneSimulator"):
    root = path / "Demo.app"
    root.mkdir()
    (root / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleIdentifier": "org.demo",
                "CFBundleExecutable": "Demo",
                "CFBundleSupportedPlatforms": [platform],
            }
        )
    )
    (root / "Demo").write_bytes(b"fixture")
    return root


def zip_bytes(names):
    f = io.BytesIO()
    with ZipFile(f, "w") as z:
        for name in names:
            z.writestr(name, b"1234")
    f.seek(0)
    return f


@pytest.mark.parametrize(
    "names",
    [
        ["a.app/../unsafe"],
        ["/a.app/item"],
        ["a.app/./file"],
        ["a.app/a\\b"],
        ["a.app/Read", "a.app/read"],
        ["a.app/é", "a.app/e\u0301"],
        ["a.app/x", "b.app/y"],
        ["not-an-app"],
    ],
)
def test_bad_entry(tmp_path, names):
    with pytest.raises(ReplayError):
        extract(zip_bytes(names), tmp_path)
    assert not list(tmp_path.iterdir())


def test_symlink_and_limit(tmp_path):
    link = ZipInfo("A.app/link")
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    with pytest.raises(ReplayError, match="symlink"):
        extract(zip_bytes([link]), tmp_path)
    with pytest.raises(ReplayError, match="exceeds"):
        extract(zip_bytes(["A.app/file"]), tmp_path, 3)


def test_archive_roundtrip(tmp_path):
    src = product(tmp_path)
    out = tmp_path / "upload"
    out.mkdir()
    with archive(src) as f:
        app, identifier = extract(f, out)
        assert identifier == "org.demo"
        assert (app / "Demo").read_bytes() == b"fixture"
        assert (app / "Demo").stat().st_mode & 0o100
    (src / "sym").symlink_to(tmp_path)
    with pytest.raises(ReplayError, match="Symlinks"), archive(src):
        pass


def test_reject_device(tmp_path):
    with pytest.raises(ReplayError, match="Simulator"):
        inspect_app(product(tmp_path, "iPhoneOS"))


def test_malformed_xml(tmp_path):
    app = product(tmp_path)
    (app / "Info.plist").write_bytes(b'<?xml version="1.0"?><plist><dict>')
    with pytest.raises(ReplayError) as error:
        inspect_app(app)
    assert error.value.code == "invalid_app"


def test_mac_catalog_and_boundaries(tmp_path, monkeypatch):
    from ios_replay.apps import product as select_product
    from ios_replay.apps import products

    monkeypatch.delenv("IOS_REPLAY_APPS_DIR", raising=False)
    assert products() == {}
    monkeypatch.setenv("IOS_REPLAY_APPS_DIR", str(tmp_path))
    app = product(tmp_path)
    (tmp_path / "Empty.app").mkdir()
    (tmp_path / "Personal.app").symlink_to(app)
    assert products() == {"Demo.app": (app, "org.demo")}
    assert select_product("Demo.app") == app
    for name in ("../Demo.app", str(app), "./Demo.app", "Personal.app", "Empty.app", "Demo"):
        with pytest.raises(ReplayError) as err:
            select_product(name)
        assert err.value.code == "unknown_product"
    monkeypatch.setenv("IOS_REPLAY_APPS_DIR", ".")
    with pytest.raises(ReplayError):
        products()
