"""Compiler diagnostics must never carry host logs or paths into a mission."""

import os
import subprocess
import sys
import time
from pathlib import Path
from typing import get_args

import pytest

from ios_replay.cloud.autopilot import compiler
from ios_replay.cloud.autopilot.builds import BuildCategory
from ios_replay.cloud.autopilot.spec import BUILD_CATEGORIES


def test_all_accepted_categories_have_a_local_label():
    assert set(get_args(BuildCategory)) == set(BUILD_CATEGORIES)


@pytest.mark.parametrize(
    ("error", "location"),
    [
        ("{root}/App.swift:2:5: error: secret", "0:2:5"),
        ("{root}/App.swift:2:5: warning: secret", None),
        ("e: file://{root}/app/Main.kt:1:3 Unresolved reference: secret", "1:1:3"),
        ("e: {root}/app/Main.kt:1:3 bad syntax", "1:1:3"),
        ("e: {root}/locked/Main.kt:1:3 secret", None),
        ("{root}/App.swift:3:1: error: secret", None),
        ("{root}/App.swift:2:99: error: secret", None),
    ],
)
def test_only_the_editable_location_survives(tmp_path, error, location):
    sources = {"app/Main.kt": "val a = 1", "App.swift": "import Swift\nlet b = 2\n"}
    output = error.format(root=tmp_path).encode()
    actual, category = compiler.diagnostic(output, tmp_path, sources)
    assert actual == location
    if not location:
        assert category is None


def test_xcode_temporary_directory_alias():
    root = Path("/private/var/folders/temporary/sources")
    output = b"/var/folders/temporary/sources/App.swift:1:2: error: secret"
    assert compiler.diagnostic(output, root, {"App.swift": "abc"}) == ("0:1:2", None)


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("expected expression", "syntax_error"),
        ("Syntax error: Expecting an element", "syntax_error"),
        ("Unresolved reference 'private'", "unknown_symbol"),
        ("cannot find 'private' in scope", "unknown_symbol"),
        ("cannot convert value of type 'private' to expected argument type 'Int'", "type_mismatch"),
        ("Initializer type mismatch: expected 'private'", "type_mismatch"),
        ("Cannot infer type for this parameter.", "type_inference"),
        ("Val cannot be reassigned", "immutable_value"),
        ("cannot assign to value: 'private' is a 'let' constant", "immutable_value"),
        ("missing argument for parameter 'private' in call", "argument_mismatch"),
        ("Conflicting declarations: private", "redeclaration"),
        ("invalid redeclaration of 'private'", "redeclaration"),
        ("private\nUnresolved reference 'private'", None),
        ("\nexpected expression", None),
        ("unknown prefix: cannot find 'private' in scope", None),
    ],
)
def test_only_allowlisted_categories_from_the_error_line(tmp_path, message, expected):
    sources = {"App.swift": "let a = 0", "Main.kt": "val a = 0"}
    for location, prefix in [
        ("0:1:3", f"{tmp_path}/App.swift:1:3: error: "),
        ("1:1:3", f"e: file://{tmp_path}/Main.kt:1:3 "),
    ]:
        payload = bytearray((prefix + message + "\nsecret").encode())
        where, category = compiler.diagnostic(payload, tmp_path, sources)
        assert where == location and category == expected
        assert category is None or category in BUILD_CATEGORIES


def test_drain_large_diagnostics_without_printing_them(tmp_path, capfd):
    argv = [
        sys.executable,
        "-IB",
        "-c",
        "import sys,os; print('x'*2100000); sys.stdout.flush(); "
        "print(os.getcwd()+'/Count.swift:1:2: error: secret',file=sys.stderr);sys.exit(1)",
    ]
    with pytest.raises(compiler.BuildFailure) as exc:
        compiler.run(argv, tmp_path.resolve(), {}, time.time() + 10, {"Count.swift": "let a = 5"})
    assert exc.value.location == "0:1:2"
    assert exc.value.category is None
    assert "secret" not in str(exc.value) and str(tmp_path) not in str(exc.value)
    assert capfd.readouterr() == ("", "")
    assert not list(tmp_path.iterdir())


@pytest.mark.skipif(os.name != "posix", reason="Build runner requires a POSIX process group.")
def test_silent_build_cannot_outlive_deadline(tmp_path):
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        compiler.run(
            [sys.executable, "-IB", "-c", "import time; time.sleep(20)"],
            tmp_path,
            {},
            time.time() + 0.3,
            {"main.kt": "a"},
        )
    assert time.monotonic() - started < 5
