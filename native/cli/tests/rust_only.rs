//! Executed by the existing locked Cargo test step. The workflow has no diff logic.
use std::{env, fs, path::Path, process::Command};
use tapirun_artifact::{MOBILE_EXPANDED_MIB, MOBILE_UPLOAD_MIB};

// Like release versions, the numeric declarations and labels in the old
// clients must be exact projections of Rust constants. Match the entire file,
// including whitespace. No new control flow, call or validation is allowed.
fn mobile_metadata(path: &str, before: &str) -> Option<String> {
    let fields: &[(&str, usize, u64)] = match path {
        "src/ios_replay/cloud/autopilot/products.py" => &[
            ("MAX_UPLOAD = 64 * MIB\n", 1, MOBILE_UPLOAD_MIB),
            ("MAX_EXPANDED = 256 * MIB\n", 1, MOBILE_EXPANDED_MIB),
            ("Use a nonempty build up to 64 MiB.", 2, MOBILE_UPLOAD_MIB),
        ],
        "native/cli/src/mcp/tools.json" | "src/ios_replay/cloud/autopilot/tools.py" => &[(
            "absolute APK or Simulator ZIP path (64 MiB).",
            1,
            MOBILE_UPLOAD_MIB,
        )],
        "site/src/cloud/BuildApproval.tsx" => &[
            ("file.size > 64 * 1024 * 1024\n", 1, MOBILE_UPLOAD_MIB),
            ("non vide de 64 Mio maximum.", 1, MOBILE_UPLOAD_MIB),
            ("Fichier {extension} de 64 Mio\n", 1, MOBILE_UPLOAD_MIB),
        ],
        _ => return None,
    };
    let mut result = before.to_owned();
    for &(field, count, value) in fields {
        if result.matches(field).count() != count {
            return None;
        }
        let literal = if field.starts_with("MAX_EXPANDED") {
            "256"
        } else {
            "64"
        };
        result = result.replace(field, &field.replacen(literal, &value.to_string(), 1));
    }
    Some(result)
}

#[test]
fn mobile_metadata_preserves_every_other_byte() {
    let path = "site/src/cloud/BuildApproval.tsx";
    let original = "file.size > 64 * 1024 * 1024\nnon vide de 64 Mio maximum.\nFichier {extension} de 64 Mio\n";
    let expected = original.replace("64 ", "256 ");
    assert_eq!(mobile_metadata(path, original), Some(expected.clone()));
    assert!(mobile_metadata("other.tsx", original).is_none());
    assert!(mobile_metadata(path, &original.repeat(2)).is_none());
    assert!(mobile_metadata(path, &original.replace('>', "<")).is_none());
    for changed in [
        expected.replace('>', "<"),
        expected.replace("256", "300"),
        format!("{expected}run()"),
    ] {
        assert_ne!(mobile_metadata(path, original), Some(changed));
    }
}

// These fields must track the Rust binary for offline installation and
// OpenAPI parity. Only a literal replacement of the prior version is valid.
fn version_file(path: &str) -> bool {
    matches!(
        path,
        "pyproject.toml"
            | "src/ios_replay/__init__.py"
            | "sdk/typescript/package.json"
            | "sdk/typescript/package-lock.json"
            | "docs/openapi.json"
            | "docs/openapi-cloud.json"
            | "docs/openapi-compute.json"
    )
}

fn version_only(before: &str, after: &str, previous: &str) -> bool {
    previous != env!("CARGO_PKG_VERSION")
        && !previous.is_empty()
        && before.contains(&format!("\"{previous}\""))
        && stamped(before, previous) == after
}
fn stamped(before: &str, previous: &str) -> String {
    let current = concat!("\"", env!("CARGO_PKG_VERSION"), "\"");
    before.replace(&format!("\"{previous}\""), current)
}

// Check the complete preimage, including whitespace. Protocol constants
// and service paths can stay unchanged, but no other edits can piggyback.
fn product_name_only(before: &str, after: &str) -> bool {
    let mut old = before.as_bytes();
    let mut new = after.as_bytes();
    let mut replaced = false;
    while !old.is_empty() {
        let same = old.iter().zip(new).take_while(|(a, b)| a == b).count();
        old = &old[same..];
        new = &new[same..];
        if old.is_empty() {
            break;
        }
        let Some((from, to)) = [
            ("stackbrd", "tapirun"),
            ("Stackbrd", "Tapirun"),
            ("STACKBRD", "TAPIRUN"),
        ]
        .into_iter()
        .find(|(from, to)| old.starts_with(from.as_bytes()) && new.starts_with(to.as_bytes())) else {
            return false;
        };
        let repo = before.as_bytes()[..before.len() - old.len()].ends_with(b"github.com/misnard/");
        old = &old[from.len()..];
        if repo && old.starts_with(b"-qa/") {
            old = &old[3..];
        }
        new = &new[to.len()..];
        replaced = true;
    }
    replaced && new.is_empty()
}

#[test]
fn product_rename_preserves_every_other_byte() {
    let old = "Stackbrd\nstackbrd_foo(STACKBRD_URL)\n.stackbrd/worker\n";
    let new = "Tapirun\ntapirun_foo(TAPIRUN_URL)\n.stackbrd/worker\n";
    assert!(product_name_only(old, new));
    assert!(!product_name_only(old, &format!("{new}run()")));
    assert!(!product_name_only(old, &new.replace("foo", "bar")));
    assert!(!product_name_only(old, new.trim_end()));
    assert!(!product_name_only(old, old));
}

#[test]
fn release_metadata_cannot_change_behavior() {
    let before = "__version__ = \"0.1.0\"\n";
    let after = format!("__version__ = \"{}\"\n", env!("CARGO_PKG_VERSION"));
    assert!(version_only(before, &after, "0.1.0"));
    assert!(!version_only(before, &format!("{after}run()\n"), "0.1.0"));
    assert!(!version_only(before, &after, "0.2.0"));
    assert!(!version_file("src/ios_replay/cli.py"));
}

// Python requirements are data. Everything else in the parsed file must stay
// identical, and a requirement cannot name a URL, a path or a marker.
fn requirements_only(before: &str, after: &str) -> bool {
    let plain = regex::Regex::new(
        r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[A-Za-z0-9,._-]+\])?((==|~=|!=|<=|>=|<|>)[0-9][0-9A-Za-z.]*(,(==|~=|!=|<=|>=|<|>)[0-9][0-9A-Za-z.]*)*)?$",
    )
    .unwrap();
    let valid = |list: &toml::Value| {
        list.as_array().is_some_and(|l| {
            l.iter()
                .all(|v| v.as_str().is_some_and(|v| plain.is_match(v)))
        })
    };
    let split = |text: &str| {
        let mut data = toml::from_str::<toml::Table>(text).ok()?;
        let project = data.get_mut("project")?.as_table_mut()?;
        let core = project.remove("dependencies")?;
        let extras = project.remove("optional-dependencies")?;
        let ok = valid(&core) && extras.as_table()?.values().all(valid);
        Some((data, ok))
    };
    matches!((split(before), split(after)), (Some((a, _)), Some((b, true))) if a == b)
}

#[test]
fn python_requirements_cannot_hide_other_changes() {
    let old = "[project]\nname = \"a\"\ndependencies = [\"httpx>=0.28,<1\"]\n[project.optional-dependencies]\nhost = [\"psutil>=6,<8\"]\n[project.scripts]\na = \"a:main\"\n";
    let new = old.replace(
        "\"httpx>=0.28,<1\"",
        "\"httpx>=0.28,<1\", \"PyJWT[crypto]>=2.12,<3\"",
    );
    assert!(requirements_only(old, &new));
    // A release changes the version in the same diff, and nothing else.
    let release =
        |text: &str, version: &str| text.replace("name", &format!("version = \"{version}\"\nname"));
    let (before, after) = (
        release(old, "0.1"),
        release(&new, env!("CARGO_PKG_VERSION")),
    );
    assert!(requirements_only(&stamped(&before, "0.1"), &after));
    assert!(!requirements_only(
        &stamped(&before, "0.1"),
        &release(&new, "9.9")
    ));
    for (from, to) in [
        ("a:main", "b:main"),
        ("name = \"a\"", "name = \"b\""),
        ("httpx>=0.28,<1", "httpx @ https://example.org/httpx.whl"),
        ("httpx>=0.28,<1", "git+https://example.org/httpx"),
        ("httpx>=0.28,<1", "./httpx"),
        ("httpx>=0.28,<1", "httpx>=0.28; os_name == 'nt'"),
        ("psutil>=6,<8", "file:///psutil"),
        (
            "[project.scripts]",
            "[tool.setuptools.cmdclass]\nbuild = \"x\"\n[project.scripts]",
        ),
    ] {
        assert!(!requirements_only(old, &old.replace(from, to)), "{to}");
    }
}

// Only these files may describe a workflow, under their public name or as the
// reviewed original. A step runs one command from a fixed list.
fn declarative_workflow(path: &str, additions: &[&str]) -> bool {
    matches!(
        path,
        "distribution/github/ci.yml"
            | "distribution/github/release.yml"
            | "distribution/github/dependabot.yml"
            | ".github/workflows/ci.yml"
            | ".github/workflows/release.yml"
            | ".github/dependabot.yml"
    ) && additions.iter().all(|line| {
        let mut text = line.trim().to_owned();
        if text.is_empty() || text.starts_with('#') {
            return true;
        }
        // Expressions are values. Remove them before looking for shell syntax.
        // A command only takes those that no visitor of the repository controls.
        let mut trusted = true;
        let mut plain = true;
        while let Some((start, rest)) = text.split_once("${{") {
            let Some((name, end)) = rest.split_once("}}") else {
                return false;
            };
            plain = false;
            trusted &= name.trim() == "runner.temp"
                || name.trim().strip_prefix("matrix.").is_some_and(|name| {
                    !name.is_empty()
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                });
            text = format!("{start}expression{end}");
        }
        if text.contains(['|', '&', ';', '`', '<', '>', '{', '}', '\\']) || text.contains("$(") {
            return false;
        }
        let item = text.strip_prefix("- ").map(str::trim_start);
        let field = item.unwrap_or(&text);
        let Some((key, value)) = field
            .split_once(':')
            .filter(|(_, v)| v.is_empty() || v.starts_with(' '))
        else {
            // YAML can fold such a line into the command above it.
            return item.is_some() && plain;
        };
        let value = value.trim();
        match key {
            "run" => {
                trusted
                    && [
                        "cargo ",
                        "rustup ",
                        "python -m pip ",
                        "python -m pytest ",
                        "tapirun-package ",
                    ]
                    .iter()
                    .any(|command| value.starts_with(command))
            }
            "uses" => value
                .split(" #")
                .next()
                .unwrap()
                .trim_end()
                .rsplit_once('@')
                .is_some_and(|(_, sha)| {
                    sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())
                }),
            "shell" => false,
            _ => key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)),
        }
    })
}

#[test]
fn workflows_only_run_listed_commands() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../distribution/github");
    for name in ["ci.yml", "release.yml", "dependabot.yml"] {
        let text = fs::read_to_string(root.join(name)).unwrap();
        let lines = text.lines().collect::<Vec<_>>();
        assert!(declarative_workflow(
            &format!("distribution/github/{name}"),
            &lines
        ));
        assert!(!declarative_workflow(".github/workflows/other.yml", &lines));
    }
    let sha = "a".repeat(40);
    assert!(declarative_workflow(
        ".github/workflows/ci.yml",
        &[
            "- run: cargo test --locked",
            "- run: cargo test --manifest-path ${{ matrix.crate }}/Cargo.toml",
            "- run: tapirun-package web --out ${{ runner.temp }}/web",
            "group: ci-${{ github.ref }}",
            &format!("- uses: actions/checkout@{sha} # v6")
        ]
    ));
    for bad in [
        "- run: cargo test | tee log",
        "- run: cargo test && other",
        "- run: cargo test; other",
        "- run: cargo test $(other)",
        "- run: cargo test `other`",
        "- run: cargo test > log",
        "- run: cargo test < input",
        "- run: |",
        "run: >-",
        "other --flag",
        "- run: other-tool",
        "- run: python script.py",
        "- run: python -m other",
        "- run: FOO=1 cargo test",
        "- run: \"cargo test\"",
        "- { run: other }",
        "\"run\": other",
        "shell: python",
        "- uses: actions/checkout@v6",
        "- uses: actions/checkout",
        "- uses: ./local",
        "- uses: actions/checkout@d23441a",
        "name: ${{ unclosed",
        "- run: cargo test ${{ github.event.pull_request.title }}",
        "- run: cargo test ${{ github.head_ref }}",
        "- run: cargo test ${{ inputs.name }}",
        "- run: cargo test ${{ env.NAME }}",
        "- run: cargo test ${{ matrix.crate || github.head_ref }}",
        "- run: cargo test ${{ matrix.crate }} ${{ github.head_ref }}",
        "- ${{ github.head_ref }}",
    ] {
        assert!(
            !declarative_workflow(".github/workflows/ci.yml", &[bad]),
            "{bad}"
        );
    }
}

fn allowed(path: &str, additions: &[&str], deleted: bool) -> bool {
    if deleted || additions.is_empty() {
        return true;
    }
    let public_name = |s: &str| {
        !s.is_empty()
            && s.len() <= 255
            && !s.starts_with('/')
            && s.split('/')
                .all(|part| !part.is_empty() && !part.starts_with('.'))
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-/+".contains(&b))
    };
    if path == "distribution/public.txt" {
        return additions.iter().all(|s| public_name(s));
    }
    if path == "distribution/legacy.sha256" {
        return additions.iter().all(|s| {
            s.split_once("  ").is_some_and(|(digest, name)| {
                digest.len() == 64
                    && digest.bytes().all(|b| b.is_ascii_hexdigit())
                    && public_name(name)
            })
        });
    }
    let file = Path::new(path);
    if matches!(file.extension().and_then(|x| x.to_str()), Some("rs" | "md"))
        || matches!(
            file.file_name().and_then(|x| x.to_str()),
            Some("Cargo.lock" | "Cargo.toml" | "LICENSE" | "NOTICE" | "THIRD_PARTY_NOTICES")
        )
    {
        return true;
    }
    if declarative_workflow(path, additions)
        || matches!(path, "distribution/github/gitignore" | ".gitignore")
    {
        return true;
    }
    if path.starts_with("docs/")
        || path.starts_with("tests/fixtures/")
        || path.starts_with("examples/")
    {
        return path.ends_with(".json") && !path.ends_with("package.json");
    }
    // A rename is evaluated as a removal plus an addition.
    false
}

#[test]
fn rejects_logic_outside_rust_and_accepts_documents_and_removals() {
    for name in [
        "script.py",
        "test.js",
        "foo.sh",
        "driver.swift",
        "src/App.tsx",
        "app.java",
        "a.html",
        "a.css",
        "Dockerfile",
        "a.toml",
        ".github/workflows/release.yml",
        "tool.rb",
        "a.tmpl",
        "examples/package.json",
    ] {
        assert!(!allowed(name, &["  run: other-tool"], false), "{name}");
        assert!(allowed(name, &[], true));
        assert!(allowed(name, &[], false));
    }
    assert!(allowed("docs/guide.md", &["# Guide"], false));
    assert!(allowed("src/main.rs", &["fn main() {}"], false));
    assert!(allowed(
        "distribution/public.txt",
        &["native/src/lib.rs"],
        false
    ));
    assert!(!allowed(
        "distribution/public.txt",
        &["/bin/sh -c other"],
        false
    ));
    assert!(!allowed(
        "distribution/legacy.sha256",
        &["invalid  tool.py"],
        false
    ));
}

fn git(root: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(root)
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_WORK_TREE")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "user.name=Check",
            "-c",
            "user.email=check@localhost",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

// GitHub sends zeros, or no base, for a new branch and a manual run. Only a
// commit that records no parent has nothing to compare. The raw object still
// names the parent in a shallow clone, where resolving it then fails.
fn event_base(root: &Path, event: &serde_json::Value) -> Option<String> {
    let base = event["pull_request"]["base"]["sha"]
        .as_str()
        .or_else(|| event["before"].as_str())
        .filter(|s| !s.chars().all(|c| c == '0'));
    if let Some(base) = base {
        return Some(base.to_owned());
    }
    git(root, &["cat-file", "commit", "HEAD"])
        .lines()
        .take_while(|l| !l.is_empty())
        .any(|l| l.starts_with("parent "))
        .then(|| git(root, &["rev-parse", "HEAD^"]).trim().to_owned())
}

#[test]
fn check_rust_only_diff() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let base = if let Ok(base) =
        env::var("TAPIRUN_DIFF_BASE").or_else(|_| env::var("STACKBRD_DIFF_BASE"))
    {
        base
    } else if let Ok(path) = env::var("GITHUB_EVENT_PATH") {
        let event: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let Some(base) = event_base(&root, &event) else {
            return;
        };
        base
    } else {
        return;
    };
    let bad = violations(&root, &base);
    assert!(
        bad.is_empty(),
        "New logic must be Rust. Review these paths: {bad:?}"
    );
}

fn violations(root: &Path, base: &str) -> Vec<String> {
    assert!(matches!(base.len(), 40 | 64) && base.bytes().all(|c| c.is_ascii_hexdigit()));
    let manifest = git(
        root,
        &[
            "diff",
            "--unified=0",
            base,
            "HEAD",
            "--",
            "native/cli/Cargo.toml",
        ],
    );
    let renaming = manifest.lines().any(|l| l == "-name = \"stackbrd\"")
        && manifest.lines().any(|l| l == "+name = \"tapirun\"");
    let changes = git(
        root,
        &[
            "diff",
            "--no-renames",
            "--name-status",
            "-z",
            base,
            "HEAD",
            "--",
        ],
    );
    let mut fields = changes.split_terminator('\0');
    let mut bad = Vec::new();
    while let Some(status) = fields.next() {
        let path = fields.next().unwrap();
        if status == "M"
            && (path.ends_with(".py") || path.ends_with(".tsx") || path.ends_with(".json"))
            && let Some(expected) =
                mobile_metadata(path, &git(root, &["show", &format!("{base}:{path}")]))
            && expected == git(root, &["show", &format!("HEAD:{path}")])
            && git(root, &["diff", "--summary", base, "HEAD", "--", path]).is_empty()
        {
            continue;
        }
        if status == "M" && version_file(path) {
            let manifest = git(root, &["show", &format!("{base}:native/cli/Cargo.toml")]);
            let version = toml::from_str::<toml::Value>(&manifest).unwrap();
            let previous = version["package"]["version"].as_str().unwrap();
            let before = git(root, &["show", &format!("{base}:{path}")]);
            let after = git(root, &["show", &format!("HEAD:{path}")]);
            let matches = version_only(&before, &after, previous)
                || (renaming && product_name_only(&before, &after))
                || (path == "pyproject.toml"
                    && requirements_only(&stamped(&before, previous), &after));
            let summary = git(root, &["diff", "--summary", base, "HEAD", "--", path]);
            if !matches || !summary.is_empty() {
                bad.push(path.to_owned());
            }
            continue;
        }
        let delta = git(
            root,
            &[
                "--literal-pathspecs",
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--no-renames",
                "--unified=0",
                base,
                "HEAD",
                "--",
                path,
            ],
        );
        let mut hunk = false;
        let mut additions = Vec::new();
        for line in delta.lines() {
            if line.starts_with("@@ ") {
                hunk = true;
            }
            if hunk && let Some(s) = line.strip_prefix('+') {
                additions.push(s);
            }
            if line.starts_with("Binary files ")
                || line.starts_with("new mode ")
                || line.starts_with("new file mode ") && !line.ends_with("100644")
            {
                additions.push("[non-source change]");
            }
        }
        if allowed(path, &additions, status == "D") {
            continue;
        }
        if renaming && !additions.contains(&"[non-source change]") {
            let old = match (status, path) {
                ("M", _) => Some(path),
                ("A", "scripts/check_tapirun.py")
                    if changes.contains("D\0scripts/check_stackbrd.py\0") =>
                {
                    Some("scripts/check_stackbrd.py")
                }
                _ => None,
            };
            if let Some(old) = old
                && product_name_only(
                    &git(root, &["show", &format!("{base}:{old}")]),
                    &git(root, &["show", &format!("HEAD:{path}")]),
                )
            {
                continue;
            }
        }
        bad.push(path.to_owned());
    }
    bad
}

#[test]
fn committed_changes_are_checked_in_a_disposable_repository() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let call = |args: &[&str]| git(root, args);
    call(&["init", "--quiet", "--template="]);
    let commit = || {
        call(&["add", "--all"]);
        call(&["commit", "--quiet", "--no-gpg-sign", "-m", "fixture"]);
    };
    fs::write(root.join("retired.py"), "old\n").unwrap();
    fs::write(root.join("original.ts"), "historical\n").unwrap();
    commit();
    let base = call(&["rev-parse", "HEAD"]);
    fs::write(root.join("README.md"), "Guide\n").unwrap();
    fs::write(root.join("replacement.rs"), "fn main() {}\n").unwrap();
    fs::remove_file(root.join("retired.py")).unwrap();
    commit();
    assert!(violations(root, base.trim()).is_empty());
    fs::rename(root.join("original.ts"), root.join("copy of old.ts")).unwrap();
    for (name, bytes) in [
        ("new.py", &b"new\n"[..]),
        ("binary.foo", b"\x00data"),
        ("style.css", b"body {}"),
    ] {
        fs::write(root.join(name), bytes).unwrap();
    }
    commit();
    assert_eq!(
        violations(root, base.trim()),
        ["binary.foo", "copy of old.ts", "new.py", "style.css"]
    );
}

#[test]
fn only_a_commit_without_parent_skips_the_comparison() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &tmp.path().join("origin");
    fs::create_dir(root).unwrap();
    git(root, &["init", "--quiet", "--template="]);
    let commit = |text: &str| {
        fs::write(root.join("README.md"), text).unwrap();
        git(root, &["add", "--all"]);
        git(
            root,
            &["commit", "--quiet", "--no-gpg-sign", "-m", "fixture"],
        );
        git(root, &["rev-parse", "HEAD"]).trim().to_owned()
    };
    let zeros = serde_json::json!({"before": "0".repeat(40)});
    let first = commit("one");
    assert_eq!(event_base(root, &zeros), None);
    assert_eq!(event_base(root, &serde_json::json!({})), None);
    commit("two");
    assert_eq!(event_base(root, &zeros), Some(first));

    // A supplied base is always used, and an unknown one fails.
    let unknown = "b".repeat(40);
    for event in [
        serde_json::json!({"before": unknown}),
        serde_json::json!({"pull_request": {"base": {"sha": unknown}}}),
    ] {
        assert_eq!(event_base(root, &event).as_deref(), Some(unknown.as_str()));
    }
    assert!(std::panic::catch_unwind(|| violations(root, &unknown)).is_err());
    let shallow = tmp.path().join("shallow");
    let url = format!("file://{}", root.display());
    git(
        tmp.path(),
        &["clone", "--quiet", "--depth=1", &url, "shallow"],
    );
    assert!(std::panic::catch_unwind(|| event_base(&shallow, &zeros)).is_err());
}
