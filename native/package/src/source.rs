use super::*;
use regex::Regex;

// Public name and reviewed original. Hidden names can only come from here, so
// that the public workflows stay inert in the private repository.
const ROOT_FILES: &[(&str, &str)] = &[
    ("README.md", "distribution/README.md"),
    ("LICENSE", "distribution/LICENSE"),
    ("NOTICE", "distribution/NOTICE"),
    ("CONTRIBUTING.md", "distribution/CONTRIBUTING.md"),
    ("SECURITY.md", "distribution/SECURITY.md"),
    (
        "THIRD_PARTY_NOTICES.md",
        "distribution/THIRD_PARTY_NOTICES.md",
    ),
    (".gitignore", "distribution/github/gitignore"),
    (
        ".github/ISSUE_TEMPLATE/bug.md",
        "distribution/github/bug.md",
    ),
    (
        ".github/dependabot.yml",
        "distribution/github/dependabot.yml",
    ),
    (
        ".github/pull_request_template.md",
        "distribution/github/pull_request_template.md",
    ),
    (".github/workflows/ci.yml", "distribution/github/ci.yml"),
    (
        ".github/workflows/release.yml",
        "distribution/github/release.yml",
    ),
];
const LIST: &str = "distribution/public.txt";
const PINS: &str = "distribution/legacy.sha256";

fn allowed(name: &str) -> bool {
    safe(name)
        && !name.split('/').any(|p| {
            p.starts_with('.')
                || matches!(
                    p,
                    "target" | "out" | "node_modules" | "build" | "dist" | "__pycache__"
                )
        })
        && (matches!(
            name,
            "pyproject.toml"
                | "site/src/favicon.svg"
                | "docs/openapi.json"
                | "docs/openapi-cloud.json"
                | "docs/openapi-compute.json"
                | "docs/scenarios.md"
                | "docs/self-hosting.md"
        ) || name
            .strip_prefix("tests/test_")
            .is_some_and(|test| test.ends_with(".py") && !test.contains('/'))
            || [
                "distribution/",
                "native/",
                "src/ios_replay/",
                "examples/Sentiers/",
                "examples/SentiersAndroid/",
                "scripts/compute/",
            ]
            .iter()
            .any(|prefix| name.starts_with(prefix)))
        && !matches!(
            name.rsplit('.').next(),
            Some(
                "key"
                    | "pem"
                    | "crt"
                    | "log"
                    | "sqlite"
                    | "db"
                    | "apk"
                    | "zip"
                    | "app"
                    | "mp4"
                    | "png"
                    | "jpeg"
                    | "jpg"
                    | "webm"
                    | "wasm"
                    | "so"
                    | "dylib"
                    | "p12"
                    | "mobileprovision"
            )
        )
}
pub(super) fn list(root: &Path) -> Result<BTreeMap<String, String>> {
    let mut selected = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for file in fs::read_to_string(root.join(LIST))?.lines() {
        ensure!(
            allowed(file) && seen.insert(file.to_ascii_lowercase()),
            "Invalid or duplicate public file {file}"
        );
        selected.insert(file.into(), file.into());
    }
    for (public, original) in ROOT_FILES {
        ensure!(selected.contains_key(*original), "Missing {original}");
        selected.insert((*public).to_owned(), (*original).to_owned());
    }
    for path in [
        LIST,
        PINS,
        "native/cli/Cargo.lock",
        "native/live/Cargo.lock",
        "examples/Sentiers/scenario.json",
    ] {
        ensure!(selected.contains_key(path), "Unlisted {path}");
    }
    Ok(selected)
}
fn legacy(name: &str) -> bool {
    !name.starts_with("distribution/")
        && !ROOT_FILES.iter().any(|(public, _)| *public == name)
        && !name.ends_with(".rs")
        && !name.ends_with(".md")
        && !name.ends_with("/Cargo.toml")
        && !name.ends_with("/Cargo.lock")
}
fn pins(root: &Path, entries: &BTreeMap<String, String>) -> Result<()> {
    let mut required = entries
        .keys()
        .filter(|n| legacy(n))
        .collect::<BTreeSet<_>>();
    for line in fs::read_to_string(root.join(PINS))?.lines() {
        let (hash, file) = line.split_once("  ").context("Bad historical pin")?;
        ensure!(
            required.remove(&file.to_string()),
            "Unexpected historical pin: {file}"
        );
        ensure!(
            checksum(&root.join(file))? == hash,
            "Non-Rust reference changed: {file}. Review parity before packaging."
        );
    }
    ensure!(required.is_empty(), "Missing historical pins: {required:?}");
    Ok(())
}
fn content_patterns() -> Result<Regex> {
    // Keep hostnames, raw credentials and internal operational links out of
    // both source packages and the compiled guide check. Do not print matches.
    Ok(Regex::new(concat!(
        r"(?i)(?:",
        r"/[Uu]sers/[^/\s]+/|/(?:private/)?var/folders/[a-z0-9]{2}/|/home/[\w.]+/\.ssh/|",
        r"(?:qa|prod|console|api|app)\.(?:stackbrd|tapirun)\.[a-z]+|",
        r"-----BEGIN (?:OPENSSH |RSA |EC |ENCRYPTED )?PRIVATE KEY-----|",
        r"gh[pousr]_[a-z0-9_]{30,}|github_pat_[a-z0-9_]{42,}|AKIA[A-Z0-9]{16}|",
        r"sk-(?:live|proj)-[a-z0-9_-]{20,}|xox[baprs]-[a-z0-9-]{15,}|",
        r"[\w/.-]+/(?:PLAN-REVENUS|PLAN-PRODUCTION|PROGRESS|ROADMAP)\.md|",
        r"(?:/srv/[^/]+/|/etc/[^/]+/)\.env\b|Bearer [a-z0-9_.-]{40,}|",
        r"[?&](?:access_token|api_key)=[a-z0-9_.-]{16,})"
    ))?)
}
fn validate_links(
    name: &str,
    s: &str,
    link: &Regex,
    files: &BTreeMap<String, String>,
) -> Result<usize> {
    let mut n = 0;
    for m in link.captures_iter(s) {
        let uri = &m[1];
        if uri.starts_with("https://") || uri.starts_with('#') {
            continue;
        }
        let mut path = Path::new(name).parent().unwrap().to_path_buf();
        for part in Path::new(uri.split('#').next().unwrap()).components() {
            match part {
                Component::CurDir => (),
                Component::ParentDir => ensure!(path.pop(), "Link escapes sources: {name}"),
                Component::Normal(v) => path.push(v),
                _ => bail!("Non-portable link in {name}"),
            }
        }
        let target = path.to_str().context("UTF-8")?;
        ensure!(
            files.contains_key(target)
                || files.keys().any(|k| k.starts_with(&format!("{target}/"))),
            "Broken link {name} -> {target}"
        );
        n += 1;
    }
    Ok(n)
}
fn check_expected(tree: &Path, files: &BTreeMap<String, String>) -> Result<Value> {
    let re = content_patterns()?;
    let markdown = Regex::new(r"\]\(([^)\s]+)\)")?;
    let mut links = 0;
    let mut bytes = 0;
    let mut index = String::new();
    let mut errors = Vec::new();
    for (name, original) in files {
        let p = tree.join(name);
        plain(&p)?;
        let text = fs::read_to_string(&p).with_context(|| name.clone())?;
        ensure!(
            !text.contains('\0') && text.len() <= 4 << 20,
            "Binary or over-large source {name}"
        );
        ensure!(
            name == original || text == fs::read_to_string(tree.join(original))?,
            "Stale public root document {name}"
        );
        if let Some(found) = re.find(&text) {
            errors.push(format!(
                "{name}:{}",
                1 + text[..found.start()].matches('\n').count()
            ));
        }
        // An original is read at its public location, where its links resolve.
        if name.ends_with(".md") && !ROOT_FILES.iter().any(|(_, original)| original == name) {
            links += validate_links(name, &text, &markdown, files)?;
        }
        if name.ends_with(".json") {
            serde_json::from_str::<Value>(&text).with_context(|| name.clone())?;
        }
        if name.ends_with(".toml") {
            toml::from_str::<toml::Value>(&text).with_context(|| name.clone())?;
        }
        bytes += text.len();
        index.push_str(&format!("{}  {name}\n", hash(text)));
    }
    ensure!(
        errors.is_empty(),
        "Review these files before release: {errors:?}"
    );
    pins(tree, files)?;
    Ok(
        json!({"files":files.len(),"bytes":bytes,"reviewed_local_links":links,"tree_sha256":hash(index)}),
    )
}
/// A clone keeps its Git data at the root. Everything else must be selected.
pub(super) fn names(tree: &Path) -> Result<Vec<String>> {
    walk(tree, Some(".git"))
}
pub(super) fn audit(tree: &Path) -> Result<Value> {
    let files = list(tree)?;
    let present = names(tree)?.into_iter().collect::<BTreeSet<_>>();
    let selected = files.keys().cloned().collect::<BTreeSet<_>>();
    ensure!(
        present == selected,
        "Public tree must have exactly the selected files. Unexpected: {:?}. Missing: {:?}",
        present.difference(&selected).take(5).collect::<Vec<_>>(),
        selected.difference(&present).take(5).collect::<Vec<_>>()
    );
    check_expected(tree, &files)
}
pub(super) fn stage(root: &Path, out: &Path) -> Result<Value> {
    let files = list(root)?;
    create(out)?;
    for (dest, src) in files {
        let f = root.join(src);
        plain(&f)?;
        ensure!(
            f.canonicalize()? == f,
            "Source path through a symlink: {dest}"
        );
        let path = out.join(&dest);
        write(&path, fs::read(&f)?)?;
        let mode = if f.metadata()?.permissions().mode() & 0o111 != 0 {
            0o755
        } else {
            0o644
        };
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    audit(out)
}
pub(super) fn inspect_binary(data: &[u8]) -> Result<()> {
    // Inspect the original bytes. A binary may contain arbitrary non-UTF8
    // sections, while every credential marker and path prefix is ASCII.
    let pattern = content_patterns()?;
    let matcher = regex::bytes::RegexBuilder::new(pattern.as_str())
        .unicode(false)
        .build()?;
    ensure!(
        !matcher.is_match(data),
        "Build carries a private path or credential. Remap build roots and try again."
    );
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_traversal_private_files_or_archives() {
        for file in [
            "out/build",
            "native/out/code",
            "distribution/.env",
            "../README",
            "native//a",
            "native/a/../b",
            "docs/private.md",
            "tests/something",
            "src/ios_replay/demo.apk",
            "native/token.pem",
            "native/x.log",
            "site/src/user.png",
            ".gitignore",
            ".github/workflows/ci.yml",
            "tests/helper.py",
            "tests/test_app.sh",
            "tests/test_app/data.py",
        ] {
            assert!(!allowed(file), "{file}");
        }
        assert!(allowed("native/cli/src/local/mod.rs"));
        assert!(allowed("tests/test_core.py"));
        let private = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
        assert!(inspect_binary(private.as_bytes()).is_err());
        let token = ["Bearer ", &"z".repeat(48)].concat();
        assert!(inspect_binary(&[&[0xff], token.as_bytes()].concat()).is_err());
    }

    #[test]
    fn a_clone_is_audited_without_its_git_data() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let tree = tmp.path().join("clone");
        let before = stage(&workspace()?, &tree)?;
        for name in [".git/HEAD", ".git/refs/heads/feature@2"] {
            write(&tree.join(name), "ref")?;
        }
        assert_eq!(audit(&tree)?, before);
        assert!(names(&tree)?.contains(&".github/workflows/ci.yml".to_owned()));
        for name in [
            "native/target/tapirun",
            "native/.git/config",
            ".github/workflows/other.yml",
            ".env",
        ] {
            let path = tree.join(name);
            write(&path, "x")?;
            assert!(audit(&tree).unwrap_err().to_string().contains(name));
            fs::remove_file(path)?;
        }
        let workflow = tree.join(".github/workflows/ci.yml");
        fs::write(&workflow, "name: Changed\n")?;
        assert!(audit(&tree).unwrap_err().to_string().contains("Stale"));
        Ok(())
    }
}
