//! Public archives without samples or signing keys. The workflow attests their
//! origin and a person publishes the draft.
use super::*;
use kits::{DATA, documents, extract, pack, platform, records};

const REPO: &str = "misnard/tapirun-oss";
const WORKFLOW: &str = ".github/workflows/release.yml";

const TARGETS: [(&str, &str); 3] = [
    ("linux-arm64", "aarch64-unknown-linux-gnu"),
    ("linux-x86_64", "x86_64-unknown-linux-gnu"),
    ("macos-arm64", "aarch64-apple-darwin"),
];

#[derive(Args)]
pub struct Options {
    #[arg(long)]
    tree: PathBuf,
    /// Tag being released. It must match the version of the CLI.
    #[arg(long)]
    tag: String,
    #[arg(long)]
    inventory: PathBuf,
    /// Cargo target directory holding a release build for each Rust target.
    #[arg(long)]
    target_dir: PathBuf,
    #[arg(long)]
    out: PathBuf,
}
fn version(tag: &str) -> Result<&str> {
    tag.strip_prefix('v')
        .filter(|v| safe(v) && !v.contains('/') && v.starts_with(|c: char| c.is_ascii_digit()))
        .context("Use a tag like v1.0.0")
}
fn checked_version<'a>(tree: &Path, tag: &'a str) -> Result<&'a str> {
    let version = version(tag)?;
    let manifest: toml::Value =
        toml::from_str(&fs::read_to_string(tree.join("native/cli/Cargo.toml"))?)?;
    ensure!(
        manifest["package"]["version"].as_str() == Some(version),
        "The tag does not match native/cli/Cargo.toml"
    );
    Ok(version)
}
fn archives(version: &str) -> Vec<String> {
    TARGETS
        .iter()
        .map(|(target, _)| format!("tapirun-{version}-{target}.tar.gz"))
        .collect()
}
fn sums(dir: &Path, version: &str) -> Result<String> {
    archives(version)
        .into_iter()
        .map(|name| Ok(format!("{}  {name}\n", checksum(&dir.join(&name))?)))
        .collect()
}
impl Options {
    pub fn run(&self) -> Result<Value> {
        let audit = source::audit(&self.tree)?;
        let version = checked_version(&self.tree, &self.tag)?;
        create(&self.out)?;
        for (target, triple) in TARGETS {
            let bin = self.target_dir.join(triple).join("release/tapirun");
            plain(&bin)?;
            let bytes = fs::read(&bin)?;
            platform(target, &bytes)?;
            if let Ok(revision) = std::env::var("TAPIRUN_BUILD_REVISION") {
                verify_revision(&bytes, &revision, target)?;
            }
            let mut files = documents(&self.tree)?;
            files.extend(records(&self.inventory, &DATA[..2]));
            files.insert("bin/tapirun".into(), bin);
            let name = format!("tapirun-{version}-{target}");
            let archive = pack(&self.out, &name, &files)?;
            let tmp = tempfile::tempdir()?;
            extract(&self.out.join(archive), tmp.path(), &format!("{name}/"))?;
            ensure!(
                relative(tmp.path())? == files.keys().cloned().collect::<Vec<_>>(),
                "Unexpected files in {name}"
            );
            for (file, source) in files {
                ensure!(
                    checksum(&tmp.path().join(&file))? == checksum(&source)?,
                    "{name} changed {file}"
                );
            }
        }
        write(&self.out.join("SHA256SUMS"), sums(&self.out, version)?)?;
        check(&self.out, version)?;
        Ok(json!({"version":version,"archives":archives(version),"audit":audit}))
    }
}
fn verify_revision(bytes: &[u8], revision: &str, target: &str) -> Result<()> {
    ensure!(
        revision.len() == 40
            && revision.bytes().all(|c| c.is_ascii_hexdigit())
            && bytes.windows(40).any(|s| s == revision.as_bytes()),
        "Missing build revision for {target}. Rebuild from the tagged checkout."
    );
    Ok(())
}
fn check(dir: &Path, version: &str) -> Result<()> {
    let mut expected = archives(version);
    expected.insert(0, "SHA256SUMS".into());
    ensure!(relative(dir)? == expected, "Missing or unexpected archive");
    ensure!(
        sums(dir, version)? == fs::read_to_string(dir.join("SHA256SUMS"))?,
        "Archives do not match SHA256SUMS"
    );
    Ok(())
}
fn attestation(file: &Path, tag: &str, revision: &str) -> Command {
    let mut gh = Command::new("gh");
    gh.args(["attestation", "verify"])
        .arg(file)
        .args(["--repo", REPO])
        .args(["--signer-workflow", &format!("{REPO}/{WORKFLOW}")])
        .args(["--source-ref", &format!("refs/tags/{tag}")])
        .args(["--source-digest", revision])
        .arg("--deny-self-hosted-runners")
        .stdout(std::process::Stdio::null());
    gh
}

pub(super) fn verify_release(dir: &Path, tag: &str, revision: &str, github: bool) -> Result<Value> {
    let root = workspace()?;
    let version = checked_version(&root, tag)?;
    let dir = dir.canonicalize()?;
    check(&dir, version)?;
    ensure!(
        revision.len() == 40 && revision.bytes().all(|c| c.is_ascii_hexdigit()),
        "Expected a full Git commit ID"
    );
    if github {
        for file in relative(&dir)? {
            run(&mut attestation(&dir.join(&file), tag, revision))
                .with_context(|| format!("No verified GitHub provenance for {file}"))?;
        }
    }
    let mut expected = BTreeMap::new();
    for (name, original) in source::list(&root)? {
        if kits::DOCS.contains(&name.as_str()) || name.starts_with("docs/") && name.ends_with(".md")
        {
            expected.insert(name, checksum(&root.join(original))?);
        }
    }
    for (target, _) in TARGETS {
        let name = format!("tapirun-{version}-{target}");
        let tmp = tempfile::tempdir()?;
        extract(
            &dir.join(format!("{name}.tar.gz")),
            tmp.path(),
            &format!("{name}/"),
        )?;
        let bin = tmp.path().join("bin/tapirun");
        ensure!(bin.metadata()?.permissions().mode() & 0o111 != 0);
        let bytes = fs::read(&bin)?;
        platform(target, &bytes)?;
        verify_revision(&bytes, revision, target)?;
        for &record in &DATA[..2] {
            let path = tmp.path().join(record);
            ensure!(path.metadata()?.len() > 0, "Empty {record} in {name}");
            expected
                .entry(record.to_owned())
                .or_insert(checksum(&path)?);
        }
        let files = relative(tmp.path())?;
        ensure!(
            files.len() == expected.len() + 1,
            "Unexpected file count in {name}"
        );
        for (file, digest) in &expected {
            ensure!(
                checksum(&tmp.path().join(file))? == *digest,
                "{name} changed {file}"
            );
        }
    }
    Ok(
        json!({"tag":tag, "revision":revision, "archives":archives(version),
        "github_attestations":if github { TARGETS.len() + 1 } else { 0 }}),
    )
}

pub(super) fn draft(dir: &Path, tag: &str) -> Result<Value> {
    let version = checked_version(&workspace()?, tag)?;
    check(dir, version)?;
    // Start the archive that matches this runner before anyone can download it.
    let host = format!("{}-unknown-linux-gnu", std::env::consts::ARCH);
    let (target, _) = TARGETS
        .into_iter()
        .find(|(_, triple)| cfg!(target_os = "linux") && *triple == host)
        .context("Create the draft from a supported Linux runner")?;
    let name = format!("tapirun-{version}-{target}");
    let tmp = tempfile::tempdir()?;
    extract(
        &dir.join(format!("{name}.tar.gz")),
        tmp.path(),
        &format!("{name}/"),
    )?;
    let output = Command::new(tmp.path().join("bin/tapirun"))
        .env_clear()
        .arg("--version")
        .output()?;
    ensure!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout).trim() == format!("tapirun {version}"),
        "The archived CLI did not start"
    );
    let mut gh = Command::new("gh");
    gh.args(["release", "create", tag, "--draft", "--verify-tag"])
        .args(["--title", &format!("Tapirun {version}")])
        .args(["--notes", &format!(
            "Check the archive against SHA256SUMS and verify its origin with `gh attestation verify FILE --repo {REPO} --source-ref refs/tags/{tag} --signer-workflow {REPO}/{WORKFLOW}`."
        )]);
    if version.contains('-') {
        gh.arg("--prerelease");
    }
    run(gh.args(relative(dir)?.iter().map(|name| dir.join(name))))?;
    Ok(json!({"draft":tag,"started":target}))
}
pub(super) fn web(out: &Path) -> Result<Value> {
    let live = workspace()?.join("native/live");
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| live.join("target"));
    create(out)?;
    run(Command::new("cargo")
        .args(["build", "--release", "--locked"])
        .args(["--target", "wasm32-unknown-unknown", "--manifest-path"])
        .arg(live.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target))?;
    run(Command::new("wasm-bindgen")
        .args(["--target", "deno", "--no-typescript", "--out-name", "app"])
        .arg("--out-dir")
        .arg(out)
        .arg(target.join("wasm32-unknown-unknown/release/tapirun_live.wasm")))?;
    Ok(json!({"files":relative(out)?}))
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provenance_is_pinned_to_the_reviewed_build() {
        let id = "a".repeat(40);
        let command = attestation(Path::new("/test/SHA256SUMS"), "v1.0", &id);
        let args = command
            .get_args()
            .map(|arg| arg.to_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            args,
            [
                "attestation",
                "verify",
                "/test/SHA256SUMS",
                "--repo",
                "misnard/tapirun-oss",
                "--signer-workflow",
                "misnard/tapirun-oss/.github/workflows/release.yml",
                "--source-ref",
                "refs/tags/v1.0",
                "--source-digest",
                &id,
                "--deny-self-hosted-runners"
            ]
        );
    }

    #[test]
    fn a_renamed_release_must_match_the_cli_manifest() -> Result<()> {
        let root = tempfile::tempdir()?;
        write(
            &root.path().join("native/cli/Cargo.toml"),
            "[package]\nversion = \"1.0.0-rc.17\"\n",
        )?;
        assert_eq!(checked_version(root.path(), "v1.0.0-rc.17")?, "1.0.0-rc.17");
        assert!(checked_version(root.path(), "v1.0.0").is_err());
        Ok(())
    }

    #[test]
    fn a_stale_build_cannot_claim_the_tagged_revision() {
        let revision = "a".repeat(40);
        let bytes = format!("binary-{revision}-data");
        assert!(verify_revision(bytes.as_bytes(), &revision, "test").is_ok());
        for invalid in ["", "a", &"b".repeat(40), &"x".repeat(40)] {
            assert!(verify_revision(bytes.as_bytes(), invalid, "test").is_err());
        }
    }

    #[test]
    fn only_complete_unaltered_archives_reach_a_draft() -> Result<()> {
        for tag in ["1.0.0", "v", "v1/2", "vnext", "v1 --latest"] {
            assert!(version(tag).is_err(), "{tag}");
        }
        assert_eq!(version("v1.0.0-rc.17")?, "1.0.0-rc.17");
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        for name in archives("1.0.0") {
            write(&dir.join(name), "archive")?;
        }
        write(&dir.join("SHA256SUMS"), sums(dir, "1.0.0")?)?;
        check(dir, "1.0.0")?;
        assert!(check(dir, "1.0.1").is_err());
        write(&dir.join("extra"), "x")?;
        assert!(check(dir, "1.0.0").is_err());
        fs::remove_file(dir.join("extra"))?;
        fs::write(dir.join(&archives("1.0.0")[0]), "changed")?;
        assert!(check(dir, "1.0.0").is_err());
        Ok(())
    }
}
