//! No network transport or production signing key in this tool. Cargo fetches
//! locked crates, and `draft` hands a checked release to the GitHub CLI.
#![forbid(unsafe_code)]
use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::{fs, io, process::Command};

mod inventory;
mod kits;
mod release;
mod source;

#[derive(Parser)]
struct Options {
    #[clap(subcommand)]
    action: Action,
}
#[derive(Subcommand)]
enum Action {
    /// Stage only explicitly selected public sources into a fresh directory.
    Source {
        #[arg(long)]
        out: PathBuf,
    },
    /// Inspect the source directory, embedded assets and package metadata.
    Audit {
        #[arg(long)]
        tree: PathBuf,
    },
    /// Collect locked dependency versions, checksums and licensing materials.
    Inventory(inventory::Options),
    /// Package and sign the local candidate with a disposable key.
    Kits(kits::Options),
    /// Check all signatures and archive contents against an independently known key.
    Verify {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        fingerprint: String,
    },
    /// Build the Live viewer embedded by the CLI's live-web feature.
    Web {
        /// Fresh directory to give to the CLI build as TAPIRUN_WEB_DIR.
        #[arg(long)]
        out: PathBuf,
    },
    /// Archive the public CLI builds with their notices and SHA256SUMS.
    Release(release::Options),
    /// Validate the three downloadable archives without executing or publishing them.
    VerifyRelease {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        tag: String,
        /// Full commit ID from the reviewed checkout.
        #[arg(long)]
        revision: String,
        /// Require GitHub provenance for every file, including SHA256SUMS.
        #[arg(long)]
        github: bool,
    },
    /// Check the archives, then create a GitHub draft for an existing tag.
    Draft {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        tag: String,
    },
}
// A shared Cargo target directory may reuse a binary compiled in a different
// checkout. Resolve the current tree at invocation time, including in archives.
fn workspace_from(start: &Path) -> Result<PathBuf> {
    for root in start.ancestors() {
        if root.join("distribution/public.txt").is_file()
            && root.join("native/package/Cargo.toml").is_file()
        {
            return Ok(root.to_owned());
        }
        if root.join(".git").exists() {
            break;
        }
    }
    bail!("Run from the Tapirun checkout or an extracted source archive")
}
fn workspace() -> Result<PathBuf> {
    workspace_from(&std::env::current_dir()?)
}
#[test]
fn nested_checkouts_never_export_the_outer_project() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let outer = temp.path();
    let clone = outer.join("clone");
    for root in [outer, &clone] {
        write(&root.join("native/package/Cargo.toml"), "")?;
        write(&root.join("distribution/public.txt"), "")?;
        assert_eq!(workspace_from(&root.join("native/package"))?, root);
    }
    fs::create_dir(clone.join(".git"))?;
    fs::remove_file(clone.join("distribution/public.txt"))?;
    assert!(workspace_from(&clone).is_err());
    Ok(())
}
fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}
fn hash(bytes: impl AsRef<[u8]>) -> String {
    hex(&Sha256::digest(bytes))
}
fn checksum(path: &Path) -> Result<String> {
    plain(path)?;
    let mut sha = Sha256::new();
    let mut file = fs::File::open(path)?;
    let mut buf = [0; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
    }
    Ok(hex(&sha.finalize()))
}
fn plain(path: &Path) -> Result<()> {
    ensure!(
        path.symlink_metadata()
            .with_context(|| path.display().to_string())?
            .is_file(),
        "Not a plain file: {}",
        path.display()
    );
    Ok(())
}
fn safe(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 255
        && !path.contains("//")
        && !path.ends_with('/')
        && !path.contains("/./")
        && path
            .as_bytes()
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"._-/+".contains(c))
        && Path::new(path)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}
fn create(dir: &Path) -> Result<()> {
    ensure!(
        !dir.try_exists()?,
        "Use an empty destination that does not exist: {}",
        dir.display()
    );
    fs::create_dir(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}
fn write(path: &Path, data: impl AsRef<[u8]>) -> Result<()> {
    fs::create_dir_all(path.parent().unwrap())?;
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o644)
        .open(path)?;
    f.write_all(data.as_ref())?;
    f.sync_all()?;
    Ok(())
}
fn relative(tree: &Path) -> Result<Vec<String>> {
    walk(tree, None)
}
fn walk(tree: &Path, skip: Option<&str>) -> Result<Vec<String>> {
    fn scan(base: &Path, dir: &Path, skip: Option<&str>, result: &mut Vec<String>) -> Result<()> {
        for item in fs::read_dir(dir)? {
            let f = item?;
            let p = f.path();
            if skip.is_some_and(|name| f.file_name() == name) {
                continue;
            }
            if f.file_type()?.is_dir() {
                scan(base, &p, None, result)?;
            } else {
                plain(&p)?;
                let name = p.strip_prefix(base)?.to_str().context("non-UTF8 path")?;
                ensure!(safe(name), "Illegal archive name {name}");
                result.push(name.to_owned());
            }
        }
        Ok(())
    }
    ensure!(tree.symlink_metadata()?.is_dir());
    let mut names = vec![];
    scan(tree, tree, skip, &mut names)?;
    names.sort();
    Ok(names)
}
fn run(cmd: &mut Command) -> Result<()> {
    let status = cmd.status()?;
    ensure!(status.success(), "{:?} exited {status}", cmd.get_program());
    Ok(())
}
fn main() -> Result<()> {
    let result = match Options::parse().action {
        Action::Source { out } => source::stage(&workspace()?, &out)?,
        Action::Audit { tree } => source::audit(&tree)?,
        Action::Inventory(o) => o.run()?,
        Action::Kits(o) => o.run()?,
        Action::Verify { dir, fingerprint } => kits::verify(&dir, &fingerprint)?,
        Action::Web { out } => release::web(&out)?,
        Action::Release(o) => o.run()?,
        Action::VerifyRelease {
            dir,
            tag,
            revision,
            github,
        } => release::verify_release(&dir, &tag, &revision, github)?,
        Action::Draft { dir, tag } => release::draft(&dir, &tag)?,
    };
    println!("{result}");
    Ok(())
}
