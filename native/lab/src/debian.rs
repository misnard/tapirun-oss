//! Test fixture preparation, never invoked by setup. This consumes a
//! Packages.xz whose SHA-256 the operator obtained from a verified InRelease.
//! Binary packages are never installed or run on the host. Extract only
//! selected data files into per-package, private scratch directories.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::DirBuilderExt;
use std::process::Stdio;

#[derive(Args)]
pub struct GuestFiles {
    #[arg(long)]
    index: PathBuf,
    #[arg(long)]
    sha256: String,
    #[arg(long)]
    cache: PathBuf,
    /// Explicitly allow retrieval of signed-index, missing packages.
    #[arg(long)]
    fetch: bool,
    #[arg(required = true)]
    packages: Vec<String>,
}
struct Package {
    name: String,
    sha: String,
    path: String,
    size: u64,
}
fn checksum(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn parse(input: impl BufRead, needed: &BTreeSet<&str>) -> Result<BTreeMap<String, Package>> {
    let mut selected = BTreeMap::new();
    let mut current = None;
    for line in input.lines().chain(std::iter::once(Ok(String::new()))) {
        let line = line?;
        if let Some(name) = line.strip_prefix("Package: ") {
            current = needed.contains(name).then(|| Package {
                name: name.into(),
                sha: String::new(),
                path: String::new(),
                size: 0,
            });
        } else if line.is_empty() {
            if let Some(p) = current.take() {
                ensure!(
                    p.sha.len() == 64
                        && p.sha.bytes().all(|b| b.is_ascii_hexdigit())
                        && p.size > 0
                        && p.size <= 100 << 20,
                    "Invalid checksum or size"
                );
                ensure!(
                    p.path.starts_with("pool/main/")
                        && p.path.ends_with(".deb")
                        && p.path.split('/').all(|s| !s.is_empty()
                            && !s.starts_with('.')
                            && s.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._-+~".contains(&b))),
                    "Invalid package location"
                );
                ensure!(selected.insert(p.name.clone(), p).is_none());
            }
        } else if let Some(p) = &mut current {
            if let Some(s) = line.strip_prefix("SHA256: ") {
                p.sha = s.into();
            }
            if let Some(s) = line.strip_prefix("Size: ") {
                p.size = s.parse()?;
            }
            if let Some(s) = line.strip_prefix("Filename: ") {
                p.path = s.into();
            }
        }
    }
    for name in needed {
        ensure!(selected.contains_key(*name), "Missing package {name}");
    }
    Ok(selected)
}
impl GuestFiles {
    fn fetch(&self, p: &Package) -> Result<PathBuf> {
        let file = self.cache.join(format!("{}.deb", p.sha));
        if !file.try_exists()? {
            ensure!(self.fetch, "Package {} missing from offline cache", p.name);
            let mut tmp = tempfile::NamedTempFile::new_in(&self.cache)?;
            let response = Command::new("curl")
                .args([
                    "-q",
                    "--fail",
                    "--silent",
                    "--show-error",
                    "--proto",
                    "=https",
                    "--max-filesize",
                    &p.size.to_string(),
                    "--max-time",
                    "75",
                    "--retry",
                    "2",
                ])
                .arg(format!("https://deb.debian.org/debian/{}", p.path))
                .output()?;
            ensure!(
                response.status.success(),
                "Could not fetch {}: {}",
                p.name,
                String::from_utf8_lossy(&response.stderr)
            );
            ensure!(
                response.stdout.len() as u64 == p.size && checksum(&response.stdout) == p.sha,
                "Checksum mismatch for {}",
                p.name
            );
            tmp.write_all(&response.stdout)?;
            tmp.persist_noclobber(&file)?;
        }
        ensure!(
            file.symlink_metadata()?.is_file()
                && file.metadata()?.len() == p.size
                && checksum(&fs::read(&file)?) == p.sha,
            "Cache mismatch for {}",
            p.name
        );
        Ok(file)
    }
    pub fn run(self) -> Result<()> {
        ensure!(
            checksum(&fs::read(&self.index)?) == self.sha256,
            "Confirm the Packages.xz digest against the signed release"
        );
        let needed = self
            .packages
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        ensure!(needed.iter().all(|p| {
            !p.is_empty()
                && p.bytes().next().unwrap().is_ascii_alphanumeric()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-+.".contains(&b))
        }));
        let mut reader = Command::new("xz")
            .args(["-dc", "--"])
            .arg(&self.index)
            .stdout(Stdio::piped())
            .spawn()?;
        let packages = parse(BufReader::new(reader.stdout.take().unwrap()), &needed)?;
        ensure!(reader.wait()?.success());
        if !self.cache.try_exists()? {
            fs::DirBuilder::new().mode(0o700).create(&self.cache)?;
        }
        ensure!(self.cache.symlink_metadata()?.is_dir());
        for p in packages.into_values() {
            let deb = self.fetch(&p)?;
            let dest = self.cache.join(&p.name);
            if dest.exists() {
                ensure!(
                    dest.symlink_metadata()?.is_dir()
                        && fs::read_to_string(dest.join("checksum"))? == p.sha
                );
                continue;
            }
            let tmp = tempfile::tempdir_in(&self.cache)?;
            let mut read = Command::new("bsdtar")
                .args(["-xOf"])
                .arg(deb)
                .arg("data.tar.xz")
                .stdout(Stdio::piped())
                .spawn()?;
            let result = Command::new("bsdtar")
                .args(["--no-same-owner", "--no-same-permissions", "-xf", "-", "-C"])
                .arg(tmp.path())
                .stdin(read.stdout.take().unwrap())
                .status()?;
            ensure!(
                read.wait()?.success() && result.success(),
                "Could not unpack {}",
                p.name
            );
            let mut marker = fs::File::create_new(tmp.path().join("checksum"))?;
            marker.write_all(p.sha.as_bytes())?;
            fs::rename(tmp.path(), dest)?;
            println!("{} {} {}", p.name, p.size, p.sha);
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selected_packages_cannot_escape_the_cache() {
        let select = BTreeSet::from(["example"]);
        for (file, ok) in [
            ("pool/main/e/example/a.deb", true),
            ("pool/main/../a.deb", false),
            ("https://example.invalid/a.deb", false),
        ] {
            let record = format!(
                "Package: example\nSize: 345\nSHA256: {}\nFilename: {file}\n",
                "1".repeat(64)
            );
            assert_eq!(parse(record.as_bytes(), &select).is_ok(), ok);
        }
    }
}
