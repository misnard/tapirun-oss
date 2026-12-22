//! Local candidate only. No signing material survives except the public key.
use super::*;
use flate2::{Compression, GzBuilder, read::GzDecoder};
use std::process::Stdio;
use tar::{Builder, Header};

const RELEASE: &str = "tapirun-1.0.0-rc.17-local.1";
const TARGETS: [&str; 3] = ["macos-arm64", "linux-arm64", "linux-x86_64"];
pub(super) const DATA: [&str; 3] = ["components.json", "THIRD_PARTY_NOTICES", "catalog.json"];
const DEMOS: [&str; 2] = ["Sentiers.zip", "Sentiers.apk"];
pub(super) const DOCS: [&str; 6] = [
    "LICENSE",
    "NOTICE",
    "README.md",
    "SECURITY.md",
    "THIRD_PARTY_NOTICES.md",
    "CONTRIBUTING.md",
];
// This identifier is deliberately derived from the exact selected contents.
// The private repository's parent commit cannot identify a local candidate.
fn revision(audit: &Value) -> Result<&str> {
    let sha = audit["tree_sha256"]
        .as_str()
        .context("missing tree checksum")?;
    ensure!(sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()));
    Ok(&sha[..40])
}
fn stamped(bytes: &[u8], audit: &Value) -> Result<()> {
    let stamp = revision(audit)?.as_bytes();
    ensure!(
        bytes.windows(stamp.len()).any(|s| s == stamp),
        "CLI must carry the selected source revision"
    );
    Ok(())
}
#[derive(Args)]
pub struct Options {
    #[arg(long)]
    tree: PathBuf,
    #[arg(long)]
    inventory: PathBuf,
    /// Three subdirectories named macos-arm64, linux-arm64, linux-x86_64.
    #[arg(long)]
    binaries: PathBuf,
    #[arg(long)]
    demo: PathBuf,
    #[arg(long)]
    out: PathBuf,
}
/// The documented floor for the Linux binaries.
fn supports_glibc_2_28(b: &[u8]) -> Result<bool> {
    let versions = regex::bytes::Regex::new(r"(?-u)GLIBC_2\.([0-9]+)")?;
    for found in versions.captures_iter(b) {
        if std::str::from_utf8(&found[1])?.parse::<u32>()? > 28 {
            return Ok(false);
        }
    }
    Ok(true)
}
pub(super) fn platform(target: &str, b: &[u8]) -> Result<()> {
    ensure!(b.len() > 4096);
    let ok = match target {
        "macos-arm64" => b[..8] == [0xcf, 0xfa, 0xed, 0xfe, 12, 0, 0, 1],
        "linux-arm64" | "linux-x86_64" => {
            b[..6] == *b"\x7fELF\x02\x01"
                && b[18..20] == [if target == "linux-arm64" { 183 } else { 62 }, 0]
        }
        _ => false,
    };
    ensure!(ok, "Wrong architecture for {target}");
    ensure!(supports_glibc_2_28(b)?, "{target} needs glibc above 2.28");
    source::inspect_binary(b)
}
fn archive(out: &Path, target: &str, entries: &BTreeMap<String, PathBuf>) -> Result<String> {
    pack(out, &format!("{RELEASE}-{target}"), entries)
}
pub(super) fn pack(out: &Path, name: &str, entries: &BTreeMap<String, PathBuf>) -> Result<String> {
    let archive = format!("{name}.tar.gz");
    let file = fs::File::create_new(out.join(&archive))?;
    let mut tar = Builder::new(GzBuilder::new().mtime(0).write(file, Compression::new(5)));
    for (rel, p) in entries {
        ensure!(safe(rel));
        plain(p)?;
        let mut h = Header::new_gnu();
        h.set_mode(if p.metadata()?.permissions().mode() & 0o111 != 0 {
            0o755
        } else {
            0o644
        });
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(0);
        h.set_size(p.metadata()?.len());
        h.set_cksum();
        tar.append_data(&mut h, format!("{name}/{rel}"), fs::File::open(p)?)?;
    }
    tar.into_inner()?.finish()?.sync_all()?;
    Ok(archive)
}
/// The root documents and the guides they link to.
pub(super) fn documents(tree: &Path) -> Result<BTreeMap<String, PathBuf>> {
    let mut files = records(tree, &DOCS);
    for name in source::names(tree)? {
        if name.starts_with("docs/") && name.ends_with(".md") {
            files.insert(name.clone(), tree.join(name));
        }
    }
    Ok(files)
}
pub(super) fn records(tree: &Path, entries: &[&str]) -> BTreeMap<String, PathBuf> {
    entries
        .iter()
        .map(|n| ((*n).to_string(), tree.join(n)))
        .collect()
}
fn openssl() -> Command {
    let mut cmd = Command::new("openssl");
    cmd.env_remove("OPENSSL_CONF")
        .env_remove("OPENSSL_MODULES")
        .env_remove("OPENSSL_ENGINES")
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    cmd
}
fn sign(key: &Path, file: &Path) -> Result<()> {
    let name = file.file_name().unwrap().to_str().unwrap();
    let dest = file.with_file_name(format!("{name}.sig"));
    run(openssl()
        .args(["dgst", "-sha256", "-sign"])
        .arg(key)
        .arg("-out")
        .arg(&dest)
        .arg(file))
}
fn signed(dir: &Path, name: &str) -> Result<()> {
    let key = dir.join("candidate.pub");
    let sig = dir.join(format!("{name}.sig"));
    let file = dir.join(name);
    plain(&sig)?;
    plain(&file)?;
    ensure!(
        sig.metadata()?.len() == 384,
        "Not a local RSA-3072 signature"
    );
    run(openssl()
        .args(["dgst", "-sha256", "-verify"])
        .arg(key)
        .arg("-signature")
        .arg(sig)
        .arg(file))
    .with_context(|| format!("Signature verification for {name}"))
}
fn expected() -> BTreeSet<String> {
    TARGETS
        .into_iter()
        .chain(["sources"])
        .map(|t| format!("{RELEASE}-{t}.tar.gz"))
        .chain(DATA.into_iter().chain(DEMOS).map(str::to_owned))
        .collect()
}
impl Options {
    pub fn run(&self) -> Result<Value> {
        let audit = source::audit(&self.tree)?;
        let all = source::names(&self.tree)?
            .into_iter()
            .map(|n| (n.clone(), self.tree.join(&n)))
            .collect::<BTreeMap<_, _>>();
        create(&self.out)?;
        let out = &self.out;
        let sources = archive(out, "sources", &all)?;
        let components: Value =
            serde_json::from_slice(&fs::read(self.inventory.join("components.json"))?)?;
        for name in &DATA[..2] {
            write(&out.join(name), fs::read(self.inventory.join(name))?)?;
        }
        for (i, name) in DEMOS.iter().enumerate() {
            let src = self.demo.join(name);
            let hash = checksum(&src)?;
            ensure!(
                components["samples"][["ios", "android"][i]]["sha256"] == hash,
                "Wrong demonstration"
            );
            write(&out.join(name), fs::read(src)?)?;
        }
        let mut kits = Vec::new();
        for target in TARGETS {
            let bin = self.binaries.join(target).join("tapirun");
            plain(&bin)?;
            ensure!(bin.metadata()?.permissions().mode() & 0o111 != 0);
            let bytes = fs::read(&bin)?;
            platform(target, &bytes)?;
            stamped(&bytes, &audit)?;
            let mut files = documents(&self.tree)?;
            files.extend(records(&self.inventory, &DATA[..2]));
            files.insert("bin/tapirun".into(), bin);
            for name in DEMOS {
                if name.ends_with(".zip") && target.starts_with("linux") {
                    continue;
                }
                let sha = checksum(&out.join(name))?;
                ensure!(
                    bytes.windows(sha.len()).any(|s| s == sha.as_bytes()),
                    "Unpinned sample in {target}"
                );
                files.insert(format!("share/tapirun/{name}"), out.join(name));
            }
            let name = archive(out, target, &files)?;
            kits.push(json!({"target":target,"name":name,"binary_sha256":hash(bytes),"bytes":out.join(&name).metadata()?.len()}));
        }
        let catalog = json!({"name":"tapirun","version":"1.0.0-rc.17-local.1","scope":"local-validation-only","license":"Apache-2.0",
            "source":sources,"revision":revision(&audit)?,"revision_scheme":"first 40 hex characters of SHA256 of the sorted source digest list",
            "audit":audit,"platforms":kits,"demos":DEMOS,"legacy_names":["ios-replay","ios_replay"]});
        write(
            &out.join("catalog.json"),
            serde_json::to_vec_pretty(&catalog)?,
        )?;
        let temp = tempfile::Builder::new()
            .prefix("disposable-key-")
            .tempdir_in(out)?;
        let private = temp.path().join("candidate.pem");
        run(openssl()
            .args(["genrsa", "-out"])
            .arg(&private)
            .arg("3072")
            .stderr(Stdio::null()))?;
        fs::set_permissions(&private, fs::Permissions::from_mode(0o600))?;
        let public = out.join("candidate.pub");
        run(openssl()
            .args(["rsa", "-in"])
            .arg(&private)
            .args(["-pubout", "-out"])
            .arg(&public)
            .stderr(Stdio::null()))?;
        let mut sums = String::new();
        for name in expected() {
            let file = out.join(&name);
            sums.push_str(&format!("{}  {name}\n", checksum(&file)?));
            sign(&private, &file)?;
        }
        let list = out.join("SHA256SUMS");
        write(&list, sums)?;
        sign(&private, &list)?;
        temp.close()?;
        verify(out, &checksum(&public)?)
    }
}
fn unpack(file: &Path, dir: &Path, target: &str) -> Result<()> {
    extract(file, dir, &format!("{RELEASE}-{target}/"))
}
pub(super) fn extract(file: &Path, dir: &Path, prefix: &str) -> Result<()> {
    let mut tar = tar::Archive::new(GzDecoder::new(fs::File::open(file)?));
    let mut seen = BTreeSet::new();
    let mut count = 0_u64;
    for item in tar.entries()? {
        let mut item = item?;
        let path = item.path()?.into_owned();
        let name = path
            .to_str()
            .context("illegal archive path")?
            .strip_prefix(prefix)
            .context("archive root")?;
        count = count.checked_add(item.size()).context("size overflow")?;
        ensure!(count <= 256 << 20 && item.size() < 96 << 20 && seen.len() < 5000);
        ensure!(
            item.header().entry_type().is_file()
                && safe(name)
                && seen.insert(name.to_ascii_lowercase())
        );
        let mode = item.header().mode()?;
        ensure!(matches!(mode, 0o644 | 0o755));
        let out = dir.join(name);
        fs::create_dir_all(out.parent().unwrap())?;
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(mode)
            .open(&out)?;
        let bytes = io::copy(&mut item, &mut f)?;
        ensure!(bytes == item.size());
    }
    Ok(())
}
pub(super) fn verify(dir: &Path, fingerprint: &str) -> Result<Value> {
    let key = dir.join("candidate.pub");
    ensure!(checksum(&key)? == fingerprint, "Different signing identity");
    let mut allowed = expected();
    allowed.insert("SHA256SUMS".into());
    allowed.extend(allowed.clone().into_iter().map(|v| format!("{v}.sig")));
    allowed.insert("candidate.pub".into());
    ensure!(
        relative(dir)? == allowed.into_iter().collect::<Vec<_>>(),
        "Missing or unexpected file in candidate"
    );
    signed(dir, "SHA256SUMS")?;
    let mut sums = String::new();
    for name in expected() {
        let sha = checksum(&dir.join(&name))?;
        sums.push_str(&format!("{sha}  {name}\n"));
        signed(dir, &name)?;
    }
    ensure!(
        sums == fs::read_to_string(dir.join("SHA256SUMS"))?,
        "Digest or file list mismatch"
    );
    let catalog: Value = serde_json::from_slice(&fs::read(dir.join("catalog.json"))?)?;
    ensure!(
        catalog["scope"] == "local-validation-only"
            && catalog["license"] == env!("CARGO_PKG_LICENSE")
            && catalog["platforms"]
                .as_array()
                .is_some_and(|p| p.len() == 3)
    );
    let sources = tempfile::tempdir()?;
    unpack(
        &dir.join(format!("{RELEASE}-sources.tar.gz")),
        sources.path(),
        "sources",
    )?;
    ensure!(
        source::audit(sources.path())? == catalog["audit"],
        "Source archive does not match the reviewed tree"
    );
    ensure!(catalog["revision"] == revision(&catalog["audit"])?);
    for (i, target) in TARGETS.iter().enumerate() {
        let tmp = tempfile::tempdir()?;
        let kit = &catalog["platforms"][i];
        let name = format!("{RELEASE}-{target}.tar.gz");
        ensure!(
            kit["target"] == *target
                && kit["name"] == name
                && kit["bytes"] == dir.join(&name).metadata()?.len()
        );
        unpack(&dir.join(name), tmp.path(), target)?;
        let bin = tmp.path().join("bin/tapirun");
        ensure!(
            checksum(&bin)? == kit["binary_sha256"]
                && bin.metadata()?.permissions().mode() & 0o111 != 0
        );
        let bytes = fs::read(&bin)?;
        platform(target, &bytes)?;
        stamped(&bytes, &catalog["audit"])?;
        let mut files = documents(sources.path())?;
        files.extend(records(dir, &DATA[..2]));
        for name in DEMOS {
            if name.ends_with(".apk") || target.starts_with("macos") {
                let sha = checksum(&dir.join(name))?;
                ensure!(
                    bytes.windows(sha.len()).any(|s| s == sha.as_bytes()),
                    "Unpinned sample in {target}"
                );
                files.insert(format!("share/tapirun/{name}"), dir.join(name));
            }
        }
        for (dest, original) in &files {
            ensure!(checksum(&tmp.path().join(dest))? == checksum(original)?);
        }
        files.insert("bin/tapirun".to_owned(), bin);
        ensure!(relative(tmp.path())? == files.into_keys().collect::<Vec<_>>());
    }
    Ok(
        json!({"key_sha256":fingerprint,"signed_files":expected().len()+1,"targets":TARGETS,"audit":catalog["audit"],"verified":true}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn public_crates_and_kit_share_the_apache_license() -> Result<()> {
        let root = workspace()?;
        let license = env!("CARGO_PKG_LICENSE");
        assert_eq!(license, "Apache-2.0");
        let files = fs::read_to_string(root.join("distribution/public.txt"))?;
        for path in files.lines().filter(|p| p.ends_with("/Cargo.toml")) {
            let manifest = toml::from_str::<toml::Value>(&fs::read_to_string(root.join(path))?)?;
            assert_eq!(
                manifest["package"]["license"].as_str(),
                Some(license),
                "{path}"
            );
        }

        let tmp = tempfile::tempdir()?;
        let tree = tmp.path().join("sources");
        source::stage(&root, &tree)?;
        let docs = records(&tree, &DOCS);
        let tar = archive(tmp.path(), "macos-arm64", &docs)?;
        let dest = tempfile::tempdir()?;
        unpack(&tmp.path().join(tar), dest.path(), "macos-arm64")?;
        for name in ["LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md"] {
            let original = fs::read(root.join("distribution").join(name))?;
            assert!(!original.is_empty());
            assert_eq!(fs::read(dest.path().join(name))?, original, "{name}");
        }
        Ok(())
    }

    #[test]
    fn refuses_ambiguous_names_links_and_secret_markers() -> Result<()> {
        for bad in [
            "",
            "../drop",
            "/absolute",
            "a/../b",
            "./x",
            "a/./b",
            "a//b",
            "a/",
            "a\\b",
            "x%2ffile",
            "a?",
            "a b",
        ] {
            assert!(!safe(bad), "accepted {bad}");
        }
        let tmp = tempfile::tempdir()?;
        let p = tmp.path();
        let data = p.join("proof");
        write(&data, "sample")?;
        symlink(&data, p.join("link"))?;
        assert!(relative(p).is_err());
        assert!(write(&data, "changed").is_err());
        assert_eq!(fs::read(data)?, b"sample");
        let marker = ["Bearer ", &"a".repeat(48)].concat();
        for secret in [
            marker,
            ["github", "_pat_", &"z".repeat(45)].concat(),
            ["/", "Users", "/tester", "/work"].concat(),
        ] {
            let bytes = [&[0xff, 0][..], secret.as_bytes(), &[0x80]].concat();
            assert!(source::inspect_binary(&bytes).is_err());
        }
        source::inspect_binary(b"tapirun 1.0.0")?;
        Ok(())
    }
    #[test]
    fn linux_binaries_keep_the_documented_glibc_floor() -> Result<()> {
        assert!(supports_glibc_2_28(b"\0GLIBC_2.2.5\0GLIBC_2.28\0\xff")?);
        assert!(!supports_glibc_2_28(b"\0GLIBC_2.17\0GLIBC_2.34\0\xff")?);
        Ok(())
    }
    #[test]
    fn extraction_refuses_aliases_and_wrong_archives() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let p = tmp.path();
        write(&p.join("one"), "data")?;
        let archive = p.join(archive(p, "sources", &records(p, &["one"]))?);
        let dest = tempfile::tempdir()?;
        assert!(unpack(&archive, dest.path(), "linux-arm64").is_err());
        unpack(&archive, dest.path(), "sources")?;
        assert!(unpack(&archive, dest.path(), "sources").is_err());
        let aliases = ["Test", "test"]
            .into_iter()
            .map(|name| (name.into(), p.join("one")))
            .collect();
        let duplicate = p.join(super::archive(p, "linux-arm64", &aliases)?);
        assert!(unpack(&duplicate, dest.path(), "linux-arm64").is_err());
        Ok(())
    }
    #[test]
    #[ignore = "requires TAPIRUN_CANDIDATE_DIR and TAPIRUN_CANDIDATE_FINGERPRINT"]
    fn altered_distribution_cannot_verify() -> Result<()> {
        let source = PathBuf::from(std::env::var("TAPIRUN_CANDIDATE_DIR")?);
        let pin = std::env::var("TAPIRUN_CANDIDATE_FINGERPRINT")?;
        verify(&source, &pin)?;
        let scratch = tempfile::tempdir()?;
        let dir = scratch.path();
        for name in relative(&source)? {
            fs::copy(source.join(&name), dir.join(name))?;
        }
        ensure!(verify(dir, &"0".repeat(64)).is_err());
        let extra = dir.join("extra");
        write(&extra, "unexpected")?;
        ensure!(verify(dir, &pin).is_err());
        fs::remove_file(extra)?;
        let sig = dir.join("Sentiers.apk.sig");
        fs::remove_file(&sig)?;
        ensure!(verify(dir, &pin).is_err());
        fs::copy(source.join("Sentiers.apk.sig"), &sig)?;
        let apk = dir.join("Sentiers.apk");
        fs::OpenOptions::new()
            .append(true)
            .open(&apk)?
            .write_all(&[1])?;
        ensure!(
            verify(dir, &pin)
                .unwrap_err()
                .to_string()
                .contains("Signature verification for Sentiers.apk")
        );
        fs::copy(source.join("Sentiers.apk"), &apk)?;
        let mut bytes = fs::read(&sig)?;
        bytes[0] ^= 1;
        fs::write(&sig, bytes)?;
        ensure!(
            verify(dir, &pin)
                .unwrap_err()
                .to_string()
                .contains("Signature verification for Sentiers.apk")
        );
        verify(&source, &pin)?;
        Ok(())
    }
}
