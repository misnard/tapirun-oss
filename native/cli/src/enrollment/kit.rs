//! Verify the pinned installer, release and platform bundle before reading
//! the one-use invitation secret. A checkout without a stamped revision
//! cannot attest that it matches a signed kit.
use super::{digest, unique_json};
use crate::{Error, Result, mcp::guest};
use rustls_pki_types::{SubjectPublicKeyInfoDer, pem::PemObject};
use serde_json::{Value, json};
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use webpki::RawPublicKeyEntity;

const MIB: u64 = 1024 * 1024;
pub fn invalid() -> Error {
    Error::new(
        "unverified_kit",
        "Verify the launcher, fingerprint and kit revision.",
        409,
    )
}
pub(super) fn read(folder: &Path, name: &str, limit: u64) -> Result<Vec<u8>> {
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(folder.join(name))?;
    let st = file.metadata()?;
    if !st.is_file() || st.mode() & 0o022 != 0 || !(1..=limit).contains(&st.len()) {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    file.take(st.len() + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != st.len() {
        return Err(invalid());
    }
    Ok(bytes)
}

pub(super) struct Distribution<'a> {
    root: &'a Path,
    key: SubjectPublicKeyInfoDer<'static>,
    pub pem: Vec<u8>,
}
impl<'a> Distribution<'a> {
    pub fn new(folder: &'a Path, pin: &str) -> Result<Self> {
        if folder.is_symlink() || !folder.is_dir() {
            return Err(invalid());
        }
        let pem = read(folder, "tapirun.pub", 8192)?;
        if digest(&pem) != pin {
            return Err(invalid());
        }
        let key = SubjectPublicKeyInfoDer::from_pem_slice(&pem).map_err(|_| invalid())?;
        Ok(Self {
            root: folder,
            key,
            pem,
        })
    }

    pub fn signed(&self, name: &str, limit: u64) -> Result<(Vec<u8>, Vec<u8>)> {
        let signature = read(self.root, &format!("{name}.sig"), 1024)?;
        let bytes = read(self.root, name, limit)?;
        RawPublicKeyEntity::try_from(&self.key)
            .map_err(|_| invalid())?
            .verify_signature(webpki::ring::RSA_PKCS1_2048_8192_SHA256, &bytes, &signature)
            .map_err(|_| invalid())?;
        Ok((bytes, signature))
    }
}

pub(super) fn normalize(policy: &mut Value) -> Result<()> {
    let fields = policy.as_object_mut().ok_or_else(invalid)?;
    fields.entry("role").or_insert(json!("developer"));
    fields.entry("permissions").or_insert(json!(super::RIGHTS));
    fields.entry("projects").or_insert(json!([]));
    guest::policy_origin(policy)?;
    Ok(())
}

pub fn verify(folder: &Path, pin: &str, origin: Option<&str>) -> Result<Value> {
    let policy = (|| {
        let revision = option_env!("TAPIRUN_BUILD_REVISION").ok_or_else(invalid)?;
        let dist = Distribution::new(folder, pin)?;
        let (catalog, _) = dist.signed("catalog.json", MIB)?;
        let data = unique_json(&catalog).ok_or_else(invalid)?;
        let mut policy = unique_json(&read(folder, "invitation.json", MIB)?).ok_or_else(invalid)?;
        normalize(&mut policy)?;
        let version = env!("CARGO_PKG_VERSION");
        if data["revision"] != revision
            || data["recipe_revision"] != revision
            || policy["revision"] != revision
            || data["version"] != version
            || data["key_sha256"] != pin
            || data["installer_sha256"] != digest(dist.signed("tapirun", 16 * MIB)?.0)
        {
            return Err(invalid());
        }
        let system = std::env::consts::OS;
        let arch = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            other => other,
        };
        let name = format!("tapirun-{version}-{system}-{arch}.zip");
        let mut matches = data["bundles"]
            .as_array()
            .ok_or_else(invalid)?
            .iter()
            .filter(|b| b["file"] == name);
        let bundle = matches.next().ok_or_else(invalid)?;
        if matches.next().is_some() || bundle["sha256"] != digest(dist.signed(&name, 512 * MIB)?.0)
        {
            return Err(invalid());
        }
        Ok(policy)
    })()
    .map_err(|_| invalid())?;
    if policy["origin"].as_str() != origin {
        return Err(Error::new(
            "unexpected_origin",
            "Specify the confirmed client origin with --url.",
            403,
        ));
    }
    Ok(policy)
}
