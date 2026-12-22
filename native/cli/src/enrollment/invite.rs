//! Prepare a one-use kit from a complete, verified release. A lost POST
//! response is reconciled by withdrawing only the fresh public invitation ID.
use super::{RIGHTS, digest, invalid, kit, private, save_key, unique_json};
use crate::{Args, Client, Error, Result, client};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use regex::Regex;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustix::fs::{CWD, RenameFlags, renameat_with};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf, absolute};
use std::sync::LazyLock;
use tapirun_artifact::hex;

const TARGETS: [&str; 3] = ["linux-arm64", "linux-x86_64", "macos-arm64"];
const MIB: u64 = 1024 * 1024;

#[derive(clap::Args)]
pub struct Offer {
    #[arg(long)]
    name: String,
    #[arg(long)]
    client_origin: String,
    #[arg(long)]
    packages: PathBuf,
    #[arg(long)]
    fingerprint: String,
    #[arg(long)]
    code_file: PathBuf,
    #[arg(long, default_value_t = 3600)]
    lifetime: u64,
    #[arg(long, default_value_t = 3600)]
    expires_in: u64,
    #[arg(long,value_parser=TARGETS)]
    target: Option<String>,
}

fn unverified() -> Error {
    Error::new(
        "unverified_distribution",
        "Check the installer catalog, signatures and pinned public key.",
        409,
    )
}

fn write(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

struct Kit<'a> {
    source: kit::Distribution<'a>,
    target: &'a Path,
    sums: BTreeMap<String, String>,
}

impl Kit<'_> {
    fn signed(&mut self, name: &str, limit: u64, publish: bool) -> Result<Vec<u8>> {
        let (data, signature) = self.source.signed(name, limit)?;
        // The distribution service accepts RSA keys of 3072 bits or larger.
        if signature.len() < 384 {
            return Err(unverified());
        }
        let sig_name = format!("{name}.sig");
        self.sums.insert(name.to_string(), digest(&data));
        self.sums.insert(sig_name, digest(&signature));
        if publish {
            let launcher = name == "installer.py";
            let dest = if launcher { "tapirun" } else { name };
            write(
                &self.target.join(dest),
                &data,
                if launcher { 0o700 } else { 0o600 },
            )?;
            write(&self.target.join(format!("{dest}.sig")), &signature, 0o600)?;
        }
        Ok(data)
    }

    fn verify(&mut self, platform: Option<&str>) -> Result<String> {
        static VERSION: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[1-9][0-9]*)?$").unwrap());
        static REVISION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-f0-9]{40}$").unwrap());
        let pin = digest(&self.source.pem);
        write(&self.target.join("tapirun.pub"), &self.source.pem, 0o600)?;
        self.sums.insert("tapirun.pub".into(), pin.clone());
        let info = unique_json(&self.signed("catalog.json", MIB, true)?).ok_or_else(unverified)?;
        let version = info["version"].as_str().ok_or_else(unverified)?;
        let revision = info["revision"].as_str().ok_or_else(unverified)?;
        let bundles = info["bundles"].as_array().ok_or_else(unverified)?;
        if info["format"] != 1
            || info["key_sha256"] != pin
            || !VERSION.is_match(version)
            || !REVISION.is_match(revision)
            || !REVISION.is_match(info["recipe_revision"].as_str().unwrap_or_default())
            || bundles.len() != TARGETS.len()
            || info["installer_sha256"] != digest(self.signed("installer.py", 16 * MIB, true)?)
        {
            return Err(unverified());
        }
        let mut seen = HashSet::new();
        for bundle in bundles {
            let target = bundle["target"].as_str().ok_or_else(unverified)?;
            let base = format!("tapirun-{version}-{target}");
            let name = format!("{base}.zip");
            let inventory = format!("{base}.json");
            if !TARGETS.contains(&target)
                || !seen.insert(target)
                || bundle["file"] != name
                || bundle["inventory"] != inventory
                || bundle["python"]
                    != if target == "macos-arm64" {
                        "3.12"
                    } else {
                        "3.13"
                    }
            {
                return Err(unverified());
            }
            let bytes = self.signed(
                &name,
                512 * MIB,
                platform.is_none_or(|selected| selected == target),
            )?;
            if bundle["bytes"] != bytes.len() || bundle["sha256"] != digest(bytes) {
                return Err(unverified());
            }
            let record =
                unique_json(&self.signed(&inventory, MIB, false)?).ok_or_else(unverified)?;
            if ["format", "version", "revision", "recipe_revision"]
                .iter()
                .any(|k| record[*k] != info[*k])
                || record["target"] != target
                || record["python"] != bundle["python"]
            {
                return Err(unverified());
            }
        }
        let sums = self
            .sums
            .iter()
            .map(|(name, sha)| format!("{sha}  {name}\n"))
            .collect::<String>();
        if self.signed("SHA256SUMS", MIB, false)? != sums.as_bytes() {
            return Err(unverified());
        }
        if !(version.starts_with("0.9.") || version.starts_with("1.0."))
            || info["recipe_revision"] != revision
        {
            return Err(Error::bad(
                "release_mismatch",
                "Use a signed Tapirun agent release.",
            ));
        }
        Ok(revision.to_owned())
    }
}

impl Offer {
    fn validate(&self) -> Result<()> {
        static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[\w .@+-]{1,80}$").unwrap());
        static ORIGIN: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^http://127\.0\.0\.1:[1-9][0-9]{0,4}$").unwrap());
        if !NAME.is_match(&self.name)
            || !ORIGIN.is_match(&self.client_origin)
            || client::endpoint(&self.client_origin).is_err()
            || !(60..=86400).contains(&self.lifetime)
            || !(60..=86400).contains(&self.expires_in)
        {
            return Err(Error::invalid(
                "Check invitation name, lifetime and loopback origin.",
            ));
        }
        Ok(())
    }

    pub fn execute(&self, args: &Args) -> Result<Value> {
        let separate = || {
            Error::bad(
                "separate_code",
                "Choose --output and a separate private --code-file.",
            )
        };
        let destination = args.output.as_deref().ok_or_else(separate)?;
        let output = absolute(destination)?;
        if absolute(&self.code_file)?.starts_with(&output) {
            return Err(separate());
        }
        self.validate()?;
        if output.is_symlink() || output.try_exists()? {
            return Err(Error::new(
                "file_exists",
                "Use a new private destination.",
                409,
            ));
        }
        let parent = output.parent().ok_or_else(separate)?;
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
        let stage = tempfile::Builder::new()
            .prefix(".tapirun-")
            .tempdir_in(parent)?;
        fs::set_permissions(
            stage.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )?;
        let source =
            kit::Distribution::new(&self.packages, &self.fingerprint).map_err(|_| unverified())?;
        let revision = Kit {
            source,
            target: stage.path(),
            sums: BTreeMap::new(),
        }
        .verify(self.target.as_deref())
        .map_err(|e| {
            if e.code == "release_mismatch" {
                e
            } else {
                unverified()
            }
        })?;

        let admin = Client::load(args.url.as_deref())?;
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed)
            .map_err(|_| Error::bad("local_error", "Unable to generate an invitation."))?;
        let key = Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|_| invalid())?;
        let code = URL_SAFE_NO_PAD.encode(seed);
        let public = key.public_key().as_ref();
        let id = &digest(public)[..32];
        let offer = json!({"name":self.name,"origin":self.client_origin,"public_key":hex(public),"revision":revision,"lifetime":self.lifetime,"expires_in":self.expires_in});
        save_key(&self.code_file, &code)?;

        let mut acknowledged = false;
        let result = (|| {
            let reply = admin.post("agent-invitations", offer.clone())?;
            acknowledged = true;
            let mut policy = reply.clone();
            kit::normalize(&mut policy)?;
            if policy["invitation"] != id
                || !offer
                    .as_object()
                    .unwrap()
                    .iter()
                    .all(|(key, value)| policy[key] == *value)
            {
                return Err(invalid());
            }
            client::store(&stage.path().join("invitation.json"), &reply)?;
            renameat_with(CWD, stage.path(), CWD, &output, RenameFlags::NOREPLACE)
                .map_err(std::io::Error::from)?;
            let _ = stage.keep();
            Ok(
                json!({"folder":destination,"invitation":id,"expires_at":policy["expires_at"],"team":policy["team"],"origin":self.client_origin,"lifetime":self.lifetime,"permissions":RIGHTS}),
            )
        })();
        result.map_err(|error| {
            let rejected = !acknowledged && (400..500).contains(&error.status);
            let withdrawn = !rejected
                && admin
                    .delete(&format!("invitations/{id}"))
                    .is_ok_and(|value| value == json!({"withdrawn":true}));
            if !private(&self.code_file).is_ok_and(|current| current == format!("{code}\n"))
                || fs::remove_file(&self.code_file).is_err()
            {
                return Error::new(
                    "invitation_failed",
                    format!("Check invitation {id} and remove the private code before retrying."),
                    409,
                );
            }
            if rejected {
                return error;
            }
            let message = if withdrawn {
                format!("Invitation {id} withdrawn. Prepare a new invitation.")
            } else {
                format!("Check and withdraw invitation {id} before retrying.")
            };
            Error::new("invitation_failed", message, 409)
        })
    }
}
