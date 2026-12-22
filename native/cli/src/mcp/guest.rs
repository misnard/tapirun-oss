//! Activate an already enrolled guest. Joining and revoking a signed kit are
//! distinct operations. Never discover guest credentials in the environment.
use crate::{Client, Error, Result, session_id};
use regex::Regex;
use rustix::fs::{Mode, OFlags, open, openat};
use serde_json::{Value, json};
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, absolute};
use std::sync::LazyLock;

pub const TOOLS: &[&str] = &[
    "tapirun_identity",
    "tapirun_capacity",
    "tapirun_results",
    "tapirun_first_result",
    "tapirun_projects",
    "tapirun_missions",
    "tapirun_start_mission",
    "tapirun_mission",
    "tapirun_source",
    "tapirun_repair",
    "tapirun_cancel_mission",
];

pub static GUIDE: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("guide.json")).expect("embedded workspace guide")
});

const FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);

fn mismatch() -> Error {
    Error::new(
        "profile_mismatch",
        "Check the guest profile and origin.",
        403,
    )
}

fn read(folder: &File, name: &str, limit: u64) -> Result<Vec<u8>> {
    let invalid = || Error::bad("private_file", "Use a private 0600 file.");
    let file = File::from(openat(folder, name, FLAGS, Mode::empty()).map_err(|_| invalid())?);
    let st = file.metadata().map_err(|_| invalid())?;
    if !st.is_file()
        || st.uid() != rustix::process::getuid().as_raw()
        || st.mode() & 0o077 != 0
        || st.nlink() != 1
        || st.len() > limit
    {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid())?;
    if bytes.len() as u64 != st.len() {
        return Err(invalid());
    }
    Ok(bytes)
}

fn digest(value: &Value, length: usize) -> bool {
    value.as_str().is_some_and(|s| {
        s.len() == length
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

pub(crate) fn policy_origin(policy: &Value) -> Result<&str> {
    static ORIGIN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(?:http://127\.0\.0\.1:[1-9][0-9]{0,4}|https://[a-z0-9.-]+(?::[1-9][0-9]{0,4})?)$",
        )
        .unwrap()
    });
    static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[\w .@+-]{1,80}$").unwrap());
    let origin = policy["origin"].as_str().ok_or_else(mismatch)?;
    let fields = [
        "name",
        "origin",
        "public_key",
        "revision",
        "lifetime",
        "expires_in",
        "invitation",
        "organization",
        "team",
        "role",
        "permissions",
        "expires_at",
        "projects",
    ];
    let invalid = !ORIGIN.is_match(origin)
        || crate::client::endpoint(origin).is_err()
        || policy
            .as_object()
            .is_none_or(|obj| obj.keys().any(|key| !fields.contains(&key.as_str())))
        || ["name", "team"]
            .iter()
            .any(|key| policy[key].as_str().is_none_or(|s| !NAME.is_match(s)))
        || ["lifetime", "expires_in"]
            .iter()
            .any(|key| !matches!(policy[key].as_u64(), Some(60..=86400)))
        || !digest(&policy["public_key"], 64)
        || !digest(&policy["revision"], 40)
        || !policy["expires_at"].is_i64()
        || policy.get("role").is_some_and(|v| v != "developer")
        || policy
            .get("permissions")
            .is_some_and(|p| p != &json!(["artifacts", "read", "run"]))
        || policy.get("projects").is_some_and(|v| {
            v.as_array().is_none_or(|ids| {
                ids.len() > 50
                    || ids
                        .iter()
                        .any(|id| session_id(id.as_str().unwrap_or_default()).is_err())
            })
        })
        || ["invitation", "organization"]
            .iter()
            .any(|key| session_id(policy[key].as_str().unwrap_or_default()).is_err());
    if invalid {
        return Err(mismatch());
    }
    Ok(origin)
}

pub(crate) fn validate_receipt(policy: &Value, receipt: &Value) -> Result<()> {
    let invalid = receipt.as_object().is_none_or(|fields| fields.len() != 7)
        || ["origin", "invitation", "organization", "revision"]
            .iter()
            .any(|key| policy[key] != receipt[key])
        || ["user", "key"]
            .iter()
            .any(|key| session_id(receipt[key].as_str().unwrap_or_default()).is_err())
        || !receipt["expires_at"].is_number();
    if invalid {
        return Err(mismatch());
    }
    Ok(())
}

pub fn activate(root: &Path, url: Option<&str>) -> Result<Client> {
    let private = || {
        Error::bad(
            "private_directory",
            "Use a private directory owned by this user (0700).",
        )
    };
    let root = absolute(root)?;
    let folder =
        File::from(open(&root, FLAGS | OFlags::DIRECTORY, Mode::empty()).map_err(|_| private())?);
    let st = folder.metadata().map_err(|_| private())?;
    if st.uid() != rustix::process::getuid().as_raw() || st.mode() & 0o077 != 0 {
        return Err(private());
    }
    let state: Value = serde_json::from_slice(&read(&folder, "access.json", 1024 * 1024)?)
        .map_err(|_| mismatch())?;
    let origin = policy_origin(&state["policy"])?;
    if state["revoked"] == true || url.is_some_and(|value| value != origin) {
        return Err(mismatch());
    }
    validate_receipt(&state["policy"], &state["receipt"])?;
    let key = read(&folder, "service.key", 1024)?;
    let key = std::str::from_utf8(&key).map_err(|_| mismatch())?.trim();
    if !(32..=128).contains(&key.len())
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return Err(mismatch());
    }
    check_output(&root.join("results"))?;
    Client::guest(origin, key, root)
}

pub fn check_output(dir: &Path) -> Result<()> {
    match dir.symlink_metadata() {
        Ok(st)
            if st.is_dir()
                && st.uid() == rustix::process::getuid().as_raw()
                && st.mode() & 0o077 == 0 =>
        {
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(Error::bad(
            "private_directory",
            "Use a private directory owned by this user (0700).",
        )),
    }
}

pub fn sanitize(error: Error) -> Error {
    match error.code.as_str() {
        "local_error" => Error::bad("local_file", "Check access to the private results folder."),
        _ => error,
    }
}
