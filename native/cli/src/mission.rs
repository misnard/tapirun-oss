//! Durable mission commands. Only send the declared source edits, never an
//! unvalidated local document. Verify proposals before publishing them.
use crate::client::expand;
use crate::{Args, Client, Error, Result, json_response, session_id};
use clap::Subcommand;
use reqwest::Method;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, DirBuilder};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf, absolute};
use tapirun_artifact::{checksum, hex, read_file};

#[derive(Subcommand)]
pub enum Mission {
    /// List the missions, most recent first.
    List,
    /// Download the evidence of a mission.
    #[command(hide = true)]
    Collect { id: String },
    /// Download the evidence of a mission and check it.
    #[command(hide = true)]
    Review {
        #[arg(long, conflicts_with = "project")]
        mission: Option<String>,
        #[arg(long)]
        project: Option<String>,
    },
    /// Send a source correction to a mission.
    #[command(hide = true)]
    Repair { id: String, proposal: PathBuf },
    /// Export a proposed correction.
    #[command(hide = true)]
    Proposal {
        id: String,
        #[arg(long)]
        attempt: i32,
    },
    /// Show the progress of a mission.
    Show {
        /// Mission ID, as shown by 'tapirun mission list'.
        id: String,
    },
    /// Cancel a mission.
    #[command(hide = true)]
    Cancel { id: String },
    /// Read the approved source of a mission.
    #[command(hide = true)]
    Source {
        id: String,
        #[arg(value_parser=["ios","android","vm"])]
        provider: String,
        path: String,
        #[arg(long, default_value = "")]
        search: String,
        #[arg(long, default_value_t = 1)]
        line: i32,
        #[arg(long, default_value_t = 5)]
        context: i32,
        #[arg(long)]
        attempt: Option<i32>,
    },
    /// Start a mission on an approved project.
    #[command(hide = true)]
    Start {
        project: String,
        #[arg(long,required=true,value_parser=["ios","android","vm"])]
        provider: Vec<String>,
        #[arg(long)]
        reason: String,
        #[arg(long, default_value = "default")]
        reference: String,
        #[arg(long)]
        seconds: Option<u32>,
        #[arg(long)]
        minutes: Option<u32>,
        #[arg(long)]
        attempts: Option<u32>,
        #[arg(long)]
        wait: Option<u32>,
    },
}

impl Mission {
    pub fn execute(&self, client: &Client, args: &Args) -> Result<Value> {
        match self {
            Self::List => client.get("missions"),
            Self::Collect { id } => {
                let detail = crate::mcp::results::detail(client, session_id(id)?)?;
                crate::mcp::results::collect(client, &detail, args.output.as_deref(), false)
            }
            Self::Review { mission, project } => crate::mcp::results::review_mission(
                client,
                mission.as_deref(),
                project.as_deref(),
                args.output.as_deref(),
            ),
            Self::Repair { id, proposal } => repair(client, session_id(id)?, proposal),
            Self::Proposal { id, attempt } => {
                export(client, session_id(id)?, *attempt, args.output.as_deref())
            }
            Self::Show { id } => client.get(&format!("missions/{}", session_id(id)?)),
            Self::Cancel { id } => {
                client.post(&format!("missions/{}/cancel", session_id(id)?), Value::Null)
            }
            Self::Source {
                id,
                provider,
                path,
                search,
                line,
                context,
                attempt,
            } => {
                let mut req = client
                    .request(Method::GET, &format!("missions/{}/source", session_id(id)?))
                    .query(&[("provider", provider), ("path", path), ("search", search)])
                    .query(&[("line", line), ("context", context)]);
                if let Some(n) = attempt {
                    req = req.query(&[("attempt", n)]);
                }
                json_response(req)
            }
            Self::Start {
                project,
                provider,
                reason,
                reference,
                seconds,
                minutes,
                attempts,
                wait,
            } => {
                session_id(project)?;
                if !(1..=3).contains(&provider.len())
                    || !(1..=400).contains(&reason.chars().count())
                    || !(1..=80).contains(&reference.len())
                    || !reference
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
                {
                    return Err(Error::invalid("Invalid mission parameters."));
                }
                let params = [
                    ("seconds", seconds, 1800, 1, 14400),
                    ("minutes", minutes, 20, 1, 240),
                    ("attempts", attempts, 3, 1, 5),
                    ("wait", wait, 120, 0, 600),
                ];
                let mut limits = Value::Null;
                if params.iter().any(|p| p.1.is_some()) {
                    let available = client.get("projects")?;
                    let approved = available["projects"]
                        .as_array()
                        .and_then(|list| list.iter().find(|p| p["id"] == *project));
                    for (key, value, default, min, max) in params {
                        let n = value
                            .map(u64::from)
                            .or_else(|| approved.and_then(|p| p["limits"][key].as_u64()))
                            .unwrap_or(default);
                        if !(min..=max).contains(&n) {
                            return Err(Error::invalid("Invalid mission limits."));
                        }
                        limits[key] = json!(n);
                    }
                }
                let spec = json!({
                    "project": project,
                    "providers": provider,
                    "reason": reason,
                    "reference": reference,
                    "limits": limits,
                });
                client.post("missions", spec)
            }
        }
    }
}

fn repair(client: &Client, mid: &str, file: &Path) -> Result<Value> {
    let invalid = || Error::invalid("Invalid repair proposal.");
    let proposal: Value = serde_json::from_reader(read_file(file)?).map_err(|_| invalid())?;
    submit_repair(client, mid, proposal)
}

pub fn submit_repair(client: &Client, mid: &str, proposal: Value) -> Result<Value> {
    let invalid = || Error::invalid("Invalid repair proposal.");
    let edits = proposal["edits"].as_array().ok_or_else(invalid)?;
    if proposal.as_object().is_none_or(|obj| obj.len() != 3)
        || !matches!(proposal["attempt"].as_u64(), Some(1..=5))
        || proposal["reason"]
            .as_str()
            .is_none_or(|s| !(1..=400).contains(&s.chars().count()))
        || !(1..=20).contains(&edits.len())
    {
        return Err(invalid());
    }
    for edit in edits {
        let path = edit["path"].as_str().ok_or_else(invalid)?;
        if edit.as_object().is_none_or(|obj| obj.len() != 4)
            || !matches!(edit["provider"].as_str(), Some("ios" | "android" | "vm"))
            || !(1..=220).contains(&path.len())
            || !path
                .as_bytes()
                .first()
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            || !path
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.+/-".contains(&c))
            || edit["before"]
                .as_str()
                .is_none_or(|s| !(1..=12000).contains(&s.chars().count()))
            || edit["after"]
                .as_str()
                .is_none_or(|s| s.chars().count() > 12000)
        {
            return Err(invalid());
        }
    }
    client.post(&format!("missions/{mid}/repair"), proposal)
}

pub fn export(
    client: &Client,
    mid: &str,
    attempt: i32,
    destination: Option<&Path>,
) -> Result<Value> {
    if !(2..=5).contains(&attempt) {
        return Err(Error::bad(
            "invalid_attempt",
            "Choose a repair attempt between 2 and 5.",
        ));
    }
    let mut data = client.get(&format!("missions/{mid}/proposals/{attempt}"))?;
    let invalid = || Error::invalid_response("Invalid proposal receipt.");
    let receipt = data.as_object_mut().ok_or_else(invalid)?;
    let diff = receipt.remove("diff").ok_or_else(invalid)?;
    let diff = diff
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(invalid)?;
    let digest = |s: &str| {
        s.len() == 64
            && s.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    };
    let hash = hex(&Sha256::digest(diff.as_bytes()));
    if receipt.len() != 6
        || !matches!(
            receipt.get("status").and_then(Value::as_str),
            Some("unverified" | "failed" | "passed")
        )
        || !receipt
            .get("revision")
            .and_then(Value::as_str)
            .is_some_and(digest)
        || !receipt
            .get("sha256")
            .and_then(Value::as_str)
            .is_some_and(digest)
    {
        return Err(invalid());
    }
    if receipt.get("mission").and_then(Value::as_str) != Some(mid)
        || receipt.get("attempt").and_then(Value::as_i64) != Some(attempt as i64)
        || receipt.get("bytes").and_then(Value::as_u64) != Some(diff.len() as u64)
        || receipt["sha256"] != hash
    {
        return Err(Error::new(
            "checksum_mismatch",
            "Check the proposed revision and its SHA-256.",
            502,
        ));
    }

    let dir = result_folder(client, mid, destination)?;
    let path = dir.join(format!("proposal-{attempt}-{}.diff", &hash[..12]));
    publish(&path, diff.as_bytes())?;
    receipt.insert("local".into(), json!(path));
    Ok(data)
}

pub fn result_folder(client: &Client, mid: &str, destination: Option<&Path>) -> Result<PathBuf> {
    let dir = absolute(match destination {
        Some(path) => expand(path),
        None => client.output_dir(mid)?,
    })?;
    DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    let props = dir.symlink_metadata()?;
    let uid = rustix::process::getuid().as_raw();
    if !props.is_dir() || props.uid() != uid || props.mode() & 0o077 != 0 {
        return Err(Error::new(
            "private_folder",
            "Select a private result folder (0700).",
            403,
        ));
    }
    Ok(dir)
}

pub fn publish(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| Error::invalid("Invalid result path."))?;
    let uid = rustix::process::getuid().as_raw();
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    match fs::hard_link(temp.path(), path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let denied = || Error::bad("private_file", "Use a private 0600 file.");
            let mut existing = read_file(path).map_err(|_| denied())?;
            let props = existing.metadata()?;
            if props.uid() != uid || props.nlink() != 1 || props.mode() & 0o077 != 0 {
                return Err(denied());
            }
            if props.len() != bytes.len() as u64
                || checksum(&mut existing)? != hex(&Sha256::digest(bytes))
            {
                return Err(Error::new(
                    "file_exists",
                    "Choose a fresh destination.",
                    409,
                ));
            }
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}
