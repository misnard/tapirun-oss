//! Commands are issued exactly once. Only output pages may be polled.
use crate::client::send;
use crate::{Client, Error, Result, json_response, session_id};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE},
};
use clap::Subcommand;
use reqwest::Method;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use tapirun_artifact::hex;

const MIB: usize = 1024 * 1024;
const MAX: usize = 16 * MIB;

#[derive(Subcommand)]
pub enum Command {
    Status,
    Exec {
        #[arg(long, default_value = "/work")]
        cwd: String,
        #[arg(long)]
        env: Vec<String>,
        #[arg(long, default_value_t = 60)]
        timeout: u32,
        #[arg(long,default_value_t=MIB)]
        limit: usize,
        #[arg(long)]
        stdin: bool,
        #[arg(long)]
        detach: bool,
        #[arg(trailing_var_arg=true,num_args=1..)]
        argv: Vec<String>,
    },
    Wait {
        job: String,
    },
    Cancel {
        job: String,
    },
    Output {
        job: String,
        #[arg(long, default_value_t = 0)]
        out: usize,
        #[arg(long, default_value_t = 0)]
        err: usize,
    },
    Upload {
        source: PathBuf,
        path: String,
    },
    Download {
        path: String,
        destination: PathBuf,
    },
    Snapshot,
    Restore {
        checkpoint: String,
    },
}

fn guest_path(path: &str) -> Result<()> {
    if path.chars().count() > 1024
        || !path.starts_with("/work/")
        || path.bytes().any(|c| c.is_ascii_control() || c == b'\\')
        || path[6..].split('/').any(|p| matches!(p, "" | "." | ".."))
    {
        return Err(Error::invalid(
            "Value error, Expected a canonical guest path below /work.",
        ));
    }
    Ok(())
}

pub fn shell(client: &Client, sid: &str, line: &str, timeout: u32) -> Result<Value> {
    Command::Exec {
        cwd: "/work".into(),
        env: Vec::new(),
        timeout,
        limit: MIB,
        stdin: false,
        detach: false,
        argv: vec!["/bin/sh".into(), "-c".into(), line.into()],
    }
    .execute(client, sid)
}

pub(crate) fn page(
    client: &Client,
    route: &str,
    job: &str,
    out: usize,
    err: usize,
    wait: usize,
) -> Result<Value> {
    json_response(
        client
            .request(
                Method::GET,
                &format!("{route}/commands/{}", session_id(job)?),
            )
            .query(&[("out", out), ("err", err), ("wait", wait)]),
    )
}

fn wait_for_exit(client: &Client, route: &str, job: &str) -> Result<Value> {
    let mut streams = [Vec::new(), Vec::new()];
    let names = ["stdout", "stderr"];
    let broken = || Error::invalid_response("Invalid command stream.");
    loop {
        let data = page(client, route, job, streams[0].len(), streams[1].len(), 1)?;
        let info = &data["command"];
        if info["id"] != job {
            return Err(Error::invalid_response("Unexpected command identifier."));
        }
        for (i, key) in names.iter().enumerate() {
            let chunk = STANDARD
                .decode(data[format!("{key}_b64")].as_str().ok_or_else(broken)?)
                .map_err(|_| broken())?;
            if data[format!("{key}_next")] != streams[i].len() + chunk.len()
                || streams[0].len() + streams[1].len() + chunk.len() > MAX
            {
                return Err(broken());
            }
            streams[i].extend_from_slice(&chunk);
        }
        if data["done"].as_bool().ok_or_else(broken)? {
            if info["status"] != "exited" {
                return Err(Error::new(
                    info["error"].as_str().unwrap_or("outcome_unknown"),
                    "Command failed or outcome unknown. Inspect the lease before retrying.",
                    502,
                ));
            }
            let mut result = json!({"id":job,"code":info["code"].as_i64().ok_or_else(broken)?});
            for key in ["timed_out", "truncated", "cancelled"] {
                result[key] = json!(info[key].as_bool().ok_or_else(broken)?);
            }
            for (key, bytes) in names.into_iter().zip(streams) {
                match String::from_utf8(bytes) {
                    Ok(text) => result[key] = Value::String(text),
                    Err(err) => {
                        result[format!("{key}_b64")] =
                            Value::String(STANDARD.encode(err.as_bytes()))
                    }
                }
            }
            return Ok(result);
        }
    }
}

impl Command {
    pub fn execute(&self, client: &Client, sid: &str) -> Result<Value> {
        self.execute_with_input(client, sid, &mut io::stdin())
    }

    pub(crate) fn execute_with_input(
        &self,
        client: &Client,
        sid: &str,
        source: &mut dyn Read,
    ) -> Result<Value> {
        let route = format!("sessions/{sid}/vm");
        match self {
            Self::Status => client.get(&route),
            Self::Snapshot => {
                Ok(json!({"id":client.post(&format!("{route}/snapshots"),Value::Null)?["id"]}))
            }
            Self::Restore { checkpoint } => client.post(
                &format!("{route}/snapshots/{}/restore", session_id(checkpoint)?),
                Value::Null,
            ),
            Self::Output { job, out, err } => page(client, &route, job, *out, *err, 0),
            Self::Wait { job } => wait_for_exit(client, &route, job),
            Self::Cancel { job } => {
                client.delete(&format!("{route}/commands/{}", session_id(job)?))
            }
            Self::Exec {
                cwd,
                env,
                timeout,
                limit,
                stdin,
                detach,
                argv,
            } => {
                if cwd != "/work" {
                    guest_path(cwd)?;
                }
                let mut vars = BTreeMap::new();
                for item in env {
                    let (key, value) = item
                        .split_once('=')
                        .ok_or_else(|| Error::bad("usage", "Use --env NAME=VALUE."))?;
                    if key.is_empty()
                        || key.len() > 128
                        || key.as_bytes()[0].is_ascii_digit()
                        || !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    {
                        return Err(Error::invalid("Invalid environment variable name."));
                    }
                    vars.insert(key, value);
                }
                if !(1..=3600).contains(timeout)
                    || !(1..=MAX).contains(limit)
                    || vars.len() > 64
                    || argv.len() > 256
                    || argv.first().is_none_or(String::is_empty)
                {
                    return Err(Error::invalid("Invalid VM command or limits."));
                }
                let mut total = 0;
                for part in argv
                    .iter()
                    .map(String::as_str)
                    .chain(vars.keys().copied())
                    .chain(vars.values().copied())
                {
                    total += part.len() + 1;
                    if part.chars().count() > 8192 || total > 128 * 1024 {
                        return Err(Error::invalid(
                            "Arguments and environment exceed their limits.",
                        ));
                    }
                }
                let mut input = Vec::new();
                if *stdin {
                    source.take(MIB as u64 + 1).read_to_end(&mut input)?;
                    if input.len() > MIB {
                        return Err(Error::invalid("Input exceeds 1 MiB."));
                    }
                }
                let spec = json!({
                    "argv": argv,
                    "cwd": cwd,
                    "env": vars,
                    "stdin": URL_SAFE.encode(input),
                    "timeout_seconds": timeout,
                    "output_limit": limit,
                });
                let value = client.post(&format!("{route}/commands"), spec)?;
                if *detach {
                    return Ok(value);
                }
                wait_for_exit(
                    client,
                    &route,
                    value["id"]
                        .as_str()
                        .ok_or_else(|| Error::invalid_response("Invalid command receipt."))?,
                )
            }
            Self::Upload { source, path } => {
                guest_path(path)?;
                let invalid =
                    || Error::bad("invalid_file", "Select a regular local file up to 16 MiB.");
                let file = OpenOptions::new()
                    .read(true)
                    .custom_flags(
                        (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
                    )
                    .open(source)
                    .map_err(|_| invalid())?;
                let props = file.metadata()?;
                if !props.is_file() || props.len() > MAX as u64 {
                    return Err(invalid());
                }
                let mut bytes = Vec::new();
                file.take(MAX as u64 + 1).read_to_end(&mut bytes)?;
                upload(client, &route, path, bytes)
            }
            Self::Download { path, destination } => {
                let (meta, bytes) = download(client, &route, path)?;
                OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(destination)?
                    .write_all(&bytes)?;
                Ok(meta)
            }
        }
    }
}

pub(crate) fn upload(client: &Client, route: &str, path: &str, bytes: Vec<u8>) -> Result<Value> {
    guest_path(path)?;
    if bytes.len() > MAX {
        return Err(Error::bad(
            "invalid_file",
            "Select a regular local file up to 16 MiB.",
        ));
    }
    let hash = hex(&Sha256::digest(&bytes));
    let meta = json!({"path":path,"size":bytes.len(),"sha256":hash});
    let receipt = json_response(
        client
            .request(Method::POST, &format!("{route}/files"))
            .query(&[("path", path), ("sha256", &hash)])
            .header("Content-Type", "application/octet-stream")
            .body(bytes),
    )?;
    if receipt != meta {
        return Err(Error::new(
            "checksum_mismatch",
            "Invalid upload receipt.",
            502,
        ));
    }
    Ok(meta)
}

pub(crate) fn download(client: &Client, route: &str, path: &str) -> Result<(Value, Vec<u8>)> {
    guest_path(path)?;
    let response = send(
        client
            .request(Method::GET, &format!("{route}/files"))
            .query(&[("path", path)]),
    )?;
    let size = response
        .content_length()
        .filter(|n| *n <= MAX as u64)
        .ok_or_else(|| Error::new("invalid_length", "Invalid download size.", 502))?;
    let hash = response
        .headers()
        .get("x-sha256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let mut bytes = Vec::new();
    response
        .take(size + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::interrupted(false))?;
    if bytes.len() as u64 != size || hex(&Sha256::digest(&bytes)) != hash {
        return Err(Error::new(
            "checksum_mismatch",
            "Guest download integrity failure.",
            502,
        ));
    }
    Ok((json!({"path":path,"size":size,"sha256":hash}), bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paths_must_be_canonical_files_inside_work() {
        assert!(guest_path("/work/output/résultats.csv").is_ok());
        for path in [
            "/work",
            "/work/",
            "/work/./a",
            "/work/../x",
            "/work//a",
            "/work/b\\a",
            "/work/file\n",
            "/home/x",
            "x",
        ] {
            assert!(guest_path(path).is_err());
        }
    }
}
