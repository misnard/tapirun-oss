//! Download to a private file, then publish exclusively after verification.
use crate::client::{Client, expand, file_name, send, session_id};
use crate::{Error, Result};
use reqwest::{Method, header};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, DirBuilder};
use std::io::{self, Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf, absolute};
use tapirun_artifact::{Error as StorageError, Partial, hex, matches_file};

impl From<StorageError> for Error {
    fn from(error: StorageError) -> Self {
        match error {
            StorageError::Io(e) => e.into(),
            StorageError::Protocol(code, message, status) => Self::new(code, message, status),
        }
    }
}

fn output(client: &Client, destination: Option<&Path>, sid: &str, name: &str) -> Result<PathBuf> {
    let mut path = absolute(match destination {
        Some(p) => expand(p),
        None => client.output_dir(sid)?.join(name),
    })?;
    if path.is_dir() {
        path.push(name);
    }
    let dir = path
        .parent()
        .ok_or_else(|| Error::bad("invalid_path", "Choose an output file."))?;
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    Ok(path)
}

fn suffix(path: &Path, tag: &str) -> PathBuf {
    let mut stem = path.file_stem().unwrap_or_default().to_owned();
    stem.push("-");
    stem.push(tag);
    if let Some(ext) = path.extension() {
        stem.push(".");
        stem.push(ext);
    }
    path.with_file_name(stem)
}

fn stream(
    mut response: reqwest::blocking::Response,
    mut write: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let mut buf = vec![0; 256 * 1024];
    loop {
        match response.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => write(&buf[..n])?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                return Err(Error::new(
                    "incomplete_download",
                    "Download was truncated.",
                    502,
                ));
            }
        }
    }
}

/// Cloud objects retain their partial files across interruptions and CLI versions.
pub fn retrieve(client: &Client, aid: &str, destination: Option<&Path>) -> Result<PathBuf> {
    retrieve_expected(client, aid, destination, None)
}

pub fn retrieve_expected(
    client: &Client,
    aid: &str,
    destination: Option<&Path>,
    expected: Option<&Value>,
) -> Result<PathBuf> {
    let route = format!("artifacts/{}", session_id(aid)?);
    let item = client.get(&route)?;
    if let Some(expected) = expected
        && (item["id"] != aid
            || ["id", "sid", "name", "kind", "bytes", "sha256"]
                .iter()
                .any(|key| expected.get(*key).is_none() || expected[*key] != item[*key]))
    {
        return Err(Error::new(
            "artifact_mismatch",
            "The library object differs from the mission receipt.",
            409,
        ));
    }
    let invalid = || Error::invalid_response("Invalid artifact receipt.");
    let name = file_name(item["name"].as_str().ok_or_else(invalid)?)?;
    let sid = session_id(item["sid"].as_str().ok_or_else(invalid)?)?;
    let size = item["bytes"].as_u64().ok_or_else(invalid)?;
    let sha = item["sha256"].as_str().ok_or_else(invalid)?;
    if item.get("id").is_some_and(|id| id != aid)
        || sha.len() != 64
        || !sha.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(invalid());
    }
    let mut dest = output(client, destination, sid, name)?;
    for pass in 0..=1 {
        if !dest.try_exists()? && !dest.is_symlink() {
            break;
        }
        if matches_file(&dest, size, sha)? {
            return Ok(dest);
        }
        if destination.is_some() || pass == 1 {
            return Err(Error::new("file_exists", "Choose a new output file.", 409));
        }
        dest = suffix(&dest, &aid[..12]);
    }

    let mut file = Partial::open(&dest, aid, size)?;
    if file.offset() < size {
        let mut request = client.request(Method::GET, &format!("{route}/download"));
        if file.offset() > 0 {
            request = request.header(header::RANGE, format!("bytes={}-", file.offset()));
        }
        let response = send(request)?;
        file.check_range(
            response.status().as_u16(),
            response
                .headers()
                .get(header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok()),
        )?;
        stream(response, |block| Ok(file.append(block)?))?;
    }
    file.publish(sha)?;
    Ok(dest)
}

/// Historical session objects may change between calls, so never resume one.
pub fn download(
    client: &Client,
    sid: &str,
    name: &str,
    destination: Option<&Path>,
    sha256: Option<&str>,
) -> Result<PathBuf> {
    save(client, sid, name, destination, sha256, None).map(|(path, _)| path)
}

/// Retain the verified response for MCP inline images. Never reopen the
/// published path, which could be replaced between publication and reading.
pub fn screenshot(client: &Client, sid: &str, name: &str, size: u64) -> Result<(PathBuf, Vec<u8>)> {
    save(client, sid, name, None, None, Some(size))
}

fn save(
    client: &Client,
    sid: &str,
    name: &str,
    destination: Option<&Path>,
    sha256: Option<&str>,
    inline: Option<u64>,
) -> Result<(PathBuf, Vec<u8>)> {
    let mut image = Vec::new();
    let name = file_name(name)?;
    let sid = session_id(sid)?;
    let dest = output(client, destination, sid, name)?;
    let response = send(client.request(Method::GET, &format!("sessions/{sid}/artifacts/{name}")))?;
    let expected = response.content_length();
    let mut tmp = tempfile::NamedTempFile::new_in(dest.parent().unwrap())?;
    let mut digest = Sha256::new();
    stream(response, |chunk| {
        if let Some(size) = inline {
            if image.len() as u64 + chunk.len() as u64 > size {
                return Err(Error::invalid_response("Invalid screenshot size."));
            }
            image.extend_from_slice(chunk);
        }
        digest.update(chunk);
        tmp.write_all(chunk)?;
        Ok(())
    })?;
    let size = tmp.as_file().metadata()?.len();
    if expected.is_some_and(|len| len != size) || inline.is_some_and(|len| len != size) {
        return Err(Error::new(
            "incomplete_download",
            "Download was truncated.",
            502,
        ));
    }
    let sha = hex(&digest.finalize());
    if sha256.is_some_and(|want| want != sha) {
        return Err(Error::new(
            "hash_mismatch",
            "Downloaded file failed its SHA-256 check.",
            502,
        ));
    }
    tmp.as_file().sync_all()?;
    let mut candidates = vec![dest.clone()];
    if destination.is_none() && matches!(name, "report.html" | "logs.json" | "timeline.json") {
        candidates.push(suffix(&dest, &sha[..12]));
    }
    for path in candidates {
        match fs::hard_link(tmp.path(), &path) {
            Ok(()) => return Ok((path, image)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if matches_file(&path, size, &sha)? {
                    return Ok((path, image));
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
    Err(Error::new(
        "file_exists",
        format!(
            "Choose a new output path. {} already exists.",
            dest.display()
        ),
        409,
    ))
}
