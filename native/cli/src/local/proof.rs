//! Evidence remains accessible from disk after the service or device is gone.
//! The manifest names an exact revision. Never serve a directory listing or
//! substitute a later file whose hash differs.
use super::{admission::Lease, service::Hub, *};
mod document;

use axum::{
    body::Body,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use tapirun_artifact::{checksum, read_file};
use tokio_util::io::ReaderStream;

pub(super) fn category(e: &Error, started: bool) -> &'static str {
    match e.code.as_str() {
        "missing_tool"
        | "android_sdk"
        | "provider_unavailable"
        | "demo_missing"
        | "build_failed" => "tool_missing",
        "interrupted"
        | "connection_interrupted"
        | "network_timeout"
        | "worker_lost"
        | "outcome_unknown" => "interruption",
        "not_found" | "disabled" | "unexpected_exit" | "crashed" | "anr" | "assertion_failed"
            if started =>
        {
            "application"
        }
        "invalid_arguments" | "invalid_request" | "ambiguous" | "wrong_application"
        | "unsupported_action" => "not_executed",
        _ => "infrastructure",
    }
}
pub(super) fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
pub(super) fn kind(name: &str) -> Result<&'static str> {
    match Path::new(name).extension().and_then(|s| s.to_str()) {
        Some("jpg" | "jpeg") => Ok("image/jpeg"),
        Some("png") => Ok("image/png"),
        Some("mp4") => Ok("video/mp4"),
        Some("json") => Ok("application/json"),
        Some("html") => Ok("text/html"),
        _ => Err(missing()),
    }
}
pub(super) fn path(lease: &Lease, name: &str) -> Result<PathBuf> {
    let files = lease.directory.join("files");
    private_dir(&files)?;
    crate::client::file_name(name)?;
    kind(name)?;
    Ok(files.join(name))
}
pub(super) fn save(lease: &Lease, name: &str, bytes: &[u8]) -> Result<Value> {
    let dest = path(lease, name)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dest.parent().unwrap())?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(&dest).map_err(|e| e.error)?;
    descriptor(&dest)
}
pub(super) fn descriptor(path: &Path) -> Result<Value> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(missing)?;
    crate::client::file_name(name)?;
    let mut f = read_file(path)?;
    Ok(
        json!({"name":name,"bytes":f.metadata()?.len(),"type":kind(name)?,"sha256":checksum(&mut f)?}),
    )
}

pub(super) fn manifest(lease: &Lease) -> Result<Value> {
    let mut entries = Vec::new();
    let dir = lease.directory.join("files");
    private_dir(&dir)?;
    for item in fs::read_dir(dir)? {
        let file = item?;
        if file.file_type()?.is_file() && !file.file_name().as_encoded_bytes().starts_with(b".") {
            entries.push(descriptor(&file.path())?);
        }
    }
    entries.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let record = lease.receipt();
    let value = json!({"version":2,"session":lease.id(),"binding":lease.binding,"build_sha256":record["build_sha256"],
        "result":result_snapshot(&record),
        "scenario_sha256":record["scenario_sha256"],"artifacts":entries});
    let file = lease.directory.join("manifest.json");
    store(&file, &value)?;
    lease.change(json!({"manifest_sha256":checksum(&mut read_file(&file)?)?}))?;
    Ok(value)
}
fn result_snapshot(record: &Value) -> Value {
    let mut snapshot = json!({});
    for k in [
        "provider",
        "regression",
        "fault",
        "steps",
        "diagnostic",
        "error",
        "category",
        "passed",
        "movie",
        "video",
        "report",
    ] {
        snapshot[k] = record[k].clone();
    }
    snapshot
}

/// The scenario of an own-app mission, without the text it typed.
pub(super) const SCENARIO: &str = "scenario.json";

// The demonstration is part of the binary. Any other scenario was saved with
// the evidence, and only counts if it still has the digest of the receipt.
fn scenario(dir: &Path, record: &Value) -> Option<Value> {
    let text = if record["scenario_sha256"] == digest(mission::SENTIERS) {
        mission::SENTIERS.to_owned()
    } else {
        std::io::read_to_string(read_file(&dir.join("files").join(SCENARIO)).ok()?).ok()?
    };
    (record["scenario_sha256"] == digest(&text))
        .then(|| serde_json::from_str(&text).ok())
        .flatten()
}

// An intact movie alone is insufficient to reconstitute a success. Check
// the observations and screenshots against the original scenario.
fn verified_steps(dir: &Path, record: &Value) -> bool {
    let Some(steps) = record["steps"].as_array() else {
        return false;
    };
    let Some(scenario) = scenario(dir, record) else {
        return false;
    };
    let Some(expected) = scenario["steps"].as_array() else {
        return false;
    };
    // The recorder cannot offer a replay once it has withheld a secret.
    let withheld = expected.iter().any(|s| s["sensitive"] == true);
    record["movie"]["video"] == record["video"]
        && (record["movie"]["replayable"] == true || withheld)
        && steps.len() == expected.len()
        && steps.iter().zip(expected).enumerate().all(|(i, (s, e))| {
            let target = &e["target"];
            let text = target["text"]
                .as_str()
                .or_else(|| target["identifier"].as_str());
            if s["ok"] != true
                || s["index"] != i + 1
                || s["op"] != e["op"]
                || s["expected"] != json!(text)
            {
                return false;
            }
            match e["op"].as_str() {
                Some("screenshot") => s["file"].is_string(),
                Some("wait") => ui::matches(&s["matched"], target),
                _ => true,
            }
        })
}
fn integrity() -> Error {
    Error::new(
        "integrity_error",
        "Missing or changed evidence. No test was repeated.",
        409,
    )
}

fn verified_manifest(dir: &Path, r: &Value) -> Result<Value> {
    if dir.is_symlink() || dir.join("files").is_symlink() {
        return Err(integrity());
    }
    let mut f = read_file(&dir.join("manifest.json")).map_err(|_| integrity())?;
    if checksum(&mut f)? != r["manifest_sha256"].as_str().unwrap_or_default() {
        return Err(integrity());
    }
    f.rewind()?;
    let data: Value = serde_json::from_reader(f).map_err(|_| integrity())?;
    if data["session"] != r["id"]
        || data["binding"] != r["binding"]
        || !data["artifacts"].is_array()
    {
        return Err(integrity());
    }
    Ok(data)
}
fn open(dir: &Path, d: &Value) -> Result<File> {
    let name = crate::client::file_name(d["name"].as_str().ok_or_else(integrity)?)?;
    let mut f = read_file(&dir.join("files").join(name)).map_err(|_| integrity())?;
    if d["type"] != kind(name)?
        || d["bytes"] != f.metadata()?.len()
        || d["sha256"] != checksum(&mut f)?
    {
        return Err(integrity());
    }
    f.rewind()?;
    Ok(f)
}
pub(super) fn listing(hub: &Hub, actor: &str, sid: &str) -> Result<Value> {
    let r = hub.receipt(actor, sid)?;
    if r.get("manifest_sha256").is_none() {
        return Ok(json!({"artifacts":[]}));
    }
    let data = verified_manifest(&hub.root.join("results").join(sid), &r)?;
    Ok(json!({"artifacts":data["artifacts"]}))
}
fn range_for(range: Option<&str>, size: u64) -> Result<(u64, u64)> {
    let bad = || Error::new("range_not_satisfiable", "Invalid byte range.", 416);
    let Some(s) = range else { return Ok((0, size)) };
    let (a, b) = s
        .strip_prefix("bytes=")
        .and_then(|s| s.split_once('-'))
        .ok_or_else(bad)?;
    let end = if b.is_empty() {
        size
    } else {
        b.parse::<u64>()
            .map_err(|_| bad())?
            .saturating_add(1)
            .min(size)
    };
    let start = if a.is_empty() {
        size.saturating_sub(b.parse().map_err(|_| bad())?)
    } else {
        a.parse().map_err(|_| bad())?
    };
    let end = if a.is_empty() { size } else { end };
    if start >= end {
        return Err(bad());
    }
    Ok((start, end))
}
pub(super) async fn download(
    hub: &Hub,
    actor: &str,
    sid: &str,
    name: &str,
    range: Option<&str>,
) -> Result<Response> {
    let r = hub.receipt(actor, sid)?;
    let dir = hub.root.join("results").join(sid);
    let name = crate::client::file_name(name)?.to_owned();
    let mime = kind(&name)?;
    let mut f = service::blocking(move || {
        let m = verified_manifest(&dir, &r)?;
        let d = m["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["name"] == name)
            .ok_or_else(missing)?;
        open(&dir, d)
    })
    .await?;
    let size = f.metadata()?.len();
    let (start, end) = range_for(range, size)?;
    f.seek(SeekFrom::Start(start))?;
    let data = tokio::io::AsyncReadExt::take(tokio::fs::File::from_std(f), end - start);
    let mut r = Body::from_stream(ReaderStream::new(data)).into_response();
    if range.is_some() {
        *r.status_mut() = StatusCode::PARTIAL_CONTENT;
        r.headers_mut().insert(
            header::CONTENT_RANGE,
            format!("bytes {start}-{}/{size}", end - 1).parse().unwrap(),
        );
    }
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, mime.parse().unwrap());
    h.insert(header::CONTENT_LENGTH, (end - start).into());
    h.insert(header::ACCEPT_RANGES, "bytes".parse().unwrap());
    h.insert(header::CONTENT_SECURITY_POLICY,"default-src 'none'; style-src 'unsafe-inline'; media-src data:; img-src data:; frame-ancestors 'none'; sandbox".parse().unwrap());
    Ok(r)
}

pub(super) fn report(lease: &Lease) -> Result<Value> {
    let r = lease.receipt();
    let name = format!("report-{}.html", &id()?[..10]);
    let file = path(lease, &name)?;
    let mut tmp = tempfile::NamedTempFile::new_in(file.parent().unwrap())?;
    let mut film = r["video"]["name"]
        .as_str()
        .map(|_| open(&lease.directory, &r["video"]))
        .transpose()?;
    let media = if film.is_some()
        && r["movie"]["metadata"].is_object()
        && r["movie"]["video"] == r["video"]
    {
        let metadata = open(&lease.directory, &r["movie"]["metadata"])?;
        serde_json::from_reader(metadata).map_err(|_| integrity())?
    } else {
        Value::Null
    };
    let thumb = &r["movie"]["thumbnail"];
    let mut poster =
        (film.is_some() && thumb["type"] == "image/jpeg" && r["movie"]["video"] == r["video"])
            .then(|| open(&lease.directory, thumb))
            .transpose()?;
    document::write_html(
        &mut tmp,
        &lease.binding.provider,
        lease.id(),
        &r,
        &media,
        film.as_mut().map(|f| f as &mut dyn std::io::Read),
        poster.as_mut().map(|f| f as &mut dyn std::io::Read),
    )?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(&file).map_err(|e| e.error)?;
    let item = descriptor(&file)?;
    lease.change(json!({"report":item}))?;
    manifest(lease)?;
    Ok(json!({"artifact":item,"errors":usize::from(r["error"].is_object())}))
}
pub(super) fn review(root: &Path, chosen: Option<&str>) -> Result<Value> {
    let missions = root.join("missions");
    let latest = read_json(&missions.join("latest.json")).ok();
    let id = chosen
        .or_else(|| latest.as_ref()?.get("id")?.as_str())
        .ok_or_else(missing)?;
    crate::session_id(id)?;
    let index = read_json(&missions.join(format!("{id}.json")))?;
    if index["id"] != id {
        return Err(integrity());
    }
    let ids = index["sessions"]
        .as_array()
        .filter(|s| !s.is_empty())
        .ok_or_else(integrity)?;
    let mut runs = Vec::new();
    let mut issues = Vec::new();
    let mut verified = 0;
    let mut proven = true;
    for id_entry in ids {
        let sid = crate::session_id(id_entry.as_str().ok_or_else(missing)?)?;
        let dir = root.join("results").join(sid);
        let mut r = read_json(&dir.join("receipt.json"))?;
        let binding = &r["binding"];
        if r["id"] != sid
            || binding["sid"] != sid
            || binding["mission"] != id
            || binding["org"] != index["org"]
            || binding["project"] != index["project"]
            || binding["owner"] != index["actor"]
            || binding["attempt"] != index["attempt"]
            || binding["provider"] != r["provider"]
            || runs.iter().any(|other: &Value| other["id"] == sid)
        {
            return Err(integrity());
        }
        match verified_manifest(&dir, &r) {
            Ok(m) => {
                if m["build_sha256"] != r["build_sha256"]
                    || m["scenario_sha256"] != r["scenario_sha256"]
                    || !(m["version"] == 1 || m["version"] == 2)
                {
                    return Err(integrity());
                }
                // A screenshot can seal files before the service stops. Its
                // snapshot predates recovery and cannot certify a final result.
                // Keep checking those files, but expose no unverified steps.
                let interrupted = r["recovered"] == true
                    && r["category"] == "interruption"
                    && r["passed"] == false;
                if !interrupted && m["version"] == 2 && m["result"] != result_snapshot(&r) {
                    return Err(integrity());
                }
                let artifacts = m["artifacts"].as_array().unwrap();
                for d in artifacts {
                    if open(&dir, d).is_ok() {
                        verified += 1;
                    } else {
                        issues.push(
                            json!({"session":sid,"file":d["name"],"error":"integrity_error"}),
                        );
                    }
                }
                if interrupted {
                    proven = false;
                    issues.push(json!({"session":sid,"error":"interrupted"}));
                    runs.push(json!({
                        "id":sid, "provider":r["provider"], "clean":r["clean"],
                        "recovered":true, "passed":false, "category":"interruption",
                        "error":{"code":"interrupted"}, "manifest":dir.join("manifest.json")
                    }));
                    continue;
                }
                for step in r["steps"].as_array().into_iter().flatten() {
                    if let Some(name) = step["file"].as_str()
                        && !artifacts.iter().any(|a| {
                            a["name"] == name
                                && matches!(a["type"].as_str(), Some("image/png" | "image/jpeg"))
                        })
                    {
                        issues.push(json!({"session":sid,"missing":name}));
                    }
                }
                let complete = verified_steps(&dir, &r);
                proven &= complete;
                if r["passed"] == true && !complete {
                    issues.push(json!({"session":sid,"error":"incomplete_scenario"}));
                }
                for k in ["video", "report"] {
                    if !artifacts.contains(&r[k]) {
                        issues.push(json!({"session":sid,"missing":k}));
                    } else {
                        r[format!("{k}_path")] = json!(
                            dir.join("files")
                                .join(r[k]["name"].as_str().ok_or_else(integrity)?)
                        );
                    }
                }
                r["manifest"] = json!(dir.join("manifest.json"));
            }
            Err(_) => issues.push(json!({"session":sid,"missing":"manifest"})),
        }
        r.as_object_mut().unwrap().remove("binding");
        runs.push(r);
    }
    let clean = runs.iter().all(|r| r["clean"] == true);
    let passed = issues.is_empty()
        && proven
        && runs
            .iter()
            .all(|r| r["passed"] == true && r["error"].is_null());
    Ok(
        json!({"id":id,"clean":clean,"passed":passed,"complete":issues.is_empty(),"verified":verified,"issues":issues,"runs":runs,
        "state":if !clean{"incomplete"}else if !passed{"failed"}else{"passed"}}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranges_are_bounded() {
        assert_eq!(range_for(Some("bytes=1-3"), 12).unwrap(), (1, 4));
        assert_eq!(range_for(Some("bytes=-4"), 12).unwrap(), (8, 12));
        assert!(range_for(Some("bytes=12-"), 12).is_err());
        assert!(range_for(Some("bytes=11-9"), 12).is_err());
        assert!(range_for(Some("bytes=1-2,3-4"), 12).is_err());
    }
}
