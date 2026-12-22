//! Evidence remains scoped to its mission, attempt, run and library object.
//! A review never treats a cached file as proof of current remote availability.
use super::{
    Arguments, casefold,
    missions::{active, malformed, mission_id, primary, rows, select, text, validate_id},
    review,
};
use crate::{
    Client, Error, Result, client::file_name, download, json_response, mission, session_id,
};
use reqwest::Method;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use tapirun_artifact::{checksum, hex, read_file};

pub fn detail(client: &Client, id: &str) -> Result<Value> {
    validate_id(client.get(&format!("missions/{}", mission_id(id)?))?, id)
}

fn mismatch() -> Error {
    Error::new(
        "artifact_mismatch",
        "Check the session for each object.",
        409,
    )
}

fn list(
    client: &Client,
    mid: &str,
    kind: Option<&str>,
    search: &str,
    limit: usize,
) -> Result<Value> {
    let detail = detail(client, mid)?;
    let mut records = Vec::new();
    let mut seen = HashSet::new();
    let query = casefold(search);
    for run in rows(&detail, "runs")? {
        for item in rows(run, "artifacts")? {
            if !seen.insert(text(item, "id")?)
                || run["session"].as_str().is_none_or(str::is_empty)
                || item["sid"] != run["session"]
            {
                return Err(mismatch());
            }
            if kind.is_some_and(|k| item["kind"] != k)
                || !casefold(text(item, "name")?).contains(&query)
            {
                continue;
            }
            let mut record = select(item, &["id", "sid", "name", "kind", "bytes", "sha256"]);
            record["provider"] = run["provider"].clone();
            record["attempt"] = run["attempt"].clone();
            records.push((item["completed"].as_f64().ok_or_else(malformed)?, record));
        }
    }
    records.sort_by(|(a, _), (b, _)| b.total_cmp(a));
    let total = records.len();
    let artifacts = records
        .into_iter()
        .take(limit)
        .map(|(_, item)| item)
        .collect::<Vec<_>>();
    Ok(
        json!({"id":mid,"state":detail["state"],"clean":detail["clean"],"total":total,"truncated":total>limit,"artifacts":artifacts}),
    )
}

fn digest(bytes: impl AsRef<[u8]>) -> String {
    hex(&Sha256::digest(bytes))
}

// Match the historical canonical JSON encoding, including exponents in
// high-resolution timing data. Both clients can then reuse the same files.
fn canonical(value: &Value, out: &mut String) {
    match value {
        Value::Array(values) => {
            out.push('[');
            for (i, item) in values.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(object) => {
            out.push('{');
            let mut keys = object.keys().collect::<Vec<_>>();
            keys.sort_unstable();
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&json!(key).to_string());
                out.push(':');
                canonical(&object[key], out);
            }
            out.push('}');
        }
        Value::Number(n) if n.is_f64() => {
            let repr = format!("{:?}", n.as_f64().unwrap());
            if let Some((mantissa, exponent)) = repr.split_once('e') {
                out.push_str(&format!(
                    "{mantissa}e{:+03}",
                    exponent.parse::<i32>().unwrap()
                ));
            } else {
                out.push_str(&repr);
            }
        }
        _ => out.push_str(&value.to_string()),
    }
}

fn artifact(
    client: &Client,
    folder: &Path,
    run: &Value,
    item: &Value,
    reviewing: bool,
) -> Result<Value> {
    let id = session_id(text(item, "id")?)?;
    let run_id = session_id(text(run, "id")?)?;
    let name = file_name(text(item, "name")?)?;
    let relative = format!("{run_id}/{id}/{name}");
    let target = folder.join(&relative);
    if folder.join(run_id).is_symlink()
        || target.parent().is_some_and(Path::is_symlink)
        || target.is_symlink()
        || target.is_dir()
    {
        return Err(Error::new(
            "invalid_path",
            "Select a new private result folder.",
            409,
        ));
    }
    if reviewing && target.try_exists()? {
        let temp = tempfile::tempdir_in(folder)?;
        download::retrieve_expected(client, id, Some(&temp.path().join("check")), Some(item))?;
    }
    download::retrieve_expected(client, id, Some(&target), Some(item))?;
    Ok(
        json!({"artifact":id,"bytes":item["bytes"],"path":relative,"sha256":item["sha256"],"attempt":run["attempt"],"provider":run["provider"]}),
    )
}

pub fn collect(
    client: &Client,
    detail: &Value,
    dest: Option<&Path>,
    reviewing: bool,
) -> Result<Value> {
    let folder = mission::result_folder(client, session_id(text(detail, "id")?)?, dest)?;
    let mut seen = HashSet::new();
    let mut files = Vec::new();
    let mut issues = Vec::new();
    for run in rows(detail, "runs")? {
        if reviewing {
            for name in run["missing"].as_array().into_iter().flatten() {
                issues.push(json!({"name":name,"provider":run["provider"],"attempt":run["attempt"],"error":"missing_artifact"}));
            }
        }
        for item in rows(run, "artifacts")? {
            if !seen.insert(session_id(text(item, "id")?)?)
                || item["sid"] != run["session"]
                || run["session"].is_null()
            {
                return Err(mismatch());
            }
            match artifact(client, &folder, run, item, reviewing) {
                Ok(file) => files.push(file),
                Err(e)
                    if reviewing
                        && matches!(
                            e.code.as_str(),
                            "not_found"
                                | "storage_unavailable"
                                | "hash_mismatch"
                                | "bad_length"
                                | "incomplete_download"
                                | "artifact_mismatch"
                                | "file_exists"
                        ) =>
                {
                    issues.push(json!({"id":item["id"],"name":item["name"],"attempt":run["attempt"],"provider":run["provider"],"error":e.code}));
                }
                Err(e) => return Err(e),
            }
        }
    }
    let mut manifest = json!({"mission":detail,"files":files});
    if reviewing {
        manifest["issues"] = json!(issues);
    }
    let mut body = String::new();
    canonical(&manifest, &mut body);
    let name = format!("manifest-{}.json", &digest(&body)[..12]);
    body.push('\n');
    let checksum = digest(&body);
    let html = review::render(detail, &files, &name, &checksum)?;
    let index = folder.join(format!("review-{}.html", &digest(&html)[..12]));
    let manifest = folder.join(name);
    mission::publish(&manifest, body.as_bytes())?;
    mission::publish(&index, html.as_bytes())?;
    let mut result = select(detail, &["id", "state", "clean", "minutes"]);
    result["manifest"] = json!(manifest);
    result["manifest_sha256"] = json!(checksum);
    result["review"] = json!(index);
    result["verified"] = json!(files.len());
    result["files"] = Value::Array(files);
    if reviewing {
        result["issues"] = Value::Array(issues);
    }
    Ok(result)
}

fn collect_mission(client: &Client, mid: &str) -> Result<Value> {
    let detail = detail(client, mid)?;
    if active(&detail) || detail["clean"] != true {
        return Err(Error::new(
            "mission_active",
            "Wait for confirmed return before collecting.",
            409,
        ));
    }
    let mut names = HashMap::new();
    let mut any = false;
    for run in rows(&detail, "runs")? {
        for item in rows(run, "artifacts")? {
            any = true;
            if primary(item) {
                names.insert(text(item, "id")?, text(item, "name")?);
            }
        }
    }
    if !any {
        return Err(Error::new(
            "no_artifacts",
            "No retained files available for this mission.",
            404,
        ));
    }
    let mut result = collect(client, &detail, None, false)?;
    let mut artifacts = Vec::new();
    for file in rows(&result, "files")? {
        let id = text(file, "artifact")?;
        if let Some(name) = names.get(id) {
            artifacts.push(json!({"id":id,"name":name,"path":file["path"],"provider":file["provider"],"attempt":file["attempt"],"sha256":file["sha256"]}));
        }
    }
    result.as_object_mut().unwrap().remove("files");
    result["artifacts"] = Value::Array(artifacts);
    Ok(result)
}

pub fn review_mission(
    client: &Client,
    mission: Option<&str>,
    project: Option<&str>,
    dest: Option<&Path>,
) -> Result<Value> {
    let history;
    let mid = match (mission, project) {
        (Some(_), Some(_)) => {
            return Err(Error::bad(
                "ambiguous_request",
                "Specify one mission or one project.",
            ));
        }
        (Some(id), _) => id,
        (None, scope) => {
            let mut req = client
                .request(Method::GET, "missions")
                .query(&[("mine", true)]);
            if let Some(id) = scope {
                req = req.query(&[("project", session_id(id)?)]);
            }
            history = json_response(req)?;
            let first = rows(&history, "missions")?
                .first()
                .ok_or_else(|| Error::new("not_found", "No mission in the selected scope.", 404))?;
            text(first, "id")?
        }
    };
    let detail = detail(client, mid)?;
    if project.is_some_and(|id| detail["project"] != id) {
        return Err(Error::new(
            "mission_mismatch",
            "Check the selected project.",
            409,
        ));
    }
    if active(&detail) || detail["clean"] != true {
        return Err(Error::new(
            "mission_active",
            format!(
                "Mission {mid} is {}. Return is not confirmed.",
                text(&detail, "state")?
            ),
            409,
        ));
    }
    let mut result = collect(client, &detail, dest, true)?;
    let files = result
        .as_object_mut()
        .unwrap()
        .remove("files")
        .ok_or_else(malformed)?;
    let mut verified = HashMap::new();
    for file in files.as_array().ok_or_else(malformed)? {
        verified.insert(text(file, "artifact")?, text(file, "path")?);
    }
    let mut runs = Vec::new();
    let mut videos = Vec::new();
    for run in rows(&detail, "runs")? {
        let mut files = Vec::new();
        for item in rows(run, "artifacts")? {
            let id = text(item, "id")?;
            if !primary(item) {
                continue;
            }
            if let Some(path) = verified.get(id) {
                if text(item, "name")?.ends_with(".mp4") {
                    videos.push(id);
                }
                let mut file = select(item, &["id", "name", "bytes", "sha256"]);
                file["path"] = json!(path);
                files.push(file);
            }
        }
        let tests = run["assertions"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let passed = tests.iter().filter(|t| t["passed"] == true).count();
        runs.push(json!({"attempt":run["attempt"],"provider":run["provider"],"state":run["state"],"error":run["error"],"passed":passed,"total":tests.len(),"files":files}));
    }
    for key in ["project", "name", "reason"] {
        result[key] = detail[key].clone();
    }
    result["complete"] = json!(rows(&result, "issues")?.is_empty() && !verified.is_empty());
    result["videos"] = json!(videos);
    result["verification"] =
        json!("Size and SHA-256 recalculated on received bytes for listed files only.");
    result["runs"] = Value::Array(runs);
    Ok(result)
}

pub fn library(
    client: &Client,
    sid: Option<&str>,
    kind: Option<&str>,
    search: &str,
    limit: usize,
) -> Result<Value> {
    let mut req = client
        .request(Method::GET, "artifacts")
        .query(&[("q", search)])
        .query(&[("limit", limit)]);
    if let Some(id) = sid {
        req = req.query(&[("session", session_id(id)?)]);
    }
    if let Some(kind) = kind {
        req = req.query(&[("kind", kind)]);
    }
    json_response(req)
}

pub(super) fn call(client: &Client, a: &Arguments) -> Result<Value> {
    let operation = a.required("operation")?;
    let (mission, project) = (a.text("mission"), a.text("project"));
    let (artifact, session, kind) = (a.text("artifact"), a.text("session"), a.text("kind"));
    let search = a.required("search")?;
    let limit = a.number::<i64>("limit")?;
    let extra = [artifact, session, kind]
        .into_iter()
        .flatten()
        .any(|s| !s.is_empty())
        || !search.is_empty()
        || limit != 20;
    if operation == "review" {
        if extra {
            return Err(Error::bad(
                "ambiguous_request",
                "Choose a mission or project ID only.",
            ));
        }
        return review_mission(client, mission, project, None);
    }
    if project.is_some() {
        return Err(Error::bad(
            "unexpected_project",
            "Use a project ID only with review.",
        ));
    }
    if operation == "collect" {
        let id = mission
            .filter(|s| !s.is_empty() && !extra)
            .ok_or_else(|| Error::bad("mission_required", "Use collect with a mission ID only."))?;
        return collect_mission(client, id);
    }
    let limit = limit.clamp(1, 100) as usize;
    if let Some(id) = mission {
        if operation != "list" || session.is_some() || artifact.is_some() {
            return Err(Error::bad(
                "unexpected_mission",
                "Choose a mission, session or artifact.",
            ));
        }
        return list(client, id, kind, search, limit);
    }
    if operation == "download" {
        let id = artifact
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::bad("id_required", "Select an artifact ID."))?;
        let path = download::retrieve(client, id, None)?;
        let sha = checksum(&mut read_file(&path)?)?;
        return Ok(json!({"artifact":id,"path":path,"sha256":sha,"verified":true}));
    }
    let data = library(client, session, kind, search, limit)?;
    let items = rows(&data, "artifacts")?;
    if session.is_some() && items.is_empty() {
        return Ok(
            json!({"artifacts":[],"hint":"No matching files. Use mission for a mission ID, session for one run only."}),
        );
    }
    let artifacts = items
        .iter()
        .map(|item| select(item, &["id", "sid", "kind", "name", "bytes", "sha256"]))
        .collect::<Vec<_>>();
    Ok(json!({"artifacts":artifacts}))
}
