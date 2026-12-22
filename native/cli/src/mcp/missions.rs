//! Durable mission tracking. Only read operations may reconnect. If a tracking
//! deadline expires after acceptance, retain the last confirmed mission ID.
use super::{Arguments, invalid, product};
use crate::{Client, Error, Result, json_response, mission, session_id};
use reqwest::Method;
use serde_json::{Value, json};
use std::thread::sleep;
use std::time::{Duration, Instant};

pub const MISSION_HINT: &str = "Use the mission ID from tapirun_start_mission or tapirun_missions. Project and session IDs are different.";

pub fn mission_id(id: &str) -> Result<&str> {
    session_id(id).map_err(|_| Error::bad("mission_required", MISSION_HINT))
}

pub fn malformed() -> Error {
    Error::invalid_response("Invalid mission receipt.")
}

pub fn text<'a>(item: &'a Value, key: &str) -> Result<&'a str> {
    item[key].as_str().ok_or_else(malformed)
}

pub fn rows<'a>(item: &'a Value, key: &str) -> Result<&'a [Value]> {
    item[key]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(malformed)
}

pub fn select(item: &Value, keys: &[&str]) -> Value {
    let mut selected = json!({});
    for &key in keys {
        if let Some(value) = item.get(key) {
            selected[key] = value.clone();
        }
    }
    selected
}

fn local_build(data: &Value, summary: &mut Value) {
    if data["local_build"] == true {
        summary["local_build"] = json!(true);
        summary["reference"] = data["reference"].clone();
    }
}

fn history(client: &Client) -> Result<Value> {
    json_response(
        client
            .request(Method::GET, "missions")
            .query(&[("mine", true)]),
    )
}

fn projects(client: &Client, compact: bool) -> Result<Value> {
    let data = client.get("projects")?;
    let mut result = json!({});
    let previous = if compact {
        None
    } else {
        let history = history(client)?;
        result["capacity"] = client.get("capacity")?;
        Some(history)
    };
    let mut projects = Vec::new();
    for p in rows(&data, "projects")? {
        let mut item = select(p, &["name", "providers"]);
        item["project"] = p["id"].clone();
        if let Some(history) = &previous {
            item["latest_mission"] = rows(history, "missions")?
                .iter()
                .find(|m| m["project"] == p["id"])
                .map(|m| select(m, &["id", "state"]))
                .unwrap_or_default();
            for key in ["request", "limits", "repair"] {
                item[key] = p[key].clone();
            }
        }
        if p["local_builds"].as_array().is_some_and(|x| !x.is_empty())
            || p["local_builds"].as_object().is_some_and(|x| !x.is_empty())
        {
            item["local_builds"] = p["local_builds"].clone();
        }
        if p["build_only"] == true {
            item["build_only"] = json!(true);
        }
        projects.push(item);
    }
    result["projects"] = Value::Array(projects);
    Ok(result)
}

fn list(client: &Client, compact: bool) -> Result<Value> {
    let data = history(client)?;
    let items = rows(&data, "missions")?;
    let mut missions = Vec::new();
    for m in items.iter().take(if compact { 10 } else { items.len() }) {
        let mut item = if compact {
            select(m, &["id", "project", "state"])
        } else {
            select(
                m,
                &[
                    "id", "project", "name", "state", "attempt", "reason", "minutes",
                ],
            )
        };
        local_build(m, &mut item);
        missions.push(item);
    }
    let mut result = json!({"missions":missions});
    if compact {
        result["more"] = json!(items.len() > 10);
    }
    Ok(result)
}

pub fn primary(item: &Value) -> bool {
    let name = item["name"].as_str().unwrap_or_default();
    [".mp4", ".diff", ".txt"]
        .iter()
        .any(|suffix| name.ends_with(suffix))
        || matches!(name, "report.json" | "assertions.json")
        || matches!(item["kind"].as_str(), Some("file" | "test" | "build"))
}

fn run_summary(detail: &Value, run: &Value, compact: bool) -> Result<Value> {
    let mut entry = select(
        run,
        &[
            "attempt",
            "provider",
            "session",
            "state",
            "step",
            "host",
            "prewarmed",
            "queue_ms",
            "ready_ms",
            "waiting",
            "counts",
            "error",
            "location",
            "diagnosis",
            "revision",
            "build_sha256",
            "test_sha256",
            "video",
            "unobserved",
        ],
    );
    entry.as_object_mut().unwrap().retain(|key, value| {
        !value.is_null()
            && (!compact
                || (!matches!(
                    key.as_str(),
                    "host"
                        | "revision"
                        | "test_sha256"
                        | "video"
                        | "prewarmed"
                        | "queue_ms"
                        | "ready_ms"
                ) && (key != "build_sha256" || detail["local_build"] == true)))
    });
    if let Some(tests) = run["assertions"].as_array().filter(|v| !v.is_empty()) {
        let failed = tests
            .iter()
            .filter(|test| test["passed"] != true)
            .collect::<Vec<_>>();
        entry["counts"] = json!({"passed":tests.len()-failed.len(),"total":tests.len()});
        if !compact {
            entry["assertions"] = run["assertions"].clone();
        } else if !failed.is_empty() {
            entry["failures"] = json!(&failed[..failed.len().min(3)]);
            if failed.len() > 3 {
                entry["more_failures"] = json!(failed.len() - 3);
            }
        }
    }
    if run["attempt"] == detail["attempt"]
        && detail["state"] == "needs_repair"
        && run["state"] == "tested_failed"
    {
        let taps = rows(detail, "events")?
            .iter()
            .filter(|e| {
                e["run"] == run["id"]
                    && e["action"] == "tap"
                    && e["reason"] == "worker_receipt"
                    && !e["receipt"].is_null()
                    && e["receipt"] != false
                    && e["receipt"] != ""
            })
            .filter_map(|e| e["result"].as_str()?.strip_prefix("confirmed · "))
            .collect::<Vec<_>>();
        if !taps.is_empty() {
            entry["confirmed_taps"] = json!(&taps[taps.len().saturating_sub(12)..]);
        }
    }
    if run["proposal_available"] == true {
        entry["proposal_available"] = json!(true);
    }
    let artifacts = rows(run, "artifacts")?;
    if !artifacts.is_empty() {
        entry["files"] = Value::Array(
            artifacts
                .iter()
                .filter(|item| primary(item))
                .map(|item| {
                    if compact || detail["state"] == "needs_repair" {
                        select(item, &["name", "id"])
                    } else {
                        select(item, &["name", "id", "sha256"])
                    }
                })
                .collect(),
        );
    }
    Ok(entry)
}

fn brief(detail: &Value, compact: bool) -> Result<Value> {
    let mut summary = select(
        detail,
        &[
            "id",
            "state",
            "attempt",
            "remaining_attempts",
            "remaining_seconds",
            "minutes",
            "remaining_minutes",
            "clean",
            "reason",
        ],
    );
    local_build(detail, &mut summary);
    summary["runs"] = Value::Array(
        rows(detail, "runs")?
            .iter()
            .map(|run| run_summary(detail, run, compact))
            .collect::<Result<Vec<_>>>()?,
    );
    let closed = !detail["ended"].is_null();
    summary["closed"] = json!(closed);
    if compact && closed {
        for key in [
            "remaining_attempts",
            "remaining_seconds",
            "remaining_minutes",
        ] {
            summary.as_object_mut().unwrap().remove(key);
        }
    }
    match text(detail, "state")? {
        "succeeded" if closed && detail["clean"] == true => {
            summary["receipt"] = json!(if compact {
                "Passed and returned. Verify files with tapirun_results(review)."
            } else {
                "Tests passed and resources returned. Report this mission ID, verdict and file references. Retained files can be collected without another execution."
            })
        }
        "outcome_unknown" => {
            summary["receipt"] =
                json!("Unconfirmed effect. Do not retry. Reconcile receipts with the owner.")
        }
        "expired" if closed => {
            summary["budget_note"] = json!(
                "This mission is closed. Unused time or minutes cannot restart it. Existing results remain readable subject to retention and access."
            )
        }
        "needs_repair" => summary["editable"] = detail["editable"].clone(),
        _ => {}
    }
    Ok(summary)
}

fn interrupted(e: &Error) -> bool {
    matches!(e.status, 503 | 504)
        && matches!(
            e.code.as_str(),
            "connection_failed" | "connection_interrupted" | "network_timeout"
        )
}

pub fn validate_id(data: Value, id: &str) -> Result<Value> {
    if data["id"] != id {
        return Err(Error::new(
            "mission_mismatch",
            "Check the selected mission.",
            409,
        ));
    }
    Ok(data)
}

pub fn read_progress(
    client: &Client,
    id: &str,
    deadline: Option<Instant>,
    after: Option<u64>,
) -> Result<Value> {
    let route = format!("missions/{}", mission_id(id)?);
    let mut delay = Duration::from_secs(1);
    loop {
        let mut timeout = Duration::from_secs(15);
        if let Some(end) = deadline {
            timeout = timeout.min(end.saturating_duration_since(Instant::now()));
            if timeout.is_zero() {
                return Err(Error::new(
                    "network_timeout",
                    "Mission tracking time elapsed.",
                    504,
                ));
            }
        }
        let mut req = client.request(Method::GET, &route).timeout(timeout);
        if let Some(seq) = after {
            req = req.query(&[("after_event", seq)]);
        }
        match json_response(req) {
            Ok(data) => return validate_id(data, id),
            Err(e)
                if interrupted(&e)
                    && delay.as_secs() <= 4
                    && deadline.is_none_or(|end| Instant::now() + delay < end) =>
            {
                if after.is_some() {
                    eprintln!("Connection lost · Retrying in {} s", delay.as_secs());
                }
                sleep(delay);
                delay *= 2;
            }
            Err(e) => return Err(e),
        }
    }
}

pub fn active(detail: &Value) -> bool {
    matches!(detail["state"].as_str(), Some("running" | "stopping"))
}

fn wait(client: &Client, mut detail: Value, seconds: i64, compact: bool) -> Result<Value> {
    let seconds = seconds
        .min(detail["limits"]["wait"].as_i64().unwrap_or(480))
        .clamp(0, 480);
    let budget = Duration::from_secs(seconds as u64);
    let deadline = Instant::now() + budget;
    while active(&detail) && Instant::now() < deadline {
        sleep(
            Duration::from_secs(1)
                .min(budget / 2)
                .min(deadline.saturating_duration_since(Instant::now())),
        );
        if Instant::now() >= deadline {
            break;
        }
        match read_progress(client, text(&detail, "id")?, Some(deadline), None) {
            Ok(next) => detail = next,
            Err(e) if interrupted(&e) => {
                let mut summary = brief(&detail, compact)?;
                summary["tracking_interrupted"] = json!(true);
                summary["hint"] = json!(
                    "Last confirmed state. Reconnect with tapirun_mission and this ID. Do not resubmit."
                );
                return Ok(summary);
            }
            Err(e) => return Err(e),
        }
    }
    brief(&detail, compact)
}

fn excerpts(lines: &[Value]) -> Result<Value> {
    let mut groups = Vec::new();
    let mut previous = None;
    for row in lines {
        let n = row["line"].as_u64().ok_or_else(malformed)?;
        let source = text(row, "text")?;
        if row["clipped"] == true {
            groups.push(json!({"first_line":n,"first_column":row["first_column"],"clipped":true,"source":source}));
            previous = None;
        } else {
            if previous != Some(n) {
                groups.push(json!({"first_line":n,"source":source}));
            } else {
                let group = groups.last_mut().ok_or_else(malformed)?;
                if let Value::String(value) = &mut group["source"] {
                    value.push('\n');
                    value.push_str(source);
                }
            }
            previous = n.checked_add(1);
        }
    }
    Ok(Value::Array(groups))
}

fn page(data: &Value) -> Result<Value> {
    Ok(
        json!({"matches":data["matches"],"matching_lines":data["matching_lines"],"next_line":data["next_line"],"truncated":data["truncated"],"excerpts":excerpts(rows(data,"lines")?)?}),
    )
}

fn source(client: &Client, id: &str, a: &Arguments) -> Result<Value> {
    let search = a.required("search")?;
    let context = a.0["context"]
        .as_i64()
        .unwrap_or(if search.is_empty() { 36 } else { 4 });
    let mut req = client
        .request(Method::GET, &format!("missions/{id}/source"))
        .query(&[
            ("provider", a.required("provider")?),
            ("path", a.required("path")?),
            ("search", search),
        ])
        .query(&[("line", a.number::<i64>("line")?), ("context", context)]);
    if let Some(attempt) = a.0["attempt"].as_u64() {
        req = req.query(&[("attempt", attempt)]);
    }
    let data = json_response(req)?;
    let mut summary = page(&data)?;
    for key in ["path", "provider", "revision", "attempt", "total_lines"] {
        summary[key] = data[key].clone();
    }
    if data["suggestion"].is_object() {
        let mut suggestion = page(&data["suggestion"])?;
        suggestion["search"] = data["suggestion"]["search"].clone();
        summary["suggestion"] = suggestion;
    }
    for key in ["terms", "tap_literals"] {
        if data[key].as_array().is_some_and(|v| !v.is_empty())
            || data[key].as_object().is_some_and(|v| !v.is_empty())
        {
            summary[key] = data[key].clone();
        }
    }
    if let Some(lines) = data["tap_context"].as_array().filter(|v| !v.is_empty()) {
        summary["tap_excerpts"] = excerpts(lines)?;
    }
    Ok(summary)
}

fn start(client: &Client, a: &Arguments) -> Result<Value> {
    let seconds = a.number("wait_seconds")?;
    if let Some(path) = a.text("local_build") {
        let detail = product::submit(client, a, path)?;
        return if a.flag("check_only") {
            Ok(detail)
        } else {
            wait(client, detail, seconds, a.0["compact"] != false)
        };
    }
    if a.flag("check_only") || a.text("reference").is_some() {
        return Err(Error::new(
            "build_required",
            "Use check_only or reference only with local_build.",
            422,
        ));
    }
    let available;
    let project = if let Some(id) = a.text("project") {
        id
    } else {
        available = client.get("projects")?;
        let [project] = rows(&available, "projects")? else {
            return Err(Error::bad(
                "project_required",
                "Choose one project ID from tapirun_projects.",
            ));
        };
        text(project, "id")?
    };
    let detail=client.post("missions",json!({"project":session_id(project)?,"providers":a.0["providers"],"reason":a.required("reason")?}))?;
    wait(client, detail, seconds, a.flag("compact"))
}

pub fn call(client: &Client, method: &str, a: &Arguments) -> Result<Value> {
    let compact = a.flag("compact");
    match method {
        "projects" => return projects(client, compact),
        "missions" => return list(client, compact),
        "start_mission" => return start(client, a),
        _ => {}
    }
    let id = mission_id(a.required("mission")?)?;
    let detail = match method {
        "mission" if !a.0["proposal_attempt"].is_null() => {
            return mission::export(client, id, a.number("proposal_attempt")?, None);
        }
        "mission" => read_progress(client, id, None, None)?,
        "source" => return source(client, id, a),
        "repair" => validate_id(
            mission::submit_repair(client, id, a.fields(&["attempt", "reason", "edits"]))?,
            id,
        )?,
        "cancel_mission" => {
            return brief(
                &validate_id(
                    client.post(&format!("missions/{id}/cancel"), Value::Null)?,
                    id,
                )?,
                false,
            );
        }
        _ => return Err(invalid()),
    };
    wait(client, detail, a.number("wait_seconds")?, compact)
}
