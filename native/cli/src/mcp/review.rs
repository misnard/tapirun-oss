//! Render an offline review from the same verified snapshot as its manifest.
//! Only known passive formats are linked. Other artifacts remain plain text.
use super::missions::{primary, rows, text};
use crate::Result;
use regex::Regex;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;

// The legacy template keeps its original text. Reuse its styles, not its page body.
const TEMPLATE: &str = include_str!("../../../../src/ios_replay/templates/mission.html");
const BODY: &str = r#"<body>
<div class="mast"><strong>Tapirun</strong><span>Mission · Private copy</span></div>
<main>
<div class="intro"><h1>$title</h1><strong>$state</strong></div>
<code>$mid</code>
<div class="meta"><span>Time used · $minutes min</span><span>$returned</span><span>Files verified at collection · $count</span></div>
$runs
</main>
<footer><a href="$manifest" target="_blank" rel="noopener noreferrer">JSON manifest</a><small>Keep this page and its file folders together.</small><code>SHA-256 · $checksum</code></footer>
</body>
</html>
"#;

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}
fn plain(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        _ => v.to_string(),
    }
}
fn e(v: &Value) -> String {
    escape(&plain(v))
}
fn named<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v[key].as_str().filter(|s| !s.is_empty())
}
fn provider(id: &str) -> Option<&'static str> {
    match id {
        "ios" => Some("iPhone"),
        "android" => Some("Android"),
        "vm" => Some("Virtual machine"),
        _ => None,
    }
}

fn state(s: &str) -> &str {
    match s {
        "running" => "Running",
        "stopping" => "Releasing resources",
        "needs_repair" => "Needs a fix",
        "succeeded" => "Succeeded",
        "failed" => "Failed",
        "stopped" => "Stopped",
        "blocked" => "Blocked",
        "cancelled" => "Cancelled",
        "expired" => "Budget used up",
        "outcome_unknown" => "Outcome unknown",
        "passed" => "Tests passed",
        "tested_failed" => "Tests failed",
        "build_failed" => "Build failed",
        "duration_budget" => "Time limit reached",
        "attempts_budget" => "Attempt limit reached",
        "minutes_budget" => "Minutes budget used up",
        "return_unconfirmed" => "Release not confirmed",
        _ => s,
    }
}

fn category(s: &str) -> Option<&str> {
    Some(match s {
        "syntax_error" => "Syntax error",
        "unknown_symbol" => "Unknown symbol",
        "type_mismatch" => "Type mismatch",
        "type_inference" => "Type cannot be inferred",
        "immutable_value" => "Immutable value",
        "argument_mismatch" => "Argument mismatch",
        "redeclaration" => "Duplicate declaration",
        _ => return None,
    })
}

fn expected(v: &Value) -> String {
    if !v.is_object() {
        return e(v);
    }
    let mut parts = Vec::new();
    if let Some(name) = named(&v["target"], "text").or_else(|| named(&v["target"], "identifier")) {
        parts.push(name.to_owned());
    }
    parts.push(
        if v["present"] == true {
            "present"
        } else {
            "absent"
        }
        .into(),
    );
    if let Some(s) = v.get("selected") {
        parts.push(
            if s == true {
                "selected"
            } else {
                "not selected"
            }
            .into(),
        );
    }
    if let Some(s) = v.get("value").filter(|s| s.as_str() != Some("")) {
        parts.push(plain(s));
    }
    escape(&parts.join(" · "))
}

fn observation(v: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(tap) = named(v, "last_tap") {
        parts.push(format!("tapped “{tap}”"));
    }
    if let Some(wait) = named(v, "last_wait") {
        parts.push(format!("“{wait}” visible"));
    }
    parts.push(match named(v, "observation") {
        Some("absent") => "confirmed absent".into(),
        Some("unavailable") => "could not be observed".into(),
        _ => v.get("actual").map(plain).unwrap_or_default(),
    });
    escape(&parts.join(" · "))
}

pub fn incident(v: &Value) -> String {
    let title = v["title"].as_str().unwrap_or_default();
    let during = v["during"].as_str().unwrap_or_default();
    let hint = v["hint"].as_str().unwrap_or_default();
    let tap = named(v, "last_tap")
        .map(|s| format!(" · last confirmed tap on “{s}”"))
        .unwrap_or_default();
    format!("{title} · detected during {during}{tap}. {hint}")
}

fn assertions(tests: &[Value]) -> String {
    if tests.is_empty() {
        return r#"<p class="missing">No confirmed assertions.</p>"#.into();
    }
    let mut html = String::from(r#"<ul class="checks">"#);
    for t in tests {
        let ok = t["passed"] == true;
        let (style, status) = if ok { ("ok", "OK") } else { ("bad", "Failed") };
        let comparison = if ok
            && t["actual"] == t["expected"]
            && t["actual"].as_str().is_some_and(|s| {
                s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            }) {
            "SHA-256 matches the expected checksum.".into()
        } else {
            format!(
                "Expected <b>{}</b> · Observed <b>{}</b>",
                expected(&t["expected"]),
                observation(t)
            )
        };
        html += &format!(
            r#"<li><span class="{style}">{status}</span><div><strong>{}</strong><small>{comparison}</small></div></li>"#,
            e(&t["label"])
        );
    }
    html + "</ul>"
}

fn downloads(run: &Value, paths: &HashMap<&str, &str>) -> Result<(String, String)> {
    let mut main = String::new();
    let mut extra = Vec::new();
    let mut player = String::new();
    for missing in run["missing"].as_array().into_iter().flatten() {
        main += &format!(r#"<li class="missing">{} · File missing</li>"#, e(missing));
    }
    for file in rows(run, "artifacts")? {
        let name = text(file, "name")?;
        let label = escape(name);
        let Some(path) = paths.get(text(file, "id")?) else {
            main += &format!(r#"<li class="missing">{label} · Could not be verified</li>"#);
            continue;
        };
        let path = escape(path);
        let ext = Path::new(name)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let title = if matches!(
            ext.as_str(),
            "json" | "txt" | "diff" | "mp4" | "png" | "jpg" | "jpeg"
        ) {
            format!(r#"<a href="{path}" target="_blank" rel="noopener noreferrer">{label}</a>"#)
        } else if ext.is_empty() && file["sha256"] == run["build_sha256"] {
            format!(r#"<a href="{path}" download>{label}</a>"#)
        } else {
            format!(r#"<strong>{label}</strong><code class="path">{path}</code>"#)
        };
        let link = format!(
            r#"<li>{title}<code title="SHA-256">{}</code></li>"#,
            e(&file["sha256"])
        );
        if name.ends_with(".mp4")
            && run["video"]["name"] == name
            && run["video"]["sha256"] == file["sha256"]
        {
            let device = provider(text(run, "provider")?).unwrap_or_default();
            player = format!(
                r#"<video playsinline controls preload="metadata" src="{path}" aria-label="{device} video · Attempt {}"></video>"#,
                e(&run["attempt"])
            );
        }
        if primary(file) {
            main += &link;
        } else {
            extra.push(link);
        }
    }
    let mut links = if main.is_empty() {
        String::new()
    } else {
        format!(r#"<ul class="files">{main}</ul>"#)
    };
    if !extra.is_empty() {
        links += &format!(
            r#"<details><summary>Other files ({})</summary><ul class="files">{}</ul></details>"#,
            extra.len(),
            extra.concat()
        );
    }
    if links.is_empty() {
        links = r#"<p class="missing">No files were available at collection.</p>"#.into();
    }
    Ok((player, links))
}

fn attempt(run: &Value, paths: &HashMap<&str, &str>) -> Result<String> {
    let (player, links) = downloads(run, paths)?;
    let tests = run["assertions"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let passed = tests.iter().filter(|t| t["passed"] == true).count();
    let status = named(run, "error")
        .or_else(|| named(run, "state"))
        .unwrap_or("Needs attention");
    let score = if tests.is_empty() {
        "—".to_owned()
    } else {
        format!("{passed}/{}", tests.len())
    };
    let color = if status == "passed" && !tests.is_empty() && passed == tests.len() {
        "ok"
    } else {
        "bad"
    };
    let mut facts = String::new();
    for (name, key) in [
        ("Revision", "revision"),
        ("Build", "build_sha256"),
        ("Test", "test_sha256"),
        ("Lease", "lease"),
        ("Session", "session"),
    ] {
        if let Some(v) = named(run, key) {
            facts += &format!("<dt>{name}</dt><dd><code>{}</code></dd>", escape(v));
        }
    }
    let proof = if facts.is_empty() {
        String::new()
    } else {
        format!("<details><summary>Attempt details</summary><dl>{facts}</dl></details>")
    };
    let mut diagnostic = String::new();
    let location = &run["location"];
    if run["error"] == "build_failed" && location.is_object() {
        let category = named(location, "category")
            .and_then(category)
            .map(|name| format!("{name} · "))
            .unwrap_or_default();
        diagnostic += &format!(
            r#"<p class="missing">{category}{} · line {}, column {}</p>"#,
            e(&location["path"]),
            e(&location["line"]),
            e(&location["column"])
        );
    }
    if run["diagnosis"].is_object() {
        diagnostic += &format!(
            r#"<p class="missing">{}</p>"#,
            escape(&incident(&run["diagnosis"]))
        );
    }
    let pending = &run["unobserved"];
    if pending.is_object() {
        diagnostic += &format!(
            r#"<p class="missing">{} · {} · {}</p>"#,
            e(&pending["label"]),
            expected(&pending["expected"]),
            observation(pending)
        );
    }
    let minutes = run.get("minutes").map(e).unwrap_or_else(|| "0".into());
    Ok(format!(
        r#"<article><header><div><h3>Attempt {}</h3><small>{} · {minutes} min</small></div><strong class="{color}">{score}</strong></header>{player}{diagnostic}{}{links}{proof}</article>"#,
        e(&run["attempt"]),
        escape(state(status)),
        assertions(tests)
    ))
}

pub fn render(detail: &Value, files: &[Value], manifest: &str, checksum: &str) -> Result<String> {
    let paths = files
        .iter()
        .map(|f| Ok((text(f, "artifact")?, text(f, "path")?)))
        .collect::<Result<HashMap<_, _>>>()?;
    let runs = rows(detail, "runs")?;
    let mut providers = Vec::new();
    let mut sections = String::new();
    for run in runs {
        let id = text(run, "provider")?;
        if providers.contains(&id) {
            continue;
        }
        providers.push(id);
        let mut group = runs
            .iter()
            .filter(|r| r["provider"] == id)
            .collect::<Vec<_>>();
        group.sort_by_key(|r| r["attempt"].as_u64());
        let title = escape(provider(id).unwrap_or(id));
        let mut device = String::new();
        if let Some(model) = group.iter().find(|r| named(r, "model").is_some()) {
            device = e(&model["model"]);
            if matches!(id, "ios" | "android") && named(model, "system").is_some() {
                let system = if id == "ios" { "iOS" } else { "Android" };
                device += &format!(" · {system} {}", e(&model["system"]));
            }
        }
        sections += &format!(
            r#"<section><header><h2>{title}</h2><small>{device}</small></header><div class="runs">"#
        );
        for run in group {
            sections += &attempt(run, &paths)?;
        }
        sections += "</div></section>";
    }
    let substitutions = HashMap::from([
        ("title", escape(named(detail, "name").unwrap_or("Mission"))),
        ("mid", e(&detail["id"])),
        ("state", escape(state(text(detail, "state")?))),
        ("minutes", e(&detail["minutes"])),
        ("count", files.len().to_string()),
        (
            "returned",
            if detail["clean"] == true {
                "Resources released"
            } else {
                "Release not confirmed"
            }
            .into(),
        ),
        ("runs", sections),
        ("manifest", escape(manifest)),
        ("checksum", escape(checksum)),
    ]);
    let (head, _) = TEMPLATE.split_once("<body>").unwrap();
    let page = head.replace(r#"lang="fr""#, r#"lang="en""#) + BODY;
    let template = Regex::new(r"\$([a-z]+)").unwrap();
    Ok(template
        .replace_all(&page, |c: &regex::Captures<'_>| {
            substitutions[&c[1]].clone()
        })
        .into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn review_page_is_english_and_fully_rendered() {
        let detail = json!({"id":"m1","name":"Demo","state":"failed","minutes":2,"clean":false,"runs":[
            {"provider":"ios","attempt":1,"state":"failed","error":"build_failed","missing":["report.json"],
             "location":{"category":"type_mismatch","path":"App.swift","line":3,"column":7},"artifacts":[],
             "assertions":[{"passed":false,"label":"Saved","last_tap":"Save","observation":"absent",
                 "expected":{"target":{"text":"Done"},"present":true,"selected":false}}]}]});
        let html = render(&detail, &[], "manifest.json", "abc").unwrap();
        for text in [
            r#"<html lang="en">"#,
            "Mission · Private copy",
            "Release not confirmed",
            "Build failed · 0 min",
            "Type mismatch · App.swift · line 3, column 7",
            "Expected <b>Done · present · not selected</b> · Observed <b>tapped “Save” · confirmed absent</b>",
            "report.json · File missing",
        ] {
            assert!(html.contains(text), "{text}");
        }
        assert!(!html.contains('$') && !html.contains(['é', 'à', '«']));
        assert_eq!(html.matches("<body>").count(), 1);
    }
}
