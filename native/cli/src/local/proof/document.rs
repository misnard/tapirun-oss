//! Self-contained report. No page script, viewer capability, external font or network request.
//! Receipts and artifacts stay authoritative. Render only fields meant for the observer.
use super::escape;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use std::io::{self, Read, Write};

const LOGO: &str = include_str!(concat!(
    env!("TAPIRUN_SOURCE_ROOT"),
    "/site/src/favicon.svg"
));
const STYLE: &str = r#"
:root{color-scheme:light dark;--bg:#f7f8fa;--fg:#1b1d22;--muted:#585f6b;--sheet:#fff;--line:#dfe3e8;--soft:#eef0f3;--ok:#006846;--err:#ad3020;--warn:#923704;--link:#9a3806;--tint:#fff4ea}
@media(prefers-color-scheme:dark){:root{--bg:#151619;--fg:#f4f5f7;--muted:#afb5c0;--sheet:#1e2025;--line:#373b44;--soft:#2a2e36;--ok:#57deb0;--err:#ff9482;--warn:#ffb98a;--link:#ff9968;--tint:#35271f}}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
header{background:var(--sheet);border-bottom:1px solid var(--line)}
header>div,main,footer{max-width:1120px;padding-inline:clamp(16px,4vw,36px);margin:auto}
header>div,.brand,.status,.summary,.line{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
header>div{justify-content:space-between;min-height:62px;padding-block:10px;font-size:14px;color:var(--muted)}
.brand{font-size:20px;letter-spacing:-.7px;font-weight:720;color:var(--fg);gap:8px}
.brand svg{height:30px;width:30px}
main{padding-block:32px 38px}
p,h1,h2,ol,dl,dd,figure,pre{margin:0}
h1{font-size:clamp(28px,4.2vw,40px);line-height:1.13;letter-spacing:-.045em;font-weight:690}
h2{font-size:18px;line-height:1.25;letter-spacing:-.45px;font-weight:660}
.status{margin-block:10px 12px;gap:10px}
.status svg{flex:none;width:30px;height:30px}
.ok{color:var(--ok)}
.fail{color:var(--err)}
.info,.summary,figcaption,small,dt,footer{color:var(--muted);font-size:14px}
.summary{gap:7px 20px}
a,summary{color:var(--link);text-underline-offset:3px}
a:focus-visible,summary:focus-visible{outline:2px solid currentColor;outline-offset:3px}
aside{margin-top:22px;border:1px solid var(--line);border-radius:14px;background:var(--sheet);padding:clamp(16px,2.4vw,24px)}
aside{border-inline-start:4px solid var(--err)}
aside h2{color:var(--err)}
dl{display:grid;grid-template-columns:1fr 1.65fr;gap:14px;margin-top:16px}
dt{margin-bottom:4px;font-weight:570}
dd{font-size:16px;font-weight:620}
aside p{margin-top:12px}
mark,.injected{color:var(--warn);background:var(--tint)}
mark{border-radius:4px;padding-inline:3px}
details{margin-top:15px}
summary{cursor:pointer;width:fit-content;font-weight:540}
pre{white-space:pre-wrap;background:var(--soft);border-radius:8px;margin-top:12px;padding:12px;font-size:13px}
section{display:grid;grid-template-columns:minmax(255px,.72fr) minmax(0,1.28fr);gap:clamp(20px,4vw,44px);align-items:start;margin-top:26px}
section.text{display:block}
figure{position:sticky;top:18px}
video{width:100%;max-height:min(75vh,770px);display:block;object-fit:contain;aspect-ratio:var(--size);background:#121419;border-radius:16px;margin:auto}
figcaption{margin-top:10px;text-align:center}
.line{justify-content:space-between;margin-bottom:12px}
ol{list-style:none;padding:0;background:var(--sheet);border:1px solid var(--line);border-radius:14px}
li{display:grid;align-items:center;grid-template-columns:30px minmax(0,1fr) max-content;gap:13px;padding:14px 16px;scroll-margin-top:20px}
li+li{border-top:1px solid var(--line)}
li:first-child{border-radius:13px 13px 0 0}
li:last-child{border-radius:0 0 13px 13px}
li:target{outline:2px solid var(--link);outline-offset:-1px}
li b{display:grid;place-items:center;background:var(--soft);border-radius:9px;font-size:14px;min-height:30px}
li small,li strong{display:block}
li strong{font-weight:620}
li small{font-size:13px;margin-top:2px}
li .timing{text-align:end;font-size:13px;color:var(--muted)}
li .timing span{display:block;font-weight:610}
footer{padding-bottom:30px}
footer div{border-top:1px solid var(--line);padding-top:16px}
footer code{font-size:12px}
@media(max-width:720px){main{padding-block:22px}section{display:block}figure{position:static;margin-bottom:25px}video{margin:auto;max-height:68vh;max-width:350px}dl{grid-template-columns:1fr}li{padding:12px;gap:9px}.summary{gap:5px 12px}.status svg{width:24px;height:24px}.status h1{flex:1}.status{gap:7px}}
@media print{body{--bg:white;--sheet:white;--fg:black;--muted:#30343b}figure{position:static}section{display:block}li,aside{break-inside:avoid}video{max-height:300px}figure{margin-bottom:18px}}
"#;

fn label(op: &str) -> &str {
    match op {
        "wait" => "Check",
        "tap" => "Tap",
        "swipe" => "Swipe",
        "screenshot" => "Screenshot",
        "key" => "Key press",
        "type" => "Text input",
        "launch" => "App launch",
        _ => op,
    }
}
fn class(code: &str) -> &'static str {
    match code {
        "application" => "App failure",
        "tool_missing" => "Missing tool",
        "infrastructure" => "Infrastructure error",
        "interruption" => "Test interrupted",
        "not_executed" => "Test not run",
        _ => "Session error",
    }
}

// A label that is absent can be a bug of the app or a typo in the scenario.
fn cause(r: &Value) -> &'static str {
    if r["category"] == "application"
        && r["error"]["code"] == "not_found"
        && r["diagnostic"]["expected"].is_string()
    {
        "Element not found"
    } else {
        class(strings(&r["category"]))
    }
}

fn strings(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}
fn stamp(t: f64) -> String {
    let seconds = t.max(0.) as u64;
    format!("{:02}:{:02}", seconds / 60, seconds % 60)
}

// Only the movie's own edit list knows where each action appears after idle time is cut.
fn position(event: &Value, step: &Value, duration: f64) -> Option<String> {
    if !event.is_object()
        || ["index", "op", "ok", "time"]
            .iter()
            .any(|k| event[k] != step[k])
    {
        return None;
    }
    let time = event["gesture_time"]
        .as_f64()
        .or_else(|| event["video_time"].as_f64())?;
    (time.is_finite() && time >= 0. && time <= duration).then(|| stamp(time))
}

fn diagnostic(out: &mut impl Write, r: &Value) -> io::Result<()> {
    let d = &r["diagnostic"];
    let reason = if r["category"] == "application" && r["fault"]["step"].is_u64() {
        "Deliberate check failure"
    } else {
        cause(r)
    };
    write!(out, "<aside><h2>{reason}</h2>")?;
    if let Some(expected) = d["expected"].as_str() {
        let mut seen = Vec::new();
        let mut rendered = Vec::new();
        for word in d["observed"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if word.is_empty() || seen.contains(&word) {
                continue;
            }
            seen.push(word);
            rendered.push(if r["fault"]["target"] == word {
                format!("<mark>{}</mark>", escape(word))
            } else {
                escape(word)
            });
        }
        let actual = if rendered.is_empty() {
            "No labels found".to_owned()
        } else {
            rendered.join(" · ")
        };
        write!(
            out,
            "<dl><div><dt>Expected</dt><dd>{}</dd></div><div><dt>On screen</dt><dd>{actual}</dd></div></dl>",
            escape(expected)
        )?;
    }
    if let (Some(n), Some(fault)) = (r["fault"]["step"].as_u64(), r["fault"]["target"].as_str()) {
        write!(
            out,
            "<p>Deliberate regression. At <a href=\"#step-{n}\">step {n}</a>, the run targeted “{}” instead.</p>",
            escape(fault)
        )?;
    }
    let message = escape(strings(&r["error"]["message"]));
    if d.is_object() {
        let raw = escape(&serde_json::to_string_pretty(d)?);
        if !d["expected"].is_string() {
            write!(out, "<p>{message}</p>")?;
        }
        write!(out, "<details><summary>Technical details</summary>")?;
        if d["expected"].is_string() {
            write!(out, "<p>{message}</p>")?;
        }
        write!(out, "<pre>{raw}</pre></details>")?;
    } else {
        write!(out, "<p>{message}</p>")?;
    }
    write!(out, "</aside>")
}
fn steps(out: &mut impl Write, r: &Value, media: &Value, movie: bool) -> io::Result<()> {
    let steps = r["steps"].as_array().map(Vec::as_slice).unwrap_or_default();
    let events = media["events"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let synced =
        movie && !events.is_empty() && events.len() == steps.len() && media["video"] == r["video"];
    let duration = media["duration"].as_f64().unwrap_or_default();
    write!(out, "<div><div class=line><h2>Steps</h2>")?;
    if synced {
        write!(out, "<small>Times in the video</small>")?;
    }
    write!(out, "</div>")?;
    if steps.is_empty() {
        return write!(out, "<p class=info>No steps recorded.</p></div>");
    }
    write!(out, "<ol>")?;
    for (i, s) in steps.iter().enumerate() {
        let index = s["index"].as_u64().unwrap_or(i as u64 + 1);
        let ms = s["duration_ms"].as_u64().unwrap_or_default();
        let kind = strings(&s["op"]);
        let op = escape(label(kind));
        let (state, result) = if s["ok"] == true {
            ("ok", "OK")
        } else {
            ("fail", "Failed")
        };
        let injected = r["fault"]["step"] == index && r["fault"]["target"].is_string();
        let tone = if injected { "injected" } else { "" };
        write!(
            out,
            "<li id=step-{index} class=\"{tone}\"><b>{index}</b><div><strong>{op}</strong>"
        )?;
        if injected {
            write!(
                out,
                "<span>Injected target · {}</span>",
                escape(strings(&r["fault"]["target"]))
            )?;
        }
        if let Some(target) = s["expected"].as_str().filter(|s| !s.is_empty())
            && kind != "type"
            && kind != "key"
        {
            let prefix = if injected { "Intended target · " } else { "" };
            write!(out, "<small>{prefix}{}</small>", escape(target))?;
        }
        if synced && let Some(at) = position(&events[i], s, duration) {
            write!(out, "<small>Video · {at}</small>")?;
        }
        write!(
            out,
            "</div><div class=timing><span class={state}>{result}</span>{ms} ms</div></li>"
        )?;
    }
    write!(out, "</ol></div>")
}

fn encode(out: &mut impl Write, input: &mut dyn Read) -> io::Result<()> {
    let mut encoder = base64::write::EncoderWriter::new(out, &STANDARD);
    io::copy(input, &mut encoder)?;
    encoder.finish()?;
    Ok(())
}
pub(super) fn write_html(
    out: &mut impl Write,
    provider: &str,
    session: &str,
    r: &Value,
    media: &Value,
    film: Option<&mut dyn Read>,
    poster: Option<&mut dyn Read>,
) -> io::Result<()> {
    let count = r["steps"].as_array().map_or(0, Vec::len);
    let error = r["error"].is_object();
    let failed = r["diagnostic"]["step"].as_u64().filter(|n| *n > 0);
    let (status, title, icon) = if error {
        let title = if let Some(n) = failed {
            format!("Failed at step {n}")
        } else {
            cause(r).to_owned()
        };
        ("fail", title, "M8 8l8 8M16 8l-8 8")
    } else if r["passed"] == true {
        ("ok", "Test passed".to_owned(), "m7 12 3 3 7-7")
    } else {
        ("info", "Session report".to_owned(), "M12 11v5m0-9v.1")
    };
    let platform = match provider {
        "ios" => "iOS",
        "android" => "Android",
        _ => provider,
    };
    let mut device = vec![escape(platform)];
    for val in [&r[provider], &r["model"]] {
        if let Some(value) = val.as_str().filter(|s| !s.is_empty()) {
            device.push(escape(value));
        }
    }
    // Only a mission names its app. Any other session has the one it installed.
    if let Some(app) = r["app"].as_str().or_else(|| r["installed"].as_str()) {
        device.insert(0, escape(app));
    }
    let device = device.join(" · ");
    write!(
        out,
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; media-src data:; base-uri 'none'; form-action 'none'"><title>{title} · Tapirun</title><style>{STYLE}</style></head>
<body><header><div><div class=brand>{LOGO}Tapirun</div><span>Session report</span></div></header>
<main><p class=info>{device}</p><div class=status><svg aria-hidden="true" class={status} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="{icon}"/></svg><h1>{title}</h1></div><div class=summary>"#
    )?;
    let movie = film.is_some();
    write!(
        out,
        "<span>{count} {}</span>",
        if count == 1 {
            "step recorded"
        } else {
            "steps recorded"
        }
    )?;
    if movie && let Some(t) = r["movie"]["duration"].as_f64().filter(|s| *s > 0.) {
        write!(out, "<span>Video · {}</span>", stamp(t))?;
    }
    if error
        && let Some(n) = failed
        && r["steps"]
            .as_array()
            .is_some_and(|steps| steps.iter().any(|s| s["index"] == n))
    {
        write!(out, "<a href=\"#step-{n}\">Go to step {n}</a>")?;
    }
    write!(out, "</div>")?;
    if error {
        diagnostic(out, r)?;
    }
    if let Some(film) = film {
        let width = r["movie"]["width"].as_u64().filter(|n| *n > 0).unwrap_or(9);
        let height = r["movie"]["height"]
            .as_u64()
            .filter(|n| *n > 0)
            .unwrap_or(19);
        write!(
            out,
            "<section><figure><video controls playsinline preload=metadata aria-label=\"Test video\" style=\"--size:{width}/{height}\""
        )?;
        if let Some(poster) = poster {
            write!(out, " poster=\"data:image/jpeg;base64,")?;
            encode(out, poster)?;
            write!(out, "\"")?;
        }
        write!(out, " src=\"data:video/mp4;base64,")?;
        encode(out, film)?;
        write!(
            out,
            "\"></video><figcaption>Video embedded in this report · Plays offline</figcaption></figure>"
        )?;
    } else {
        write!(
            out,
            "<p class=info>No video available for this session.</p><section class=text>"
        )?;
    }
    steps(out, r, media, movie)?;
    write!(
        out,
        "</section></main><footer><div>Session · <code>{}</code>",
        escape(session)
    )?;
    if movie && let Some(sha) = r["video"]["sha256"].as_str() {
        write!(out, "<br>SHA-256 · <code>{}</code>", escape(sha))?;
    }
    write!(out, "</div></footer></body></html>")
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn html(record: &Value, media: &Value, with_movie: bool) -> String {
        let mut bytes = Vec::new();
        let mut clip = &b"mp4"[..];
        let reader = with_movie.then_some(&mut clip as &mut dyn Read);
        let mut jpeg = &b"jpg"[..];
        write_html(
            &mut bytes,
            "ios",
            "<id>",
            record,
            media,
            reader,
            Some(&mut jpeg),
        )
        .unwrap();
        String::from_utf8(bytes).unwrap()
    }
    #[test]
    fn report_shows_injection_and_actual_observation_separately() {
        let r = json!({"passed":false,"category":"application","app":"<script>","fault":{"step":1,"target":"B & C"},
            "steps":[{"index":1,"op":"tap","ok":true,"expected":"A"},{"index":2,"op":"wait","ok":false,"expected":"A"}],
            "error":{"message":"</p>"},"diagnostic":{"expected":"A","step":2,"observed":["B & C","B & C","<aside>"]}});
        let doc = html(&r, &Value::Null, false);
        for expected in [
            "<h1>Failed at step 2",
            ">Expected<",
            ">On screen<",
            "Injected target · B &amp; C",
            "Intended target · A",
            "&lt;aside&gt;",
            "&lt;script&gt;",
            "&lt;id&gt;",
            "href=\"#step-2\"",
            "<details>",
        ] {
            assert!(doc.contains(expected), "{expected}");
        }
        assert_eq!(doc.matches("<mark>B &amp; C</mark>").count(), 1);
        assert!(
            !doc.contains("<script>") && !doc.contains("<video") && !doc.contains("Test passed")
        );
    }
    #[test]
    fn report_uses_edited_timestamps_only_for_matching_media() {
        let r = json!({"passed":true,"steps":[{"index":1,"op":"tap","time":14.0,"ok":true,"duration_ms":560}],
            "video":{"sha256":"abc"},"movie":{"duration":78.25}});
        let mut meta = json!({"video":{"sha256":"abc"},"duration":78.25,"events":[
            {"index":1,"op":"tap","time":14.0,"ok":true,"video_time":3.95,"gesture_time":4.32}]});
        let doc = html(&r, &meta, true);
        assert!(doc.contains("Video · 00:04") && doc.contains("Video · 01:18"));
        assert!(doc.contains("poster=\"data:image/jpeg;base64,anBn\""));
        assert!(doc.contains("data:video/mp4;base64,bXA0\"") && doc.contains("<code>abc</code>"));
        assert!(!doc.contains("Video · 00:14"));
        meta["events"][0]["time"] = json!(2.);
        assert!(!html(&r, &meta, true).contains("Video · 00:04"));
        meta["events"][0]["time"] = json!(14.);
        meta["video"]["sha256"] = json!("xyz");
        assert!(!html(&r, &meta, true).contains("Video · 00:04"));
    }
    #[test]
    fn report_never_prints_typed_values_or_claims_a_missing_test_ran() {
        let mut r = json!({"error":{"message":"unknown"},"category":"not_executed","steps":[]});
        let doc = html(&r, &Value::Null, false);
        assert!(doc.contains("Test not run") && doc.contains("No steps recorded"));
        assert!(!doc.contains("Test passed") && !doc.contains("<video"));
        r["steps"] = json!([{"index":1,"op":"type","ok":true,"expected":"typed contents","value":"typed contents"}]);
        assert!(!html(&r, &Value::Null, false).contains("typed contents"));
    }
}
