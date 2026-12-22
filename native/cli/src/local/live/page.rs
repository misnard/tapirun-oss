use super::*;
use axum::response::Html;
use base64::{Engine, engine::general_purpose::STANDARD};

const LOGO: &str = include_str!(concat!(
    env!("TAPIRUN_SOURCE_ROOT"),
    "/site/src/favicon.svg"
));
const STYLE: &str = r#"
:root{color-scheme:light dark;--bg:#f7f8fa;--fg:#1b1d22;--muted:#585f6b;--sheet:#fff;--line:#e2e4e9;--soft:#eff1f4;--link:#b53d0c;--ok:#08734f;--warn:#86530b;--bad:#bb332a}
@media(prefers-color-scheme:dark){:root{--bg:#151619;--fg:#f4f5f7;--muted:#afb5c0;--sheet:#1e2025;--line:#343740;--soft:#252830;--link:#ff9968;--ok:#6ddaad;--warn:#ffd38b;--bad:#ff948b}}
*{box-sizing:border-box}body{margin:0;color:var(--fg);background:var(--bg);font:15px/1.5 system-ui,sans-serif}
[hidden]{display:none!important}header,section,nav,footer,.title{display:flex;align-items:center;gap:14px;flex-wrap:wrap}
header{height:64px;background:var(--sheet);border-bottom:1px solid var(--line);padding:0 max(calc((100vw - 1060px)/2),18px);font-size:18px;letter-spacing:-.04em}
header svg{width:30px}header b{margin-left:-6px}header span{font-size:14px;letter-spacing:0;color:var(--muted)}
main{margin:auto;max-width:1100px;padding:24px 20px}section,footer,.title{justify-content:space-between}
h1,h2,p{margin:0;overflow-wrap:anywhere}h1{font-size:clamp(22px,3vw,30px);letter-spacing:-.045em;font-weight:640}
h2{font-size:17px;font-weight:640;letter-spacing:-.025em}p,small,footer,aside{color:var(--muted)}small,footer,aside,nav{font-size:13px}
section{margin-bottom:20px}nav{gap:4px}a{color:var(--link);font-weight:550;text-underline-offset:3px}
nav a,.button{color:var(--fg);text-decoration:none;padding:10px 14px;border:1px solid var(--line);background:var(--sheet);border-radius:8px}a:hover{color:var(--link)}nav a[aria-current=page]{background:var(--fg);color:var(--sheet)}
.board{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(345px,100%),1fr));gap:18px;max-width:1060px;margin:auto}
article,form{min-width:0;background:var(--sheet);border-radius:16px;border:1px solid var(--line);padding:18px 22px;box-shadow:0 6px 20px -10px #2026360a}
article:only-child{width:min(650px,100%);margin:auto}.title{gap:6px;margin-bottom:14px}.title span{font-size:13px;font-weight:550;color:var(--muted)}
.title span:before{content:"";display:inline-block;width:7px;height:7px;border-radius:50%;background:currentColor;margin:0 7px 1px 0}
[data-mode=live] .title span{color:var(--ok)}[data-mode=preview] .title span,[data-mode=unavailable] .title span{color:var(--warn)}
[data-mode=denied] .title span,[data-mode=interrupted] .title span,[data-mode=quarantined] .title span{color:var(--bad)}
.screen{display:grid;place-items:center;min-height:clamp(300px,calc(100dvh - 350px),690px);border:1px solid var(--line);border-radius:10px;background:var(--bg);overflow:hidden;margin:12px 0;padding:10px}
.screen div{position:relative;display:grid;place-items:center;max-width:100%;min-width:0}.screen img{pointer-events:none;user-select:none;max-width:100%;height:auto;max-height:clamp(280px,calc(100dvh - 370px),668px);border-radius:5px}
@media(min-width:750px){
main:has(.board article:only-child){display:grid;grid-template-columns:minmax(0,1.55fr) minmax(270px,1fr);grid-template-rows:auto auto 1fr auto;column-gap:clamp(20px,4vw,54px);padding-block:20px;align-items:start}
.board:has(article:only-child),article:only-child{display:contents}
main:has(.board article:only-child) section{grid-area:1/2;align-items:start;gap:22px;margin:12px 0 28px}
main:has(.board article:only-child) nav:empty{display:none}
article:only-child .title{grid-area:2/2;display:grid;justify-items:start;gap:16px;border-top:1px solid var(--line);margin:0;padding:24px 0 8px}
article:only-child .title span{font-size:14px}
article:only-child [data-action]{grid-area:3/2;font-size:19px;line-height:1.4;overflow-wrap:anywhere}
main:has(.board article:only-child) footer{grid-area:4/2;display:grid;padding-block:18px;border-top:1px solid var(--line);gap:8px}
article:only-child .screen img{max-height:clamp(340px,calc(100dvh - 130px),1024px)}
article:only-child .screen{grid-column:1;grid-row:1/5;min-height:clamp(362px,calc(100dvh - 106px),1046px);margin:0;background:var(--soft);border-radius:16px}
}
.screen:has([data-replay]:not([hidden])) aside,.screen:has(img[hidden]) div{display:none}
.screen mark{pointer-events:none;position:absolute;transform:translate(-50%,-50%);background:#ff703775;border:2px solid #fff;box-shadow:0 0 0 1px #813024b0;border-radius:50%;width:26px;height:26px}
[data-frame] aside,.screen:has(img:not([hidden])) aside{display:none}aside{max-width:28ch;text-align:center;line-height:1.55}
[data-mode] [data-compat]{display:none}
[data-compat]{display:block;margin-top:12px}
[data-action]{font-weight:550;font-size:15px;letter-spacing:-.012em}footer{margin-top:22px}
form{margin:clamp(30px,12vh,130px) auto 0;max-width:440px;padding:32px}
form p{margin:10px 0 26px}label{display:block;font-size:14px;font-weight:570}
input,button{width:100%;font:inherit;border:1px solid var(--line);border-radius:9px;padding:12px 14px}
input{margin:8px 0 14px;background:var(--bg);font:16px/1.4 ui-monospace,monospace}
button{color:#261508;background:#ff7943;font-weight:620;cursor:pointer;border:none}
button:hover{background:#ff8f5e}form small{display:block;margin-top:18px}form [role=alert]{color:var(--bad);margin-bottom:10px}
:focus-visible{outline:3px solid var(--link);outline-offset:3px}
@media(max-width:600px){main{padding:18px 12px}article{padding:14px}form{padding:24px 20px}header{font-size:17px;height:56px;gap:10px}header span{font-size:13px}.screen{min-height:320px}nav a{padding:10px 12px}}
"#;

pub(super) fn html(title: &str, head: &str, content: &str) -> Response {
    let label = if title == "Console" {
        "Console"
    } else {
        "Live"
    };
    let mut r=Html(format!(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><link rel="icon" href="/live/logo.svg"><title>{title} · Tapirun</title><style>{STYLE}</style>{head}</head><body><header>{LOGO}<b>Tapirun</b><span>{label}</span></header><main>{content}</main></body></html>"#)).into_response();
    r.headers_mut().insert("content-security-policy",HeaderValue::from_static("default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; style-src 'unsafe-inline'; img-src 'self' blob: data:; media-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"));
    r
}
pub(super) fn icon() -> Response {
    ([(header::CONTENT_TYPE, "image/svg+xml")], LOGO).into_response()
}
pub(super) fn login(failed: bool) -> Response {
    let warning = if failed {
        r#"<p role="alert">Code rejected or expired. Ask the agent for a new one.</p>"#
    } else {
        ""
    };
    let mut r = html(
        "Open Live",
        "",
        &format!(
            r#"<form method="post" action="/live/access" autocomplete="off"><input type="hidden" name="scope" value="tab"><h1>Watch the test</h1><p>The code printed by the Live command opens the screens read-only. The agent stays in control.</p>{warning}<label for="code">One-time code</label><input id="code" type="password" maxlength="24" name="code" autocomplete="off" required spellcheck="false"><button>Watch live</button><small>The code expires after two minutes. The screen may show app data.</small></form>"#
        ),
    );
    r.headers_mut()
        .insert("referrer-policy", HeaderValue::from_static("same-origin"));
    if failed {
        *r.status_mut() = StatusCode::UNAUTHORIZED;
    }
    r
}
/// Whether the browser client drives this page. Otherwise it only reloads.
pub(super) fn native(q: &Value) -> bool {
    cfg!(any(feature = "live-web", tapirun_embedded_kit)) && q["preview"] != "1"
}
fn waiting(row: &Value) -> String {
    if let Some(reason) = row["stream"]["reason"].as_str() {
        return format!("No picture. {}", proof::escape(reason));
    }
    match row["phase"].as_str() {
        Some("waiting" | "preparing" | "starting") => {
            "The device is starting. Its screen appears here when it is ready."
        }
        Some("cleaning") => "The device is being released.",
        _ => "Waiting for a picture of the screen.",
    }
    .into()
}
pub(super) fn board(data: &Value, q: &Value, pictures: &BTreeMap<String, Bytes>) -> Response {
    let runs = data["runs"].as_array().unwrap();
    let selected = q["view"]
        .as_str()
        .filter(|id| runs.iter().any(|r| r["id"] == *id));
    let native = native(q);
    let filter = if native { "" } else { "&amp;preview=1" };
    let head = if native {
        r#"<script type="module" src="/live/app.js"></script><noscript><meta http-equiv="refresh" content="0;url=?preview=1"></noscript>"#
    } else if runs.iter().any(|r| r["clean"] != true) {
        r#"<meta http-equiv="refresh" content="1">"#
    } else {
        ""
    };
    let mut controls = String::new();
    if runs.len() > 1 {
        let button = |key: &str, label: &str| {
            format!(
                r#"<a href="?view={key}{filter}" {}>{label}</a>"#,
                if selected.unwrap_or("") == key {
                    "aria-current=page"
                } else {
                    ""
                }
            )
        };
        controls += &button("", "All");
        for r in runs {
            controls += &button(r["id"].as_str().unwrap(), platform(r));
        }
    }
    let project = proof::escape(data["project"].as_str().unwrap_or_default());
    let mut body = format!(
        r#"<section><div><h1>{project}</h1><p>Read-only · The agent controls the devices.</p></div><nav aria-label="Screens">{controls}</nav></section><div class="board">"#
    );
    for row in runs
        .iter()
        .filter(|r| selected.is_none_or(|s| r["id"] == s))
    {
        let sid = row["id"].as_str().unwrap();
        let name = platform(row);
        let app = proof::escape(row["app"].as_str().unwrap_or_default());
        let attempt = row["attempt"].as_u64().unwrap_or(1);
        let done = row["clean"] == true;
        let picture = pictures.get(sid).filter(|_| !done);
        let mode = if done {
            "Device released"
        } else if picture.is_some() {
            "JPEG preview"
        } else {
            match row["stream"]["mode"].as_str() {
                Some("interrupted") if !native => "Connection lost · Reconnecting",
                Some("unavailable") if !native => "Preview unavailable",
                _ => "Connecting…",
            }
        };
        // The picture is part of the page. A second request could come back
        // empty and leave a broken image.
        let img = picture.map_or_else(
            || "hidden".to_owned(),
            |jpeg| format!(r#"src="data:image/jpeg;base64,{}""#, STANDARD.encode(jpeg)),
        );
        let action = if done {
            "Done".into()
        } else if native {
            "Preparing".into()
        } else if let Some(step) = row["stream"]["step"].as_u64().filter(|n| *n > 0) {
            format!(
                "Step {step} · {}",
                proof::escape(row["stream"]["gesture"].as_str().unwrap_or_default())
            )
        } else {
            proof::escape(row["phase"].as_str().unwrap_or_default())
        };
        let replay = if row["replay"].is_string() {
            ""
        } else {
            "hidden"
        };
        let compatibility = if native && !done {
            format!(
                r#"<a data-compat href="?preview=1&amp;view={}">No picture? Open the JPEG preview</a>"#,
                selected.unwrap_or("")
            )
        } else {
            String::new()
        };
        let reason = if native || done {
            String::new()
        } else {
            waiting(row)
        };
        body += &format!(
            r#"<article data-id="{sid}"><div class="title"><div><h2>{name} · <b data-app>{app}</b></h2><small>Attempt {attempt}</small></div><span role="status" data-status>{mode}</span></div><div class="screen"><div><img {img} alt="{name} test screen" draggable="false"><mark hidden></mark></div><aside><span data-reason>{reason}</span> The test keeps running if you close this window.{compatibility}</aside><a class="button" data-replay {replay} href="replay/{sid}">Watch the replay</a></div><div data-action>{action}</div></article>"#
        );
    }
    let link = if native {
        r#"<a href="?preview=1">Use the JPEG preview</a>"#
    } else {
        r#"<a href="./">Try Live again</a>"#
    };
    body +=
        &format!(r#"</div><footer><span>Close this tab to stop watching.</span>{link}</footer>"#);
    html("Live", head, &body)
}
fn platform(r: &Value) -> &'static str {
    if r["provider"] == "ios" {
        "iOS"
    } else {
        "Android"
    }
}
#[cfg(any(feature = "live-web", tapirun_embedded_kit))]
pub(super) fn asset(path: &str) -> Result<Response> {
    let (mime, data): (&str, &'static [u8]) = match path {
        "/live/app.js" => (
            "text/javascript",
            include_bytes!(concat!(env!("TAPIRUN_WEB_DIR"), "/app.js")),
        ),
        "/live/app_bg.wasm" => (
            "application/wasm",
            include_bytes!(concat!(env!("TAPIRUN_WEB_DIR"), "/app_bg.wasm")),
        ),
        _ => return Err(missing()),
    };
    Ok(([(header::CONTENT_TYPE, mime)], data).into_response())
}
#[cfg(not(any(feature = "live-web", tapirun_embedded_kit)))]
pub(super) fn asset(_path: &str) -> Result<Response> {
    Err(missing())
}
