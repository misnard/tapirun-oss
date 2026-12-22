//! A single latest value per lease, independent from recording and input.
//! Neither images nor access codes are written to the command journal.
mod console;
mod page;
use super::{
    admission::{Binding, Lease, guard},
    service::{Hub, forbidden, json, unauthorized},
    *,
};
use axum::{
    body::Bytes,
    extract::Request,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

pub(crate) const MAX_BYTES: usize = 256 * 1024;
const FRESH: Duration = Duration::from_millis(1800);
// How long one visit keeps the capture running. The preview page only comes
// back a second after it has loaded, and starting a capture can take longer
// than that. A shorter window restarts it at every visit, before it delivers.
// This says nothing about freshness, which FRESH alone decides.
const IDLE: Duration = Duration::from_secs(5);
const CLIENTS: usize = 8;
#[derive(Clone)]
struct Frame {
    data: Bytes,
    id: String,
    at: f64,
}
#[derive(Default)]
struct Last {
    frame: Option<Frame>,
    wanted: Option<Instant>,
    beat: Option<Instant>,
    closed: bool,
    source: Option<String>,
    mode: &'static str,
    step: usize,
    total: usize,
    gesture: String,
    movement: Option<Value>,
    changes: u64,
    fault: Option<String>,
}
#[derive(Default)]
pub(super) struct Feed {
    last: Mutex<Last>,
    signal: Notify,
    readers: AtomicUsize,
}
struct Reader<'a>(&'a Feed);
impl Drop for Reader<'_> {
    fn drop(&mut self) {
        self.0.readers.fetch_sub(1, Ordering::Relaxed);
    }
}
pub(super) fn valid_jpeg(data: &[u8]) -> bool {
    if data.len() > MAX_BYTES || !data.starts_with(&[255, 216]) || !data.ends_with(&[255, 217]) {
        return false;
    }
    let reader =
        image::ImageReader::with_format(std::io::Cursor::new(data), image::ImageFormat::Jpeg);
    matches!(reader.into_dimensions(), Ok((1..=480, 1..=1200)))
}

#[test]
fn heartbeat_only_refreshes_an_existing_open_frame() {
    let feed = Feed::default();
    assert!(!feed.beat());
    assert!(guard(&feed.last).beat.is_none());
    let mut jpeg = Vec::new();
    image::codecs::jpeg::JpegEncoder::new(&mut jpeg)
        .encode_image(&image::RgbImage::new(8, 8))
        .unwrap();
    feed.request();
    assert!(feed.publish(Bytes::from(jpeg), "preview").unwrap());
    let cursor = feed.cursor().unwrap();
    guard(&feed.last).beat = None;
    feed.beat();
    assert!(guard(&feed.last).beat.is_some());
    assert_eq!(feed.cursor(), Some(cursor));
    feed.close();
    assert!(!feed.beat());
    assert!(guard(&feed.last).beat.is_none());
    assert!(feed.cursor().is_none());
}

impl Feed {
    pub fn close(&self) {
        let mut last = guard(&self.last);
        *last = Last {
            closed: true,
            ..Last::default()
        };
        self.signal.notify_waiters();
    }
    pub fn clear(&self) {
        let mut last = guard(&self.last);
        last.frame = None;
        last.source = None;
        last.wanted = None;
        last.beat = None;
        last.mode = "";
        last.fault = None;
        self.signal.notify_waiters();
    }
    /// Why there is no picture, until the next one arrives.
    pub fn fail(&self, reason: &str) {
        let mut last = guard(&self.last);
        if !last.closed {
            last.fault = Some(reason.chars().take(200).collect());
        }
    }
    pub fn wanted(&self) -> bool {
        let mut last = guard(&self.last);
        let active = !last.closed && last.wanted.is_some_and(|t| t.elapsed() < IDLE);
        if !active {
            last.frame = None;
            last.source = None;
            last.beat = None;
            last.mode = "";
            last.fault = None;
        }
        active
    }
    pub fn request(&self) {
        let mut last = guard(&self.last);
        if !last.closed {
            last.wanted = Some(Instant::now());
        }
    }
    pub fn publish(&self, data: Bytes, mode: &'static str) -> Result<bool> {
        self.publish_from(data, mode, None)
    }
    pub fn publish_from(
        &self,
        data: Bytes,
        mode: &'static str,
        source: Option<String>,
    ) -> Result<bool> {
        if !valid_jpeg(&data) {
            return Err(Error::new(
                "invalid_frame",
                "Expected a small JPEG preview.",
                422,
            ));
        }
        let mut last = guard(&self.last);
        if last.closed || last.wanted.is_none_or(|t| t.elapsed() >= IDLE) {
            return Ok(false);
        }
        let changed = last.frame.as_ref().is_none_or(|f| f.data != data);
        if changed {
            last.frame = Some(Frame {
                id: id()?,
                at: now(),
                data,
            });
            last.changes += 1;
        }
        last.source = source;
        last.beat = Some(Instant::now());
        last.mode = mode;
        last.fault = None;
        self.signal.notify_waiters();
        Ok(changed)
    }
    /// False when there is no picture for this sign of life to refresh.
    #[cfg(any(target_os = "macos", test))]
    pub fn beat(&self) -> bool {
        let mut l = guard(&self.last);
        let held = !l.closed && l.frame.is_some();
        if held {
            l.beat = Some(Instant::now());
        }
        held
    }
    pub fn cursor(&self) -> Option<String> {
        guard(&self.last).frame.as_ref().map(|f| f.id.clone())
    }
    /// Only a heartbeat for the exact capture already received can extend
    /// the life of a still frame. A stale browser cannot supply this cursor.
    pub fn confirm(&self, cursor: Option<&str>, age: Option<u64>) -> String {
        let mut last = guard(&self.last);
        let Some(source) = last.source.clone() else {
            return String::new();
        };
        if cursor == Some(source.as_str())
            && let Some(ms) = age.filter(|&n| n < 600)
        {
            last.beat = Instant::now().checked_sub(Duration::from_millis(ms));
        }
        source
    }
    pub fn progress(&self, step: usize, total: usize, op: &str, touch: Option<&Value>) {
        let mut l = guard(&self.last);
        if l.closed {
            return;
        }
        l.step = step;
        l.total = total;
        // Never forward raw inputs, selectors, key values, URLs or labels.
        l.gesture = match op {
            "tap" | "long_press" | "swipe" | "scroll" | "wait" | "screenshot" | "type" | "key"
            | "rotate" | "location" | "appearance" | "permission" => op,
            _ => "",
        }
        .into();
        l.movement = touch.and_then(|t| {
            let x = t["x"].as_f64()? / t["size"][0].as_f64()?;
            let y = t["y"].as_f64()? / t["size"][1].as_f64()?;
            ((0.0..=1.0).contains(&x) && (0.0..=1.0).contains(&y)).then(|| json!({"x":x,"y":y}))
        });
    }
    pub fn status(&self) -> Value {
        let l = guard(&self.last);
        let age = l.beat.map(|t| t.elapsed().as_millis() as u64);
        json!({"mode":if l.closed{"ended"}else if age.is_some_and(|a|a>=2000){"interrupted"}else if l.mode.is_empty(){"connecting"}else{l.mode},
            "step":l.step,"total":l.total,"gesture":l.gesture,"touch":l.movement,"age_ms":age,"frames":l.changes,"reason":l.fault})
    }
    pub fn newest(&self, after: &str) -> Option<(String, Bytes)> {
        let l = guard(&self.last);
        l.frame
            .as_ref()
            .filter(|f| f.id != after && l.beat.is_some_and(|t| t.elapsed() < FRESH))
            .map(|f| (f.id.clone(), f.data.clone()))
    }
    async fn read(&self, after: &str, wait: Duration) -> Result<Option<Frame>> {
        let count = self.readers.fetch_add(1, Ordering::Relaxed);
        let _reader = Reader(self);
        if count >= CLIENTS {
            return Err(busy());
        }
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let changed = self.signal.notified();
            {
                let mut l = guard(&self.last);
                if l.closed {
                    return Ok(None);
                }
                l.wanted = Some(Instant::now());
                if let Some(frame) = &l.frame
                    && frame.id != after
                    && l.beat.is_some_and(|t| t.elapsed() < FRESH)
                {
                    return Ok(Some(frame.clone()));
                }
            }
            if tokio::time::timeout_at(deadline, changed).await.is_err() {
                return Ok(None);
            }
        }
    }
}

#[derive(Clone)]
struct Grant {
    actor: String,
    bindings: Vec<Binding>,
    expires: Instant,
    scope: Option<String>,
    console: Option<String>,
}
#[derive(Default)]
struct Grants {
    tickets: BTreeMap<String, Grant>,
    browsers: BTreeMap<String, Grant>,
}
pub(super) struct Views {
    enabled: AtomicBool,
    grants: Mutex<Grants>,
    console: Mutex<console::Access>,
}
impl Views {
    pub fn new(root: &Path, default: bool) -> Result<Self> {
        let path = root.join("policy.json");
        let enabled = if path.exists() {
            read_json(&path)?["live"] == true
        } else {
            default
        };
        Ok(Self {
            enabled: AtomicBool::new(enabled),
            grants: Default::default(),
            console: Default::default(),
        })
    }
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }
    pub fn expire(&self) {
        guard(&self.console).expire();
        let mut g = guard(&self.grants);
        let t = Instant::now();
        g.browsers.retain(|_, v| t < v.expires);
        g.tickets.retain(|_, v| t < v.expires);
    }
    fn retain(&self, f: impl Fn(&Grant) -> bool) {
        let mut g = guard(&self.grants);
        g.tickets.retain(|_, v| f(v));
        g.browsers.retain(|_, v| f(v));
    }
    pub fn remove_actor(&self, actor: &str) {
        self.retain(|v| v.actor != actor);
    }
    fn redeem(&self, code: &str, scope: Option<String>, console: Option<String>) -> Result<String> {
        self.expire();
        let access = guard(&self.console);
        if console.as_deref().is_some_and(|id| !access.permits(id)) {
            return Err(unauthorized());
        }
        let mut g = guard(&self.grants);
        if !self.enabled() {
            return Err(forbidden());
        }
        let mut grant = g.tickets.remove(&digest(code)).ok_or_else(unauthorized)?;
        if g.browsers.len() >= 64 {
            return Err(busy());
        }
        grant.expires = Instant::now() + Duration::from_secs(3600);
        grant.scope = scope;
        grant.console = console;
        let token = key()?;
        g.browsers.insert(digest(&token), grant);
        Ok(token)
    }
    fn read(&self, token: &str) -> Result<Grant> {
        if !self.enabled() {
            return Err(forbidden());
        }
        let grant = guard(&self.grants)
            .browsers
            .get(&digest(token))
            .filter(|g| Instant::now() < g.expires)
            .cloned()
            .ok_or_else(unauthorized)?;
        if grant
            .console
            .as_deref()
            .is_some_and(|id| !guard(&self.console).permits(id))
        {
            return Err(unauthorized());
        }
        Ok(grant)
    }
}

impl Hub {
    pub fn issue_viewer(&self, actor: &str, data: &Value) -> Result<Value> {
        if !self.views.enabled() {
            return Err(forbidden());
        }
        self.views.expire();
        let requested = data["sessions"].as_array().ok_or_else(invalid)?;
        let mut bindings = Vec::new();
        if requested.is_empty() {
            let l = guard(&self.admission.ledger);
            bindings.extend(
                l.active
                    .values()
                    .chain(l.queue.iter())
                    .filter(|s| s.binding.permitted(&self.cfg, actor))
                    .take(2)
                    .map(|s| s.binding.clone()),
            );
        } else {
            if requested.len() > 2 {
                return Err(invalid());
            }
            for sid in requested {
                let r = self.receipt(actor, sid.as_str().ok_or_else(invalid)?)?;
                if r["clean"] == true || r["state"] == "closing" {
                    return Err(missing());
                }
                let b = serde_json::from_value(r["binding"].clone()).map_err(|_| missing())?;
                if bindings.contains(&b) {
                    return Err(invalid());
                }
                bindings.push(b);
            }
        }
        if bindings.is_empty() {
            return Err(missing());
        }
        let mut g = guard(&self.views.grants);
        if g.tickets.len() >= 128 {
            return Err(busy());
        }
        let code = random::<12>()?;
        if !self.views.enabled() {
            return Err(forbidden());
        }
        g.tickets.insert(
            digest(&code),
            Grant {
                actor: actor.into(),
                bindings,
                expires: Instant::now() + Duration::from_secs(120),
                scope: None,
                console: None,
            },
        );
        Ok(json!({"code":code,"expires_in":120,"read_only":true,"path":"/live"}))
    }
    pub fn revoke_viewers(&self, actor: &str, sid: &str) -> Result<Value> {
        self.receipt(actor, sid)?;
        self.views
            .retain(|v| v.bindings.iter().all(|b| b.sid != sid));
        if let Ok(lease) = self.lookup(actor, sid) {
            lease.feed.clear();
        }
        Ok(json!({"revoked":true}))
    }
    pub fn live_policy(&self, data: &Value) -> Result<Value> {
        let enabled = data["live"].as_bool().ok_or_else(invalid)?;
        store(&self.root.join("policy.json"), &json!({"live":enabled}))?;
        self.views.enabled.store(enabled, Ordering::Release);
        if !enabled {
            self.views.retain(|_| false);
            for r in guard(&self.admission.ledger).active.values() {
                r.feed.clear();
            }
        }
        Ok(json!({"live":enabled}))
    }
    fn current(&self, g: &Grant, b: &Binding) -> Result<Arc<Lease>> {
        if !b.permitted(&self.cfg, &g.actor) || !self.views.enabled() {
            return Err(forbidden());
        }
        self.lookup(&g.actor, &b.sid)
            .ok()
            .filter(|r| r.binding == *b && !r.closed.load(Ordering::Acquire))
            .ok_or_else(missing)
    }
    fn view_state(&self, g: &Grant) -> Result<Value> {
        let mut rows = Vec::new();
        for b in &g.bindings {
            let record = self.receipt(&g.actor, &b.sid)?;
            if record["binding"] != json!(b) {
                return Err(missing());
            }
            let current = self.current(g, b).ok();
            let mut status = current.as_ref().map_or_else(
                || json!({"mode":if record["clean"]==true{"ended"}else{"connecting"}}),
                |l| l.feed.status(),
            );
            if let Some(mode) = current.and_then(|l| self.live_capability(&l))
                && mode != "live"
            {
                status["mode"] = json!(mode);
            }
            let replay = if record["clean"] == true {
                record["video"]["name"]
                    .as_str()
                    .filter(|n| crate::client::file_name(n).is_ok())
            } else {
                None
            };
            let app = match record["app"].as_str().or(record["bundle"].as_str()) {
                Some(device::sample::BUNDLE) => "Sentiers",
                Some(name) => name,
                None => "Tapirun",
            };
            rows.push(json!({"id":b.sid,"provider":b.provider,"attempt":b.attempt,"app":app,
                "phase":record["phase"],"clean":record["clean"],"passed":record["passed"],"stream":status,"replay":replay}));
        }
        Ok(json!({"project":self.cfg.project,"runs":rows}))
    }
}

fn response(frame: Option<Frame>) -> Response {
    let Some(frame) = frame else {
        return StatusCode::NO_CONTENT.into_response();
    };
    let mut r = frame.data.into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/jpeg"));
    h.insert("x-frame-id", frame.id.parse().unwrap());
    h.insert(header::ETAG, format!("\"{}\"", frame.id).parse().unwrap());
    h.insert("x-frame-at", frame.at.to_string().parse().unwrap());
    r
}
fn after(q: &Value) -> Result<&str> {
    q.get("after")
        .map(|v| crate::session_id(v.as_str().ok_or_else(invalid)?).map_err(|_| invalid()))
        .transpose()
        .map(|s| s.unwrap_or_default())
}
pub(super) async fn legacy(
    hub: Arc<Hub>,
    actor: &str,
    mid: &str,
    rid: &str,
    q: &Value,
) -> Result<Response> {
    if !hub.views.enabled() {
        return Err(forbidden());
    }
    let lookup = || {
        guard(&hub.admission.ledger)
            .active
            .values()
            .find(|r| {
                let b = &r.binding;
                b.mission == mid
                    && b.run == rid
                    && b.permitted(&hub.cfg, actor)
                    && !r.closed.load(Ordering::Acquire)
            })
            .cloned()
    };
    let Some(lease) = lookup() else {
        let mission = hub.mission(actor, mid)?;
        return if mission["runs"]
            .as_array()
            .is_some_and(|a| a.iter().any(|r| r["id"] == rid))
        {
            Ok(response(None))
        } else {
            Err(missing())
        };
    };
    let frame = lease.feed.read(after(q)?, Duration::from_secs(2)).await?;
    if !hub.views.enabled()
        || lookup().is_none_or(|r| r.binding != lease.binding)
        || (actor != hub.cfg.id && !guard(&hub.agents).values().any(|c| c.actor == actor))
    {
        return Ok(response(None));
    }
    Ok(response(frame))
}

/// Read one frame, then check again that this browser may still see it.
async fn picture(
    hub: &Hub,
    token: &str,
    grant: &Grant,
    b: &Binding,
    after: &str,
) -> Result<Option<Frame>> {
    let Ok(lease) = hub.current(grant, b) else {
        return Ok(None);
    };
    if matches!(
        hub.live_capability(&lease),
        Some("unavailable" | "interrupted")
    ) {
        return Ok(None);
    }
    let frame = lease.feed.read(after, Duration::from_millis(400)).await?;
    let again = hub.views.read(token)?;
    if !again.bindings.contains(b) || hub.current(&again, b).is_err() {
        return Ok(None);
    }
    Ok(frame)
}

fn redirect(hub: &Hub, code: &str, scoped: bool, console: Option<String>) -> Result<Response> {
    // The path is only a namespace for this tab's HttpOnly cookie. It is
    // generated independently and never accepted as a credential.
    let scope = scoped.then(id).transpose()?;
    let path = scope
        .as_ref()
        .map_or_else(|| "/live/".to_owned(), |s| format!("/live/v/{s}/"));
    let ticket = match hub.views.redeem(code, scope, console) {
        Ok(v) => v,
        Err(_) => return Ok(page::login(true)),
    };
    let cookie = format!("sb_{}", &hub.cfg.id[..12]);
    Ok((
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, path.clone()),
            (
                header::SET_COOKIE,
                format!("{cookie}={ticket}; Path={path}; Max-Age=3600; HttpOnly; SameSite=Strict"),
            ),
        ],
    )
        .into_response())
}
pub(super) async fn serve(hub: Arc<Hub>, request: Request) -> Result<Response> {
    let method = request.method().to_string();
    let path = request.uri().path().to_owned();
    let q = service::query(&request);
    let headers = request.headers();
    let host = service::header(headers, "host").ok_or_else(forbidden)?;
    if !["127.0.0.1", "localhost", "[::1]"].iter().any(|h| {
        host == *h
            || host
                .strip_prefix(&format!("{h}:"))
                .is_some_and(|v| v.parse::<u16>().is_ok())
    }) {
        return Err(forbidden());
    }
    if let Some(orig) = service::header(headers, "origin")
        && orig != format!("http://{host}")
        && orig != format!("https://{host}")
    {
        return Err(forbidden());
    }
    if path == "/console" || path.starts_with("/console/") {
        return console::serve(hub, request).await;
    }
    let cookie = format!("sb_{}", &hub.cfg.id[..12]);
    if method == "POST" && path == "/live/access" {
        if service::header(headers, "content-type")
            .is_none_or(|t| !t.starts_with("application/x-www-form-urlencoded"))
        {
            return Err(invalid());
        }
        let form = service::bytes(request, 256).await?;
        let code = url::form_urlencoded::parse(&form)
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.trim().to_owned())
            .ok_or_else(invalid)?;
        let scoped = url::form_urlencoded::parse(&form).any(|(k, v)| k == "scope" && v == "tab");
        return redirect(&hub, &code, scoped, None);
    }
    if method != "GET" {
        return Err(Error::new("read_only", "Live only permits viewing.", 405));
    }
    match path.as_str() {
        "/live" => return Ok(page::login(false)),
        "/live/logo.svg" => return Ok(page::icon()),
        "/live/app.js" | "/live/app_bg.wasm" | "/live/app_bg.js" => return page::asset(&path),
        _ => (),
    }
    let (path, scope) = if let Some(part) = path.strip_prefix("/live/v/") {
        let (tag, rest) = part.split_once('/').ok_or_else(missing)?;
        (format!("/live/{rest}"), Some(tag.to_owned()))
    } else {
        (path, None)
    };
    if !hub.views.enabled() {
        return Err(forbidden());
    }
    let (token, grant) = service::header(headers, "cookie")
        .unwrap_or_default()
        .split(';')
        .filter_map(|v| v.trim().split_once('='))
        .filter(|(k, _)| *k == cookie)
        .filter_map(|(_, token)| Some((token, hub.views.read(token).ok()?)))
        .find(|(_, g)| g.scope == scope)
        .ok_or_else(unauthorized)?;
    let parts = path.split('/').collect::<Vec<_>>();
    match parts.as_slice() {
        ["", "live", ""] => {
            let mut pictures = BTreeMap::new();
            if !page::native(&q) {
                let read = |b| picture(&hub, token, &grant, b, "");
                let frames = futures_util::future::join_all(grant.bindings.iter().map(read)).await;
                for (b, frame) in grant.bindings.iter().zip(frames) {
                    // Too many viewers is a reason to wait, not to lose the page.
                    match frame {
                        Ok(Some(frame)) => {
                            pictures.insert(b.sid.clone(), frame.data);
                        }
                        Ok(None) => (),
                        Err(e) if e.status == 429 => (),
                        Err(e) => return Err(e),
                    }
                }
            }
            Ok(page::board(&hub.view_state(&grant)?, &q, &pictures))
        }
        ["", "live", "state"] => Ok(json(hub.view_state(&grant)?)),
        ["", "live", "frames", sid] => {
            let b = grant
                .bindings
                .iter()
                .find(|b| b.sid == *sid)
                .ok_or_else(missing)?;
            Ok(response(picture(&hub, token, &grant, b, after(&q)?).await?))
        }
        ["", "live", "replay", sid] => {
            let b = grant
                .bindings
                .iter()
                .find(|b| b.sid == *sid)
                .ok_or_else(missing)?;
            let r = hub.receipt(&grant.actor, sid)?;
            if r["clean"] != true || r["binding"] != json!(b) {
                return Err(missing());
            }
            let name = r["video"]["name"].as_str().ok_or_else(missing)?;
            proof::download(
                &hub,
                &grant.actor,
                sid,
                name,
                service::header(headers, "range"),
            )
            .await
        }
        _ => Err(missing()),
    }
}
