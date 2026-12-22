use super::{
    admission::{Binding, Lease, guard},
    service::{Hub, forbidden},
    *,
};
use crate::mobile::App;
use axum::body::Bytes;
use reqwest::Method;
use std::collections::BTreeMap;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

pub(super) const SENTIERS: &str = include_str!(concat!(
    env!("TAPIRUN_SOURCE_ROOT"),
    "/examples/Sentiers/scenario.json"
));

#[derive(clap::Args)]
pub struct Demo {
    /// Platform to test on. 'both' needs two slots to run side by side.
    #[arg(long,default_value="ios",value_parser=["ios","android","both"])]
    provider: String,
    /// Print an address and a one-time code to watch the test.
    #[arg(long)]
    live: bool,
    /// Start from a prepared device. See 'tapirun template list'.
    #[arg(long, value_name = "ID")]
    template: Option<String>,
    /// Save the wrong trail on purpose, to see a failed run.
    #[arg(long)]
    regression: bool,
    /// Return the mission ID at once. The test goes on in the service.
    #[arg(long)]
    detach: bool,
}
impl Demo {
    pub fn run(&self, c: &Client, args: &Args) -> Result<Value> {
        let providers = if self.provider == "both" {
            json!(["ios", "android"])
        } else {
            json!([self.provider])
        };
        let m = launch(
            c,
            args,
            json!({"providers":providers,"live":self.live,"template":self.template,"regression":self.regression}),
            None,
        )?;
        if self.detach {
            return Ok(m);
        }
        follow(c, crate::session_id(m["id"].as_str().ok_or_else(missing)?)?)
    }
}
/// Submit a durable mission and tell the terminal how to come back to it.
pub(crate) fn launch(c: &Client, args: &Args, spec: Value, app: Option<&App>) -> Result<Value> {
    let live = spec["live"] == true;
    let m = submit(c, spec, app)?;
    let mid = crate::session_id(m["id"].as_str().ok_or_else(missing)?)?;
    let profile = args
        .local_profile
        .as_ref()
        .filter(|p| p.as_os_str() != "default")
        .map_or_else(String::new, |p| format!("--local-profile {} ", p.display()));
    eprintln!("Mission {mid} · tapirun {profile}local follow {mid}");
    if live {
        announce(&m["live"]);
    }
    Ok(m)
}
// Only observation or creation with a durable idempotency key qualifies.
// Neither a gesture nor a second reservation may be inferred from timeouts.
fn reconnect(request: impl Fn() -> Result<Value>) -> Result<Value> {
    let mut reply = request();
    for pause in [100, 250, 450, 900, 1500] {
        if !matches!(&reply,Err(e) if matches!(e.code.as_str(),"network_timeout"|"connection_failed"|"connection_interrupted"))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(pause));
        reply = request();
    }
    reply
}
fn observe(c: &Client, path: &str) -> Result<Value> {
    reconnect(|| {
        crate::json_response(
            c.request(Method::GET, path)
                .timeout(Duration::from_secs(12)),
        )
    })
}
pub(crate) fn submit(c: &Client, spec: Value, app: Option<&App>) -> Result<Value> {
    let request = id()?;
    let live = spec["live"] == true;
    let mut m = reconnect(|| {
        let post = c
            .request(Method::POST, "local/missions")
            .header("Idempotency-Key", &request);
        crate::json_response(if let Some(app) = app {
            // One request carries the plan and the build. There is no upload
            // to forget on disk, and a retry with the same key is harmless.
            let head = spec.to_string().into_bytes();
            post.header("X-Plan-Bytes", head.len())
                .header("Content-Type", "application/octet-stream")
                .body(app.body(head)?)
        } else {
            post.timeout(Duration::from_secs(12)).json(&spec)
        })
    })?;
    if live {
        let runs = m["runs"].as_array().ok_or_else(missing)?;
        m["live"] = viewer(
            c,
            runs.first().and_then(|r| r["session"].as_str()),
            runs.get(1).and_then(|r| r["session"].as_str()),
        )
        .unwrap_or_else(|e| json!({"unavailable":e.code}));
    }
    Ok(m)
}
/// Progress on stderr, in one wording for missions and interactive sessions.
#[derive(Default)]
struct Progress {
    last: BTreeMap<String, String>,
    printed: BTreeMap<String, u64>,
}
impl Progress {
    fn show(&mut self, r: &Value) {
        let provider = r["provider"].as_str().unwrap_or_default();
        let session = r["session"].as_str().unwrap_or_default();
        let done = self.printed.entry(provider.to_owned()).or_insert(0_u64);
        let total = r["total"].as_u64().unwrap_or_default();
        for step in r["completed"].as_array().into_iter().flatten() {
            if let Some(n) = step["index"].as_u64()
                && n > *done
            {
                eprintln!(
                    "{provider} · {session} · {n}/{total} · {} · {}",
                    step["op"].as_str().unwrap_or_default(),
                    if step["ok"] == true { "OK" } else { "failed" }
                );
                *done = n;
            }
        }
        let phase = r["phase"].as_str().unwrap_or_default();
        let waiting = r["waiting"].as_str().unwrap_or_default();
        let n = r["progress"]["step"].as_u64().unwrap_or_default();
        let gesture = r["progress"]["gesture"].as_str().unwrap_or_default();
        let state = if phase == "testing" && n > *done {
            format!("{phase} {n}/{total} · {gesture}")
        } else {
            format!("{phase} {waiting}")
        };
        if self.last.get(provider) != Some(&state) {
            eprintln!("{provider} · {session} · {}", state.trim_end());
            self.last.insert(provider.to_owned(), state);
        }
    }
}

/// Reports one interactive session while its owner sends blocking commands.
/// Dropping it prints the last state, so do that after the device is returned.
pub(crate) struct Watch {
    stop: Option<mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Watch {
    pub fn start(c: &Client, sid: &str, total: usize) -> Self {
        let (stop, signal) = mpsc::channel();
        let c = c.observer();
        let sid = sid.to_owned();
        let thread = std::thread::spawn(move || {
            let mut progress = Progress::default();
            let mut ready = false;
            loop {
                let ended = !matches!(
                    signal.recv_timeout(Duration::from_millis(180)),
                    Err(mpsc::RecvTimeoutError::Timeout)
                );
                let request = c
                    .request(Method::GET, &format!("local/receipts/{sid}"))
                    .timeout(Duration::from_secs(5));
                // The device is idle between two commands. Say so only once.
                if let Ok(r) = crate::json_response(request)
                    && !(ready && r["phase"] == "ready")
                {
                    ready |= r["phase"] == "ready";
                    progress.show(&json!({"session":sid,"provider":r["provider"],"phase":r["phase"],"waiting":r["waiting"],
                        "completed":r["steps"],"progress":r["progress"],"total":total}));
                }
                if ended {
                    break;
                }
            }
        });
        Self {
            stop: Some(stop),
            thread: Some(thread),
        }
    }
}
impl Drop for Watch {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Reserve a device without holding one request open for the whole boot. The
/// session is known, and can be watched or returned, from the first moment.
pub(crate) fn reserve(
    c: &Client,
    spec: &Value,
    key: Option<&str>,
    reserved: impl FnOnce(&str),
) -> Result<String> {
    let key = key.map_or_else(id, |k| Ok(k.to_owned()))?;
    let r = reconnect(|| c.create(spec, true, Some(&key)))?;
    let sid = crate::session_id(r["id"].as_str().unwrap_or_default())?;
    reserved(sid);
    let ready = (|| loop {
        crate::interrupted()?;
        let r = observe(c, &format!("local/receipts/{sid}"))?;
        match r["state"].as_str() {
            Some("ready" | "busy") => return Ok(()),
            // A failed start is returned, or isolated, before it says so.
            Some("creating") => (),
            _ if matches!(r["phase"].as_str(), Some("returned" | "quarantined")) => {
                return Err(Error::new(
                    r["error"]["code"].as_str().unwrap_or("already_accepted"),
                    r["error"]["message"].as_str().map_or_else(
                        || format!("Check receipt {sid}. No command repeated."),
                        str::to_owned,
                    ),
                    409,
                ));
            }
            _ => (),
        }
        std::thread::sleep(Duration::from_millis(180));
    })();
    if ready.is_err() {
        let _ = c.delete(&format!("sessions/{sid}"));
    }
    ready.map(|()| sid.to_owned())
}

pub(super) fn follow(c: &Client, mid: &str) -> Result<Value> {
    crate::session_id(mid)?;
    let mut progress = Progress::default();
    let deadline = Instant::now() + Duration::from_secs(1800);
    loop {
        let m = match observe(c, &format!("missions/{mid}")) {
            Ok(v) => v,
            Err(e) if e.status == 404 => return observe(c, &format!("local/receipts/{mid}")),
            Err(e) => return Err(e),
        };
        for r in m["runs"].as_array().ok_or_else(missing)? {
            progress.show(r);
            if m["closed"] == true
                && let Some(message) = r["error"]["message"].as_str()
            {
                eprintln!("{} · {message}", r["provider"].as_str().unwrap_or_default());
            }
        }
        if m["closed"] == true {
            let result = observe(c, &format!("local/results/{mid}"))?;
            for r in result["runs"].as_array().into_iter().flatten() {
                if let Some(path) = r["report_path"].as_str() {
                    eprintln!("Report · {path}");
                }
            }
            return Ok(result);
        }
        if Instant::now() >= deadline {
            return Err(Error::new(
                "tracking_interrupted",
                format!("Follow mission {mid}. No command was repeated."),
                504,
            ));
        }
        std::thread::sleep(Duration::from_millis(180));
    }
}
#[derive(clap::Subcommand)]
pub enum Template {
    /// Prepare a device with Sentiers installed.
    Create {
        /// Platform of the device.
        #[arg(long,value_parser=["ios","android"])]
        provider: String,
        /// Name of the template.
        name: String,
    },
    /// List the templates of this profile.
    List,
    /// Delete a template and its prepared device.
    Remove {
        /// Template ID, as shown by 'tapirun template list'.
        id: String,
    },
}
impl Template {
    pub fn run(&self, c: &Client) -> Result<Value> {
        match self {
            Self::Create { provider, name } => {
                c.post("local/templates", json!({"provider":provider,"name":name}))
            }
            Self::List => c.get("local/templates"),
            Self::Remove { id } => c.delete(&format!("local/templates/{}", crate::session_id(id)?)),
        }
    }
}

fn index(root: &Path, mid: &str) -> Result<Value> {
    crate::session_id(mid).map_err(|_| missing())?;
    read_json(&root.join("missions").join(format!("{mid}.json")))
}
fn validate(data: &Value) -> Result<Vec<&str>> {
    let own = !data["plan"].is_null();
    if data.as_object().is_none_or(|o| {
        o.keys().any(|k| match k.as_str() {
            "providers" | "live" => false,
            "template" | "regression" => own,
            "plan" | "device" | "settle_seconds" => !own,
            _ => true,
        })
    }) {
        return Err(invalid());
    }
    for b in ["live", "regression"] {
        if data.get(b).is_some_and(|v| !v.is_boolean()) {
            return Err(invalid());
        }
    }
    if data
        .get("settle_seconds")
        .is_some_and(|v| v.as_f64().is_none_or(|n| !(0.0..=120.).contains(&n)))
    {
        return Err(invalid());
    }
    let mut v = Vec::new();
    for p in data["providers"].as_array().ok_or_else(invalid)? {
        let s = p
            .as_str()
            .filter(|s| matches!(*s, "ios" | "android"))
            .ok_or_else(invalid)?;
        if v.contains(&s) {
            return Err(invalid());
        }
        v.push(s);
    }
    if v.is_empty() || own && v.len() != 1 {
        return Err(invalid());
    }
    if !data["template"].is_null()
        && (v.len() != 1
            || crate::session_id(data["template"].as_str().ok_or_else(invalid)?).is_err())
    {
        return Err(invalid());
    }
    Ok(v)
}

fn sentiers() -> Result<Value> {
    serde_json::from_str(SENTIERS).map_err(|_| invalid())
}
fn length(scenario: &Value) -> usize {
    scenario["steps"].as_array().map_or(0, Vec::len)
}
/// What a later review needs to recognize a complete run. Typed text can be
/// private and proves nothing, so it never reaches the evidence.
fn expectations(scenario: &Value) -> Value {
    let mut kept = scenario.clone();
    for step in kept["steps"].as_array_mut().into_iter().flatten() {
        if step["op"] == "type" {
            step.as_object_mut().unwrap().remove("text");
        }
    }
    kept
}
/// A validated build waits here for its device. Dropping the path removes the
/// file on every outcome. A killed service clears the folder when it restarts.
struct Build {
    file: tempfile::TempPath,
    bundle: String,
}
// Builds waiting for a slot, across all agents of the profile.
const PENDING: u64 = 2 * crate::app::MAX_ARCHIVE;

// Two real devices can differ by tens of seconds at boot. Start the
// scenarios together when both already have a slot. Never wait for a queued
// device, take a second reservation, or let a failed peer block its sibling.
struct Companion {
    other: Arc<Lease>,
    ready: mpsc::SyncSender<()>,
    peer: mpsc::Receiver<()>,
}
impl Companion {
    fn pair(leases: &[Arc<Lease>]) -> Vec<Self> {
        let [a, b] = leases else { return Vec::new() };
        let (first, rx_a) = mpsc::sync_channel(1);
        let (second, rx_b) = mpsc::sync_channel(1);
        vec![
            Self {
                other: b.clone(),
                ready: first,
                peer: rx_b,
            },
            Self {
                other: a.clone(),
                ready: second,
                peer: rx_a,
            },
        ]
    }
    fn synchronize(self, lease: &Lease) -> Result<()> {
        if guard(&self.other.target).is_none()
            || self.other.closed.load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(());
        }
        if self.ready.try_send(()).is_ok() {
            lease.phase("synchronizing")?;
            let _ = self.peer.recv_timeout(Duration::from_secs(75));
        }
        Ok(())
    }
}
impl Hub {
    fn accepted(
        &self,
        actor: &str,
        key: &str,
        request: &Path,
        hash: &str,
    ) -> Result<Option<Value>> {
        if key.is_empty() || !request.exists() {
            return Ok(None);
        }
        let r = read_json(request)?;
        if r["hash"] != hash {
            return Err(conflict(
                "idempotency_conflict",
                "This key already names a different mission.",
            ));
        }
        self.mission(actor, r["id"].as_str().ok_or_else(missing)?)
            .map(Some)
    }
    fn stage(&self, provider: &str, app: &[u8], scenario: &Value) -> Result<Build> {
        use std::io::Write;
        let folder = self.root.join("uploads");
        let mut waiting = 0;
        for entry in std::fs::read_dir(&folder)? {
            // A mission may consume its build while we count.
            waiting += entry?.metadata().map_or(0, |m| m.len());
        }
        if waiting + app.len() as u64 > PENDING {
            return Err(Error::new(
                "capacity",
                "Too many builds are waiting for a device. Let a mission finish first.",
                429,
            ));
        }
        let mut file = tempfile::NamedTempFile::new_in(folder)?;
        file.write_all(app)?;
        let bundle = verify_app(file.as_file_mut(), provider == "android", scenario)?;
        Ok(Build {
            file: file.into_temp_path(),
            bundle,
        })
    }
    pub fn start_mission(
        self: &Arc<Self>,
        actor: &str,
        mut data: Value,
        app: Bytes,
        key: Option<&str>,
    ) -> Result<Value> {
        let key = key.unwrap_or("");
        if key.len() > 128 {
            return Err(invalid());
        }
        let own = !data["plan"].is_null();
        if own == app.is_empty() {
            return Err(Error::invalid("Send one app together with its scenario."));
        }
        let hash = digest(if own {
            format!("{data}/{}", digest(&app))
        } else {
            data.to_string()
        });
        if own {
            data["plan"] = crate::journey::plan(data["plan"].take())?;
        }
        let providers = validate(&data)?;
        if let Some(device) = data.get("device")
            && (service::validate_spec(device, &self.cfg)? != providers[0]
                || !device["template"].is_null())
        {
            return Err(invalid());
        }
        let request = self
            .root
            .join("requests")
            .join(digest(format!("mission/{actor}/{key}")));
        // Look before reading a large archive, then again once it is staged.
        // Other requests keep moving in the meantime.
        {
            let _guard = guard(&self.requests);
            if let Some(m) = self.accepted(actor, key, &request, &hash)? {
                return Ok(m);
            }
        }
        let mut build = own
            .then(|| self.stage(providers[0], &app, &data["plan"]["scenario"]))
            .transpose()?;
        drop(app);
        let _guard = guard(&self.requests);
        if let Some(m) = self.accepted(actor, key, &request, &hash)? {
            return Ok(m);
        }
        if guard(&self.admission.ledger).stopping {
            return Err(busy());
        }
        let mid = id()?;
        let mut leases = Vec::new();
        for p in providers {
            let b = Binding::new(&self.cfg, actor, p, Some(&mid))?;
            let lease = Lease::new(&self.root, b, true)?;
            if let Some(build) = &build {
                let scenario = &data["plan"]["scenario"];
                let kept = expectations(scenario).to_string();
                proof::save(&lease, proof::SCENARIO, kept.as_bytes())?;
                lease.change(json!({"app":build.bundle,"scenario_sha256":digest(&kept),"total":length(scenario)}))?;
            } else {
                lease.change(json!({"app":"Sentiers","scenario_sha256":digest(SENTIERS),"regression":data["regression"]==true,"template":data["template"],"total":length(&sentiers()?)}))?;
            }
            leases.push(lease);
        }
        let sessions = leases.iter().map(|l| l.id()).collect::<Vec<_>>();
        let m = json!({"id":mid,"org":self.cfg.id,"project":self.cfg.project,"actor":actor,"created":now(),"sessions":sessions,"attempt":1});
        store(&self.root.join("missions").join(format!("{mid}.json")), &m)?;
        if !key.is_empty() {
            store(&request, &json!({"hash":hash,"id":mid}))?;
        }
        store(&self.root.join("missions/latest.json"), &json!({"id":mid}))?;
        let mut companions = Companion::pair(&leases).into_iter();
        for l in leases {
            let companion = companions.next();
            let hub = self.clone();
            let plan = data.clone();
            let build = build.take();
            hub.missions_in_progress
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            std::thread::spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    hub.run_mission(&l, &plan, companion, build)
                }));
                if result.is_err() {
                    let _ = l.fail(
                        &Error::new(
                            "internal",
                            "Mobile task stopped. No action was repeated.",
                            500,
                        ),
                        false,
                    );
                    let _ = hub.release(&l);
                }
                if !l.receipt()["report"].is_object() {
                    let _ = proof::report(&l);
                }
                let _ = l.change(json!({"settled":true}));
                hub.missions_in_progress
                    .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            });
        }
        self.mission(actor, &mid)
    }
    fn run_mission(
        &self,
        l: &Arc<Lease>,
        spec: &Value,
        companion: Option<Companion>,
        build: Option<Build>,
    ) {
        let run = (|| {
            let plan = if let Some(build) = build {
                self.install(l, spec, build)?;
                spec["plan"].clone()
            } else {
                let request = json!({"provider":l.binding.provider,"wait_seconds":300,"template":spec["template"],"demo":true});
                self.reserve(l, request, false)?;
                self.operate(l, "demo-install", Value::Null, Bytes::new())?;
                if let Some(other) = companion {
                    other.synchronize(l)?;
                }
                json!({"scenario":sentiers()?,"pace_ms":450,"touches":true,"trim_idle":true,"canvas":"native"})
            };
            let total = length(&plan["scenario"]);
            let movie = self.operate(l, "replay", plan, Bytes::new())?;
            if movie["steps"] != total {
                return Err(Error::new(
                    "incomplete_scenario",
                    format!("Expected all {total} steps."),
                    502,
                ));
            }
            Ok(())
        })();
        if let Err(e) = &run {
            let _ = l.fail(e, l.receipt()["steps"].is_array());
        }
        if l.closed.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let _ = l.phase("collecting");
        let report = if guard(&l.target).is_some() {
            self.operate(l, "report", Value::Null, Bytes::new())
        } else {
            proof::report(l)
        };
        if let Err(e) = report {
            if run.is_ok() {
                let _ = l.fail(&e, false);
            }
            let _ = proof::report(l);
        }
        if guard(&l.target).is_some() {
            let _ = self.release(l);
        }
    }
    fn install(&self, l: &Arc<Lease>, spec: &Value, build: Build) -> Result<()> {
        let device = spec
            .get("device")
            .cloned()
            .unwrap_or_else(|| json!({"provider":l.binding.provider,"wait_seconds":300}));
        self.reserve(l, device, false)?;
        // Device operations take the whole archive in memory, as for an
        // interactive install. The slot limit bounds how many can overlap.
        let app = Bytes::from(std::fs::read(&build.file)?);
        drop(build);
        let app = self.operate(l, "install", Value::Null, app)?;
        let end = Instant::now()
            + Duration::from_secs_f64(spec["settle_seconds"].as_f64().unwrap_or_default());
        while Instant::now() < end && !l.closed.load(std::sync::atomic::Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(100));
        }
        self.operate(l, "launch", json!({"bundle":app["bundle"]}), Bytes::new())?;
        Ok(())
    }
    pub fn mission(&self, actor: &str, mid: &str) -> Result<Value> {
        let m = index(&self.root, mid)?;
        if m["org"] != self.cfg.id
            || m["project"] != self.cfg.project
            || (actor != self.cfg.id && m["actor"] != actor)
        {
            return Err(missing());
        }
        // Receipts written before own-app missions only describe Sentiers.
        let sample = length(&sentiers()?) as u64;
        let mut runs = Vec::new();
        for id in m["sessions"].as_array().ok_or_else(missing)? {
            let sid = id.as_str().ok_or_else(missing)?;
            let r = self.receipt(actor, sid)?;
            let progress = self
                .lookup(actor, sid)
                .map_or(Value::Null, |l| l.feed.status());
            let closed =
                (r["state"] == "destroyed" || r["phase"] == "quarantined") && r["settled"] == true;
            let active = r["state"] == "busy" || r["state"] == "ready";
            let completed = r["steps"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|s| json!({"index":s["index"],"op":s["op"],"ok":s["ok"]}))
                .collect::<Vec<_>>();
            runs.push(json!({"session":sid,"id":r["binding"]["run"],"attempt":1,"provider":r["provider"],"phase":r["phase"],"waiting":r["waiting"],
                "state":if closed{if r["passed"]==true{"passed"}else{"failed"}}else{"running"},"lease_state":if closed{"closed"}else if active{"active"}else{"pending"},
                "clean":r["clean"],"app":r["app"],"total":r["total"].as_u64().unwrap_or(sample),"progress":progress,"completed":completed,"step":r["phase"],"error":r["error"]}));
        }
        let closed = runs.iter().all(|r| r["state"] != "running");
        let clean = runs.iter().all(|r| r["clean"] == true);
        let state = if !closed {
            "running"
        } else if runs.iter().all(|r| r["state"] == "passed") {
            "passed"
        } else {
            "failed"
        };
        Ok(
            json!({"id":mid,"project":self.cfg.project,"created":m["created"],"state":state,"clean":clean,"closed":closed,"attempt":1,"runs":runs,"events":[]}),
        )
    }
    pub fn missions(&self, actor: &str) -> Result<Value> {
        let mut rows = Vec::new();
        for entry in std::fs::read_dir(self.root.join("missions"))? {
            let path = entry?.path();
            if let Some(mid) = path.file_stem().and_then(|s| s.to_str())
                && let Ok(m) = self.mission(actor, mid)
            {
                rows.push(m);
            }
        }
        rows.sort_by(|a, b| {
            b["created"]
                .as_f64()
                .partial_cmp(&a["created"].as_f64())
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        rows.truncate(100);
        Ok(json!({"missions":rows}))
    }
    pub fn result(&self, _actor: &str, mid: &str) -> Result<Value> {
        // Completed evidence belongs to the project. A fresh agent can review
        // it, without inheriting another connection's lease or viewer ticket.
        let id = if mid == "latest" {
            read_json(&self.root.join("missions/latest.json"))?["id"]
                .as_str()
                .ok_or_else(missing)?
                .to_owned()
        } else {
            mid.into()
        };
        let mission = self.mission(&self.cfg.id, &id)?;
        if mission["closed"] != true {
            return Err(conflict(
                "mission_active",
                "Continue following the existing mission.",
            ));
        }
        proof::review(&self.root, Some(&id))
    }
    pub fn recover_missions(&self) -> Result<()> {
        // The device ledger was reconciled before startup. A crash between
        // cleanup and publication must not leave the observer waiting forever.
        for entry in std::fs::read_dir(self.root.join("results"))? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let file = entry.path().join("receipt.json");
            if !file.is_file() {
                continue;
            }
            let mut r = read_json(&file)?;
            if r["binding"]["org"] != self.cfg.id || r["detached"] != true || r["settled"] == true {
                continue;
            }
            if r["report"].is_null() || r["video"].is_null() {
                r["passed"] = json!(false);
                if r["error"].is_null() {
                    r["category"] = json!("interruption");
                    r["error"] = json!({"code":"interrupted","message":"The service stopped before collecting evidence."});
                }
            }
            r["settled"] = json!(true);
            store(&file, &r)?;
        }
        Ok(())
    }
    pub fn template(&self, method: &str, parts: &[&str], data: Value) -> Result<Value> {
        let _lock = guard(&self.templates);
        match (method, parts) {
            ("GET", []) => self.host.templates(),
            ("DELETE", [sid]) => {
                crate::session_id(sid)?;
                let l = guard(&self.admission.ledger);
                if l.active
                    .values()
                    .chain(l.queue.iter())
                    .any(|s| s.receipt()["template"] == *sid)
                {
                    return Err(conflict("template_busy", "This template is in use."));
                }
                self.host.remove_template(sid)
            }
            ("POST", []) => {
                let name = data["name"]
                    .as_str()
                    .filter(|s| safe_name(s))
                    .ok_or_else(invalid)?;
                let provider = data["provider"]
                    .as_str()
                    .filter(|s| matches!(*s, "ios" | "android"))
                    .ok_or_else(invalid)?;
                if self.cfg.prewarm == 0 {
                    return Err(forbidden());
                }
                // Under the same lock as publication and removal. A known
                // duplicate or exhausted model quota must not allocate a device.
                self.host.check_template_slot(name, provider)?;
                let lease = Lease::new(
                    &self.root,
                    Binding::new(&self.cfg, &self.cfg.id, provider, None)?,
                    false,
                )?;
                let spec =
                    json!({"provider":provider,"prepare":true,"demo":true,"host":self.cfg.id});
                self.reserve(&lease, spec, true)?;
                let result = self.operate(&lease, "prepare", json!({"name":name}), Bytes::new());
                self.release(&lease)?;
                result
            }
            _ => Err(missing()),
        }
    }
}
