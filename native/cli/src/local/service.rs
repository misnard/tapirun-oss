use super::{
    admission::{Admission, Binding, Lease, guard},
    profile::Config,
    *,
};
use axum::{
    Json, Router,
    body::{Bytes, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;
use subtle::ConstantTimeEq;

pub(super) struct Hub {
    pub root: PathBuf,
    pub cfg: Config,
    secret: String,
    pub admission: Admission,
    pub host: device::Host,
    pub views: live::Views,
    pub fleet: fleet::Fleet,
    pub agents: Mutex<BTreeMap<String, agent::Connection>>,
    pub templates: Mutex<()>,
    pub stop: AtomicBool,
    pub missions_in_progress: AtomicUsize,
    pub requests: Mutex<()>,
    uploads: Arc<tokio::sync::Semaphore>,
}
pub(super) fn unauthorized() -> Error {
    Error::new("unauthorized", "A valid bearer token is required.", 401)
}
pub(super) fn forbidden() -> Error {
    Error::new("forbidden", "Not permitted by this profile.", 403)
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let code = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (
            code,
            Json(json!({"error":{"code":self.code,"message":self.message}})),
        )
            .into_response()
    }
}
impl Hub {
    pub fn new(
        root: PathBuf,
        cfg: Config,
        secret: String,
        host: device::Host,
    ) -> Result<Arc<Self>> {
        // No mission survives this process, so no waiting build does either.
        let uploads = root.join("uploads");
        if uploads.exists() {
            std::fs::remove_dir_all(uploads)?;
        }
        for folder in [
            "results",
            "missions",
            "templates",
            "requests",
            "cache",
            "uploads",
        ] {
            private_dir(&root.join(folder))?;
        }
        let views = live::Views::new(&root, cfg.live)?;
        let fleet = fleet::Fleet::new(&root, &secret)?;
        let hub = Arc::new(Self {
            root,
            cfg,
            secret,
            admission: Admission::default(),
            host,
            views,
            fleet,
            agents: Default::default(),
            stop: AtomicBool::new(false),
            missions_in_progress: AtomicUsize::new(0),
            templates: Mutex::new(()),
            requests: Mutex::new(()),
            uploads: Arc::new(tokio::sync::Semaphore::new(1)),
        });
        hub.sample();
        hub.recover()?;
        Ok(hub)
    }

    fn sample(&self) {
        let free = admission::available_mib();
        guard(&self.admission.ledger).memory.sample(
            free,
            self.cfg.min_free_mib,
            self.cfg.warm_free_mib,
        );
    }
    fn recover(&self) -> Result<()> {
        for entry in std::fs::read_dir(self.root.join("results"))? {
            let item = entry?;
            let dir = item.path();
            let sid = item.file_name();
            let sid = sid.to_str().unwrap_or_default();
            if !item.file_type()?.is_dir() || crate::session_id(sid).is_err() {
                continue;
            }
            let receipt = dir.join("receipt.json");
            if !receipt.is_file() {
                continue;
            }
            let mut r = read_json(&receipt)?;
            if r["binding"]["org"] != self.cfg.id
                || r["id"] != sid
                || r["binding"]["sid"] != sid
                || r["clean"] == true
            {
                continue;
            }
            let host = r["host"].as_str().unwrap_or("local").to_string();
            let clean = if r["phase"] == "waiting" {
                true
            } else if host == "local" {
                self.host.recover(&dir, sid, &r).is_ok()
            } else {
                false
            };
            r["phase"] = json!(if clean { "returned" } else { "quarantined" });
            r["state"] = json!(if clean { "destroyed" } else { "closing" });
            r["clean"] = json!(clean);
            r["category"] = json!("interruption");
            r["recovered"] = json!(true);
            r["passed"] = json!(false);
            if !clean {
                guard(&self.admission.ledger)
                    .quarantine
                    .insert(sid.into(), host);
            }
            store(&receipt, &r)?;
        }
        self.recover_missions()
    }

    pub fn receipt(&self, actor: &str, sid: &str) -> Result<Value> {
        crate::session_id(sid).map_err(|_| missing())?;
        let data = read_json(&self.root.join("results").join(sid).join("receipt.json"))?;
        let b: Binding = serde_json::from_value(data["binding"].clone()).map_err(|_| missing())?;
        if b.sid != sid || !b.permitted(&self.cfg, actor) {
            return Err(missing());
        }
        Ok(data)
    }
    pub fn authorize(&self, key: &str) -> Result<String> {
        if self.secret.as_bytes().ct_eq(key.as_bytes()).into() {
            return Ok(self.cfg.id.clone());
        }
        self.agent_identity(key)
    }

    pub fn reserve(&self, lease: &Arc<Lease>, spec: Value, warm: bool) -> Result<Value> {
        if !spec["template"].is_null() {
            lease.change(json!({"template":spec["template"]}))?;
        }
        let wait = Duration::from_secs_f64(spec["wait_seconds"].as_f64().unwrap_or(0.));
        if let Err(e) = self.admit(lease, &spec, wait, warm) {
            lease.fail(&e, false)?;
            lease.change(
                json!({"state":"destroyed","phase":"returned","clean":true,"allocated":false}),
            )?;
            return Err(e);
        }
        let result = (|| {
            let _guard = guard(&lease.gate);
            if lease.closed.load(Ordering::Acquire) {
                return Err(conflict("interrupted", "Reservation was cancelled."));
            }
            lease.phase("starting")?;
            let details = self.dispatch(lease, "create", spec, Bytes::new())?;
            let mut info = json!({"state":"ready","phase":"ready","allocated":true});
            for k in [
                "model",
                "ios",
                "android",
                "boot_ms",
                "runner_ms",
                "ready_ms",
                "prewarmed",
                "template",
                "snapshot",
                "bundle",
            ] {
                if let Some(v) = details.get(k) {
                    info[k] = v.clone();
                }
            }
            lease.change(info)?;
            Ok(lease.summary())
        })();
        if let Err(error) = &result {
            let _ = lease.fail(error, false);
            let _ = self.release(lease);
        }
        self.admission.wake.notify_all();
        result
    }
    pub fn dispatch(
        &self,
        lease: &Arc<Lease>,
        op: &str,
        data: Value,
        upload: Bytes,
    ) -> Result<Value> {
        let target = guard(&lease.target).clone().ok_or_else(missing)?;
        if target == "local" {
            self.host.execute(lease, op, data, upload)
        } else {
            self.fleet.dispatch(&target, lease, op, data, upload)
        }
    }
    pub fn operate(
        &self,
        lease: &Arc<Lease>,
        op: &str,
        data: Value,
        upload: Bytes,
    ) -> Result<Value> {
        let _lock = lease
            .gate
            .try_lock()
            .map_err(|_| conflict("session_busy", "A command is already in progress."))?;
        if lease.closed.load(Ordering::Acquire) || lease.receipt()["state"] != "ready" {
            return Err(conflict("not_ready", "Wait for the session to be ready."));
        }
        let phase = match op {
            "install" | "launch" | "demo-install" => "installing",
            "report" | "record/stop" => "collecting",
            "replay" | "actions" => "testing",
            _ => "ready",
        };
        lease.change(json!({"phase":phase,"state":"busy"}))?;
        let result = self.dispatch(lease, op, data, upload);
        let mut update = json!({"state":"ready"});
        if !lease.detached && phase != "testing" {
            update["phase"] = json!("ready");
        }
        match &result {
            Ok(data) => match op {
                "launch" | "demo-install" => update["bundle"] = data["bundle"].clone(),
                "stop" | "reset" | "uninstall" => update["bundle"] = Value::Null,
                "record/start" => update["recording"] = data["recording"].clone(),
                "record/stop" => update["recording"] = Value::Null,
                _ => (),
            },
            Err(e) => {
                let _ = lease.fail(e, phase == "testing");
            }
        }
        lease.change(update)?;
        result
    }
    // Only the first transition to closing can run a destructive operation.
    // The durable receipt is also available after the HTTP response is lost.
    pub fn release(&self, lease: &Arc<Lease>) -> Result<Value> {
        if lease.closed.swap(true, Ordering::AcqRel) {
            return Ok(lease.summary());
        }
        lease.feed.close();
        let _lock = guard(&lease.gate);
        let target = guard(&lease.target).clone();
        let _ = lease.change(json!({"phase":"cleaning","state":"closing"}));
        let result = if target.is_some() {
            self.dispatch(lease, "destroy", Value::Null, Bytes::new())
        } else {
            Ok(Value::Null)
        };
        let clean = result.is_ok();
        let mut patch = json!({"phase":if clean{"returned"}else{"quarantined"},"clean":clean,"state":if clean{"destroyed"}else{"closing"},"ended":now(),"recording":null,"bundle":null});
        if let Err(e) = &result {
            patch["cleanup_error"] = json!(e.code);
        }
        // Nobody may read the final receipt while the session is still listed.
        let mut l = guard(&self.admission.ledger);
        let save = lease.change(patch);
        l.remove(lease.id());
        if (!clean || save.is_err())
            && let Some(target) = target
        {
            l.quarantine.insert(lease.id().into(), target);
        }
        self.admission.wake.notify_all();
        save?;
        result.map_err(|_| {
            Error::new(
                "cleanup_uncertain",
                format!("Check receipt {}. The slot is isolated.", lease.id()),
                503,
            )
        })?;
        Ok(lease.summary())
    }
    fn create(
        self: &Arc<Self>,
        actor: &str,
        spec: Value,
        key: Option<&str>,
        enqueue: bool,
    ) -> Result<Value> {
        let provider = validate_spec(&spec, &self.cfg)?;
        let binding = Binding::new(&self.cfg, actor, provider, None)?;
        let lease = {
            let _guard = guard(&self.requests);
            if let Some(key) = key {
                if key.is_empty() || key.len() > 128 {
                    return Err(invalid());
                }
                let path = self
                    .root
                    .join("requests")
                    .join(digest(format!("{actor}/{key}")));
                let hash = digest(format!("{enqueue}/{spec}"));
                if path.exists() {
                    let r = read_json(&path)?;
                    if r["hash"] != hash {
                        return Err(conflict(
                            "idempotency_conflict",
                            "This key already names a different request.",
                        ));
                    }
                    let sid = r["id"].as_str().ok_or_else(missing)?;
                    let receipt = self.receipt(actor, sid)?;
                    if receipt["state"] != "ready" && !enqueue {
                        return Err(conflict(
                            "already_accepted",
                            &format!("Check receipt {sid}. No command repeated."),
                        ));
                    }
                    return Ok(receipt);
                }
                let lease = Lease::new(&self.root, binding, false)?;
                store(&path, &json!({"id":lease.id(),"hash":hash}))?;
                lease
            } else {
                Lease::new(&self.root, binding, false)?
            }
        };
        if enqueue {
            let hub = self.clone();
            let answer = lease.receipt();
            std::thread::spawn(move || {
                let _ = hub.reserve(&lease, spec, false);
            });
            Ok(answer)
        } else {
            self.reserve(&lease, spec, false)
        }
    }
    fn maintain(&self) {
        self.sample();
        self.expire_agents();
        self.views.expire();
        let candidates = {
            let l = guard(&self.admission.ledger);
            l.active
                .values()
                .filter(|r| {
                    !r.detached
                        && (guard(&r.updated).elapsed() >= Duration::from_secs(900)
                            || r.receipt()["created"]
                                .as_f64()
                                .is_some_and(|t| now() - t >= 3600.))
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        for r in candidates {
            let _ = self.release(&r);
        }
        self.admission.wake.notify_all();
    }
}

pub(super) fn validate_spec<'a>(spec: &'a Value, cfg: &Config) -> Result<&'a str> {
    if !spec.is_null() && !spec.is_object() {
        return Err(invalid());
    }
    if let Some(fields) = spec.as_object() {
        for (k, v) in fields {
            let ok = match k.as_str() {
                "provider" => matches!(v.as_str(), Some("ios" | "android" | "vm")),
                "model" | "ios" | "android" | "template" => {
                    v.is_null() || v.as_str().is_some_and(|s| s.len() <= 160)
                }
                "host" => v.as_str().is_some_and(|s| crate::session_id(s).is_ok()),
                "snapshot" => v.is_boolean(),
                "wait_seconds" => v.as_f64().is_some_and(|s| (0.0..=300.).contains(&s)),
                "priority" => v == 0,
                "project" => v == &cfg.project,
                _ => false,
            };
            if !ok {
                return Err(invalid());
            }
        }
    }
    let p = spec["provider"].as_str().unwrap_or("ios");
    if (p != "ios" && !spec["ios"].is_null())
        || (p != "android" && (!spec["android"].is_null() || spec["snapshot"] == true))
    {
        return Err(invalid());
    }
    Ok(p)
}

pub(super) fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    if h.get_all(name).iter().count() != 1 {
        return None;
    }
    h.get(name)?.to_str().ok()
}
pub(super) fn auth(h: &HeaderMap) -> Result<&str> {
    let (scheme, value) = header(h, "authorization")
        .and_then(|v| v.split_once(' '))
        .ok_or_else(unauthorized)?;
    if scheme != "Bearer" || value.is_empty() || value.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(unauthorized());
    }
    Ok(value)
}
fn limit(headers: &HeaderMap, max: usize) -> Result<usize> {
    let length = header(headers, "content-length")
        .filter(|n| !n.is_empty() && n.len() <= 12 && n.bytes().all(|c| c.is_ascii_digit()))
        .and_then(|n| n.parse::<usize>().ok())
        .filter(|_| !headers.contains_key("transfer-encoding"))
        .ok_or_else(|| Error::new("length_required", "Set Content-Length.", 411))?;
    if length > max {
        return Err(Error::new(
            "body_too_large",
            "Request exceeds the size limit.",
            413,
        ));
    }
    Ok(length)
}
pub(super) async fn bytes(request: Request, max: usize) -> Result<Bytes> {
    let size = limit(request.headers(), max)?;
    let data = tokio::time::timeout(
        Duration::from_secs(if max > 1 << 20 { 240 } else { 30 }),
        to_bytes(request.into_body(), max),
    )
    .await
    .map_err(|_| Error::new("request_timeout", "Request body timed out.", 408))?
    .map_err(|_| Error::bad("disconnected", "Incomplete request body."))?;
    if size != data.len() {
        return Err(Error::bad("disconnected", "Incomplete request body."));
    }
    Ok(data)
}
pub(super) fn query(request: &Request) -> Value {
    let mut q = json!({});
    for (k, v) in url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
    {
        q[k.as_ref()] = json!(v);
    }
    q
}
pub(super) async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| Error::new("internal", "Internal service error.", 500))?
}
pub(super) fn json(data: Value) -> Response {
    Json(data).into_response()
}

const PLAN: usize = 1024 * 1024;
async fn handle(hub: Arc<Hub>, request: Request) -> Result<Response> {
    let path = request.uri().path().to_owned();
    let method = request.method().to_string();
    let parts = path.trim_start_matches('/').split('/').collect::<Vec<_>>();
    if let ("GET", ["identity", nonce]) = (method.as_str(), parts.as_slice()) {
        crate::session_id(nonce)?;
        return Ok(profile::signature(&hub.secret, nonce).into_response());
    }
    if path == "/live"
        || path.starts_with("/live/")
        || path == "/console"
        || path.starts_with("/console/")
    {
        return live::serve(hub, request).await;
    }
    if path.starts_with("/v1/private/worker/") {
        return fleet::serve(hub, request).await;
    }
    let actor = hub.authorize(auth(request.headers())?)?;
    let owner = actor == hub.cfg.id;
    let q = query(&request);
    let idempotency = header(request.headers(), "idempotency-key").map(str::to_owned);
    let mut data = Value::Null;
    let mut upload = Bytes::new();
    let mut permit = None;
    if matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
        if let ["v1", "sessions", sid, "install"] = parts.as_slice() {
            let l = hub.lookup(&actor, sid)?;
            let mime = header(request.headers(), "content-type")
                .unwrap_or_default()
                .split(';')
                .next()
                .unwrap_or_default();
            if !matches!(
                mime,
                "application/zip" | "application/vnd.android.package-archive"
            ) {
                return Err(Error::new("zip_required", "Send app ZIP or APK.", 415));
            }
            if (l.binding.provider == "android")
                != (mime == "application/vnd.android.package-archive")
            {
                return Err(Error::new(
                    "wrong_platform",
                    "Use the matching build format.",
                    415,
                ));
            }
            permit = Some(
                hub.uploads
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| busy())?,
            );
            upload = bytes(request, crate::app::MAX_ARCHIVE as usize).await?;
        } else if parts == ["v1", "local", "missions"]
            && request.headers().contains_key("x-plan-bytes")
        {
            let size = header(request.headers(), "x-plan-bytes")
                .and_then(|n| n.parse::<usize>().ok())
                .filter(|n| (1..=PLAN).contains(n))
                .ok_or_else(invalid)?;
            // Wait rather than refuse. The same key may be on its second
            // attempt while the first one is still being checked.
            permit = Some(
                tokio::time::timeout(Duration::from_secs(60), hub.uploads.clone().acquire_owned())
                    .await
                    .ok()
                    .and_then(std::result::Result::ok)
                    .ok_or_else(busy)?,
            );
            upload = bytes(request, crate::app::MAX_ARCHIVE as usize + PLAN).await?;
            if upload.len() <= size || upload.len() - size > crate::app::MAX_ARCHIVE as usize {
                return Err(invalid());
            }
            data = serde_json::from_slice(&upload.split_to(size)).map_err(|_| invalid())?;
        } else {
            let body = bytes(request, PLAN).await?;
            if !body.is_empty() {
                data = serde_json::from_slice(&body).map_err(|_| invalid())?;
            }
        }
    }
    match (method.as_str(), parts.as_slice()) {
        ("GET", ["v1", "missions", mid, "live", rid]) => {
            return live::legacy(hub, &actor, mid, rid, &q).await;
        }
        ("GET", ["v1", "sessions", sid, "artifacts", name]) => {
            return proof::download(&hub, &actor, sid, name, None).await;
        }
        _ => (),
    }
    let create = method == "POST" && path == "/v1/sessions";
    let result=blocking(move||{
        let _permit=permit;
        let parts=path.trim_start_matches('/').split('/').collect::<Vec<_>>();
        let actor=actor.as_str();
        match (method.as_str(),parts.as_slice()) {
            ("GET",["v1","providers"])=>Ok(hub.providers()),
            ("GET",["v1","devices"])=>hub.devices(q["provider"].as_str().unwrap_or("ios")),
            ("GET",["v1","capacity"|"stats"])=>Ok(hub.capacity(actor)),
            ("GET",["v1","sessions"])=>Ok(hub.list(actor)),
            ("GET",["v1","whoami"])=>Ok(json!({"id":actor,"org":hub.cfg.id,"project":hub.cfg.project,"scopes":["read","run","artifacts"]})),
            ("GET",["v1","health"])=>Ok(json!({"ok":true,"engine":"rust","version":env!("CARGO_PKG_VERSION"),"capabilities":["mission_live","local_mobile","live_v2"]})),
            ("GET",["v1","doctor"])=>crate::doctor::check(None),
            ("GET",["v1","products"])=>Ok(json!({"products":[{"name":"Sentiers","bundle":"fr.sentiers.carnet"}]})),
            ("POST",["v1","sessions"|"reservations"])=>hub.create(actor,data,idempotency.as_deref(),path.ends_with("reservations")),
            ("GET",["v1","sessions",sid])=>Ok(hub.lookup(actor,sid)?.summary()),
            ("GET",["v1","local","receipts",sid]|["v1","jobs",sid])=>{
                let mut receipt=hub.receipt(actor,sid)?;
                if let Ok(lease)=hub.lookup(actor,sid){receipt["progress"]=lease.feed.status();}
                Ok(receipt)
            }
            ("DELETE",["v1","sessions"|"jobs",sid])=>{
                let l=hub.lookup(actor,sid)?;
                if l.detached{return Err(forbidden())}
                hub.release(&l)
            }
            ("GET",["v1","sessions",sid,"artifacts"])=>proof::listing(&hub,actor,sid),
            ("GET",["v1","sessions",sid,op @ ("inspect"|"logs")])=>{
                let l=hub.lookup(actor,sid)?;
                hub.operate(&l,op,q,Bytes::new())
            }
            ("POST",["v1","sessions",sid,"record",cmd @ ("start"|"stop")])=>{
                let l=hub.lookup(actor,sid)?;
                if l.detached{return Err(forbidden())}
                hub.operate(&l,&format!("record/{cmd}"),data,upload)
            }
            ("POST",["v1","sessions",sid,op @ ("actions"|"replay"|"install"|"launch"|"reset"|"stop"|"report"|"uninstall"|"install-product")])=>{
                let l=hub.lookup(actor,sid)?;
                if l.detached{return Err(forbidden())}
                hub.operate(&l,op,data,upload)
            }
            ("POST",["v1","local","agents"]) if owner=>hub.issue_agent(),
            ("DELETE",["v1","local","agents","self"]) if !owner=>hub.close_agent(actor),
            ("POST",["v1","local","viewers"])=>hub.issue_viewer(actor,&data),
            ("POST",["v1","local","console"]) if owner=>hub.console_ticket(),
            #[cfg(feature="console-web")]
            ("POST",["v1","local","console","admin"]) if owner=>hub.management_ticket(),
            ("DELETE",["v1","local","console"]) if owner=>Ok(hub.revoke_console()),
            ("DELETE",["v1","local","viewers",sid])=>hub.revoke_viewers(actor,sid),
            ("POST",["v1","local","policy"]) if owner=>hub.live_policy(&data),
            ("POST",["v1","local","stop"]) if owner=>{
                let _requests=guard(&hub.requests);
                let mut l=guard(&hub.admission.ledger);
                if !l.active.is_empty() || !l.queue.is_empty() || !l.quarantine.is_empty() || hub.fleet.pending() || hub.missions_in_progress.load(Ordering::Acquire)>0{
                    return Err(conflict("sessions_active","Return or reconcile all reservations before stopping."));
                }
                l.stopping=true;
                hub.stop.store(true,Ordering::Release);
                Ok(json!({"stopping":true}))
            }
            ("POST",["v1","local","invite"]) if owner=>hub.invite(&data),
            ("DELETE",["v1","local","workers",worker]) if owner=>hub.detach(worker),
            ("GET",["v1","hosts"])=>Ok(hub.hosts()),
            ("POST",["v1","local","missions"])=>hub.start_mission(actor,data,upload,idempotency.as_deref()),
            ("GET",["v1","missions",mid])=>hub.mission(actor,mid),
            ("GET",["v1","missions"])=>hub.missions(actor),
            ("GET",["v1","local","results",id])=>hub.result(actor,id),
            (_,["v1","local","templates",..]) if owner=>hub.template(&method,&parts[3..],data),
            _=>Err(missing()),
        }
    }).await?;
    let mut response = json(result);
    if create {
        *response.status_mut() = StatusCode::CREATED;
    }
    Ok(response)
}

async fn route(State(hub): State<Arc<Hub>>, request: Request) -> Response {
    let mut r = handle(hub, request)
        .await
        .unwrap_or_else(IntoResponse::into_response);
    let h = r.headers_mut();
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    // The local login form must retain a same-origin Origin header on POST.
    // All other responses, including frames and replay, omit the referrer.
    h.entry("referrer-policy")
        .or_insert(HeaderValue::from_static("no-referrer"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert(
        "x-robots-tag",
        HeaderValue::from_static("noindex, nofollow"),
    );
    r
}

pub(super) fn app(hub: Arc<Hub>) -> Router {
    Router::new().fallback(route).with_state(hub)
}
pub(super) fn serve(root: PathBuf) -> Result<()> {
    let _guard = profile::singleton(&root)?;
    let cfg = Config::read(&root)?;
    let secret = profile::token(&root)?;
    let host = device::Host::detect(&root, &cfg)?;
    let hub = Hub::new(root.clone(), cfg.clone(), secret, host)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(64)
        .enable_all()
        .build()?;
    rt.block_on(async {
        let socket = tokio::net::TcpListener::bind(("127.0.0.1", cfg.port)).await?;
        let port = socket.local_addr()?.port();
        store(
            &root.join("listener.json"),
            &json!({"profile":cfg.id,"port":port,"pid":std::process::id()}),
        )?;
        let controller = hub.clone();
        let shutdown = async move {
            use tokio::signal::unix::{SignalKind, signal};
            let mut term = signal(SignalKind::terminate()).expect("install shutdown handler");
            let mut interrupt = signal(SignalKind::interrupt()).expect("install interrupt handler");
            loop {
                tokio::select! {
                    _=term.recv()=>break,
                    _=interrupt.recv()=>break,
                    _=tokio::time::sleep(Duration::from_millis(200))=>{
                        if controller.stop.load(Ordering::Acquire){break;}
                    }
                }
            }
            controller.stop.store(true, Ordering::Release);
            let mut ledger = guard(&controller.admission.ledger);
            ledger.stopping = true;
            controller.admission.wake.notify_all();
        };
        let monitor = hub.clone();
        tokio::spawn(async move {
            while !monitor.stop.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let hub = monitor.clone();
                let _ = tokio::task::spawn_blocking(move || hub.maintain()).await;
            }
        });
        axum::serve(socket, app(hub.clone()))
            .with_graceful_shutdown(shutdown)
            .await?;
        Ok::<(), Error>(())
    })?;
    let remaining = guard(&hub.admission.ledger)
        .active
        .values()
        .cloned()
        .collect::<Vec<_>>();
    for l in remaining {
        let _ = hub.release(&l);
    }
    let _ = std::fs::remove_file(root.join("listener.json"));
    Ok(())
}
