use super::*;
use axum::{
    http::{HeaderMap, Method},
    response::{IntoResponse, Response},
};
use service::{blocking, header, json};
use std::fs;
use std::io::{Read, Seek, Write};
use std::sync::atomic::Ordering;

#[derive(Default)]
struct Delivery {
    claimed: Option<String>,
    result: Option<Result<Value>>,
    staged: BTreeMap<String, Value>,
}
pub(super) struct Job {
    id: String,
    host: String,
    lease: Arc<Lease>,
    op: String,
    data: Value,
    input: Bytes,
    state: Mutex<Delivery>,
    wake: Condvar,
}
// A response may be lost after the dispatcher unblocks and removes the
// job. Retain only a hash for a short retransmission window, never the input,
// original claim, artifact bytes, or response from the device.
pub(super) struct Ack {
    job: String,
    host: String,
    hash: String,
    when: Instant,
}
impl Job {
    fn payload(&self) -> Value {
        let r = self.lease.receipt();
        json!({"id":self.id,"op":self.op,"binding":self.lease.binding,"detached":self.lease.detached,"data":self.data,
            "input_size":self.input.len(),"input_hash":if self.input.is_empty(){None}else{Some(digest(&self.input))},
            "regression":r["regression"]==true,"scenario_sha256":r["scenario_sha256"]})
    }
    fn claim(&self, claim: &str) -> Result<Value> {
        crate::session_id(claim)?;
        let mut state = guard(&self.state);
        if state.result.is_some() || state.claimed.as_ref().is_some_and(|s| s != claim) {
            return Err(conflict("delivered", "This job was already claimed."));
        }
        state.claimed = Some(claim.into());
        Ok(json!({"accepted":true}))
    }
    fn write(&self, desc: Value, offset: u64, body: Bytes) -> Result<Value> {
        let name = desc["name"].as_str().ok_or_else(invalid)?;
        transport::file_name(name)?;
        if !matches!(
            proof::kind(name)?,
            "image/jpeg" | "image/png" | "application/json" | "video/mp4"
        ) || name.starts_with('.')
        {
            return Err(invalid());
        }
        let size = desc["bytes"]
            .as_u64()
            .filter(|n| *n > 0 && *n <= MAX_FILE)
            .ok_or_else(invalid)?;
        if body.is_empty() || offset.saturating_add(body.len() as u64) > size {
            return Err(invalid());
        }
        let mut state = guard(&self.state);
        if state.claimed.is_none() || state.result.is_some() {
            return Err(missing());
        }
        if let Some(record) = state.staged.get(name) {
            if record != &desc {
                return Err(conflict(
                    "file_conflict",
                    "Do not overwrite a declared artifact.",
                ));
            }
        } else {
            if state.staged.len() >= 256
                || state
                    .staged
                    .values()
                    .map(|d| d["bytes"].as_u64().unwrap_or_default())
                    .sum::<u64>()
                    + size
                    > 2 << 30
            {
                return Err(busy());
            }
            state.staged.insert(name.into(), desc.clone());
        }
        let dir = self.lease.directory.join("incoming").join(&self.id);
        private_dir(&dir)?;
        let path = dir.join(name);
        let mut file = if !path.exists() && offset == 0 {
            fs::File::create_new(&path)?
        } else {
            if path.is_symlink() || !path.is_file() {
                return Err(invalid());
            }
            fs::OpenOptions::new().read(true).write(true).open(path)?
        };
        let current = file.metadata()?.len();
        file.seek(std::io::SeekFrom::Start(offset))?;
        if current == offset {
            file.write_all(&body)?;
            file.sync_data()?;
        } else if current >= offset + body.len() as u64 {
            let mut chunk = vec![0; body.len()];
            file.read_exact(&mut chunk)?;
            if chunk != body {
                return Err(invalid());
            }
        } else {
            return Err(invalid());
        }
        Ok(json!({"received":offset+body.len() as u64}))
    }
    fn merge(&self, state: &Delivery, data: &Value) -> Result<Value> {
        if data["binding"] != json!(self.lease.binding) {
            return Err(forbidden());
        }
        if data["transfer_failed"] == true {
            return Err(Error::new(
                "evidence_transfer_failed",
                "Evidence transfer interrupted. Check the original worker receipt. No gesture was repeated.",
                502,
            ));
        }
        let files = data["files"].as_array().ok_or_else(invalid)?;
        if files.len() != state.staged.len() {
            return Err(invalid());
        }
        let dir = self.lease.directory.join("incoming").join(&self.id);
        for d in files {
            let name = transport::file_name(d["name"].as_str().ok_or_else(invalid)?)?;
            let src = dir.join(name);
            if state.staged.get(name) != Some(d) || proof::descriptor(&src)? != *d {
                return Err(conflict(
                    "integrity_error",
                    "Remote artifact digest failed.",
                ));
            }
        }
        for d in files {
            let name = d["name"].as_str().unwrap();
            let dest = proof::path(&self.lease, name)?;
            if dest.exists() {
                if proof::descriptor(&dest)? != *d {
                    return Err(invalid());
                }
            } else {
                fs::hard_link(dir.join(name), dest)?;
            }
        }
        let mut patch = json!({});
        for k in [
            "steps",
            "diagnostic",
            "build_sha256",
            "video",
            "movie",
            "fault",
            "passed",
            "installed",
            "recording_error",
        ] {
            if let Some(v) = data["receipt"].get(k) {
                patch[k] = v.clone();
            }
        }
        if let Some(v) = patch.get("video")
            && v.is_object()
            && !files.contains(v)
            && self.lease.receipt()["video"] != *v
        {
            return Err(invalid());
        }
        if !patch.as_object().unwrap().is_empty() {
            self.lease.change(patch)?;
        }
        if !files.is_empty() {
            proof::manifest(&self.lease)?;
        }
        if let Some(code) = data["error"]["code"].as_str() {
            let status = data["error"]["status"]
                .as_u64()
                .filter(|n| (400..600).contains(n))
                .unwrap_or(502) as u16;
            return Err(Error::new(
                code.chars().take(80).collect::<String>(),
                data["error"]["message"]
                    .as_str()
                    .unwrap_or("Remote operation failed.")
                    .chars()
                    .take(384)
                    .collect::<String>(),
                status,
            ));
        }
        if self.op == "destroy" && data["result"]["clean"] != true {
            return Err(lost());
        }
        Ok(data["result"].clone())
    }
}
impl Fleet {
    fn finish(&self, host: &str, id: &str, data: Value) -> Result<Value> {
        let hash = digest(data.to_string());
        let job = self.job(host, id).ok();
        let mut state = job.as_ref().map(|j| guard(&j.state));
        let mut receipts = guard(&self.receipts);
        while receipts
            .front()
            .is_some_and(|r| r.when.elapsed() > Duration::from_secs(120))
        {
            receipts.pop_front();
        }
        if let Some(ack) = receipts.iter().find(|r| r.job == id && r.host == host) {
            if ack.hash != hash {
                return Err(forbidden());
            }
            return Ok(json!({"accepted":true}));
        }
        drop(receipts);
        let job = job.as_ref().ok_or_else(missing)?;
        let state = state.as_mut().ok_or_else(missing)?;
        if state.claimed.is_none() || state.claimed.as_deref() != data["claim"].as_str() {
            return Err(forbidden());
        }
        if state.result.is_some() {
            return Err(missing());
        }
        let result = job.merge(state, &data);
        let mut receipts = guard(&self.receipts);
        if receipts.len() >= 512 {
            receipts.pop_front();
        }
        receipts.push_back(Ack {
            job: id.into(),
            host: host.into(),
            hash,
            when: Instant::now(),
        });
        state.result = Some(result);
        job.wake.notify_all();
        Ok(json!({"accepted":true}))
    }
    fn job(&self, host: &str, id: &str) -> Result<Arc<Job>> {
        guard(&self.jobs)
            .get(id)
            .filter(|j| j.host == host)
            .cloned()
            .ok_or_else(missing)
    }
    pub fn dispatch(
        &self,
        target: &str,
        lease: &Arc<Lease>,
        op: &str,
        data: Value,
        input: Bytes,
    ) -> Result<Value> {
        // HTML is always rendered by the controller from checked evidence.
        if op == "report" {
            return proof::report(lease);
        }
        if guard(&self.registry).online(target).is_none() {
            return Err(lost());
        }
        let id = id()?;
        let job = Arc::new(Job {
            id: id.clone(),
            host: target.into(),
            lease: lease.clone(),
            op: op.into(),
            data,
            input,
            state: Default::default(),
            wake: Condvar::new(),
        });
        guard(&self.jobs).insert(id.clone(), job.clone());
        let start = Instant::now();
        let limit = Duration::from_secs(match op {
            "replay" => 1050,
            "create" | "install" | "record/stop" => 600,
            _ => 210,
        });
        let mut state = guard(&job.state);
        let result = loop {
            if let Some(response) = &state.result {
                break response.clone();
            }
            if start.elapsed() > limit
                || (state.claimed.is_none() && start.elapsed() > Duration::from_secs(10))
                || guard(&self.registry).online(target).is_none()
            {
                state.result = Some(Err(lost()));
                break Err(lost());
            }
            state = job
                .wake
                .wait_timeout(state, Duration::from_millis(300))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        };
        drop(state);
        guard(&self.jobs).remove(&id);
        let _ = fs::remove_dir_all(lease.directory.join("incoming").join(&id));
        result
    }
}
impl Hub {
    fn pull(&self, id: &str, info: &Identity, data: &Value) -> Result<Value> {
        let instance = crate::session_id(data["instance"].as_str().ok_or_else(invalid)?)?;
        let pressure: Pressure =
            serde_json::from_value(data["memory"].clone()).map_err(|_| invalid())?;
        let live = data["live"] == true && self.views.enabled();
        {
            let mut r = guard(&self.fleet.registry);
            if !r.saved.contains_key(id) {
                return Err(unauthorized());
            }
            if r.online(id).is_some_and(|p| p.instance != instance) {
                return Err(conflict(
                    "worker_busy",
                    "Another worker instance has this identity.",
                ));
            }
            if let Some(peer) = r.active.get_mut(id).filter(|p| p.instance == instance) {
                peer.seen = Instant::now();
                peer.memory = pressure;
                peer.live = live;
            } else {
                let p = &info.provider;
                let catalog = &data["catalog"];
                if catalog.as_object().is_none_or(|o| o.len() != 1)
                    || catalog[p]
                        .as_array()
                        .is_none_or(|v| v.is_empty() || v.len() > 64)
                {
                    return Err(invalid());
                }
                r.active.insert(
                    id.into(),
                    Connected {
                        seen: Instant::now(),
                        memory: pressure,
                        catalog: catalog.clone(),
                        live,
                        instance: instance.into(),
                    },
                );
            }
        }
        let mut demand = Vec::new();
        let mut cursors = json!({});
        {
            let ledger = guard(&self.admission.ledger);
            for (sid, l) in &ledger.active {
                if guard(&l.target).as_deref() != Some(id) || l.closed.load(Ordering::Acquire) {
                    continue;
                }
                let status = &data["sessions"][sid];
                if status["binding"] != json!(l.binding) {
                    continue;
                }
                let f = &status["status"];
                if live && l.feed.wanted() {
                    demand.push(sid.clone());
                    cursors[sid] = json!(
                        l.feed
                            .confirm(status["cursor"].as_str(), f["age_ms"].as_u64())
                    );
                }
                if let Some(reason) = f["reason"].as_str() {
                    l.feed.fail(reason);
                }
                if f["step"].is_number() {
                    l.feed.progress(
                        f["step"].as_u64().unwrap_or_default() as usize,
                        f["total"].as_u64().unwrap_or_default() as usize,
                        f["gesture"].as_str().unwrap_or_default(),
                        Some(&json!({"x":f["touch"]["x"],"y":f["touch"]["y"],"size":[1,1]})),
                    );
                }
            }
        }
        let jobs = guard(&self.fleet.jobs)
            .values()
            .filter(|j| j.host == id && guard(&j.state).claimed.is_none())
            .cloned()
            .collect::<Vec<_>>();
        let mut offers = Vec::new();
        for j in jobs {
            offers.push(j.payload());
        }
        self.admission.wake.notify_all();
        Ok(json!({"offers":offers,"live":demand,"cursors":cursors}))
    }
    fn reconcile(&self, id: &str, data: Value) -> Result<Value> {
        let b: Binding = serde_json::from_value(data["binding"].clone()).map_err(|_| invalid())?;
        if b.org != self.cfg.id || b.project != self.cfg.project || data["clean"] != true {
            return Err(forbidden());
        }
        let mut l = guard(&self.admission.ledger);
        let mut r = self.receipt(&self.cfg.id, &b.sid)?;
        if r["binding"] != data["binding"] || r["host"] != id {
            return Err(forbidden());
        }
        if r["clean"] == true {
            return Ok(json!({"closed":true}));
        }
        if l.quarantine.get(&b.sid).is_none_or(|v| v != id) {
            return Err(conflict("still_active", "Wait for the controller receipt."));
        }
        r["state"] = json!("destroyed");
        r["phase"] = json!("returned");
        r["clean"] = json!(true);
        r["reconciled"] = json!(now());
        store(
            &self.root.join("results").join(&b.sid).join("receipt.json"),
            &r,
        )?;
        l.quarantine.remove(&b.sid);
        self.admission.wake.notify_all();
        Ok(json!({"closed":true}))
    }
}
pub(super) async fn dispatch_request(
    hub: Arc<Hub>,
    method: Method,
    route: String,
    info: Option<Identity>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    if route == "join" && method == "POST" {
        return blocking(move || {
            hub.join(
                header(&headers, signing::INVITE).ok_or_else(unauthorized)?,
                &serde_json::from_slice(&body).map_err(|_| invalid())?,
            )
            .map(json)
        })
        .await;
    }
    let (host, path) = route.split_once('/').ok_or_else(missing)?;
    let info = info.ok_or_else(unauthorized)?;
    let parts = path.split('/').collect::<Vec<_>>();
    match (method.as_str(), parts.as_slice()) {
        ("GET", ["input", id]) => {
            let job = hub.fleet.job(host, id)?;
            if guard(&job.state).claimed.is_none() {
                return Err(forbidden());
            }
            return Ok(job.input.clone().into_response());
        }
        ("PUT", ["frame", sid, run]) => {
            let lease = hub.lookup(&hub.cfg.id, sid)?;
            if guard(&lease.target).as_deref() != Some(host)
                || lease.binding.run != *run
                || !hub.views.enabled()
                || !guard(&hub.fleet.registry)
                    .online(host)
                    .is_some_and(|p| p.live)
            {
                return Err(forbidden());
            }
            let mode = if header(&headers, "x-live-mode") == Some("live") {
                "live"
            } else {
                "preview"
            };
            let source = header(&headers, "x-source-frame")
                .map(crate::session_id)
                .transpose()?
                .map(str::to_owned);
            if lease.closed.load(Ordering::Acquire) {
                return Err(forbidden());
            }
            return Ok(json(
                json!({"changed":lease.feed.publish_from(body,mode,source)?}),
            ));
        }
        ("PUT", ["artifact", id, name]) => {
            let job = hub.fleet.job(host, id)?;
            let h = &headers;
            let integer = |k: &str| {
                header(h, k)
                    .and_then(|v| v.parse::<u64>().ok())
                    .ok_or_else(invalid)
            };
            let offset = integer("x-offset")?;
            let hash = header(h, "x-sha256")
                .filter(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
                .ok_or_else(invalid)?;
            let desc = json!({"name":name,"type":proof::kind(name)?,"bytes":integer("x-bytes")?,"sha256":hash});
            return blocking(move || job.write(desc, offset, body).map(json)).await;
        }
        ("POST", _) => (),
        _ => return Err(missing()),
    }
    blocking(move || {
        let (host, path) = route.split_once('/').ok_or_else(missing)?;
        let data: Value = serde_json::from_slice(&body).map_err(|_| invalid())?;
        let parts = path.split('/').collect::<Vec<_>>();
        match parts.as_slice() {
            ["pull"] => hub.pull(host, &info, &data),
            ["claim", id] => hub
                .fleet
                .job(host, id)?
                .claim(data["claim"].as_str().ok_or_else(invalid)?),
            ["finish", id] => hub.fleet.finish(host, id, data),
            ["returned"] => hub.reconcile(host, data),
            ["leave"] => {
                let mut reg = guard(&hub.fleet.registry);
                if reg
                    .active
                    .get(host)
                    .is_some_and(|c| c.instance == data["instance"].as_str().unwrap_or_default())
                {
                    reg.active.remove(host);
                }
                Ok(json!({"offline":true}))
            }
            _ => Err(missing()),
        }
        .map(json)
    })
    .await
}
