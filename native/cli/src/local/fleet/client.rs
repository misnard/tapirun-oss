use super::super::{admission::Monitor, device::Host, profile::Config};
use super::*;
use reqwest::{
    Method,
    blocking::{Client as Http, RequestBuilder},
};
use std::fs;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{JoinHandle, sleep};

#[derive(clap::Subcommand)]
pub enum Worker {
    /// On the controller, write an invitation valid once and for five minutes.
    Invite {
        /// Platform the worker offers.
        #[arg(long,value_parser=["ios","android"])]
        provider: String,
        /// How many devices the worker can run at the same time, from 1 to 4.
        #[arg(long,value_parser=clap::value_parser!(u8).range(1..=4))]
        slots: u8,
        /// New file for the invitation. Keep it private.
        #[arg(long)]
        file: PathBuf,
    },
    /// On the worker, accept an invitation and wait for tests in the foreground.
    Join {
        /// Invitation file from the controller.
        #[arg(long)]
        invite_file: PathBuf,
        /// HTTPS origin or loopback address of the operator's SSH tunnel.
        #[arg(long)]
        controller: Option<String>,
        /// Platform to offer. Must match the invitation.
        #[arg(long,value_parser=["ios","android"])]
        provider: String,
        /// How many devices to offer, from 1 to 4.
        #[arg(long,value_parser=clap::value_parser!(u8).range(1..=4))]
        slots: u8,
        /// Turn Live off for this worker.
        #[arg(long)]
        no_live: bool,
        /// Start no new device below this much available memory, in MiB.
        #[arg(long, default_value_t = 1536)]
        min_free_mib: u64,
        /// Prepare no device in advance below this much available memory, in MiB.
        #[arg(long, default_value_t = 3072)]
        warm_free_mib: u64,
        /// Save the identity without starting the foreground loop.
        #[arg(long)]
        pair_only: bool,
        /// Provision an offline identity before installing the SDK. No slot
        /// is offered until worker listen passes all tool and media checks.
        #[arg(long, requires = "pair_only")]
        defer_checks: bool,
    },
    /// Reconnect with the saved worker identity.
    Listen,
    /// Compile Sentiers in the paired worker's cache before starting it.
    BuildDemo {
        /// Let Gradle download missing Android dependencies.
        #[arg(long)]
        allow_downloads: bool,
    },
    /// On the controller, remove an idle worker.
    Detach {
        /// Worker ID, as shown by 'tapirun hosts'.
        id: String,
    },
}
fn private_json(path: &Path) -> Result<Value> {
    serde_json::from_str(&transport::read_private(path, true)?).map_err(|_| invalid())
}
fn http() -> Result<Http> {
    Ok(Http::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(6))
        .build()?)
}
impl Worker {
    pub fn run(&self, root: &Path) -> Result<Value> {
        match self {
            Self::Invite {
                provider,
                slots,
                file,
            } => {
                let c = profile::connect(root)?;
                let dest = std::path::absolute(file)?;
                let mut temp = tempfile::NamedTempFile::new_in(dest.parent().ok_or_else(invalid)?)?;
                let mut invitation =
                    c.post("local/invite", json!({"provider":provider,"slots":slots}))?;
                invitation["controller"] = json!(c.origin);
                write!(temp, "{invitation}")?;
                temp.as_file().sync_all()?;
                temp.persist_noclobber(&dest).map_err(|e| e.error)?;
                return Ok(
                    json!({"file":dest,"provider":provider,"slots":slots,"expires":invitation["expires"],"outbound":true}),
                );
            }
            Self::Detach { id } => {
                return profile::connect(root)?
                    .delete(&format!("local/workers/{}", crate::session_id(id)?));
            }
            _ => (),
        }
        let root = &root.join("worker");
        private_dir(root)?;
        let _lock = profile::singleton(root)?;
        for d in ["cache", "results", "returns"] {
            private_dir(&root.join(d))?;
        }
        let file = root.join("worker.json");
        let (state, host) = match self {
            Self::Join {
                invite_file,
                controller,
                provider,
                slots,
                no_live,
                min_free_mib,
                warm_free_mib,
                pair_only,
                defer_checks,
            } => {
                if file.exists() {
                    return Err(conflict(
                        "already_joined",
                        "Use worker listen or select another worker profile.",
                    ));
                }
                let invite = private_json(invite_file)?;
                let origin = controller
                    .as_deref()
                    .or_else(|| invite["controller"].as_str())
                    .ok_or_else(invalid)?;
                let (origin, _) = transport::endpoint(origin)?;
                if invite["version"] != 2
                    || invite["provider"] != *provider
                    || *slots > super::slots(&invite)?
                    || min_free_mib >= warm_free_mib
                    || *min_free_mib < 128
                {
                    return Err(invalid());
                }
                let org = crate::session_id(invite["org"].as_str().ok_or_else(invalid)?)?;
                let project = invite["project"]
                    .as_str()
                    .filter(|s| safe_name(s))
                    .ok_or_else(invalid)?;
                let cfg = Config {
                    version: 1,
                    id: org.into(),
                    project: project.into(),
                    provider: provider.clone(),
                    port: 0,
                    slots: *slots,
                    live: !*no_live,
                    min_free_mib: *min_free_mib,
                    warm_free_mib: *warm_free_mib,
                    prewarm: 0,
                };
                let host = if *pair_only && *defer_checks {
                    None
                } else {
                    Some(detect(root, &cfg)?)
                };
                let controller_key = signing::read_key(&invite["controller_key"])?;
                let signer = signing::Signer::new(
                    invite["invite"].as_str().ok_or_else(invalid)?,
                    controller_key,
                )?;
                let secret = key()?;
                let options = json!({"version":2,"org":org,"project":project,"provider":provider,"slots":slots,"public_key":signing::public(&secret)?});
                let response = signer.json(
                    http()?
                        .post(format!("{origin}/v1/private/worker/join"))
                        .json(&options),
                )?;
                let id = crate::session_id(response["id"].as_str().ok_or_else(invalid)?)?;
                if response["org"] != org
                    || response["project"] != project
                    || response["slots"] != *slots
                    || response["provider"] != *provider
                {
                    return Err(forbidden());
                }
                // Older clients must never send this key as a bearer credential.
                let state = json!({"controller_key":controller_key,"config":cfg,"controller":origin,"id":id,"signing_secret":secret});
                store(&file, &state)?;
                if *pair_only {
                    let mut receipt = response;
                    receipt["online"] = json!(false);
                    receipt["checked"] = json!(host.is_some());
                    return Ok(receipt);
                }
                (state, host.ok_or_else(invalid)?)
            }
            Self::Listen | Self::BuildDemo { .. } => {
                let state = private_json(&file)?;
                if state["controller_key"].is_null() {
                    return Err(conflict(
                        "pair_again",
                        "This worker uses an older protocol. Detach it on the controller and join with a fresh invitation and a new worker profile.",
                    ));
                }
                let cfg: Config =
                    serde_json::from_value(state["config"].clone()).map_err(|_| invalid())?;
                if cfg.version != 1
                    || !supported(&cfg.provider)
                    || !(1..=4).contains(&cfg.slots)
                    || cfg.min_free_mib < 128
                    || cfg.min_free_mib >= cfg.warm_free_mib
                {
                    return Err(invalid());
                }
                if let Self::BuildDemo { allow_downloads } = self {
                    return device::sample::build(root, &cfg.provider, *allow_downloads);
                }
                (state, detect(root, &cfg)?)
            }
            _ => unreachable!(),
        };
        let stop = Arc::new(AtomicBool::new(false));
        for sig in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
            signal_hook::flag::register(sig, stop.clone())?;
        }
        let worker = Remote::new(host, &state)?;
        eprintln!(
            "Outbound worker {} · {} · {} slot(s)",
            worker.id, worker.host.cfg.provider, worker.host.cfg.slots
        );
        worker.listen(stop)?;
        Ok(json!({"id":worker.id,"offline":true}))
    }
}
fn detect(root: &Path, cfg: &Config) -> Result<Host> {
    let host = Host::detect(root, cfg)?;
    if !host.catalog[&cfg.provider].is_array() {
        return Err(Error::new(
            "provider_unavailable",
            "Check the requested SDK and runtime on this host.",
            503,
        ));
    }
    capture::preflight()?;
    Ok(host)
}
pub(in crate::local) struct Remote {
    id: String,
    http: Http,
    base: String,
    signer: signing::Signer,
    instance: String,
    host: Host,
    leases: Mutex<BTreeMap<String, Arc<Lease>>>,
    memory: Mutex<Monitor>,
    sent: Mutex<BTreeMap<String, String>>,
}
impl Remote {
    pub(in crate::local) fn new(host: Host, state: &Value) -> Result<Arc<Self>> {
        let id = crate::session_id(state["id"].as_str().ok_or_else(invalid)?)?;
        let (origin, _) = transport::endpoint(state["controller"].as_str().ok_or_else(invalid)?)?;
        let base = format!("{origin}/v1/private/worker/{id}");
        let signer = signing::Signer::new(
            state["signing_secret"].as_str().ok_or_else(invalid)?,
            signing::read_key(&state["controller_key"])?,
        )?;
        Ok(Arc::new(Self {
            id: id.into(),
            http: http()?,
            base,
            signer,
            instance: super::id()?,
            host,
            leases: Default::default(),
            memory: Default::default(),
            sent: Default::default(),
        }))
    }
    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.http.request(method, format!("{}/{path}", self.base))
    }
    fn post(&self, path: &str, data: &Value) -> Result<Value> {
        self.signer
            .json(self.request(Method::POST, path).json(data))
    }
    fn retry<T>(&self, action: impl Fn() -> Result<T>) -> Result<T> {
        let mut r = action();
        for delay in [80, 250, 650, 1500] {
            if r.as_ref()
                .err()
                .is_none_or(|e| e.status < 500 && e.code != "connection_failed")
            {
                break;
            }
            sleep(Duration::from_millis(delay));
            r = action();
        }
        r
    }
    fn lease(&self, b: &Binding) -> Result<Arc<Lease>> {
        guard(&self.leases)
            .get(&b.sid)
            .filter(|l| l.binding == *b)
            .cloned()
            .ok_or_else(missing)
    }
    fn allocate(&self, b: Binding, offer: &Value) -> Result<Arc<Lease>> {
        let mut leases = guard(&self.leases);
        if leases.len() >= self.host.cfg.slots as usize
            || guard(&self.memory).state == Pressure::PauseBoots
        {
            return Err(busy());
        }
        if leases.contains_key(&b.sid) || self.host.root.join("results").join(&b.sid).exists() {
            return Err(conflict(
                "duplicate",
                "Device allocation already attempted.",
            ));
        }
        let lease = Lease::new(&self.host.root, b, offer["detached"] == true)?;
        lease.change(json!({"phase":"starting","regression":offer["regression"]==true,"scenario_sha256":offer["scenario_sha256"]}))?;
        leases.insert(lease.id().into(), lease.clone());
        Ok(lease)
    }
    fn returned(&self, b: &Binding) -> Result<()> {
        store(
            &self.host.root.join("returns").join(&b.sid),
            &json!({"binding":b,"clean":true}),
        )
    }
    fn release(&self, lease: &Arc<Lease>) -> Result<Value> {
        if lease.closed.swap(true, Ordering::AcqRel) {
            return Err(lost());
        }
        lease.feed.close();
        let _lock = guard(&lease.gate);
        let result = self
            .host
            .execute(lease, "destroy", Value::Null, Bytes::new())?;
        lease.change(json!({"clean":true,"phase":"returned","state":"destroyed"}))?;
        self.returned(&lease.binding)?;
        guard(&self.leases).remove(lease.id());
        guard(&self.sent).remove(lease.id());
        Ok(result)
    }
    fn execute(&self, offer: &Value, b: Binding) -> Result<(Value, Option<Arc<Lease>>)> {
        let op = offer["op"].as_str().ok_or_else(invalid)?;
        let payload = offer["data"].clone();
        let lease = match op {
            "create" => self.allocate(b, offer)?,
            "destroy" => {
                let l = match self.lease(&b) {
                    Ok(l) => l,
                    Err(_) => {
                        let dir = self.host.root.join("results").join(&b.sid);
                        if dir.exists() {
                            let r = read_json(&dir.join("receipt.json"))?;
                            if r["binding"] != json!(b) || r["clean"] != true {
                                return Err(lost());
                            }
                        }
                        self.returned(&b)?;
                        return Ok((json!({"clean":true}), None));
                    }
                };
                return self.release(&l).map(|v| (v, None));
            }
            "install" | "install-product" | "demo-install" | "launch" | "reset" | "stop"
            | "uninstall" | "actions" | "replay" | "record/start" | "record/stop" | "inspect"
            | "logs" => self.lease(&b)?,
            _ => return Err(forbidden()),
        };
        let result = {
            let _guard = guard(&lease.gate);
            if lease.closed.load(Ordering::Acquire) {
                return Err(lost());
            }
            let input = if op == "install" {
                let id = crate::session_id(offer["id"].as_str().ok_or_else(invalid)?)?;
                let size = offer["input_size"]
                    .as_u64()
                    .filter(|n| (1..=MAX_FILE).contains(n))
                    .ok_or_else(invalid)?;
                let response = self.signer.input(
                    self.request(Method::GET, &format!("input/{id}"))
                        .timeout(Duration::from_secs(240)),
                )?;
                let mut v = vec![];
                response.take(size + 1).read_to_end(&mut v)?;
                if v.len() as u64 != size || offer["input_hash"] != digest(&v) {
                    return Err(invalid());
                }
                Bytes::from(v)
            } else {
                Bytes::new()
            };
            self.host.execute(&lease, op, payload, input)?
        };
        Ok((result, Some(lease)))
    }
    fn upload(&self, id: &str, lease: &Lease, d: &Value) -> Result<()> {
        let name = transport::file_name(d["name"].as_str().ok_or_else(invalid)?)?;
        let path = proof::path(lease, name)?;
        let mut file = tapirun_artifact::read_file(&path)?;
        let size = file.metadata()?.len();
        let hash = d["sha256"].as_str().ok_or_else(invalid)?;
        let mut offset = 0;
        while offset < size {
            let mut chunk = vec![0; PART.min((size - offset) as usize)];
            file.read_exact(&mut chunk)?;
            let chunk = Bytes::from(chunk);
            let accepted = self.retry(|| {
                self.signer.json(
                    self.request(Method::PUT, &format!("artifact/{id}/{name}"))
                        .header("x-offset", offset)
                        .header("x-bytes", size)
                        .header("x-sha256", hash)
                        .body(chunk.clone())
                        .timeout(Duration::from_secs(45)),
                )
            })?;
            offset += chunk.len() as u64;
            if accepted["received"] != offset {
                return Err(invalid());
            }
        }
        Ok(())
    }
    fn deliver(&self, offer: Value) -> Result<()> {
        let id = crate::session_id(offer["id"].as_str().ok_or_else(invalid)?)?;
        let b: Binding = serde_json::from_value(offer["binding"].clone()).map_err(|_| invalid())?;
        for entry in [&b.sid, &b.owner, &b.run, &b.mission] {
            crate::session_id(entry)?;
        }
        if b.org != self.host.cfg.id
            || b.project != self.host.cfg.project
            || b.provider != self.host.cfg.provider
            || b.attempt != 1
        {
            return Err(forbidden());
        }
        let claim = super::id()?;
        let answer = self.retry(|| self.post(&format!("claim/{id}"), &json!({"claim":claim})))?;
        if answer["accepted"] != true {
            return Err(forbidden());
        }
        let mut response = json!({"claim":claim,"binding":b,"files":[]});
        let lease = match self.execute(&offer, b.clone()) {
            Ok((data, l)) => {
                response["result"] = data;
                l
            }
            Err(e) => {
                response["error"] = json!({"code":e.code,"message":e.message,"status":e.status});
                self.lease(&b).ok()
            }
        };
        let uploaded = match lease
            .as_ref()
            .map(|l| self.transfer(id, l, &mut response))
            .transpose()
        {
            Ok(files) => files.unwrap_or_default(),
            Err(error) => {
                // Abort the whole staged batch. Partial data must never be
                // published or turn into another execution of the command.
                let abort = json!({"claim":claim,"binding":b,"files":[],"transfer_failed":true});
                self.retry(|| self.post(&format!("finish/{id}"), &abort))?;
                return Err(error);
            }
        };
        let status = self.retry(|| self.post(&format!("finish/{id}"), &response))?;
        if status["accepted"] != true {
            return Err(lost());
        }
        if let Some(lease) = lease
            && !uploaded.is_empty()
        {
            store(&lease.directory.join("delivered.json"), &json!(uploaded))?;
        }
        Ok(())
    }
    fn transfer(&self, id: &str, lease: &Lease, response: &mut Value) -> Result<Vec<Value>> {
        response["receipt"] = lease.receipt();
        let file = lease.directory.join("manifest.json");
        if !file.exists() {
            return Ok(vec![]);
        }
        let manifest = read_json(&file)?;
        let files = manifest["artifacts"].as_array().ok_or_else(invalid)?;
        let sent = read_json(&lease.directory.join("delivered.json")).unwrap_or(Value::Null);
        for d in files {
            if sent.as_array().is_some_and(|items| items.contains(d)) {
                continue;
            }
            self.upload(id, lease, d)?;
            response["files"]
                .as_array_mut()
                .ok_or_else(invalid)?
                .push(d.clone());
        }
        Ok(files.clone())
    }
    fn recover(&self) -> Result<()> {
        for f in fs::read_dir(self.host.root.join("results"))? {
            let entry = f?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let dir = entry.path();
            let sid = crate::session_id(
                dir.file_name()
                    .and_then(|s| s.to_str())
                    .ok_or_else(missing)?,
            )?;
            let path = dir.join("receipt.json");
            let mut r = read_json(&path)?;
            let b: Binding = serde_json::from_value(r["binding"].clone()).map_err(|_| invalid())?;
            if b.org != self.host.cfg.id || b.project != self.host.cfg.project || b.sid != sid {
                return Err(forbidden());
            }
            if r["clean"] == true {
                continue;
            }
            self.host.recover(&dir, sid, &r)?;
            self.returned(&b)?;
            r["clean"] = json!(true);
            r["recovered"] = json!(true);
            store(&path, &r)?;
        }
        Ok(())
    }
    fn reconcile(&self) -> Result<()> {
        for f in fs::read_dir(self.host.root.join("returns"))?.take(64) {
            let path = f?.path();
            let data = read_json(&path)?;
            if self
                .post("returned", &data)
                .is_ok_and(|r| r["closed"] == true)
            {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }
    fn poll(&self) -> Result<Value> {
        let mut active = json!({});
        for (sid, l) in guard(&self.leases).iter() {
            active[sid] =
                json!({"binding":l.binding,"status":l.feed.status(),"cursor":l.feed.cursor()});
        }
        let memory = guard(&self.memory).state;
        self.post("pull",&json!({"instance":self.instance,"memory":memory,"catalog":self.host.catalog,"live":self.host.cfg.live,"sessions":active}))
    }
    fn stream(&self, sid: &str, cursor: Option<String>) -> Result<()> {
        let l = guard(&self.leases).get(sid).cloned().ok_or_else(missing)?;
        if !self.host.cfg.live {
            return Err(forbidden());
        }
        l.feed.request();
        // A missing field denotes a previous controller. An explicit empty
        // cursor requests a fresh decodable image after idle or revocation.
        let previous =
            cursor.unwrap_or_else(|| guard(&self.sent).get(sid).cloned().unwrap_or_default());
        if let Some((frame, bytes)) = l.feed.newest(&previous) {
            let path = format!("frame/{sid}/{}", l.binding.run);
            let status = l.feed.status();
            self.signer.json(
                self.request(Method::PUT, &path)
                    .timeout(Duration::from_millis(700))
                    .header("x-source-frame", &frame)
                    .header("x-live-mode", status["mode"].as_str().unwrap_or("preview"))
                    .body(bytes),
            )?;
            guard(&self.sent).insert(sid.into(), frame);
        }
        Ok(())
    }
    pub(in crate::local) fn listen(self: &Arc<Self>, stop: Arc<AtomicBool>) -> Result<()> {
        self.recover()?;
        let mut last = Instant::now();
        let mut monitor = None::<Instant>;
        let mut tasks = BTreeMap::<String, JoinHandle<Result<()>>>::new();
        let mut streams = BTreeMap::<String, JoinHandle<Result<()>>>::new();
        let result = loop {
            if stop.load(Ordering::Acquire) {
                break Ok(());
            }
            if monitor.is_none_or(|t| t.elapsed() > Duration::from_secs(1)) {
                let cfg = &self.host.cfg;
                guard(&self.memory).sample(
                    admission::available_mib(),
                    cfg.min_free_mib,
                    cfg.warm_free_mib,
                );
                let _ = self.reconcile();
                monitor = Some(Instant::now());
            }
            let response = match self.poll() {
                Ok(v) => {
                    last = Instant::now();
                    v
                }
                Err(e)
                    if matches!(e.status, 401 | 403 | 409 | 422)
                        || last.elapsed() > Duration::from_secs(18) =>
                {
                    break Err(e);
                }
                Err(_) => {
                    sleep(Duration::from_millis(200));
                    continue;
                }
            };
            let done = tasks
                .iter()
                .filter(|(_, t)| t.is_finished())
                .map(|(id, _)| id.clone())
                .collect::<Vec<_>>();
            for id in done {
                if let Some(job) = tasks.remove(&id)
                    && let Err(e) = job.join().unwrap_or_else(|_| Err(lost()))
                {
                    eprintln!("Job {id} · {}", e.code);
                }
            }
            for offer in response["offers"].as_array().into_iter().flatten() {
                let Some(id) = offer["id"].as_str() else {
                    continue;
                };
                if tasks.len() > self.host.cfg.slots as usize || tasks.contains_key(id) {
                    continue;
                }
                let copy = offer.clone();
                let peer = self.clone();
                tasks.insert(id.into(), std::thread::spawn(move || peer.deliver(copy)));
            }
            streams.retain(|_, t| !t.is_finished());
            let mut demanded = false;
            for sid in response["live"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if !self.host.cfg.live
                    || streams.contains_key(sid)
                    || !guard(&self.leases).contains_key(sid)
                {
                    continue;
                }
                demanded = true;
                let id = sid.to_owned();
                let peer = self.clone();
                let cursor = response["cursors"][sid].as_str().map(str::to_owned);
                streams.insert(
                    id.clone(),
                    std::thread::spawn(move || peer.stream(&id, cursor)),
                );
            }
            sleep(Duration::from_millis(if demanded || !streams.is_empty() {
                20
            } else if tasks.is_empty() && guard(&self.leases).is_empty() {
                180
            } else {
                75
            }));
        };
        let _ = self.post("leave", &json!({"instance":self.instance}));
        for lease in guard(&self.leases)
            .values()
            .cloned()
            .collect::<Vec<_>>()
            .as_slice()
        {
            lease.feed.close();
        }
        for (_, t) in tasks.into_iter().chain(streams) {
            let _ = t.join();
        }
        let leases = guard(&self.leases).values().cloned().collect::<Vec<_>>();
        for l in leases {
            self.release(&l)?;
        }
        let _ = self.reconcile();
        result
    }
}
