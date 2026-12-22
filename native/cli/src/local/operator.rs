//! Operation boundary shared by an in-process host and an outbound worker.
//! The lease gate serializes effects, including cleanup after a lost response.
use super::{
    admission::Lease,
    capture::{Pump, Recorder},
    device::{
        Driver, Host,
        sample::{self, BUNDLE},
    },
    *,
};
use axum::body::Bytes;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::sync::{Arc, atomic::Ordering};
use std::time::{Duration, Instant};

type Build = (PathBuf, String);
pub(super) struct Phone {
    driver: Box<dyn Driver>,
    pump: Option<Pump>,
    recorder: Option<Recorder>,
    tag: u32,
    work: PathBuf,
    runtime: Value,
    model: Value,
    installed: BTreeMap<String, Build>,
    active: Option<(String, u32)>,
    sentiers: Option<Build>,
    prepare: bool,
    steps: Vec<Value>,
}
fn sample_build(host: &Host, provider: &str) -> Result<Build> {
    #[cfg(test)]
    if host.simulated {
        return Ok((
            host.root.join("fixture"),
            digest(format!("synthetic-{provider}")),
        ));
    }
    sample::resolve(&host.root, provider)
}

fn start(
    host: &Host,
    work: &Path,
    lease: &Lease,
    r: &Value,
    m: &Value,
    seed: Option<&Value>,
) -> Result<(Box<dyn Driver>, Value)> {
    #[cfg(test)]
    if host.simulated {
        return super::fixture::boot(host, work, lease, r, m, seed);
    }
    match lease.binding.provider.as_str() {
        "ios" => device::ios::Ios::start(&host.root, work, lease.id(), r, m, seed),
        "android" => device::android::Android::start(&host.root, work, lease.id(), r, m, seed),
        _ => Err(missing()),
    }
}

impl Phone {
    pub fn create(host: &Host, lease: &Arc<Lease>, spec: &Value) -> Result<(Self, Value)> {
        if !lease.binding.permitted(&host.cfg, &host.cfg.id)
            || !spec["provider"].is_null() && spec["provider"] != lease.binding.provider
        {
            return Err(missing());
        }
        let p = &lease.binding.provider;
        let (r, m) = host.choose(p, spec)?;
        let work = lease.directory.join("work");
        private_dir(&work)?;
        let mut installed = BTreeMap::new();
        let demo = if spec["demo"] == true || !spec["template"].is_null() {
            Some(sample_build(host, p)?)
        } else {
            None
        };
        let seed = if let Some(s) = spec["template"].as_str() {
            let build = demo.as_ref().ok_or_else(missing)?;
            let seed = host.seed(s, p, &r, &m, &build.1)?;
            installed.insert(BUNDLE.into(), build.clone());
            lease.change(json!({"template":s,"build_sha256":build.1}))?;
            Some(seed)
        } else {
            None
        };
        let (driver, mut info) = start(host, &work, lease, &r, &m, seed.as_ref())?;
        let prepare = spec["prepare"] == true;
        let pump = if prepare {
            None
        } else {
            match driver
                .screen()
                .and_then(|s| Pump::new(s, lease.feed.clone(), work.clone()))
            {
                Ok(pump) => Some(pump),
                Err(e) => {
                    eprintln!("Live {} · {} · {}", lease.id(), e.code, e.message);
                    lease.feed.fail(&e.message);
                    None
                }
            }
        };
        info["prewarmed"] = json!(seed.is_some());
        info["template"] = spec["template"].clone();
        Ok((
            Self {
                driver,
                pump,
                recorder: None,
                tag: 0,
                work,
                runtime: r,
                model: m,
                installed,
                active: None,
                sentiers: demo,
                prepare,
                steps: vec![],
            },
            info,
        ))
    }
    pub fn close(&mut self) -> Result<()> {
        self.pump.take();
        self.recorder.take();
        self.driver.destroy()
    }
    fn install(&mut self, lease: &Lease, name: &str, build: Build) -> Result<Value> {
        device::bundle(name, self.driver.android())?;
        self.driver.install(&build.0, name)?;
        lease.change(json!({"build_sha256":build.1,"installed":name}))?;
        self.installed.insert(name.to_owned(), build);
        if self.active.as_ref().is_some_and(|(id, _)| id == name) {
            self.active = None;
        }
        Ok(json!({"bundle":name}))
    }
    fn sample(&mut self, host: &Host, lease: &Lease) -> Result<Value> {
        if self.sentiers.is_none() {
            self.sentiers = Some(sample_build(host, &lease.binding.provider)?);
        }
        let build = self.sentiers.clone().ok_or_else(missing)?;
        if self.installed.get(BUNDLE) == Some(&build) {
            return Ok(json!({"bundle":BUNDLE}));
        }
        self.install(lease, BUNDLE, build)
    }
    fn launch(&mut self, id: &str) -> Result<Value> {
        if !self.installed.contains_key(id) {
            return Err(conflict(
                "not_installed",
                "Install the app on this session first.",
            ));
        }
        let pid = self.driver.launch(id)?;
        self.active = Some((id.into(), pid));
        Ok(json!({"bundle":id,"pid":pid}))
    }
    fn current(&self) -> Result<&str> {
        self.active
            .as_ref()
            .map(|(id, _)| id.as_str())
            .ok_or_else(|| conflict("not_running", "Launch the app first."))
    }
    fn template(&mut self, host: &Host, lease: &Lease, data: Value) -> Result<Value> {
        if !self.prepare || self.active.is_some() || !self.installed.is_empty() {
            return Err(service::forbidden());
        }
        let name = data["name"]
            .as_str()
            .filter(|s| safe_name(s))
            .ok_or_else(invalid)?;
        host.check_template_slot(name, &lease.binding.provider)?;
        self.sample(host, lease)?;
        let sid = id()?;
        let path = host.root.join("templates").join(&sid);
        private_dir(&path)?;
        let result = (|| {
            let device = self.driver.prepare(&path)?;
            let mut item = json!({"id":sid,"version":1,"name":name,"provider":lease.binding.provider,"org":host.cfg.id,"project":host.cfg.project,
                "os":self.runtime["id"],"os_version":self.runtime["version"],"model":self.model["id"],"synthetic":true,
                "sha256":self.installed[BUNDLE].1,"bundle":BUNDLE,"device":device,"created":now(),"expires":now()+7.*86400.});
            store(&path.join("model.json"), &item)?;
            item.as_object_mut().unwrap().remove("device");
            Ok(item)
        })();
        if result.is_err() {
            if path.join("seed.json").exists() {
                device::ios::discard_seed(&sid, &read_json(&path.join("seed.json"))?)?;
            }
            fs::remove_dir_all(path)?;
        }
        result
    }
    fn start_recording(&mut self, data: &Value) -> Result<Value> {
        if self.recorder.is_some() {
            return Err(conflict(
                "recording_active",
                "A recording is already in progress.",
            ));
        }
        self.tag += 1;
        let recorder = Recorder::start(
            &self.driver.screen()?,
            &self.work,
            format!("{:03}", self.tag),
            data,
            self.active.as_ref().map(|(id, _)| id.clone()),
        )?;
        let result = recorder.info();
        self.recorder = Some(recorder);
        Ok(result)
    }
    fn stop_recording(&mut self, lease: &Lease) -> Result<Value> {
        self.recorder
            .take()
            .ok_or_else(|| conflict("not_recording", "Start a recording first."))?
            .finish(lease)
    }
    pub fn execute(
        &mut self,
        host: &Host,
        lease: &Lease,
        op: &str,
        mut data: Value,
        upload: Bytes,
    ) -> Result<Value> {
        if self.recorder.is_some()
            && matches!(
                op,
                "install" | "launch" | "reset" | "stop" | "uninstall" | "install-product"
            )
        {
            return Err(conflict(
                "recording_active",
                "Finish recording before changing the app.",
            ));
        }
        match op {
            "install" => {
                let mut file = tempfile::Builder::new()
                    .suffix(if self.driver.android() {
                        ".apk"
                    } else {
                        ".zip"
                    })
                    .tempfile_in(&self.work)?;
                file.write_all(&upload)?;
                file.as_file().sync_all()?;
                let id = crate::mcp::verified_bundle(file.as_file_mut(), self.driver.android())?;
                let (_, path) = file.keep().map_err(|e| e.error)?;
                self.install(lease, &id, (path, digest(&upload)))
            }
            "prepare" => self.template(host, lease, data),
            "demo-install" | "install-product" => {
                if op == "install-product" && data["name"] != "Sentiers" {
                    return Err(missing());
                }
                let installed = self.sample(host, lease)?;
                if op == "demo-install" {
                    self.launch(BUNDLE)
                } else {
                    Ok(installed)
                }
            }
            "launch" => self.launch(data["bundle"].as_str().ok_or_else(invalid)?),
            "reset" | "stop" | "uninstall" => {
                let name = match data["bundle"].as_str() {
                    Some(s) => s,
                    None => self.current()?,
                }
                .to_owned();
                let build = self.installed.get(&name).ok_or_else(missing)?.clone();
                let res = if op == "reset" && !self.driver.android() {
                    self.driver.app("uninstall", &name)?;
                    self.installed.remove(&name);
                    self.install(lease, &name, build)?
                } else {
                    self.driver.app(op, &name)?
                };
                if self.active.as_ref().is_some_and(|(id, _)| id == &name) {
                    self.active = None;
                }
                if op == "uninstall" {
                    self.installed.remove(&name);
                }
                Ok(res)
            }
            "inspect" => {
                self.current()?;
                ui::inspect(self.driver.as_mut(), &data)
            }
            "logs" => {
                self.current()?;
                let (name, pid) = self.active.as_ref().unwrap();
                let limit = data
                    .get("lines")
                    .map_or(Some(100), |n| n.as_str()?.parse().ok())
                    .filter(|n| (1..=1000).contains(n))
                    .ok_or_else(invalid)?;
                let unified = match data.get("unified").and_then(Value::as_str) {
                    None | Some("false" | "0") => false,
                    Some("true" | "1") => true,
                    _ => return Err(invalid()),
                };
                let status = self.driver.logs(name, *pid, limit, unified)?;
                proof::save(
                    lease,
                    &format!("logs-{}.json", &id()?[..12]),
                    status.to_string().as_bytes(),
                )?;
                proof::manifest(lease)?;
                Ok(status)
            }
            "actions" => {
                crate::journey::step(&mut data)?;
                self.action(lease, &data, self.steps.len() + 1, 0)
            }
            "record/start" => self.start_recording(&data),
            "record/stop" => self.stop_recording(lease),
            "replay" => self.replay(lease, data),
            "report" => proof::report(lease),
            _ => Err(missing()),
        }
    }
    fn action(&mut self, lease: &Lease, step: &Value, index: usize, total: usize) -> Result<Value> {
        if self.steps.len() >= 2000 {
            return Err(conflict("session_limit", "Start a new session."));
        }
        self.current()?;
        let op = step["op"].as_str().ok_or_else(invalid)?;
        lease.feed.progress(index, total, op, None);
        let mut observed = Value::Null;
        let start = Instant::now();
        let requested = now();
        let time = self.recorder.as_ref().map_or(0., Recorder::elapsed);
        if time >= 300. {
            return Err(conflict(
                "recording_limit",
                "Scenario exceeds recording limit.",
            ));
        }
        let expected = step["target"]["text"]
            .as_str()
            .or_else(|| step["target"]["identifier"].as_str());
        // Fault injection is confined to the synthetic, detached demonstration.
        // Leave the original scenario and every assertion unchanged.
        let mut routed;
        let dispatched = if index == 3
            && total == 24
            && op == "tap"
            && lease.detached
            && lease.receipt()["regression"] == true
        {
            routed = step.clone();
            routed["target"]["text"] = json!("Les Ocres de Rustrel");
            lease.change(json!({"fault":{"step":3,"target":"Les Ocres de Rustrel"}}))?;
            &routed
        } else {
            step
        };
        let result = if op == "screenshot" {
            self.driver.screen()?.snapshot(lease, step)
        } else {
            ui::perform(self.driver.as_mut(), dispatched, &mut observed)
        };
        let duration = start.elapsed();
        let ms = duration.as_millis() as u64;
        let mut mark = json!({"index":index,"op":op,"ok":result.is_ok(),"expected":expected,"time":time,"duration_ms":ms,"duration":duration.as_secs_f64()});
        match &result {
            Ok(data) => {
                if let Some(touch) = data.get("touch") {
                    let delay = data["started"]
                        .as_f64()
                        .map_or(0., |s| (s - requested).clamp(0., duration.as_secs_f64()));
                    mark["gesture_time"] = json!(time + delay);
                    mark["touch"] = touch.clone();
                    lease.feed.progress(index, total, op, Some(touch));
                }
                if let Some(hit) = data.get("match") {
                    let mut seen = json!({"role":hit["role"],"id":hit["id"],"label":hit["label"]});
                    // A review must be able to tell why this element was
                    // accepted, even when its label is not what matched.
                    if !ui::matches(&seen, &step["target"]) {
                        for key in ["value", "title", "placeholder"] {
                            seen[key] = hit[key].clone();
                        }
                    }
                    mark["matched"] = seen;
                }
                if let Some(file) = data["artifact"].get("name") {
                    mark["file"] = file.clone();
                }
            }
            Err(e) => {
                mark["error"] = json!(e.code);
                if observed.is_null()
                    && matches!(e.code.as_str(), "disabled" | "ambiguous" | "not_found")
                    && let Ok(root) = ui::snapshot(self.driver.as_mut())
                {
                    observed = ui::observe(&root);
                }
                lease.change(json!({"diagnostic":{"step":index,"op":op,"expected":expected,"observed":observed,"error":e.code}}))?;
            }
        }
        if let Some(rec) = &mut self.recorder {
            rec.event(dispatched, &mark);
        }
        self.steps.push(mark);
        lease.change(json!({"steps":self.steps}))?;
        let mut value = result?;
        let map = value.as_object_mut().ok_or_else(invalid)?;
        map.remove("started");
        value["op"] = json!(op);
        value["duration_ms"] = json!(ms);
        Ok(value)
    }

    fn replay(&mut self, lease: &Lease, mut plan: Value) -> Result<Value> {
        let active = self.current()?;
        if plan.as_object().is_none_or(|o| {
            o.keys().any(|k| {
                !matches!(
                    k.as_str(),
                    "scenario" | "pace_ms" | "preserve_delays" | "touches" | "trim_idle" | "canvas"
                )
            })
        }) {
            return Err(invalid());
        }
        let scenario = &plan["scenario"];
        if scenario.as_object().is_none_or(|o| {
            o.keys()
                .any(|k| !matches!(k.as_str(), "version" | "steps" | "bundle"))
        }) || scenario.get("version").is_some_and(|v| v != 1)
            || plan.get("preserve_delays").is_some_and(|v| !v.is_boolean())
        {
            return Err(invalid());
        }
        if !scenario["bundle"].is_null() && scenario["bundle"] != active {
            return Err(conflict(
                "wrong_application",
                "Launch the scenario's app first.",
            ));
        }
        let pace = plan
            .get("pace_ms")
            .map_or(Some(450), Value::as_u64)
            .filter(|n| *n <= 5000)
            .ok_or_else(invalid)?;
        let preserve = plan["preserve_delays"] == true;
        let mut steps = plan["scenario"]["steps"].take();
        let steps = steps
            .as_array_mut()
            .filter(|v| (1..=200).contains(&v.len()))
            .ok_or_else(invalid)?;
        for (i, s) in steps.iter_mut().enumerate() {
            crate::journey::step(s).map_err(|e| {
                Error::new(&e.code, format!("Step {}. {}", i + 1, e.message), e.status)
            })?;
        }
        let info = self.start_recording(&plan)?;
        self.steps.clear();
        let actions = (|| {
            lease.change(json!({"steps":[],"error":null,"category":null,"diagnostic":null,"passed":false,"recording":info["recording"]}))?;
            for (i, s) in steps.iter().enumerate() {
                let delay = if preserve {
                    s["pause_ms"].as_u64().unwrap_or_default().min(30000)
                } else if s["op"] == "wait" {
                    0
                } else {
                    pace
                };
                if self.recorder.as_ref().unwrap().elapsed() + delay as f64 / 1000. >= 300. {
                    return Err(conflict(
                        "recording_limit",
                        "Scenario exceeds recording limit.",
                    ));
                }
                let end = Instant::now() + Duration::from_millis(delay);
                while Instant::now() < end && !lease.closed.load(Ordering::Acquire) {
                    std::thread::sleep(
                        end.saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(100)),
                    );
                }
                if lease.closed.load(Ordering::Acquire) {
                    return Err(conflict(
                        "interrupted",
                        "Session closing. No further inputs.",
                    ));
                }
                self.action(lease, s, i + 1, steps.len()).map_err(|e| {
                    Error::new(&e.code, format!("Step {}. {}", i + 1, e.message), e.status)
                })?;
            }
            std::thread::sleep(Duration::from_millis(900));
            Ok(())
        })();
        if let Err(e) = &actions {
            let _ = lease.fail(e, true);
        }
        let _ = lease.phase("collecting");
        let movie = self.stop_recording(lease);
        if let Err(e) = &movie {
            let _ = lease.change(json!({"recording":null,"recording_error":e.code}));
        }
        actions?;
        let movie = movie?;
        lease.change(json!({"passed":true}))?;
        Ok(movie)
    }
}
