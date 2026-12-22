//! Private controller. The device host only makes authenticated outbound
//! requests. Job identifiers are single use, uploads are content verified.
mod broker;
mod client;
mod signing;
use super::{
    admission::{Binding, Lease, Pressure, guard},
    service::{Hub, forbidden, unauthorized},
    *,
};
use axum::body::Bytes;
pub use client::Worker;
use serde::{Deserialize, Serialize};
pub(super) use signing::serve;
use std::collections::BTreeMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const EXPIRY: Duration = Duration::from_secs(8);
const PART: usize = 2 << 20;
const MAX_FILE: u64 = 512 << 20;
fn lost() -> Error {
    Error::new(
        "worker_lost",
        "Outbound worker disconnected. Check the original receipt before retrying.",
        503,
    )
}
fn supported(p: &str) -> bool {
    matches!(p, "ios" | "android")
}
fn provider(data: &Value) -> Result<&str> {
    data["provider"]
        .as_str()
        .filter(|s| supported(s))
        .ok_or_else(invalid)
}
fn slots(data: &Value) -> Result<u8> {
    data["slots"]
        .as_u64()
        .filter(|n| (1..=4).contains(n))
        .map(|n| n as u8)
        .ok_or_else(invalid)
}

#[derive(Clone, Serialize, Deserialize)]
struct Identity {
    provider: String,
    slots: u8,
    // Missing on legacy bearer identities. Keep them visible for detach only.
    #[serde(default)]
    public_key: Option<String>,
    joined: f64,
}
struct Connected {
    seen: Instant,
    memory: Pressure,
    catalog: Value,
    live: bool,
    instance: String,
}
struct Invitation {
    provider: String,
    slots: u8,
    deadline: Instant,
}
#[derive(Default)]
struct Registry {
    saved: BTreeMap<String, Identity>,
    active: BTreeMap<String, Connected>,
    invites: BTreeMap<String, Invitation>,
}
impl Registry {
    fn online(&self, id: &str) -> Option<&Connected> {
        self.active.get(id).filter(|r| r.seen.elapsed() < EXPIRY)
    }
}
pub(super) struct Fleet {
    signing: signing::Controller,
    file: PathBuf,
    registry: Mutex<Registry>,
    jobs: Mutex<BTreeMap<String, Arc<broker::Job>>>,
    receipts: Mutex<std::collections::VecDeque<broker::Ack>>,
}
impl Fleet {
    pub fn new(root: &Path, secret: &str) -> Result<Self> {
        let file = root.join("workers.json");
        let saved = if file.exists() {
            serde_json::from_str(&transport::read_private(&file, true)?).map_err(|_| invalid())?
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            signing: signing::Controller::new(secret)?,
            file,
            registry: Mutex::new(Registry {
                saved,
                ..Registry::default()
            }),
            jobs: Default::default(),
            receipts: Default::default(),
        })
    }
    pub fn pending(&self) -> bool {
        !guard(&self.jobs).is_empty()
    }
}
impl Hub {
    pub fn live_capability(&self, lease: &Lease) -> Option<&'static str> {
        let host = guard(&lease.target).clone()?;
        if host == "local" {
            return Some("live");
        }
        let registry = guard(&self.fleet.registry);
        match registry.online(&host) {
            Some(p) if p.live => Some("live"),
            Some(_) => Some("unavailable"),
            None => Some("interrupted"),
        }
    }
    pub fn candidates(&self, p: &str, spec: &Value) -> Vec<(String, usize, Option<Pressure>)> {
        let selected = spec["host"].as_str();
        let mut result = Vec::new();
        if selected.is_none_or(|id| id == self.cfg.id)
            && self.host.catalog[p].is_array()
            && self.host.choose(p, spec).is_ok()
        {
            result.push(("local".into(), self.cfg.slots as usize, None))
        }
        if !spec["template"].is_null() || spec["prepare"] == true {
            return result;
        }
        let r = guard(&self.fleet.registry);
        for (id, m) in &r.saved {
            if m.provider != p || selected.is_some_and(|s| s != id) {
                continue;
            }
            if let Some(active) = r.online(id)
                && active.catalog[p].as_array().is_some_and(|runtimes| {
                    runtimes.iter().any(|r| {
                        device::compatible(p, r, spec)
                            && spec["model"].as_str().is_none_or(|name| {
                                r["models"].as_array().is_some_and(|models| {
                                    models.iter().any(|m| m["name"] == name || m["id"] == name)
                                })
                            })
                    })
                })
            {
                result.push((id.clone(), m.slots as usize, Some(active.memory)));
            }
        }
        result
    }
    pub fn providers(&self) -> Value {
        let mut items = Vec::new();
        for (p, kind) in [("ios", "simulator"), ("android", "emulator"), ("vm", "vm")] {
            let enabled = !self.candidates(p, &Value::Null).is_empty();
            let status = if enabled {
                "enabled"
            } else if p == "vm" {
                "planned"
            } else {
                "unavailable"
            };
            let mut capabilities = vec![];
            if enabled {
                capabilities.extend([
                    "install",
                    "uninstall",
                    "launch",
                    "stop",
                    "reset",
                    "inspect",
                    "input",
                    "screenshot",
                    "record",
                    "replay",
                    "logs",
                    "report",
                    "location",
                    "appearance",
                    "rotate",
                    "permission",
                ]);
                if p == "android" {
                    capabilities.push("navigation");
                }
            }
            items.push(json!({"id":p,"kind":kind,"status":status,"capabilities":capabilities}));
        }
        json!({"providers":items})
    }
    pub fn hosts(&self) -> Value {
        let l = guard(&self.admission.ledger);
        let r = guard(&self.fleet.registry);
        let mut items = vec![];
        if self.host.catalog.as_object().is_some_and(|o| !o.is_empty()) {
            items.push(json!({"id":self.cfg.id,"local":true,"online":true,"slots":self.cfg.slots,"used":l.used("local"),
                "catalog":self.host.catalog,"memory":l.memory.state,"live":self.views.enabled()}));
        }
        for (id, info) in &r.saved {
            let peer = r.online(id);
            items.push(json!({"id":id,"provider":info.provider,"slots":info.slots,"used":l.used(id),"joined":info.joined,"local":false,
                "catalog":peer.map(|p|&p.catalog),"online":peer.is_some(),"memory":peer.map(|p|p.memory),
                "live":self.views.enabled()&&peer.is_some_and(|p|p.live)}));
        }
        json!({"hosts":items,"limit":self.cfg.slots,"project":self.cfg.project})
    }
    pub fn devices(&self, p: &str) -> Result<Value> {
        if !matches!(p, "ios" | "android" | "vm") {
            return Err(invalid());
        }
        let r = guard(&self.fleet.registry);
        let mut items = self.host.catalog[p].as_array().cloned().unwrap_or_default();
        for id in r.saved.keys() {
            if let Some(values) = r.online(id).and_then(|a| a.catalog[p].as_array()) {
                for v in values {
                    if !items.contains(v) {
                        items.push(v.clone());
                    }
                }
            }
        }
        if items.is_empty() {
            return Err(conflict(
                "provider_unavailable",
                &format!("{p} unavailable on this host."),
            ));
        }
        Ok(json!({"runtimes":items}))
    }
    pub fn capacity(&self, actor: &str) -> Value {
        let mut result = self.list(actor);
        let l = guard(&self.admission.ledger);
        result["pressure"] = json!(l.memory.state);
        result["memory_available_mib"] = json!(l.memory.free);
        // The owner limit is shared. Two true values do not promise two
        // slots. This is the admission decision for one new default request.
        let free = l.free_slots(&self.cfg);
        let can_start = |provider: &str| {
            !l.stopping
                && free > 0
                && !l
                    .queue
                    .iter()
                    .any(|lease| lease.binding.provider == provider)
                && self.candidates(provider, &Value::Null).iter().any(
                    |(target, slots, pressure)| {
                        l.blocked(target, *slots, *pressure, false).is_none()
                    },
                )
        };
        result["free_slots"] = json!(free);
        result["can_start"] = json!({"ios":can_start("ios"),"android":can_start("android")});
        result["live"] = json!(self.views.enabled());
        result["prewarm_limit"] = json!(self.cfg.prewarm);
        result["cpu_count"] = json!(std::thread::available_parallelism().ok().map(usize::from));
        if let Ok(stat) = rustix::fs::statvfs(&self.root) {
            result["disk_free_mib"] = json!(stat.f_bavail * stat.f_frsize / (1 << 20));
        }
        result
    }

    pub fn invite(&self, data: &Value) -> Result<Value> {
        let provider = provider(data)?;
        let slots = slots(data)?;
        if slots > self.cfg.slots {
            return Err(conflict(
                "owner_limit",
                "Invitation exceeds the controller limit.",
            ));
        }
        let token = key()?;
        let mut r = guard(&self.fleet.registry);
        r.invites.retain(|_, i| i.deadline > Instant::now());
        if r.invites.len() >= 32 {
            return Err(busy());
        }
        r.invites.insert(
            signing::public(&token)?,
            Invitation {
                provider: provider.into(),
                slots,
                deadline: Instant::now() + Duration::from_secs(300),
            },
        );
        Ok(
            json!({"version":2,"controller_key":self.fleet.signing.public(),"org":self.cfg.id,"project":self.cfg.project,"provider":provider,"slots":slots,"invite":token,"expires":now()+300.}),
        )
    }
    fn join(&self, invitation_key: &str, data: &Value) -> Result<Value> {
        let p = provider(data)?;
        let slots = slots(data)?;
        let public_key = signing::read_key(&data["public_key"])?;
        let mut r = guard(&self.fleet.registry);
        let invite = r
            .invites
            .get(invitation_key)
            .filter(|i| i.deadline > Instant::now())
            .ok_or_else(unauthorized)?;
        if data["version"] != 2
            || p != invite.provider
            || slots > invite.slots
            || data["org"] != self.cfg.id
            || data["project"] != self.cfg.project
        {
            return Err(forbidden());
        }
        let id = id()?;
        let mut saved = r.saved.clone();
        saved.insert(
            id.clone(),
            Identity {
                provider: p.into(),
                slots,
                public_key: Some(public_key.into()),
                joined: now(),
            },
        );
        store(&self.fleet.file, &json!(saved))?;
        r.saved = saved;
        r.invites.remove(invitation_key);
        Ok(
            json!({"id":id,"provider":p,"slots":slots,"org":self.cfg.id,"project":self.cfg.project,"live":self.views.enabled()}),
        )
    }
    pub fn detach(&self, id: &str) -> Result<Value> {
        crate::session_id(id)?;
        let l = guard(&self.admission.ledger);
        if l.used(id) > 0 {
            return Err(conflict(
                "worker_busy",
                "Reconcile every assigned session first.",
            ));
        }
        let mut r = guard(&self.fleet.registry);
        let mut saved = r.saved.clone();
        saved.remove(id).ok_or_else(missing)?;
        store(&self.fleet.file, &json!(saved))?;
        r.saved = saved;
        r.active.remove(id);
        Ok(json!({"id":id,"detached":true}))
    }
}

#[cfg(test)]
mod tests;
