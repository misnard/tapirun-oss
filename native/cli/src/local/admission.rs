//! Slot ownership is separate from the HTTP request. A lost response cannot
//! release a slot, run the operation again, or turn quarantine into free space.
use super::{live::Feed, profile::Config, service::Hub, *};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub(super) fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Binding {
    pub org: String,
    pub project: String,
    pub owner: String,
    pub provider: String,
    pub sid: String,
    pub mission: String,
    pub run: String,
    pub attempt: u32,
}
impl Binding {
    pub fn new(cfg: &Config, owner: &str, provider: &str, mission: Option<&str>) -> Result<Self> {
        let sid = id()?;
        Ok(Self {
            org: cfg.id.clone(),
            project: cfg.project.clone(),
            owner: owner.into(),
            provider: provider.into(),
            mission: mission.unwrap_or(&sid).to_string(),
            run: id()?,
            attempt: 1,
            sid,
        })
    }
    pub fn permitted(&self, cfg: &Config, actor: &str) -> bool {
        self.org == cfg.id
            && self.project == cfg.project
            && (actor == cfg.id || self.owner == actor)
    }
}

pub(super) struct Lease {
    pub binding: Binding,
    pub gate: Mutex<()>,
    pub directory: PathBuf,
    pub feed: Arc<Feed>,
    pub target: Mutex<Option<String>>,
    pub updated: Mutex<Instant>,
    pub closed: std::sync::atomic::AtomicBool,
    pub detached: bool,
    receipt: Mutex<Value>,
}
impl Lease {
    pub fn new(root: &Path, binding: Binding, detached: bool) -> Result<Arc<Self>> {
        let directory = root.join("results").join(&binding.sid);
        private_dir(&directory)?;
        let data = json!({"id":binding.sid,"provider":binding.provider,"project":binding.project,
            "state":"creating","created":now(),"phase":"waiting","recording":null,"bundle":null,
            "queue_ms":0,"clean":false,"detached":detached,"binding":binding,"events":[]});
        let lease = Arc::new(Self {
            binding,
            detached,
            directory,
            gate: Mutex::new(()),
            receipt: Mutex::new(data),
            target: Mutex::new(None),
            feed: Arc::new(Feed::default()),
            updated: Mutex::new(Instant::now()),
            closed: Default::default(),
        });
        lease.change(json!({}))?;
        Ok(lease)
    }
    pub fn id(&self) -> &str {
        &self.binding.sid
    }
    pub fn receipt(&self) -> Value {
        guard(&self.receipt).clone()
    }
    pub fn summary(&self) -> Value {
        let mut v = self.receipt();
        v.as_object_mut().unwrap().retain(|k, _| {
            matches!(
                k.as_str(),
                "id" | "state"
                    | "provider"
                    | "created"
                    | "recording"
                    | "bundle"
                    | "model"
                    | "ios"
                    | "android"
                    | "snapshot"
                    | "name"
                    | "boot_ms"
                    | "ready_ms"
                    | "runner_ms"
                    | "prewarmed"
                    | "queue_ms"
            )
        });
        v
    }
    pub fn phase(&self, phase: &str) -> Result<()> {
        self.change(json!({"phase":phase,"waiting":null}))
    }
    pub fn change(&self, fields: Value) -> Result<()> {
        let mut record = guard(&self.receipt);
        if let Some(phase) = fields["phase"].as_str()
            && record["phase"] != phase
        {
            record["events"]
                .as_array_mut()
                .unwrap()
                .push(json!({"at":now(),"phase":phase}));
        }
        for (k, v) in fields.as_object().ok_or_else(invalid)? {
            record[k] = v.clone();
        }
        *guard(&self.updated) = Instant::now();
        store(&self.directory.join("receipt.json"), &record)
    }
    pub fn fail(&self, e: &Error, test_started: bool) -> Result<()> {
        let r = self.receipt();
        let mut failure = json!({"error":{"code":e.code,"message":e.message},"category":super::proof::category(e,test_started),"passed":false});
        if r["diagnostic"].is_null() {
            failure["diagnostic"] = json!({"phase":r["phase"],"scenario":if test_started{"started"}else{"not_executed"},
                "step":r["steps"].as_array().and_then(|v|v.last()).map(|v|&v["index"]),"error":e.code});
        }
        self.change(failure)
    }
}

#[derive(PartialEq, Eq, Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Pressure {
    Normal,
    PauseWarm,
    PauseBoots,
}

pub(super) struct Monitor {
    pub state: Pressure,
    stable: u8,
    pub free: Option<u64>,
}
impl Default for Monitor {
    fn default() -> Self {
        Self {
            state: Pressure::Normal,
            stable: 0,
            free: None,
        }
    }
}
impl Monitor {
    pub fn sample(&mut self, free: Option<u64>, min: u64, warm: u64) {
        self.free = free;
        let n = free.unwrap_or_default();
        let wanted = if n < min {
            Pressure::PauseBoots
        } else if n < warm {
            Pressure::PauseWarm
        } else {
            Pressure::Normal
        };
        let improving = matches!(
            (self.state, wanted),
            (Pressure::PauseBoots, Pressure::Normal | Pressure::PauseWarm)
                | (Pressure::PauseWarm, Pressure::Normal)
        );
        if !improving {
            self.state = wanted;
            self.stable = 0;
            return;
        }
        let threshold = if self.state == Pressure::PauseBoots {
            min
        } else {
            warm
        };
        if n < threshold.saturating_add(256) {
            self.stable = 0;
            return;
        }
        self.stable += 1;
        if self.stable >= 3 {
            self.state = if n >= warm.saturating_add(256) {
                Pressure::Normal
            } else {
                Pressure::PauseWarm
            };
            self.stable = 0;
        }
    }
}

// A template can leave several GiB of clean filesystem cache behind. Counting
// all of memory.current as resident workload can suspend new boots indefinitely.
// The cgroup and host limits still apply even when some pages are reclaimable.
#[cfg(any(target_os = "linux", test))]
fn cgroup_headroom(limit: u64, used: u64, stats: &str) -> u64 {
    let counter = |name| -> Option<u64> {
        stats.lines().find_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next()? == name {
                fields.next()?.parse().ok()
            } else {
                None
            }
        })
    };
    let reclaimable = match (
        counter("inactive_file"),
        counter("file_dirty"),
        counter("file_writeback"),
        counter("file"),
    ) {
        (Some(cold), Some(dirty), Some(writing), Some(file)) if cold <= file && file <= used => {
            cold.saturating_sub(dirty).saturating_sub(writing)
        }
        // Counters can be missing or inconsistent across snapshots.
        _ => 0,
    };
    limit.saturating_sub(used - reclaimable)
}

#[cfg(target_os = "linux")]
pub(super) fn available_mib() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/meminfo").ok()?;
    let available = s
        .lines()
        .find_map(|l| l.strip_prefix("MemAvailable:"))?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?
        / 1024;
    let read = |name: &str| {
        std::fs::read_to_string(format!("/sys/fs/cgroup/memory.{name}"))
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()
    };
    Some(match (read("max"), read("current")) {
        (Some(max), Some(used)) => {
            let stats = std::fs::read_to_string("/sys/fs/cgroup/memory.stat").unwrap_or_default();
            available.min(cgroup_headroom(max, used, &stats) / (1024 * 1024))
        }
        _ => available,
    })
}
#[cfg(target_os = "macos")]
pub(super) fn available_mib() -> Option<u64> {
    let p = std::process::Command::new("/usr/bin/vm_stat")
        .env_clear()
        .output()
        .ok()?;
    let text = std::str::from_utf8(&p.stdout).ok()?;
    let size = text
        .lines()
        .next()?
        .split("page size of ")
        .nth(1)?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?;
    let pages = |key: &str| {
        text.lines()
            .find_map(|s| s.strip_prefix(key))?
            .trim()
            .trim_end_matches('.')
            .parse::<u64>()
            .ok()
    };
    Some(
        (pages("Pages free:")? + pages("Pages inactive:")? + pages("Pages speculative:")?) * size
            / (1024 * 1024),
    )
}

#[derive(Default)]
pub(super) struct Ledger {
    pub active: BTreeMap<String, Arc<Lease>>,
    pub queue: VecDeque<Arc<Lease>>,
    pub memory: Monitor,
    pub quarantine: BTreeMap<String, String>,
    pub stopping: bool,
}
impl Ledger {
    pub fn free_slots(&self, cfg: &Config) -> usize {
        (cfg.slots as usize).saturating_sub(self.active.len() + self.quarantine.len())
    }

    pub fn blocked(
        &self,
        target: &str,
        slots: usize,
        pressure: Option<Pressure>,
        warm: bool,
    ) -> Option<&'static str> {
        let pressure = pressure.unwrap_or(self.memory.state);
        if self.used(target) >= slots {
            Some("host_limit")
        } else if self.booting(target) {
            Some("startup_in_progress")
        } else if pressure == Pressure::PauseBoots || (warm && pressure != Pressure::Normal) {
            Some("memory_pressure")
        } else {
            None
        }
    }
    pub fn used(&self, target: &str) -> usize {
        self.active
            .values()
            .filter(|l| guard(&l.target).as_deref() == Some(target))
            .count()
            + self
                .quarantine
                .values()
                .filter(|v| v.as_str() == target)
                .count()
    }
    pub fn booting(&self, target: &str) -> bool {
        self.active.values().any(|l| {
            guard(&l.target).as_deref() == Some(target) && l.receipt()["state"] == "creating"
        })
    }
    pub fn remove(&mut self, sid: &str) {
        self.queue.retain(|l| l.id() != sid);
        self.active.remove(sid);
    }
}
#[derive(Default)]
pub(super) struct Admission {
    pub ledger: Mutex<Ledger>,
    pub wake: Condvar,
}
impl Hub {
    pub fn lookup(&self, actor: &str, sid: &str) -> Result<Arc<Lease>> {
        crate::session_id(sid).map_err(|_| missing())?;
        let l = guard(&self.admission.ledger);
        l.active
            .get(sid)
            .or_else(|| l.queue.iter().find(|r| r.id() == sid))
            .filter(|r| r.binding.permitted(&self.cfg, actor))
            .cloned()
            .ok_or_else(missing)
    }
    pub fn list(&self, actor: &str) -> Value {
        let l = guard(&self.admission.ledger);
        let visible = |s: &&Arc<Lease>| s.binding.permitted(&self.cfg, actor);
        let mut result = json!({"sessions":l.active.values().filter(visible).map(|r|r.summary()).collect::<Vec<_>>(),
        "capacity":self.cfg.slots,"reserved":0,"queued":l.queue.iter().filter(visible).count(),"warm_profiles":[]});
        if !l.quarantine.is_empty() {
            result["quarantined"] = json!(l.quarantine.len());
        }
        result
    }
    pub fn admit(
        &self,
        lease: &Arc<Lease>,
        spec: &Value,
        wait: Duration,
        warm: bool,
    ) -> Result<()> {
        let start = Instant::now();
        let mut l = guard(&self.admission.ledger);
        if l.queue.len() >= 32 {
            return Err(busy());
        }
        l.queue.push_back(lease.clone());
        let res = (|| loop {
            if l.stopping || lease.closed.load(std::sync::atomic::Ordering::Acquire) {
                return Err(conflict(
                    "interrupted",
                    "Reservation cancelled before allocation.",
                ));
            }
            let provider = &lease.binding.provider;
            let targets = self.candidates(provider, spec);
            if targets.is_empty() {
                return Err(conflict(
                    "provider_unavailable",
                    &format!("{provider} unavailable. See GET /v1/providers."),
                ));
            }
            let mut reason = "owner_limit";
            // FIFO per compatible provider. Never publish another user's place in the queue.
            let first = l
                .queue
                .iter()
                .find(|r| r.binding.provider == *provider)
                .is_some_and(|r| r.id() == lease.id());
            if !first {
                reason = "queued";
            } else if l.free_slots(&self.cfg) > 0 {
                for (target, slots, pressure) in targets {
                    if let Some(blocked) = l.blocked(&target, slots, pressure, warm) {
                        reason = blocked;
                        continue;
                    }
                    *guard(&lease.target) = Some(target.clone());
                    lease.change(json!({"phase":"preparing","queue_ms":start.elapsed().as_millis(),"waiting":null,"host":target}))?;
                    l.active.insert(lease.id().into(), lease.clone());
                    return Ok(());
                }
            }
            if lease.receipt()["waiting"] != reason {
                lease.change(json!({"waiting":reason}))?;
            }
            if start.elapsed() >= wait {
                return Err(Error::new(
                    "capacity",
                    format!("Waiting for {provider} ({reason}). No device allocated."),
                    429,
                ));
            }
            let pause = wait
                .saturating_sub(start.elapsed())
                .min(Duration::from_millis(300));
            l = self
                .admission
                .wake
                .wait_timeout(l, pause)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        })();
        let mut l = guard(&self.admission.ledger);
        l.queue.retain(|r| r.id() != lease.id());
        self.admission.wake.notify_all();
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_clean_inactive_file_pages_count_toward_headroom() {
        let stats = "file 5100\ninactive_file 5000\nfile_dirty 120\nfile_writeback 30\n";
        assert_eq!(cgroup_headroom(7168, 5200, stats), 6818);
        assert_eq!(cgroup_headroom(7168, 8000, stats), 4018);
        assert_eq!(cgroup_headroom(7168, 5200, ""), 1968);
        assert_eq!(cgroup_headroom(7168, 5200, "inactive_file 5000"), 1968);
        assert_eq!(cgroup_headroom(7168, 5000, stats), 2168);
        assert_eq!(cgroup_headroom(7168, 8000, "inactive_file x"), 0);
        let dirty = stats.replace("120", "5000");
        assert_eq!(cgroup_headroom(7168, 5200, &dirty), 1968);
    }

    #[test]
    fn memory_hysteresis_never_oscillates_or_evicts() {
        let mut m = Monitor::default();
        for (free, want) in [
            (3800, Pressure::Normal),
            (2800, Pressure::PauseWarm),
            (1500, Pressure::PauseBoots),
            (1800, Pressure::PauseBoots),
            (1700, Pressure::PauseBoots),
            (3200, Pressure::PauseBoots),
            (2000, Pressure::PauseBoots),
            (2600, Pressure::PauseWarm),
            (3500, Pressure::PauseWarm),
            (3000, Pressure::PauseWarm),
            (3500, Pressure::PauseWarm),
            (3500, Pressure::PauseWarm),
            (3500, Pressure::Normal),
        ] {
            m.sample(Some(free), 1536, 3072);
            assert_eq!(m.state, want);
        }
        m.sample(None, 1536, 3072);
        assert_eq!(m.state, Pressure::PauseBoots);
    }
}
