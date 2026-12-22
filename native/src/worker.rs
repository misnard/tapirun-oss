//! Worker-local lease accounting. Only the authenticated SQLite journal authorizes
//! operations on a session; seeing it in the inventory just reserves capacity.

mod admission;
mod compiler;
mod job;
mod journal;
mod mobile;
mod network;
mod scheduler;

use pyo3::exceptions::PyKeyError;
use pyo3::prelude::*;
use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
use rustix::process::getuid;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

// (logical CPUs, memory MiB, disk MiB), shared with the scheduler's profiles.
type Resources = (u64, u64, u64);
type Book = HashMap<String, Resources>;

fn fits(slots: usize, limit: Resources, usage: impl Iterator<Item = Resources>) -> bool {
    let (mut cpu, mut memory, mut disk) = limit;
    for (index, (c, m, d)) in usage.enumerate() {
        // Check before subtracting, even for values outside the configured profile range.
        if index >= slots || c > cpu || m > memory || d > disk {
            return false;
        }
        cpu -= c;
        memory -= m;
        disk -= d;
    }
    true
}

#[pyfunction]
fn worker_fits(slots: usize, limit: Resources, usage: Vec<Resources>) -> bool {
    fits(slots, limit, usage.into_iter())
}

#[pyclass(module = "_tapirun_native")]
#[derive(Default)]
struct WorkerLeases {
    #[pyo3(get)]
    pending: Book,
    #[pyo3(get)]
    live: Book,
}

#[pymethods]
impl WorkerLeases {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    fn busy(&self) -> bool {
        !self.pending.is_empty() || !self.live.is_empty()
    }

    fn starting(&self) -> usize {
        self.pending.len()
    }

    fn snapshot(&self) -> HashSet<String> {
        self.live.keys().cloned().collect()
    }

    /// Check and reserve together before releasing control to the asynchronous runtime.
    fn reserve(
        &mut self,
        jid: String,
        request: Resources,
        slots: usize,
        limit: Resources,
        host: (u64, u64, u64, u64),
    ) -> bool {
        let (cores, total, available, free) = host;
        let (cpu, memory, disk) = limit;
        let capacity = (cores.min(cpu), total.min(memory), disk);
        // Running guests already consume measured RAM and disk. Boots may not yet be visible.
        let starting = self.pending.values().copied().chain([request]);
        if self.pending.contains_key(&jid)
            || !fits(slots, (cores, available, free), starting.clone())
            || !fits(slots, capacity, starting.chain(self.live.values().copied()))
        {
            return false;
        }
        self.pending.insert(jid, request);
        true
    }

    #[pyo3(signature = (jid, sid=None))]
    fn finish(&mut self, jid: &str, sid: Option<String>) -> PyResult<()> {
        let reservation = self
            .pending
            .remove(jid)
            .ok_or_else(|| PyKeyError::new_err(jid.to_owned()))?;
        if let Some(id) = sid.filter(|s| !s.is_empty()) {
            self.live.insert(id, reservation);
        }
        Ok(())
    }

    fn release(&mut self, sid: &str) {
        self.live.remove(sid);
    }

    fn reconcile(&mut self, actual: HashSet<String>, snapshot: HashSet<String>, limit: Resources) {
        // Only retire guests present when the heartbeat started. A more recent boot
        // may have completed while inventory was being collected.
        self.live
            .retain(|id, _| !snapshot.contains(id) || actual.contains(id));
        for id in actual {
            // A confirmed release while the inventory was in flight wins over
            // the stale observation. It must not resurrect an already closed lease.
            if !snapshot.contains(&id) {
                self.live.entry(id).or_insert(limit);
            }
        }
    }
}

/// A shared marker lock protects boots and active leases against a concurrent
/// stop/uninstall. The same lock protocol works with older Python-only services.
#[pyclass(module = "_tapirun_native")]
struct WorkerLock(Option<File>);

#[pymethods]
impl WorkerLock {
    #[new]
    fn new(root: PathBuf, stopping: bool) -> io::Result<Self> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = File::from(open(root.join("owner.json"), flags, Mode::empty())?);
        let info = file.metadata()?;
        if info.uid() != getuid().as_raw()
            || !info.is_file()
            || info.nlink() != 1
            || info.mode() & 0o077 != 0
        {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        let mode = if stopping {
            FlockOperation::NonBlockingLockExclusive
        } else {
            FlockOperation::NonBlockingLockShared
        };
        flock(&file, mode)?;
        Ok(Self(Some(file)))
    }

    fn close(&mut self) {
        self.0 = None;
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __exit__(
        &mut self,
        _ty: &Bound<'_, PyAny>,
        _exc: &Bound<'_, PyAny>,
        _tb: &Bound<'_, PyAny>,
    ) {
        self.close();
    }
}

pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    admission::register(module)?;
    mobile::register(module)?;
    network::register(module)?;
    module.add_class::<journal::WorkerJournal>()?;
    module.add_class::<job::WorkerJob>()?;
    module.add_function(wrap_pyfunction!(compiler::supervise_build, module)?)?;
    module.add_class::<WorkerLeases>()?;
    module.add_class::<WorkerLock>()?;
    module.add_function(wrap_pyfunction!(worker_fits, module)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const HOST: (u64, u64, u64, u64) = (4, 8192, 2048, 2048);
    const LIMIT: Resources = (4, 8192, 8192);
    const VM: Resources = (2, 1024, 1024);

    #[test]
    fn running_and_starting_guests_share_capacity() {
        let mut leases = WorkerLeases::new();
        assert!(leases.reserve("one".into(), VM, 2, LIMIT, HOST));
        assert!(!leases.reserve("one".into(), VM, 2, LIMIT, HOST));
        assert!(!leases.reserve("big".into(), (1, 2048, 1024), 2, LIMIT, HOST));
        assert!(leases.reserve("two".into(), VM, 2, LIMIT, HOST));
        assert!(!leases.reserve("extra".into(), VM, 2, LIMIT, HOST));
        assert_eq!(leases.starting(), 2);
    }

    #[test]
    fn late_inventory_cannot_free_a_new_session() {
        let mut leases = WorkerLeases::new();
        leases.live.insert("new".into(), VM);
        leases.live.insert("old".into(), VM);
        leases.reconcile(
            HashSet::from(["unknown".into()]),
            HashSet::from(["old".into()]),
            LIMIT,
        );
        assert_eq!(leases.live["new"], VM);
        assert_eq!(leases.live["unknown"], LIMIT);
        assert!(!leases.live.contains_key("old"));
        let snapshot = leases.snapshot();
        leases.release("unknown");
        leases.release("new");
        leases.reconcile(snapshot.clone(), snapshot, LIMIT);
        assert!(!leases.busy());
    }

    #[test]
    fn no_wrapping_on_overcommitted_hosts() {
        let full = (u64::MAX, u64::MAX, u64::MAX);
        assert!(!fits(2, full, [full, VM].into_iter()));
    }
}
