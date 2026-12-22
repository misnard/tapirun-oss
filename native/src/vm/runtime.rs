//! Runtime state under the node's condition lock. All lease times use the
//! host's monotonic clock, including across long polls and checkpoint boots.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use super::{CHUNK, MAX_FILE};

#[pyclass(module = "_tapirun_native", get_all)]
#[derive(Default)]
struct VmCapacity {
    waiting: usize,
    pending: usize,
    pending_cpu: u64,
    pending_mib: u64,
}

#[pymethods]
impl VmCapacity {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    fn full(&self, running: usize, capacity: usize) -> bool {
        running.saturating_add(self.pending) >= capacity
    }

    fn enqueue(&mut self, running: usize, capacity: usize, queue: usize) -> bool {
        if self.full(running, capacity) && self.waiting >= queue {
            return false;
        }
        self.waiting += 1;
        true
    }

    fn dequeue(&mut self) {
        self.waiting = self.waiting.saturating_sub(1);
    }

    /// RAM of active VMs is already reflected in available memory. All CPUs
    /// and three disk images per VM remain reserved until confirmed release.
    fn fits(&self, active: Vec<u64>, request: (u64, u64), host: (u64, u64, u64)) -> bool {
        let (cpu, memory) = request;
        let (cores, available_mib, free_mib) = host;
        let count = active.len() as u128 + self.pending as u128 + 1;
        let used_cpu: u128 = active.into_iter().map(u128::from).sum();
        used_cpu + self.pending_cpu as u128 + cpu as u128 <= cores as u128
            && 3072 + self.pending_mib as u128 + memory as u128 <= available_mib as u128
            && (4 + 3 * count) * 1024 <= free_mib as u128
    }

    fn start(&mut self, cpu: u64, memory: u64) {
        // Only called after fits, under the same lock.
        self.pending += 1;
        self.pending_cpu += cpu;
        self.pending_mib += memory;
    }

    fn finish(&mut self, cpu: u64, memory: u64) -> PyResult<()> {
        if self.pending == 0 || self.pending_cpu < cpu || self.pending_mib < memory {
            return Err(PyValueError::new_err("Unreserved VM boot"));
        }
        self.pending -= 1;
        self.pending_cpu -= cpu;
        self.pending_mib -= memory;
        Ok(())
    }
}

#[pyclass(module = "_tapirun_native")]
struct VmLease {
    organization: String,
    session: String,
    deadline: f64,
    idle: f64,
    last: f64,
    #[pyo3(get)]
    busy: Option<String>,
    #[pyo3(get)]
    closing: bool,
}

#[pymethods]
impl VmLease {
    #[new]
    fn new(organization: String, session: String, deadline: f64, idle: f64, now: f64) -> Self {
        Self {
            organization,
            session,
            deadline,
            idle,
            last: now,
            busy: None,
            closing: false,
        }
    }

    fn remaining(&self, now: f64) -> f64 {
        let expires = if self.busy.is_some() {
            self.deadline
        } else {
            self.deadline.min(self.last + self.idle)
        };
        (expires - now).max(0.0)
    }

    fn available(&self, organization: &str, session: &str, now: f64, internal: bool) -> bool {
        !self.closing
            && self.organization == organization
            && self.session == session
            && (internal || self.remaining(now) > 0.0)
    }

    fn claim(&mut self, operation: String) -> bool {
        if self.closing || self.busy.is_some() {
            return false;
        }
        self.busy = Some(operation);
        true
    }

    fn finish(&mut self, now: f64) {
        self.last = now;
        self.busy = None;
    }

    fn close(&mut self, organization: &str, session: &str, now: f64, internal: bool) -> bool {
        if !self.available(organization, session, now, internal) {
            return false;
        }
        self.closing = true;
        true
    }

    fn retry(&mut self) {
        self.closing = false;
    }

    fn expired(&self, approved: bool, live: bool, now: f64) -> bool {
        !self.closing && (!approved || self.remaining(now) <= 0.0 || (self.busy.is_none() && !live))
    }
}

/// Byte offsets refer to the unencoded stream, including incomplete UTF-8.
#[pyclass(module = "_tapirun_native")]
pub(super) struct VmOutput {
    remaining: usize,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

type Page = (String, String, usize, usize, bool);

#[pymethods]
impl VmOutput {
    #[new]
    pub(super) fn new(limit: usize) -> PyResult<Self> {
        if !(1..=MAX_FILE).contains(&limit) {
            return Err(PyValueError::new_err("Invalid VM output limit"));
        }
        Ok(Self {
            remaining: limit,
            stdout: Vec::new(),
            stderr: Vec::new(),
        })
    }

    pub(super) fn append(&mut self, stream: &str, data: &[u8]) -> PyResult<()> {
        let target = match stream {
            "stdout" => &mut self.stdout,
            "stderr" => &mut self.stderr,
            _ => return Err(PyValueError::new_err("Invalid VM stream")),
        };
        if data.len() > self.remaining {
            return Err(PyValueError::new_err("VM output limit exceeded"));
        }
        target.extend_from_slice(data);
        self.remaining -= data.len();
        Ok(())
    }

    pub(super) fn at_end(&self, out: usize, err: usize) -> bool {
        out == self.stdout.len() && err == self.stderr.len()
    }

    pub(super) fn page(&self, out: usize, err: usize) -> Option<Page> {
        let part = |data: &[u8], start: usize| {
            let end = data.len().min(start.saturating_add(CHUNK));
            Some((STANDARD.encode(data.get(start..end)?), end))
        };
        let (stdout, out) = part(&self.stdout, out)?;
        let (stderr, err) = part(&self.stderr, err)?;
        Some((stdout, stderr, out, err, self.at_end(out, err)))
    }
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<VmCapacity>()?;
    module.add_class::<VmLease>()?;
    module.add_class::<VmOutput>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_counts_pending_and_preserves_reserves() {
        let mut book = VmCapacity::new();
        assert!(book.enqueue(0, 1, 0));
        book.start(2, 1024);
        book.dequeue();
        assert!(!book.enqueue(0, 1, 0));
        assert!(book.fits(vec![2], (2, 1024), (6, 5120, 13312)));
        assert!(!book.fits(vec![2], (2, 1024), (6, 5119, 13312)));
        assert!(!book.fits(vec![2], (2, 1024), (6, 5120, 13311)));
        assert!(!book.fits(vec![u64::MAX], (2, 1024), (6, 5120, 13312)));
    }

    #[test]
    fn busy_lease_never_outlives_absolute_deadline() {
        let mut lease = VmLease::new("one".into(), "id".into(), 20.0, 3.0, 0.0);
        assert!(lease.claim("snapshot".into()));
        assert!(!lease.claim("exec".into()));
        assert!(!lease.expired(true, false, 5.0));
        assert!(lease.expired(true, false, 20.0));
        lease.finish(10.0);
        assert_eq!(lease.remaining(11.0), 2.0);
        assert!(!lease.close("two", "id", 14.0, true));
        assert!(!lease.close("one", "id", 14.0, false));
        assert!(lease.close("one", "id", 14.0, true));
        assert!(!lease.close("one", "id", 15.0, true));
    }
}
