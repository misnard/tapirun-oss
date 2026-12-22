//! Request admission on the controller. State belongs to one app and one SQLite writer.
mod access;
mod placement;

use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use tapirun_artifact::hex;

pyo3::import_exception!(ios_replay.common, ReplayError);

fn id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

#[pyfunction]
fn bearer_fingerprint(header: &[u8]) -> String {
    match header.strip_prefix(b"Bearer ") {
        Some(key)
            if (32..=128).contains(&key.len())
                && key
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')) =>
        {
            hex(&Sha256::digest(key))
        }
        _ => String::new(),
    }
}

/// Validate the exact raw path and query before the router decodes either one.
#[pyfunction]
fn worker_route(method: &str, path: &[u8], query: &[u8]) -> bool {
    let (Ok(raw), Ok(q)) = (std::str::from_utf8(path), std::str::from_utf8(query)) else {
        return false;
    };
    let Some(route) = raw.strip_prefix("/v1/worker/") else {
        return false;
    };
    let boot = |q: &str| q.strip_prefix("boot=").is_some_and(id);
    match (method, route) {
        ("GET", "identity")
        | ("POST", "preview" | "register" | "rotate" | "retire" | "heartbeat" | "uploads") => {
            q.is_empty()
        }
        ("GET", "live") | ("POST", "pull") => boot(q),
        ("POST", _) => {
            route
                .strip_prefix("jobs/")
                .and_then(|s| s.strip_suffix("/begin"))
                .is_some_and(id)
                && boot(q)
        }
        ("PUT", _)
            if route
                .strip_prefix("jobs/")
                .and_then(|s| s.strip_suffix("/result"))
                .is_some_and(id) =>
        {
            q.strip_prefix("status=").is_some_and(|s| {
                s.len() == 3
                    && s.bytes().all(|c| c.is_ascii_digit())
                    && matches!(s.as_bytes()[0], b'2'..=b'5')
            })
        }
        ("PUT", _) if route.strip_prefix("uploads/").is_some_and(id) => q
            .strip_prefix("offset=")
            .is_some_and(|s| (1..=12).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_digit())),
        ("PUT", _) if route.strip_prefix("live/").is_some_and(id) => q
            .split_once("&ticket=")
            .is_some_and(|(b, t)| boot(b) && id(t)),
        _ => false,
    }
}

#[pyfunction]
fn valid_operation(method: &str, path: &str, provider: &str) -> bool {
    match path {
        "sessions" => return method == "POST",
        "prewarm" => {
            return matches!(method, "POST" | "DELETE") && matches!(provider, "ios" | "android");
        }
        _ => {}
    }
    let Some(tail) = path.strip_prefix("sessions/") else {
        return false;
    };
    let Some((sid, op)) = tail.split_once('/') else {
        return id(tail) && matches!(method, "GET" | "DELETE");
    };
    if !id(sid) || op.starts_with("vm") != (provider == "vm") {
        return false;
    }
    match (method, op) {
        ("GET", "inspect" | "preview" | "logs" | "vm" | "vm/files") => true,
        (
            "POST",
            "boot" | "shutdown" | "install" | "uninstall" | "launch" | "stop" | "reset" | "actions"
            | "record/start" | "record/stop" | "replay" | "report" | "vm/commands" | "vm/files"
            | "vm/snapshots",
        ) => true,
        ("GET" | "DELETE", _) => op.strip_prefix("vm/commands/").is_some_and(id),
        ("POST", _) => op
            .strip_prefix("vm/snapshots/")
            .and_then(|s| s.strip_suffix("/restore"))
            .is_some_and(id),
        _ => false,
    }
}

// Read the current grant and membership in the same statement on every call.
// Never cache a credential across a role change, revocation or expiry.
#[pyfunction]
fn resolve_principal<'py>(
    db: &Bound<'py, PyAny>,
    column: &str,
    value: &str,
    now: f64,
    roles: &Bound<'py, PyAny>,
) -> PyResult<(Bound<'py, PyAny>, HashSet<String>)> {
    if !matches!(column, "id" | "hash") {
        return Err(PyValueError::new_err("Invalid credential column"));
    }
    let sql = format!(
        "SELECT c.org,c.user,c.id,c.name,m.role,c.kind,c.permissions FROM credentials c JOIN members m ON m.org=c.org AND m.user=c.user WHERE c.{column}=? AND c.revoked IS NULL AND c.expires>?"
    );
    let row = db.call_method1("one", (sql, value, now))?;
    if row.is_none() {
        return Err(ReplayError::new_err((
            "unauthorized",
            "Invalid, expired or revoked credential.",
            401,
        )));
    }
    let allowed: HashSet<String> = roles.get_item(row.get_item("role")?)?.extract()?;
    let encoded: String = row.get_item("permissions")?.extract()?;
    let mut perms = serde_json::from_str::<HashSet<String>>(&encoded).map_err(|_| {
        ReplayError::new_err(("unauthorized", "Invalid credential permissions.", 401))
    })?;
    perms.retain(|p| allowed.contains(p));
    Ok((row, perms))
}

/// Keep all existing SQL cursors and BEGIN IMMEDIATE on the very same connection.
/// A failing COMMIT must roll back before the connection can be reused.
#[pyclass(module = "_tapirun_native")]
struct Transaction {
    db: Py<PyAny>,
    entered: bool,
}

#[pymethods]
impl Transaction {
    #[new]
    fn new(db: Py<PyAny>) -> Self {
        Self { db, entered: false }
    }

    fn __enter__(&mut self, py: Python<'_>) -> PyResult<()> {
        if self.entered {
            return Err(PyRuntimeError::new_err("Transaction already started."));
        }
        self.db
            .bind(py)
            .call_method1("execute", ("BEGIN IMMEDIATE",))?;
        self.entered = true;
        Ok(())
    }

    fn __exit__(
        &mut self,
        ty: &Bound<'_, PyAny>,
        _error: &Bound<'_, PyAny>,
        _tb: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        if !self.entered {
            return Err(PyRuntimeError::new_err("No active transaction."));
        }
        self.entered = false;
        let db = self.db.bind(ty.py());
        if ty.is_none() {
            if let Err(e) = db.call_method0("commit") {
                db.call_method0("rollback")?;
                return Err(e);
            }
        } else {
            db.call_method0("rollback")?;
        }
        Ok(())
    }
}

#[pyclass(module = "_tapirun_native")]
#[derive(Default)]
struct Admission {
    calls: HashMap<String, VecDeque<f64>>,
    next_sweep: f64,
    in_flight: [u64; 2],
}

#[pymethods]
impl Admission {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    fn throttle(&mut self, bucket: &str, maximum: usize, now: f64) -> PyResult<()> {
        let cutoff = now - 60.;
        if now >= self.next_sweep {
            self.calls
                .retain(|_, q| q.back().is_some_and(|last| *last > cutoff));
            self.next_sweep = now + 60.;
        }
        let q = self.calls.entry(bucket.to_owned()).or_default();
        while q.front().is_some_and(|t| *t <= cutoff) {
            q.pop_front();
        }
        if q.len() >= maximum {
            return Err(ReplayError::new_err((
                "rate_limit",
                "Per-minute request limit reached.",
                429,
            )));
        }
        q.push_back(now);
        Ok(())
    }

    fn reserve(&mut self, worker: bool, length: u64, limit: u64, maximum: u64) -> PyResult<()> {
        if length > limit {
            return Err(ReplayError::new_err((
                "body_too_large",
                "Request too large.",
                413,
            )));
        }
        let total = &mut self.in_flight[worker as usize];
        *total = total
            .checked_add(length)
            .filter(|n| *n <= maximum)
            .ok_or_else(|| {
                ReplayError::new_err(("body_capacity", "Request byte budget reached.", 429))
            })?;
        Ok(())
    }

    fn release(&mut self, worker: bool, length: u64) -> PyResult<()> {
        let total = &mut self.in_flight[worker as usize];
        *total = total
            .checked_sub(length)
            .ok_or_else(|| PyRuntimeError::new_err("Unreserved bytes."))?;
        Ok(())
    }
}

pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(access::allowed_route, module)?)?;
    module.add_class::<Transaction>()?;
    module.add_class::<Admission>()?;
    module.add_function(wrap_pyfunction!(resolve_principal, module)?)?;
    module.add_function(wrap_pyfunction!(valid_operation, module)?)?;
    module.add_function(wrap_pyfunction!(bearer_fingerprint, module)?)?;
    module.add_function(wrap_pyfunction!(worker_route, module)?)?;
    module.add_function(wrap_pyfunction!(placement::resource_limit, module)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn method_and_id_are_part_of_worker_route() {
        let path = b"/v1/worker/jobs/0123456789abcdef0123456789abcdef/result";
        assert!(worker_route("PUT", path, b"status=204"));
        for q in [
            "status=199",
            "status=600",
            "status=200&status=204",
            "status=200\n",
        ] {
            assert!(!worker_route("PUT", path, q.as_bytes()));
        }
        assert!(!worker_route("POST", path, b"status=204"));
    }
    #[test]
    fn operation_is_provider_scoped() {
        let path = "sessions/0123456789abcdef0123456789abcdef/vm/files";
        assert!(valid_operation("POST", path, "vm"));
        assert!(!valid_operation("POST", path, "ios"));
        assert!(!valid_operation("GET", &format!("{path}/.."), "vm"));
    }
}
