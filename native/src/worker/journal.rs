//! Durable intent, ownership, and results use the publisher's SQLite connection.
//! Never span a provider call, an upload, or an await with an open transaction.
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use serde_json::Value;

pyo3::import_exception!(ios_replay.common, ReplayError);

#[pyclass(module = "_tapirun_native")]
pub(super) struct WorkerJournal {
    db: Py<PyAny>,
    org: String,
}

fn atomic<T>(db: &Bound<'_, PyAny>, f: impl FnOnce() -> PyResult<T>) -> PyResult<T> {
    db.call_method1("execute", ("BEGIN IMMEDIATE",))?;
    let result = f().and_then(|v| {
        db.call_method0("commit")?;
        Ok(v)
    });
    if result.is_err() {
        db.call_method0("rollback")?;
    }
    result
}

pub(super) fn valid_sid(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

#[pymethods]
impl WorkerJournal {
    #[new]
    fn new(db: Py<PyAny>, org: String) -> Self {
        Self { db, org }
    }

    fn bind(&self, py: Python<'_>, worker: &str) -> PyResult<()> {
        let db = self.db.bind(py);
        atomic(db, || {
            if !db
                .call_method1(
                    "execute",
                    ("SELECT 1 FROM owned WHERE org<>? LIMIT 1", (&self.org,)),
                )?
                .call_method0("fetchone")?
                .is_none()
            {
                return Err(ReplayError::new_err((
                    "identity_mismatch",
                    "Leases belong to a different organization.",
                    409,
                )));
            }
            db.call_method1(
                "execute",
                (
                    "INSERT OR IGNORE INTO binding VALUES(1,?,?)",
                    (worker, &self.org),
                ),
            )?;
            if db
                .call_method1(
                    "execute",
                    (
                        "SELECT 1 FROM binding WHERE slot=1 AND worker=? AND org=?",
                        (worker, &self.org),
                    ),
                )?
                .call_method0("fetchone")?
                .is_none()
            {
                return Err(ReplayError::new_err((
                    "identity_mismatch",
                    "Use this worker's original identity and journal.",
                    409,
                )));
            }
            Ok(())
        })
    }

    fn recover(&self, py: Python<'_>, failure: &Bound<'_, PyBytes>) -> PyResult<()> {
        self.db.bind(py).call_method1(
            "execute",
            (
                "UPDATE receipts SET status=503,body=? WHERE status IS NULL",
                (failure,),
            ),
        )?;
        Ok(())
    }

    fn owns(&self, py: Python<'_>, sid: &str, provider: &str) -> PyResult<bool> {
        Ok(!self
            .db
            .bind(py)
            .call_method1(
                "execute",
                (
                    "SELECT 1 FROM owned WHERE sid=? AND provider=? AND org=?",
                    (sid, provider, &self.org),
                ),
            )?
            .call_method0("fetchone")?
            .is_none())
    }

    fn mobile(&self, py: Python<'_>) -> PyResult<bool> {
        Ok(!self
            .db
            .bind(py)
            .call_method1(
                "execute",
                (
                    "SELECT 1 FROM owned WHERE org=? AND provider IN ('ios','android') LIMIT 1",
                    (&self.org,),
                ),
            )?
            .call_method0("fetchone")?
            .is_none())
    }

    fn release(&self, py: Python<'_>, sid: &str) -> PyResult<()> {
        self.db.bind(py).call_method1(
            "execute",
            ("DELETE FROM owned WHERE sid=? AND org=?", (sid, &self.org)),
        )?;
        Ok(())
    }

    /// The insert is committed before the local effect. Even an unacknowledged
    /// job can only send a receipt again, never repeat the operation.
    fn claim(&self, py: Python<'_>, jid: &str, now: f64) -> PyResult<bool> {
        self.db
            .bind(py)
            .call_method1(
                "execute",
                (
                    "INSERT OR IGNORE INTO receipts(id,created) VALUES(?,?)",
                    (jid, now),
                ),
            )?
            .getattr("rowcount")?
            .is_truthy()
    }

    fn authorize(&self, py: Python<'_>, job: &Bound<'_, PyAny>) -> PyResult<()> {
        if job.getattr("org")?.extract::<String>()? != self.org {
            return Err(ReplayError::new_err((
                "wrong_organization",
                "This assignment belongs to another organization.",
                403,
            )));
        }
        let path: String = job.getattr("path")?.extract()?;
        if !matches!(path.as_str(), "sessions" | "prewarm") {
            let sid = path.split('/').nth(1).unwrap_or_default();
            if !valid_sid(sid)
                || !self.owns(py, sid, &job.getattr("provider")?.extract::<String>()?)?
            {
                return Err(ReplayError::new_err((
                    "unowned_session",
                    "No local receipt for this worker and session.",
                    409,
                )));
            }
        }
        Ok(())
    }

    /// Commit the terminal receipt and any change of ownership atomically.
    /// Only confirmed root session deletions retire a lease.
    fn complete(
        &self,
        py: Python<'_>,
        job: &Bound<'_, PyAny>,
        response: &Bound<'_, PyAny>,
        now: f64,
    ) -> PyResult<(bool, Option<String>)> {
        let db = self.db.bind(py);
        let path: String = job.getattr("path")?.extract()?;
        let status: u16 = response.getattr("status_code")?.extract()?;
        let body = response.getattr("content")?;
        let sha = response
            .getattr("headers")?
            .call_method1("get", ("x-sha256",))?;
        let mut prewarmed = false;
        let mut created = None;
        let mut deleted = None;
        if path == "sessions" && status == 201 {
            let invalid = || ReplayError::new_err(("invalid_session", "Unexpected lease ID.", 502));
            let info: Value = serde_json::from_slice(body.cast::<PyBytes>()?.as_bytes())
                .map_err(|_| invalid())?;
            let sid = info["id"]
                .as_str()
                .filter(|s| valid_sid(s))
                .ok_or_else(invalid)?;
            created = Some(sid.to_owned());
            prewarmed = info["prewarmed"].as_bool().unwrap_or(false);
        } else if matches!(status, 200 | 404)
            && job.getattr("method")?.extract::<String>()? == "DELETE"
        {
            deleted = path
                .strip_prefix("sessions/")
                .filter(|sid| valid_sid(sid))
                .map(str::to_owned);
        }
        atomic(db, || {
            if let Some(sid) = created {
                db.call_method1(
                    "execute",
                    (
                        "INSERT INTO owned VALUES(?,?,?,?)",
                        (sid, job.getattr("provider")?, &self.org, now),
                    ),
                )?;
            }
            if let Some(sid) = &deleted {
                self.release(py, sid)?;
            }
            let cursor = db.call_method1(
                "execute",
                (
                    "UPDATE receipts SET status=?,body=?,sha=? WHERE id=? AND status IS NULL",
                    (status, body, sha, job.getattr("id")?),
                ),
            )?;
            if !cursor.getattr("rowcount")?.is_truthy()? {
                return Err(ReplayError::new_err((
                    "invalid_job",
                    "No pending local intent.",
                    409,
                )));
            }
            Ok((prewarmed, deleted))
        })
    }

    fn failed(&self, py: Python<'_>, jid: &str, failure: &Bound<'_, PyBytes>) -> PyResult<()> {
        self.db.bind(py).call_method1(
            "execute",
            (
                "UPDATE receipts SET status=503,body=? WHERE id=? AND status IS NULL",
                (failure, jid),
            ),
        )?;
        Ok(())
    }

    fn pending(&self, py: Python<'_>) -> PyResult<Vec<String>> {
        self.db
            .bind(py)
            .call_method1(
                "execute",
                ("SELECT id FROM receipts WHERE acknowledged IS NULL AND status IS NOT NULL",),
            )?
            .call_method0("fetchall")?
            .try_iter()?
            .map(|r| r?.get_item("id")?.extract())
            .collect()
    }

    fn receipt<'py>(&self, py: Python<'py>, jid: &str) -> PyResult<Bound<'py, PyAny>> {
        self.db.bind(py).call_method1("execute", ("SELECT status,body,sha FROM receipts WHERE id=? AND acknowledged IS NULL AND status IS NOT NULL",(jid,)))?.call_method0("fetchone")
    }

    fn acknowledge(&self, py: Python<'_>, jid: &str, state: &str, now: f64) -> PyResult<()> {
        if matches!(state, "done" | "unknown" | "cancelled") {
            self.db.bind(py).call_method1("execute", ("UPDATE receipts SET body=NULL,acknowledged=? WHERE id=? AND status IS NOT NULL AND acknowledged IS NULL",(now,jid)))?;
        }
        Ok(())
    }
}
