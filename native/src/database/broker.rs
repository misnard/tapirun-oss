//! Durable broker transitions. The caller owns a BEGIN IMMEDIATE that also
//! encloses authorization, inventory checks and scheduling. No I/O between
//! checking the dispatch conditions and consuming an offer.
use super::{Database, ReplayError, db_error};
use pyo3::prelude::*;
use rusqlite::{Connection, OptionalExtension, params};

pub(super) fn writer<T>(
    py: Python<'_>,
    db: &Database,
    f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
) -> PyResult<T> {
    db.with(|conn| {
        if conn.is_autocommit() {
            return Err(pyo3::exceptions::PyRuntimeError::new_err(
                "Broker requires a write transaction",
            ));
        }
        f(conn).map_err(|e| db_error(py, e))
    })
}

/// Consume an offered input only once, and only for the current authenticated
/// worker generation. A crash after COMMIT can never turn it into a new offer.
#[pyfunction]
fn claim_job(
    py: Python<'_>,
    db: &Database,
    worker: &str,
    org: &str,
    boot: &str,
    id: &str,
    now: f64,
) -> PyResult<()> {
    let count = writer(py, db, |conn| {
        conn.execute(
        "UPDATE jobs SET state='running',started=?1,input=NULL
         WHERE id=?2 AND worker=?3 AND org=?4 AND state='offered'
           AND started IS NULL AND ended IS NULL AND expires>?1
           AND EXISTS(SELECT 1 FROM workers WHERE id=?3 AND org=?4 AND boot=?5 AND revoked IS NULL AND connected=1)
           AND EXISTS(SELECT 1 FROM leases WHERE id=jobs.lease AND org=?4 AND ended IS NULL)",
        params![now,id,worker,org,boot])
    })?;
    if count != 1 {
        return Err(ReplayError::new_err((
            "claim_refused",
            "Offer is no longer valid.",
            409,
        )));
    }
    Ok(())
}

#[pyfunction]
fn previous_job(
    py: Python<'_>,
    db: &Database,
    org: &str,
    credential: &str,
    key: &str,
    signature: &str,
) -> PyResult<Option<String>> {
    let entry: Option<(String, String)> = writer(py, db, |conn| {
        conn.query_row(
            "SELECT id,signature FROM jobs WHERE org=? AND credential=? AND idem=?",
            params![org, credential, key],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
    })?;
    match entry {
        Some((_, prior)) if prior != signature => Err(ReplayError::new_err((
            "key_conflict",
            "This key already refers to another request.",
            409,
        ))),
        Some((id, _)) => Ok(Some(id)),
        None => Ok(None),
    }
}

// Expire leases before the queue is examined. Do not fetch payloads here:
// a job may contain a large build, and the payload will be discarded.
#[pyfunction]
fn expire_jobs(
    py: Python<'_>,
    db: &Database,
    now: f64,
    unknown: &[u8],
    cancelled: &[u8],
) -> PyResult<bool> {
    writer(py, db, |conn| {
        let mut leases=conn.prepare_cached(
            "UPDATE leases SET state='expired',ended=deadline WHERE deadline<=? AND ended IS NULL RETURNING org,sid,id"
        )?;
        let mut rows = leases.query([now])?;
        let mut event=conn.prepare_cached("INSERT INTO events(org,at,actor,event,target,correlation,detail) VALUES (?,?,?,?,?,?,?)")?;
        while let Some(row) = rows.next()? {
            event.execute(params![
                row.get::<_, Option<String>>(0)?,
                now,
                "scheduler",
                "lease.expired",
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<String>>(2)?,
                "{}"
            ])?;
        }
        let mut expired = conn.prepare_cached(
            "UPDATE jobs SET state=CASE WHEN state='running' THEN 'unknown' ELSE 'cancelled' END,
             input=NULL, ended=?1, status=CASE WHEN state='running' THEN 503 ELSE 429 END,
             output=CASE WHEN state='running' THEN ?2 ELSE ?3 END
             WHERE (state='running' AND started<=?4) OR
                   (state IN ('queued','pending','offered') AND expires<=?1)
             RETURNING id,org,worker,lease,path,state",
        )?;
        let mut jobs = expired.query(params![now, unknown, cancelled, now - 600.])?;
        let mut changed = false;
        while let Some(row) = jobs.next()? {
            changed = true;
            let state: String = row.get(5)?;
            let path: String = row.get(4)?;
            if matches!(path.as_str(), "sessions" | "prewarm") {
                conn.execute(
                    "UPDATE leases SET state=?,ended=? WHERE id=? AND ended IS NULL",
                    params![state, now, row.get::<_, Option<String>>(3)?],
                )?;
            }
            let (actor, kind, detail) = if state == "unknown" {
                (row.get::<_, Option<String>>(2)?, "job.unknown", "{}")
            } else {
                (
                    Some("scheduler".into()),
                    "job.cancelled",
                    r#"{"reason": "queue_timeout"}"#,
                )
            };
            event.execute(params![
                row.get::<_, Option<String>>(1)?,
                now,
                actor,
                kind,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(0)?,
                detail
            ])?;
        }
        Ok(changed)
    })
}

#[pyfunction]
fn purge_jobs(py: Python<'_>, db: &Database, now: f64) -> PyResult<()> {
    writer(py, db, |conn| {
        conn.execute("DELETE FROM codes WHERE expires<=?", [now])?;
        conn.execute("DELETE FROM removals WHERE expires<=?", [now])?;
        conn.execute("DELETE FROM events WHERE at<?", [now - 90. * 86400.])?;
        conn.execute(
            "UPDATE jobs SET output=NULL,input=NULL,params='{}'
            WHERE ended IS NOT NULL AND (output IS NOT NULL OR params!='{}')
            AND ended+min(86400,(SELECT retention*3600 FROM organizations WHERE id=jobs.org))<=?",
            [now],
        )?;
        conn.execute(
            "UPDATE leases SET info=NULL,spec='{}'
            WHERE ended IS NOT NULL AND (info IS NOT NULL OR spec!='{}')
            AND ended+(SELECT retention*3600 FROM organizations WHERE id=leases.org)<=?",
            [now],
        )?;
        Ok(())
    })
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(claim_job, module)?)?;
    module.add_function(wrap_pyfunction!(previous_job, module)?)?;
    module.add_function(wrap_pyfunction!(expire_jobs, module)?)?;
    module.add_function(wrap_pyfunction!(purge_jobs, module)?)?;
    Ok(())
}
