//! Tenant-scoped event summaries. Pair every transition before truncating
//! the history so a prior outage cannot incorrectly appear to be ongoing.
use super::{Database, OperationalError, db_error, http::records, meter::rounded};
use pyo3::prelude::*;
use rusqlite::{Connection, Result as SqlResult, params};
use serde_json::{Value, json};

#[pyfunction]
fn activity(db: &Database, org: &str, limit: i64) -> PyResult<String> {
    db.with(|conn| {
        let data = records(
            conn,
            "SELECT seq,at,event,target,detail,correlation FROM events
           WHERE org=? AND (event LIKE 'job.%' OR event LIKE 'worker.%' OR event LIKE 'lease.%'
           OR event LIKE 'artifact.%') ORDER BY seq DESC LIMIT ?",
            params![org, limit.clamp(1, 250)],
            &["detail"],
        )
        .map_err(|_| OperationalError::new_err("Activity unavailable"))?;
        Ok(Value::Array(data).to_string())
    })
}

#[pyfunction]
fn incidents(db: &Database, org: &str, worker: Option<&str>) -> PyResult<String> {
    db.with(|conn| {
        let data=records(conn,
          "SELECT seq,at,event,target,detail,correlation FROM events WHERE org=?1
           AND (?2 IS NULL OR target=?2 OR actor=?2 OR correlation IN
             (SELECT id FROM jobs WHERE org=?1 AND worker=?2))
           AND (event IN ('worker.timeout','worker.offline','job.unknown','artifact.blocked','lease.expired')
             OR (event='job.completed' AND json_extract(detail,'$.status')>=500)) ORDER BY seq DESC LIMIT 100",
          params![org,worker],&["detail"])
          .map_err(|_|OperationalError::new_err("Incidents unavailable"))?;
        Ok(Value::Array(data).to_string())
    })
}

fn intervals(
    conn: &Connection,
    org: &str,
    worker: Option<&str>,
    now: f64,
    limit: i64,
) -> SqlResult<Value> {
    let mut changes = conn.prepare_cached(
        "WITH changes AS (
            SELECT seq,at,target,detail,lead(at) OVER (PARTITION BY target ORDER BY seq) AS ended
            FROM events WHERE org=?1 AND event='worker.availability' AND (?2 IS NULL OR target=?2)
         )
         SELECT c.at,c.target,c.detail,c.ended,w.name FROM changes c
         JOIN workers w ON w.id=c.target AND w.org=?1
         WHERE json_extract(c.detail,'$.reason') IS NOT NULL ORDER BY seq DESC LIMIT ?3",
    )?;
    let mut affected = conn.prepare_cached(
        "SELECT id FROM leases WHERE org=?1 AND worker=?2 AND scheduled<=?3
         AND (ended IS NULL OR ended>=?3) ORDER BY scheduled DESC LIMIT 16",
    )?;
    let mut uncertain=conn.prepare_cached(
        "SELECT count(*) FROM jobs WHERE org=? AND worker=? AND state='unknown' AND ended BETWEEN ? AND ?"
    )?;
    let mut rows = changes.query(params![org, worker, limit.clamp(1, 250)])?;
    let mut results = Vec::new();
    while let Some(row) = rows.next()? {
        let started: f64 = row.get(0)?;
        let target: String = row.get(1)?;
        let detail: String = row.get(2)?;
        let ended: Option<f64> = row.get(3)?;
        let end = ended.unwrap_or(now);
        let requests = affected
            .query_map(params![org, target, started], |r| r.get::<_, String>(0))?
            .collect::<SqlResult<Vec<_>>>()?;
        let unknown: i64 = uncertain.query_row(params![org, target, started, end], |r| r.get(0))?;
        let mut item: serde_json::Map<String, Value> =
            serde_json::from_str(&detail).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    2,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?;
        item.insert("worker".into(), json!(target));
        item.insert("name".into(), json!(row.get::<_, String>(4)?));
        item.insert("started".into(), json!(started));
        item.insert("ended".into(), json!(ended));
        item.insert("seconds".into(), json!(rounded((end - started).max(0.), 3)));
        item.insert("outcome_unknown".into(), json!(unknown));
        item.insert("requests".into(), json!(requests));
        results.push(Value::Object(item));
    }
    Ok(Value::Array(results))
}

#[pyfunction]
fn incident_intervals(
    py: Python<'_>,
    db: &Database,
    org: &str,
    now: f64,
    limit: i64,
    worker: Option<&str>,
) -> PyResult<String> {
    db.with(|conn| {
        intervals(conn, org, worker, now, limit)
            .map(|v| v.to_string())
            .map_err(|e| db_error(py, e))
    })
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(activity, module)?)?;
    module.add_function(wrap_pyfunction!(incidents, module)?)?;
    module.add_function(wrap_pyfunction!(incident_intervals, module)?)
}
