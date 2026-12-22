//! Test usage is a read-only projection of leases, immutable transfer receipts
//! and the original per-lease rate. Never contact an external billing service.
use super::{Database, db_error};
use pyo3::prelude::*;
use rusqlite::{Connection, Result as SqlResult, Row};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(super) fn rounded(n: f64, places: usize) -> f64 {
    // Decimal rounding of the exact float matches Python's round, including
    // values just below a half which would cross it if scaled beforehand.
    format!("{n:.places$}").parse().unwrap_or(n)
}

#[derive(Default)]
struct Bytes {
    upload: i64,
    download: i64,
    stored: i64,
}

fn totals(db: &Connection, org: &str, now: f64, statement: bool) -> SqlResult<Value> {
    let mut credits: i64 = db.query_row(
        "SELECT included FROM organizations WHERE id=?",
        [org],
        |r| r.get(0),
    )?;
    let mut volume: BTreeMap<String, Bytes> = BTreeMap::new();
    let mut totals = Bytes::default();
    let mut reserved = 0_i64;
    let mut tx = db.prepare_cached(
        "SELECT sid,direction,sum(bytes) FROM transfers WHERE org=? GROUP BY sid,direction",
    )?;
    let mut transfers = tx.query([org])?;
    while let Some(row) = transfers.next()? {
        let amount: i64 = row.get(2)?;
        let item = volume.entry(row.get(0)?).or_default();
        match row.get::<_, String>(1)?.as_str() {
            "upload" => {
                totals.upload += amount;
                item.upload += amount;
            }
            "download" => {
                totals.download += amount;
                item.download += amount;
            }
            _ => {}
        }
    }
    let mut objects = db.prepare_cached(
        "SELECT sid,sum(bytes),sum(CASE WHEN completed IS NOT NULL THEN bytes ELSE 0 END)
         FROM objects WHERE org=? GROUP BY sid",
    )?;
    let mut files = objects.query([org])?;
    while let Some(row) = files.next()? {
        reserved += row.get::<_, i64>(1)?;
        let amount: i64 = row.get(2)?;
        totals.stored += amount;
        volume.entry(row.get(0)?).or_default().stored = amount;
    }
    // Keep payloads, serialized device state and job outputs out of this query.
    let mut leases = db.prepare_cached(
        "SELECT l.sid,l.provider,l.project,l.worker,l.agent,c.name AS actor,
         l.ready,l.ended,l.queued,l.scheduled,l.placement_ms,l.pricing,l.rate,l.cpu,l.memory,l.disk
         FROM leases l LEFT JOIN credentials c ON c.id=l.agent AND c.org=l.org
         WHERE l.org=? AND l.ready IS NOT NULL ORDER BY l.ready,l.id",
    )?;
    let mut rows = leases.query([org])?;
    let mut groups: BTreeMap<&str, BTreeMap<String, i64>> =
        ["provider", "project", "worker", "agent"]
            .into_iter()
            .map(|name| (name, BTreeMap::new()))
            .collect();
    let (mut count, mut active, mut minutes, mut charges, mut billable) =
        (0_i64, 0_i64, 0_i64, 0_i64, 0_i64);
    let mut seconds = 0.;
    let mut lines = Vec::new();
    while let Some(row) = rows.next()? {
        count += 1;
        let ready: f64 = row.get("ready")?;
        let ended: Option<f64> = row.get("ended")?;
        let until = ended.unwrap_or(now);
        let duration = (until - ready).max(0.);
        active += i64::from(ended.is_none());
        let minute = ((duration / 60.).ceil() as i64).max(1);
        let pricing: String = row.get("pricing")?;
        let rate: i64 = row.get("rate")?;
        let (included, paid) = if pricing == "personal" {
            (0, 0)
        } else {
            let covered = credits.min(minute);
            credits -= covered;
            (covered, minute - covered)
        };
        let price = paid * rate;
        minutes += minute;
        billable += paid;
        charges += price;
        seconds += duration;
        for (field, group) in &mut groups {
            let key = row
                .get::<_, Option<String>>(*field)?
                .unwrap_or_else(|| "null".to_owned());
            *group.entry(key).or_default() += minute;
        }
        if statement {
            let sid: Option<String> = row.get("sid")?;
            let queued: f64 = row.get("queued")?;
            let scheduled = row.get::<_, Option<f64>>("scheduled")?.unwrap_or(ready);
            let empty = Bytes::default();
            let size = sid.as_ref().and_then(|s| volume.get(s)).unwrap_or(&empty);
            lines.push(json!({
                "session":sid,"organization":org,"provider":row.get::<_,String>("provider")?,
                "worker":row.get::<_,Option<String>>("worker")?,"agent":row.get::<_,String>("agent")?,
                "name":row.get::<_,Option<String>>("actor")?,"project":row.get::<_,String>("project")?,
                "requested_at":queued,"reserved_at":scheduled,"ready_at":ready,"ended_at":ended,
                "queue_ms":rounded((scheduled-queued)*1000.,3),
                "placement_ms":row.get::<_,Option<f64>>("placement_ms")?,
                "startup_ms":rounded((ready-scheduled)*1000.,3),
                "reserved_seconds":rounded(until-scheduled,3),"used_seconds":rounded(duration,3),
                "cpu":row.get::<_,i64>("cpu")?,"memory_mib":row.get::<_,i64>("memory")?,
                "disk_mib":row.get::<_,i64>("disk")?,
                "minutes":minute,"included":included,"billable_minutes":paid,"pricing":pricing,
                "cents_per_minute":rate,"estimated_cents":price,"storage_bytes":size.stored,
                "upload_bytes":size.upload,"download_bytes":size.download,
            }));
        }
    }
    let mut result = json!({
        "organization":org,"mode":"test","sessions":count,"active":active,
        "minutes":minutes,"used_seconds":rounded(seconds,3),"estimated_cents":charges,
        "included_remaining":credits,"billable_minutes":billable,
        "storage_bytes":totals.stored,"storage_reserved":reserved,
        "upload_bytes":totals.upload,"download_bytes":totals.download
    });
    for (name, group) in groups {
        result[format!("by_{name}")] = json!(group);
    }
    if statement {
        result["lines"] = Value::Array(lines);
        result["generated_at"] = json!(now);
    }
    Ok(result)
}

fn percentiles(mut data: Vec<f64>) -> Value {
    data.sort_unstable_by(f64::total_cmp);
    let n = data.len();
    let quantile = |percent: usize| {
        let index = (n * percent).div_ceil(100).saturating_sub(1);
        data.get(index).map(|v| rounded(*v, 3))
    };
    json!({"samples":n,"p50_ms":quantile(50),"p95_ms":quantile(95)})
}

fn metrics(db: &Connection, org: &str) -> SqlResult<Value> {
    let mut lease = db.prepare_cached(
        "SELECT placement_ms,(scheduled-queued)*1000,(ready-scheduled)*1000
         FROM leases WHERE org=? AND ready IS NOT NULL ORDER BY ready DESC LIMIT 1000",
    )?;
    let mut rows = lease.query([org])?;
    let (mut placement, mut queue, mut startup) = (Vec::new(), Vec::new(), Vec::new());
    while let Some(row) = rows.next()? {
        placement.extend(row.get::<_, Option<f64>>(0)?);
        queue.extend(row.get::<_, Option<f64>>(1)?);
        startup.extend(row.get::<_, Option<f64>>(2)?);
    }
    let mean = (!startup.is_empty())
        .then(|| rounded(startup.iter().sum::<f64>() / startup.len() as f64, 2));
    let samples = |sql: &str| -> SqlResult<Value> {
        let mut query = db.prepare_cached(sql)?;
        let entries = query.query_map([org], |r: &Row<'_>| r.get::<_, Option<f64>>(0))?;
        let mut data = Vec::new();
        for v in entries {
            data.extend(v?);
        }
        Ok(percentiles(data))
    };
    let actions = samples(
        "SELECT (ended-started)*1000 FROM jobs WHERE org=? AND method!='GET'
                          AND path!='sessions' AND state='done' ORDER BY ended DESC LIMIT 1000",
    )?;
    let transfers = samples(
        "SELECT (ended-started)*1000 FROM transfers WHERE org=? ORDER BY ended DESC LIMIT 1000",
    )?;
    Ok(
        json!({"scheduler":percentiles(placement),"queue":percentiles(queue),"startup":percentiles(startup),
        "mean_startup_ms":mean,"actions":actions,"transfers":transfers}),
    )
}

#[pyfunction]
fn usage_totals(
    py: Python<'_>,
    db: &Database,
    org: &str,
    now: f64,
    statement: bool,
) -> PyResult<String> {
    db.with(|conn| {
        totals(conn, org, now, statement)
            .map(|data| data.to_string())
            .map_err(|e| db_error(py, e))
    })
}

#[pyfunction]
fn service_metrics(py: Python<'_>, db: &Database, org: &str) -> PyResult<String> {
    db.with(|conn| {
        metrics(conn, org)
            .map(|data| data.to_string())
            .map_err(|e| db_error(py, e))
    })
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(usage_totals, module)?)?;
    module.add_function(wrap_pyfunction!(service_metrics, module)?)
}
