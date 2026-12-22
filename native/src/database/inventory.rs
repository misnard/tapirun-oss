//! Reconcile one authenticated worker heartbeat with durable leases. An
//! in-flight DELETE owns its terminal state until its receipt or job timeout.
use super::{Database, ReplayError, broker::writer};
use pyo3::prelude::*;
use rusqlite::{OptionalExtension, params};
use std::collections::BTreeMap;

const EVENT: &str =
    "INSERT INTO events(org,at,actor,event,target,correlation,detail) VALUES(?,?,?,?,?,?,'{}')";

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn worker_inventory(
    py: Python<'_>,
    db: &Database,
    wid: &str,
    org: &str,
    now: f64,
    boot: &str,
    offline: bool,
    info: &str,
    current: Vec<(String, String)>,
    unknown: &[u8],
) -> PyResult<Vec<String>> {
    let result = writer(py, db, |conn| {
        let previous: Option<Option<String>> = conn
            .query_row(
                "SELECT boot FROM workers WHERE id=? AND org=? AND revoked IS NULL",
                params![wid, org],
                |r| r.get(0),
            )
            .optional()?;
        let Some(previous) = previous else {
            return Ok(None);
        };
        let changed = previous.as_deref() != Some(boot);
        conn.execute(
            "UPDATE workers SET info=?,seen=?,boot=?,connected=? WHERE id=? AND org=?",
            params![info, now, boot, !offline, wid, org],
        )?;
        if changed && previous.as_ref().is_some_and(|s| !s.is_empty()) {
            // A new epoch cannot prove the outcome of an earlier side effect.
            let mut query = conn.prepare_cached(
                "UPDATE jobs SET state='unknown',status=503,input=NULL,ended=?,output=?
              WHERE worker=? AND org=? AND state='running' RETURNING id,lease,path",
            )?;
            let mut rows = query.query(params![now, unknown, wid, org])?;
            while let Some(row) = rows.next()? {
                let lease = row.get::<_, String>(1)?;
                if matches!(row.get::<_, String>(2)?.as_str(), "prewarm" | "sessions") {
                    conn.execute(
                        "UPDATE leases SET state='unknown',ended=? WHERE id=? AND ended IS NULL",
                        params![now, lease],
                    )?;
                }
                conn.execute(
                    EVENT,
                    params![
                        org,
                        now,
                        wid,
                        "job.unknown",
                        lease,
                        row.get::<_, String>(0)?
                    ],
                )?;
            }
        }
        let inventory = current
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect::<BTreeMap<_, _>>();
        let mut leases=conn.prepare_cached("SELECT id,sid,ready FROM leases WHERE worker=? AND org=? AND ready IS NOT NULL AND ended IS NULL")?;
        let live = leases
            .query_map(params![wid, org], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, f64>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (lease, sid, ready) in live {
            if let Some(data)=inventory.get(sid.as_str()){
                conn.execute("UPDATE leases SET info=? WHERE id=?",params![data,lease])?;
            }else if (changed||ready<now-2.) && conn.execute(
                "UPDATE leases SET state='expired',ended=? WHERE id=? AND ended IS NULL AND NOT EXISTS
                  (SELECT 1 FROM jobs WHERE lease=leases.id AND worker=? AND method='DELETE'
                   AND path='sessions/'||leases.sid AND state='running' AND ended IS NULL)",
                   params![now,lease,wid])?==1{
                conn.execute(EVENT,params![org,now,wid,"lease.expired",sid,None::<String>])?;
            }
        }
        let mut release = Vec::new();
        if !offline && !conn.query_row("SELECT EXISTS(SELECT 1 FROM jobs WHERE worker=? AND path='sessions' AND ended IS NULL)",[wid],|r|r.get::<_,bool>(0))?{
            let mut known=conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM leases WHERE sid=? AND worker=? AND ended IS NULL)")?;
            for (sid,_) in &current {
                if !known.query_row(params![sid,wid],|r|r.get::<_,bool>(0))?{release.push(sid.clone());}
            }
        }
        Ok(Some(release))
    })?;
    result.ok_or_else(|| ReplayError::new_err(("unauthorized", "Invalid worker identity.", 401)))
}

/// Hash directly from SQLite while its row is pinned. Never materialize
/// every waiting build, each potentially hundreds of MiB, in Python.
#[pyfunction]
fn offer_job(
    py: Python<'_>,
    db: &Database,
    worker: &str,
    org: &str,
    boot: &str,
    jid: &str,
    now: f64,
) -> PyResult<(usize, String)> {
    use sha2::{Digest, Sha256};
    let offer = writer(py, db, |conn| {
        let Some((state,rid,len,sha))=conn.query_row("SELECT j.state,j.lease,j.input FROM jobs j JOIN leases l ON j.lease=l.id JOIN workers w ON j.worker=w.id
             WHERE j.id=? AND j.worker=? AND j.org=? AND w.boot=? AND j.expires>?
             AND j.state IN ('pending','offered') AND j.started IS NULL AND j.ended IS NULL AND l.ended IS NULL
             AND l.org=j.org AND w.org=j.org AND w.connected=1 AND w.revoked IS NULL",
            params![jid,worker,org,boot,now],|r|{
                let bytes=r.get_ref(2)?.as_blob()?;
                Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,bytes.len(),crate::hex(&Sha256::digest(bytes))))
            }).optional()? else{return Ok(None)};
        if state == "pending" {
            conn.execute("UPDATE jobs SET state='offered' WHERE id=?", [jid])?;
        } else {
            conn.execute(EVENT, params![org, now, worker, "job.reoffered", rid, jid])?;
        }
        Ok(Some((len, sha)))
    })?;
    offer.ok_or_else(|| ReplayError::new_err(("claim_refused", "Offer is no longer valid.", 409)))
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(worker_inventory, module)?)?;
    module.add_function(wrap_pyfunction!(offer_job, module)?)
}
