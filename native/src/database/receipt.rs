//! Commit a job result and the associated lease transition in a single WAL
//! transaction. Never read a completed job's input/output just to acknowledge
//! a retried receipt, or let a late delivery resurrect a closed reservation.
use super::{Database, ReplayError, broker::writer};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::json;

struct Job {
    method: String,
    path: String,
    state: String,
    created: f64,
    action: Option<String>,
    credential: String,
    lease: String,
    sid: Option<String>,
    provider: String,
    ended: Option<f64>,
}
impl Job {
    fn fetch(
        db: &Connection,
        jid: &str,
        worker: &str,
        org: &str,
    ) -> rusqlite::Result<Option<Self>> {
        db.query_row("SELECT j.method,j.path,j.state,j.created,j.action,j.credential,j.lease,l.sid,l.provider,l.ended
                      FROM jobs j JOIN leases l ON j.lease=l.id AND j.org=l.org
                      WHERE j.id=? AND j.worker=? AND j.org=?",params![jid,worker,org],|r|
            Ok(Self{method:r.get(0)?,path:r.get(1)?,state:r.get(2)?,created:r.get(3)?,action:r.get(4)?,
                credential:r.get(5)?,lease:r.get(6)?,sid:r.get(7)?,provider:r.get(8)?,ended:r.get(9)?})).optional()
    }
    fn finish(&self, db: &Connection, state: &str, now: f64) -> rusqlite::Result<()> {
        db.execute(
            "UPDATE leases SET state=?,ended=? WHERE id=? AND ended IS NULL",
            params![state, now, self.lease],
        )?;
        Ok(())
    }
}
const EVENT: &str =
    "INSERT INTO events(org,at,actor,event,target,correlation,detail) VALUES(?,?,?,?,?,?,?)";
#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature=(db,worker,org,jid,now,status,result,sha,unknown,refused,validate))]
pub(super) fn complete_job(
    py: Python<'_>,
    db: &Database,
    worker: &str,
    org: &str,
    jid: &str,
    now: f64,
    status: u16,
    result: &Bound<'_, PyBytes>,
    sha: Option<&str>,
    unknown: &[u8],
    refused: &[u8],
    validate: &Bound<'_, PyAny>,
) -> PyResult<(String, bool)> {
    let job = writer(py, db, |conn| Job::fetch(conn, jid, worker, org))?
        .ok_or_else(|| ReplayError::new_err(("unknown_job", "Job unavailable.", 404)))?;
    let cancelled = job.state == "offered" && status >= 400;
    if !cancelled && job.state != "running" {
        return Ok((job.state, false));
    }
    let created = job.path == "sessions";
    let warm = job.path == "prewarm";
    let cooling = job.method == "DELETE";
    let mut uncertain = status == 503 && result.as_bytes() == unknown;
    let mut info = None;
    if !cancelled && !uncertain && ((created && status == 201) || (warm && status == 200)) {
        // Use the same typed boundary as OpenAPI. The SQLite handle is not
        // borrowed while the mission budget reads peer reservations.
        let validated = validate.call1((&job.lease, created, cooling))?;
        if created {
            let (sid, provider, body, deadline): (String, String, String, f64) =
                validated.extract()?;
            if provider != job.provider
                || job.ended.is_some()
                || writer(py, db, |conn| {
                    conn.query_row(
                        "SELECT EXISTS(SELECT 1 FROM leases WHERE sid=?)",
                        [&sid],
                        |r| r.get::<_, bool>(0),
                    )
                })?
            {
                return Err(ReplayError::new_err((
                    "bad_lease",
                    "Unexpected lease response.",
                    422,
                )));
            }
            info = Some((sid, body, deadline));
        } else {
            uncertain = !validated.is_truthy()?;
        }
    }
    writer(py, db, |conn| {
        if cancelled || uncertain {
            let (state, code, bytes, actor, event, detail) = if cancelled {
                (
                    "cancelled",
                    409,
                    refused,
                    "scheduler",
                    "job.cancelled",
                    r#"{"reason":"not_dispatched"}"#,
                )
            } else {
                ("unknown", 503, unknown, worker, "job.unknown", "{}")
            };
            conn.execute(
                "UPDATE jobs SET state=?,input=NULL,ended=?,status=?,output=? WHERE id=?",
                params![state, now, code, bytes, jid],
            )?;
            if created || warm {
                job.finish(conn, state, now)?;
            }
            conn.execute(
                EVENT,
                params![org, now, actor, event, job.lease, jid, detail],
            )?;
            return Ok((state.to_owned(), true));
        }
        if warm {
            let state = if status != 200 {
                "failed"
            } else if cooling {
                "cooled"
            } else {
                "prepared"
            };
            job.finish(conn, state, now)?;
            let event = if cooling {
                "worker.cool"
            } else {
                "worker.prewarm"
            };
            conn.execute(
                EVENT,
                params![
                    org,
                    now,
                    job.credential,
                    event,
                    worker,
                    jid,
                    json!({"status":status}).to_string()
                ],
            )?;
        } else if let Some((sid, body, deadline)) = info {
            conn.execute("UPDATE leases SET state='active',ready=?,deadline=?,sid=?,info=? WHERE id=? AND ended IS NULL",
                params![now,deadline,sid,body,job.lease])?;
        } else if created {
            job.finish(conn, "failed", now)?;
        } else if cooling
            && matches!(status, 200 | 404)
            && job
                .sid
                .as_deref()
                .is_some_and(|sid| job.path.strip_prefix("sessions/") == Some(sid))
        {
            job.finish(conn, "destroyed", now)?;
        }
        conn.execute(
            "UPDATE jobs SET input=NULL,state='done',ended=?,status=?,output=?,sha=? WHERE id=?",
            params![now, status, result.as_bytes(), sha, jid],
        )?;
        if job.method != "GET" || status >= 400 {
            let elapsed = ((now - job.created) * 100000.).round_ties_even() / 100.;
            let detail = json!({"operation":format!("{} {}",job.method,job.path),"action":job.action,"status":status,"elapsed_ms":elapsed});
            conn.execute(
                EVENT,
                params![
                    org,
                    now,
                    job.credential,
                    "job.completed",
                    job.sid.as_ref().unwrap_or(&job.lease),
                    jid,
                    detail.to_string()
                ],
            )?;
        }
        Ok(("done".to_owned(), true))
    })
}
