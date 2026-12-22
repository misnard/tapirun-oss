//! One revocable capability per video. The secret never enters SQLite or the audit trail.
use super::{Database, ReplayError, broker::writer, db_error};
use crate::replay::media::{Object, ReplayVideo};
use pyo3::prelude::*;
use pyo3::types::PyDict;
use ring::hmac;
use rusqlite::{Connection, OptionalExtension, params};
use std::path::PathBuf;
use subtle::ConstantTimeEq;

#[allow(clippy::too_many_arguments)]
fn set_replay(
    py: Python<'_>,
    db: &Database,
    org: &str,
    actor: &str,
    aid: &str,
    now: f64,
    expires: i64,
    title: &str,
    generation: Option<&str>,
) -> PyResult<()> {
    writer(py, db, |conn| {
        let (changed, event) = if let Some(id) = generation {
            let count = conn.execute(
                "INSERT INTO replay_links(aid,id,expires,title) VALUES (?,?,?,?)
                 ON CONFLICT(aid) DO UPDATE SET id=excluded.id,expires=excluded.expires,title=excluded.title
                 WHERE replay_links.expires<=?",
                params![aid, id, expires, title, now],
            )?;
            (count, "replay.shared")
        } else {
            (
                conn.execute("DELETE FROM replay_links WHERE aid=?", [aid])?,
                "replay.revoked",
            )
        };
        if changed != 0 {
            conn.execute(
                "INSERT INTO events(org,at,actor,event,target,detail) VALUES(?,?,?,?,?,?)",
                params![
                    org,
                    now,
                    actor,
                    event,
                    aid,
                    serde_json::json!({"expires":expires}).to_string()
                ],
            )?;
        }
        Ok(())
    })
}

fn unavailable() -> PyErr {
    ReplayError::new_err(("not_found", "Resource unavailable.", 404))
}

fn missing_storage() -> PyErr {
    ReplayError::new_err((
        "storage_unavailable",
        "Artifact unavailable on storage.",
        503,
    ))
}

fn original(name: &str) -> bool {
    name.strip_prefix("video-")
        .and_then(|n| n.strip_suffix(".mp4"))
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
}

enum Scope {
    Page,
    Video,
}

impl Scope {
    // Preserve Local.sign from RC12 with its existing derived key. The
    // request fragment and cookie are intentionally non-interchangeable.
    fn sign(&self, key: &[u8], rid: &str, sha: &str, expires: i64) -> String {
        let scope = match self {
            Self::Page => "page",
            Self::Video => "video",
        };
        let message = format!("GET\nreplay-{scope}\n{rid}\n{sha}\n{expires}");
        let secret = hmac::Key::new(hmac::HMAC_SHA256, key);
        crate::hex(hmac::sign(&secret, message.as_bytes()).as_ref())
    }
}

/// Authentication, project grants, member visibility and the private object
/// checks have run inside the same BEGIN IMMEDIATE. Recheck the recording type
/// and exact org binding before changing the generation or emitting an event.
#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn manage_replay<'py>(
    py: Python<'py>,
    db: &Database,
    key: &[u8],
    org: &str,
    actor: &str,
    aid: &str,
    method: &str,
    title: &str,
    now: f64,
    generation: Option<&str>,
) -> PyResult<Bound<'py, PyDict>> {
    let (name, sha, until, active): (String, String, f64, bool) = writer(py, db, |conn| {
        conn.query_row(
            "SELECT o.name,o.sha256,o.expires,l.ended IS NULL FROM objects o
             JOIN leases l ON l.sid=o.sid AND l.org=o.org
             WHERE o.id=? AND o.org=? AND o.completed IS NOT NULL AND o.expires>?
             AND o.kind='video' AND o.offset=o.bytes AND l.provider IN ('ios','android')",
            params![aid, org, now],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
    })?
    .ok_or_else(unavailable)?;
    if !original(&name) {
        return Err(unavailable());
    }
    match method {
        "POST" => {
            if active {
                return Err(ReplayError::new_err((
                    "active_lease",
                    "Finish the run before sharing it.",
                    409,
                )));
            }
            let expires = (now as i64).saturating_add(7 * 86400).min(until as i64);
            if expires as f64 <= now || generation.is_none() {
                return Err(unavailable());
            }
            set_replay(py, db, org, actor, aid, now, expires, title, generation)?;
        }
        "DELETE" => set_replay(py, db, org, actor, aid, now, 0, "", None)?,
        "GET" => {}
        _ => return Err(unavailable()),
    }
    let link: Option<(String, i64, String)> = writer(py, db, |conn| {
        conn.query_row(
            "SELECT id,expires,title FROM replay_links WHERE aid=? AND expires>?",
            params![aid, now],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
    })?;
    let result = PyDict::new(py);
    if let Some((id, expires, title)) = link {
        let signature = Scope::Page.sign(key, &id, &sha, expires);
        result.set_item("url", format!("/replay#{id}.{signature}"))?;
        result.set_item("expires_at", expires)?;
        result.set_item("title", (!title.is_empty()).then_some(title))?;
    } else {
        for name in ["url", "expires_at", "title"] {
            result.set_item(name, py.None())?;
        }
    }
    Ok(result)
}

struct Recording {
    video: Object,
    org: String,
    sid: String,
    recorded: f64,
    expires: i64,
    title: String,
    platform: String,
    result: Option<String>,
}

impl Recording {
    fn lookup(conn: &Connection, rid: &str, now: f64) -> rusqlite::Result<Option<Self>> {
        conn.query_row(
            "SELECT o.id,o.name,o.sha256,o.bytes,o.org,o.sid,o.created,k.expires,k.title,
                    l.provider,CASE r.state WHEN 'passed' THEN 'passed' WHEN 'tested_failed' THEN 'failed' END
             FROM replay_links k JOIN objects o ON o.id=k.aid
             JOIN leases l ON l.sid=o.sid AND l.org=o.org
             LEFT JOIN runs r ON r.lease=l.id
             WHERE k.id=? AND k.expires>? AND o.expires>=k.expires
               AND o.kind='video' AND o.completed IS NOT NULL AND o.offset=o.bytes AND o.bytes>=0
               AND l.provider IN ('ios','android') AND l.ended IS NOT NULL",
            params![rid, now],
            |r| Ok(Self {
                video: Object {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    sha: r.get(2)?,
                    size: r.get(3)?,
                },
                org: r.get(4)?,
                sid: r.get(5)?,
                recorded: r.get(6)?,
                expires: r.get(7)?,
                title: r.get(8)?,
                platform: r.get(9)?,
                result: r.get(10)?,
            }),
        )
        .optional()
    }

    fn authenticate(
        py: Python<'_>,
        db: &Database,
        key: &[u8],
        rid: &str,
        scope: Scope,
        proof: &[u8],
        now: f64,
    ) -> PyResult<Self> {
        let movie = db
            .with(|conn| Self::lookup(conn, rid, now).map_err(|e| db_error(py, e)))?
            .ok_or_else(unavailable)?;
        let tag = scope.sign(key, rid, &movie.video.sha, movie.expires);
        let expected = match scope {
            Scope::Page => format!("Replay {tag}"),
            Scope::Video => tag,
        };
        if !bool::from(expected.as_bytes().ct_eq(proof)) || !original(&movie.video.name) {
            return Err(unavailable());
        }
        Ok(movie)
    }

    fn sidecar(&self, conn: &Connection, now: f64) -> rusqlite::Result<Option<Object>> {
        let name = self.video.name.trim_end_matches(".mp4").to_owned() + ".json";
        conn.query_row(
            "SELECT id,sha256,bytes,kind,offset FROM objects WHERE org=? AND sid=? AND name=?
               AND completed IS NOT NULL AND expires>? ORDER BY created DESC LIMIT 1",
            params![self.org, self.sid, name, now],
            |r| {
                let size: i64 = r.get(2)?;
                if r.get::<_, String>(3)? != "metadata" || size < 0 || size != r.get::<_, i64>(4)? {
                    return Ok(None);
                }
                Ok(Some(Object {
                    id: r.get(0)?,
                    name: name.clone(),
                    sha: r.get(1)?,
                    size: size as u64,
                }))
            },
        )
        .optional()
        .map(Option::flatten)
    }
}

/// The only public projection. Do not fetch a sidecar or touch the filesystem
/// before authenticating the page, and never serialize the private rows.
#[pyfunction]
fn replay_summary(
    py: Python<'_>,
    db: &Database,
    folder: PathBuf,
    key: &[u8],
    rid: &str,
    proof: &[u8],
    now: f64,
) -> PyResult<(String, String)> {
    let movie = Recording::authenticate(py, db, key, rid, Scope::Page, proof, now)?;
    let meta = db.with(|conn| movie.sidecar(conn, now).map_err(|e| db_error(py, e)))?;
    let cookie = Scope::Video.sign(key, rid, &movie.video.sha, movie.expires);
    let summary = py
        .detach(|| {
            movie.video.file(&folder).ok()?;
            let track = meta.and_then(|m| m.track(&folder, &movie.video.sha));
            Some(
                serde_json::json!({
                    "title": (!movie.title.is_empty()).then_some(movie.title),
                    "platform": movie.platform,
                    "result": movie.result,
                    "recorded_at": movie.recorded,
                    "expires_at": movie.expires,
                    "track": track,
                })
                .to_string(),
            )
        })
        .ok_or_else(missing_storage)?;
    Ok((summary, cookie))
}

/// Every GET (including every seek) independently checks revocation, retention
/// and the cookie before opening a new pinned reader.
#[pyfunction]
fn replay_video(
    py: Python<'_>,
    db: &Database,
    folder: PathBuf,
    key: &[u8],
    rid: &str,
    proof: &[u8],
    now: f64,
) -> PyResult<ReplayVideo> {
    let movie = Recording::authenticate(py, db, key, rid, Scope::Video, proof, now)?;
    let file = py
        .detach(|| movie.video.file(&folder))
        .map_err(|_| missing_storage())?;
    Ok(ReplayVideo::new(movie.video, movie.org, movie.sid, file))
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(manage_replay, module)?)?;
    module.add_function(wrap_pyfunction!(replay_summary, module)?)?;
    module.add_function(wrap_pyfunction!(replay_video, module)?)
}
