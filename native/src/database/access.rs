//! Identity and access mutations. The HTTP boundary validates the request
//! model. Re-read permissions under the same write lock as every mutation.
mod browser;
mod machines;
mod members;

use super::{Database, ReplayError, db_error};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use pyo3::prelude::*;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};

type Scopes = BTreeSet<String>;
type Roles = HashMap<String, Scopes>;
enum Error {
    Sql(rusqlite::Error),
    Failure(&'static str, &'static str, u16),
}
type Result<T> = std::result::Result<T, Error>;
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sql(e)
    }
}
use Error::Failure;
const INVALID: Error = Failure("invalid_request", "Check request fields.", 422);
const DENIED: Error = Failure("forbidden", "Insufficient permissions.", 403);
const MISSING: Error = Failure("not_found", "Resource unavailable.", 404);
const UNAUTHORIZED: Error = Failure(
    "unauthorized",
    "Invalid, expired or revoked credential.",
    401,
);
const INTERNAL: Error = Failure("storage_unavailable", "Check control plane storage.", 507);

fn text<'a>(body: &'a Value, k: &str) -> Result<&'a str> {
    body[k].as_str().ok_or(INVALID)
}
fn lifetime(body: &Value, max: i64) -> Result<f64> {
    body["expires_in"]
        .as_i64()
        .filter(|n| (60..=max).contains(n))
        .map(|n| n as f64)
        .ok_or(INVALID)
}
use crate::{hash, hex};
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0; N];
    getrandom::fill(&mut b).map_err(|_| INTERNAL)?;
    Ok(b)
}
fn key() -> Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(random::<36>()?))
}
fn id() -> Result<String> {
    Ok(hex(&random::<16>()?))
}

struct Principal {
    org: String,
    user: String,
    id: String,
    name: String,
    role: String,
    kind: String,
    scopes: Scopes,
}
impl Principal {
    fn require(&self, scope: &str) -> Result<()> {
        if self.scopes.contains(scope) {
            Ok(())
        } else {
            Err(DENIED)
        }
    }
    fn manages(&self, role: &str) -> Result<()> {
        if matches!(role, "admin" | "owner") && self.role != "owner" {
            return Err(Failure(
                "forbidden",
                "Only the owner may manage this role.",
                403,
            ));
        }
        Ok(())
    }
}
struct Context<'a> {
    db: &'a Connection,
    now: f64,
    fingerprint: &'a str,
    channel: &'a str,
    roles: &'a Roles,
}
impl Context<'_> {
    fn permissions(&self, role: &str) -> Result<&Scopes> {
        self.roles.get(role).ok_or(INVALID)
    }
    fn principal(&self, by_id: Option<&str>) -> Result<Principal> {
        let column = if by_id.is_some() { "id" } else { "hash" };
        let row = self
            .db
            .query_row(
                &format!(
                    "SELECT c.org,c.user,c.id,c.name,m.role,c.kind,c.permissions
          FROM credentials c JOIN members m ON m.org=c.org AND m.user=c.user
          WHERE c.{column}=? AND c.revoked IS NULL AND c.expires>?"
                ),
                params![by_id.unwrap_or(self.fingerprint), self.now],
                |r| {
                    Ok((
                        Principal {
                            org: r.get(0)?,
                            user: r.get(1)?,
                            id: r.get(2)?,
                            name: r.get(3)?,
                            role: r.get(4)?,
                            kind: r.get(5)?,
                            scopes: Scopes::new(),
                        },
                        r.get::<_, String>(6)?,
                    ))
                },
            )
            .optional()?
            .ok_or(UNAUTHORIZED)?;
        let (mut who, encoded) = row;
        who.scopes = serde_json::from_str(&encoded).map_err(|_| UNAUTHORIZED)?;
        let allowed = self.permissions(&who.role)?;
        who.scopes.retain(|s| allowed.contains(s));
        Ok(who)
    }
    fn log(&self, org: &str, actor: &str, event: &str, target: &str, detail: Value) -> Result<()> {
        self.db.execute(
            "INSERT INTO events(org,at,actor,event,target,detail) VALUES(?,?,?,?,?,?)",
            params![org, self.now, actor, event, target, detail.to_string()],
        )?;
        Ok(())
    }
    fn issue(
        &self,
        org: &str,
        user: &str,
        name: &str,
        kind: &str,
        scopes: &Scopes,
        expires: f64,
    ) -> Result<(String, String)> {
        let token = key()?;
        let kid = id()?;
        self.db.execute(
            "INSERT INTO credentials VALUES(?,?,?,?,?,?,?,?,?,NULL)",
            params![
                kid,
                org,
                user,
                name,
                kind,
                hash(&token),
                json!(scopes).to_string(),
                self.now,
                expires
            ],
        )?;
        self.log(org, user, "key.issued", &kid, json!({"kind":kind}))?;
        Ok((kid, token))
    }
    fn organization(&self, name: &str, owner: &str) -> Result<Value> {
        let (org, user) = (id()?, id()?);
        self.db.execute(
            "INSERT INTO organizations(id,name,created) VALUES(?,?,?)",
            params![org, name, self.now],
        )?;
        self.db.execute(
            "INSERT INTO users VALUES(?,?,?)",
            params![user, owner, self.now],
        )?;
        self.db
            .execute("INSERT INTO members VALUES(?,?,'owner')", [&org, &user])?;
        self.log(&org, &user, "organization.created", &org, json!({}))?;
        let (_, token) = self.issue(
            &org,
            &user,
            owner,
            "user",
            self.permissions("owner")?,
            self.now + 90. * 86400.,
        )?;
        Ok(json!({"organization":org,"token":token}))
    }
    fn dispatch(&self, op: &str, b: &Value) -> Result<Value> {
        match op {
            "accept" => self.accept(b),
            op if op.starts_with("google_") => self.browser(op, b),
            "worker_identity" | "worker_retire" | "worker_rotate" => self.worker(op, b),
            _ => {
                let who = self.principal(None)?;
                match op {
                    "create_organization" => {
                        who.require("settings")?;
                        let r = self.organization(text(b, "name")?, text(b, "owner")?)?;
                        self.log(
                            &who.org,
                            &who.id,
                            "organization.provisioned",
                            text(&r, "organization")?,
                            json!({}),
                        )?;
                        Ok(r)
                    }
                    "policy" => self.policy(&who, b),
                    "manage" => self.manage(&who, b),
                    "invite" | "withdraw" => self.invite(&who, op, b),
                    "role" | "remove" | "delete_account" => self.membership(&who, op, b),
                    "rotate_user" | "create_key" | "revoke" => self.credential(&who, op, b),
                    "audit" => self.audit(&who, b),
                    _ => Err(INVALID),
                }
            }
        }
    }
}
#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn control_access(
    py: Python<'_>,
    db: &Database,
    op: &str,
    body: &str,
    fingerprint: &str,
    channel: &str,
    now: f64,
    roles: Roles,
) -> PyResult<String> {
    db.with(|conn| {
        if conn.is_autocommit() && !matches!(op, "worker_identity" | "audit" | "google_session") {
            return Err(pyo3::exceptions::PyRuntimeError::new_err(
                "Access operation requires a write transaction",
            ));
        }
        let ctx = Context {
            db: conn,
            now,
            fingerprint,
            channel,
            roles: &roles,
        };
        let result = serde_json::from_str(body)
            .map_err(|_| INVALID)
            .and_then(|b| ctx.dispatch(op, &b));
        result.map(|v| v.to_string()).map_err(|e| match e {
            Error::Sql(e) => db_error(py, e),
            Failure(code, msg, status) => ReplayError::new_err((code, msg, status)),
        })
    })
}
pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(control_access, module)?)
}
