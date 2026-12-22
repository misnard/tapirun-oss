//! Axum routes embedded behind the existing listener, authentication and
//! admission guards. No loopback proxy and no second database connection.
use super::{Database, ReplayError};
use axum::{
    Extension, Json, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
    routing::get,
};
use futures_executor::block_on;
use pyo3::{prelude::*, types::PyBytes};
use rusqlite::{Connection, Params, types::ValueRef};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};
use tower::ServiceExt;

type ResultBody = Result<Json<Value>, StatusCode>;
const STORAGE: StatusCode = StatusCode::INSUFFICIENT_STORAGE;

struct Context {
    db: Py<Database>,
    org: String,
    credential: String,
    identity: Value,
    permissions: BTreeSet<String>,
    available: i64,
    now: f64,
}

impl Context {
    fn read(&self, permission: &str, f: impl FnOnce(&Connection) -> ResultBody) -> ResultBody {
        if !permission.is_empty() && !self.permissions.contains(permission) {
            return Err(StatusCode::FORBIDDEN);
        }
        let db = self.db.get();
        if db.owner != std::thread::current().id() {
            return Err(STORAGE);
        }
        let guard = db.db.try_lock().map_err(|_| STORAGE)?;
        f(guard.as_ref().ok_or(STORAGE)?)
    }
}

// SQL column lists are allowlists. In particular, credential digests and raw
// invitation codes cannot escape through a new table column.
pub(super) fn records(
    db: &Connection,
    sql: &str,
    params: impl Params,
    decode: &[&str],
) -> Result<Vec<Value>, StatusCode> {
    let mut statement = db.prepare_cached(sql).map_err(|_| STORAGE)?;
    let names = statement
        .column_names()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let mut rows = statement.query(params).map_err(|_| STORAGE)?;
    let mut data = Vec::new();
    while let Some(row) = rows.next().map_err(|_| STORAGE)? {
        let mut item = serde_json::Map::new();
        for (i, key) in names.iter().enumerate() {
            let value = match row.get_ref(i).map_err(|_| STORAGE)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(n) => Value::from(n),
                ValueRef::Real(n) => Value::from(n),
                ValueRef::Text(s) if decode.contains(&key.as_str()) => {
                    serde_json::from_slice(s).map_err(|_| STORAGE)?
                }
                ValueRef::Text(s) => Value::from(std::str::from_utf8(s).map_err(|_| STORAGE)?),
                ValueRef::Blob(_) => return Err(STORAGE),
            };
            item.insert(key.clone(), value);
        }
        data.push(Value::Object(item));
    }
    Ok(data)
}
async fn identity(Extension(c): Extension<Arc<Context>>) -> ResultBody {
    c.read("", |db| {
        let mut body = c.identity.clone();
        let scoped: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM project_grants WHERE credential=?)",
                [&c.credential],
                |r| r.get(0),
            )
            .map_err(|_| STORAGE)?;
        if scoped {
            body["mission_only"] = Value::Bool(true);
        }
        Ok(Json(body))
    })
}
async fn organization(Extension(c): Extension<Arc<Context>>) -> ResultBody {
    c.read("read",|db|{
        let mut data=records(db,"SELECT id,name,capacity,queue,storage,retention,rpm,providers,rates,included,pricing,created FROM organizations WHERE id=?",[&c.org],&["rates","providers"])?;
        Ok(Json(data.pop().ok_or(STORAGE)?))
    })
}
async fn members(Extension(c): Extension<Arc<Context>>) -> ResultBody {
    c.read("members",|db|{
        let rows=records(db,"SELECT u.id,u.name,m.role,u.created FROM users u JOIN members m ON m.user=u.id WHERE m.org=? ORDER BY u.created",[&c.org],&[])?;
        Ok(Json(json!({"members":rows})))
    })
}
async fn invitations(Extension(c): Extension<Arc<Context>>) -> ResultBody {
    c.read("members",|db|{
        let rows=records(db,"SELECT substr(hash,1,32) AS id,name,role,expires FROM codes WHERE purpose IN ('invite','agent','google') AND org=? AND expires>? ORDER BY expires",(&c.org,c.now),&[])?;
        Ok(Json(json!({"invitations":rows})))
    })
}
async fn keys(Extension(c): Extension<Arc<Context>>) -> ResultBody {
    c.read("keys",|db|{
        let rows=records(db,"SELECT id,user,name,kind,permissions,created,expires,revoked FROM credentials WHERE org=? AND kind!='user' ORDER BY created DESC",[&c.org],&["permissions"])?;
        Ok(Json(json!({"keys":rows})))
    })
}
async fn sessions(Extension(c): Extension<Arc<Context>>) -> ResultBody {
    c.read("read", |db| {
        let limit: i64 = db
            .query_row(
                "SELECT capacity FROM organizations WHERE id=?",
                [&c.org],
                |r| r.get(0),
            )
            .map_err(|_| STORAGE)?;
        let mut prepared = db
            .prepare_cached(
                "SELECT info,ready FROM leases WHERE org=? AND ended IS NULL ORDER BY queued",
            )
            .map_err(|_| STORAGE)?;
        let mut rows = prepared.query([&c.org]).map_err(|_| STORAGE)?;
        let mut sessions = Vec::<Value>::new();
        let mut queued = 0_u64;
        while let Some(row) = rows.next().map_err(|_| STORAGE)? {
            if let Some(data) = row
                .get::<_, Option<String>>(0)
                .map_err(|_| STORAGE)?
                .filter(|s| !s.is_empty())
            {
                sessions.push(serde_json::from_str(&data).map_err(|_| STORAGE)?);
            }
            if row
                .get::<_, Option<f64>>(1)
                .map_err(|_| STORAGE)?
                .unwrap_or_default()
                == 0.
            {
                queued += 1;
            }
        }
        Ok(Json(
            json!({"sessions":sessions,"capacity":limit.min(c.available),"queued":queued}),
        ))
    })
}

fn router() -> Router {
    static ROUTER: OnceLock<Router> = OnceLock::new();
    ROUTER
        .get_or_init(|| {
            Router::new()
                .route("/v1/whoami", get(identity))
                .route("/v1/organization", get(organization))
                .route("/v1/sessions", get(sessions))
                .route("/v1/members", get(members))
                .route("/v1/invitations", get(invitations))
                .route("/v1/keys", get(keys))
        })
        .clone()
}

#[pyfunction]
pub(super) fn control_read<'py>(
    py: Python<'py>,
    db: Py<Database>,
    path: &str,
    who: &Bound<'py, PyAny>,
    available: i64,
    now: f64,
) -> PyResult<Bound<'py, PyBytes>> {
    let permissions: BTreeSet<String> = who.getattr("permissions")?.extract()?;
    let field = |k: &str| who.getattr(k)?.extract::<String>();
    let org = field("org")?;
    let credential = field("id")?;
    let identity = json!({"organization":org,"user":field("user")?,"key":credential,"name":field("name")?,
        "role":field("role")?,"kind":field("kind")?,"permissions":permissions});
    let context = Arc::new(Context {
        db,
        org,
        credential,
        permissions,
        identity,
        available,
        now,
    });
    let request = Request::get(path)
        .extension(context)
        .body(Body::empty())
        .map_err(|_| ReplayError::new_err(("invalid_request", "Check request fields.", 422)))?;
    // The local router never performs network I/O or schedules background work.
    let response = block_on(router().oneshot(request)).expect("infallible router");
    let storage =
        || ReplayError::new_err(("storage_unavailable", "Check control plane storage.", 507));
    match response.status() {
        StatusCode::FORBIDDEN => Err(ReplayError::new_err((
            "forbidden",
            "Insufficient permissions.",
            403,
        ))),
        StatusCode::NOT_FOUND => Err(ReplayError::new_err(("not_found", "Unknown route.", 404))),
        StatusCode::OK => {
            let body =
                block_on(to_bytes(response.into_body(), usize::MAX)).map_err(|_| storage())?;
            Ok(PyBytes::new(py, &body))
        }
        _ => Err(storage()),
    }
}
