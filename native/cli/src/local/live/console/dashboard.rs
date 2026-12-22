//! An explicit owner code grants only the operations below. A Live grant,
//! inventory cookie or agent token is never interchangeable with that code.
use super::*;
use axum::response::Html;

pub(super) fn login(warning: &str) -> Response {
    let mut r=Html(format!(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Sign in · Tapirun</title><link rel="icon" href="/console/tapir.webp"><link rel="stylesheet" href="/console/console.css"></head><body><main class="login"><form class="panel" method="post" action="/console/access" autocomplete="off">
    <div class="brand"><img width="46" height="32" src="/console/tapir.webp" alt="">Tapirun</div>
    <h1>Private fleet</h1><p>Run <b>tapirun local console</b> on the project host to get a code.</p>{warning}
    <label for="code">One-time code<input type="password" id="code" name="code" maxlength="24" autocomplete="off" required spellcheck="false"></label>
    <button class="primary">Open the console</button><small>The code expires after two minutes. A standard code gives read-only access. Only an administrator code allows changes. The session lasts 15 minutes.</small>
    </form></main></body></html>"#)).into_response();
    r.headers_mut()
        .insert("referrer-policy", HeaderValue::from_static("same-origin"));
    r.headers_mut().insert("content-security-policy",HeaderValue::from_static("default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"));
    r
}

pub(super) fn page(fallback: &str) -> Response {
    let source = include_str!(concat!(env!("TAPIRUN_CONSOLE_DIR"), "/local.html"));
    let mut r = Html(source.replace("Activez WebAssembly pour accéder à la console.", fallback))
        .into_response();
    r.headers_mut()
        .insert("referrer-policy", HeaderValue::from_static("same-origin"));
    r.headers_mut().insert(
        "content-security-policy",
        HeaderValue::from_static("frame-ancestors 'none'; object-src 'none'; base-uri 'none'"),
    );
    r
}
pub(super) fn asset(path: &str) -> Result<Response> {
    macro_rules! assets{
        ($($name:literal => $kind:literal),+)=>{ match path{
            $(concat!("/console/",$name)=>Ok(([(header::CONTENT_TYPE,$kind)],&include_bytes!(concat!(env!("TAPIRUN_CONSOLE_DIR"),"/",$name))[..]).into_response()),)+
            _=>Err(missing())
        }};
    }
    assets!("console.css"=>"text/css","console.js"=>"text/javascript","console_bg.wasm"=>"application/wasm",
      "tapir.webp"=>"image/webp",
      "sans.woff2"=>"font/woff2","mono.woff2"=>"font/woff2","geist.txt"=>"text/plain","phosphor.txt"=>"text/plain",
      "ios.mp4"=>"video/mp4","android.mp4"=>"video/mp4","ios-bug.mp4"=>"video/mp4","android-bug.mp4"=>"video/mp4")
}
fn authorize(hub: &Hub, hash: &str) -> Result<bool> {
    let access = guard(&hub.views.console);
    access
        .browsers
        .get(hash)
        .filter(|g| g.expires > Instant::now())
        .map(|g| g.admin)
        .ok_or_else(unauthorized)
}
fn row(r: &Value, admin: bool, active: bool) -> Value {
    let state = if r["phase"] == "waiting" {
        "pending"
    } else if active {
        "running"
    } else if r["passed"] == true {
        "passed"
    } else if r["passed"] == false || r["phase"] == "quarantined" {
        "failed"
    } else {
        "returned"
    };
    let mut out = json!({"id":r["id"],"provider":r["provider"],"model":r["model"],"app":r["app"].as_str().or_else(||r["bundle"].as_str()).unwrap_or("Interactive session"),"attempt":r["binding"]["attempt"],"phase":r["phase"],"state":state});
    if admin {
        for k in [
            "host",
            "created",
            "ended",
            "category",
            "clean",
            "queue_ms",
            "ready_ms",
            "regression",
        ] {
            out[k] = r[k].clone()
        }
        out["mission"] = r["binding"]["mission"].clone();
        out["error"] = r["error"]["code"].clone();
        out["releasable"] = json!(active && r["detached"] == false);
        out["steps"] = json!(
            r["steps"]
                .as_array()
                .into_iter()
                .flatten()
                .map(
                    |s| json!({"op":s["op"],"ok":s["ok"],"index":s["index"],"time":s["video_time"]})
                )
                .collect::<Vec<_>>()
        );
        out["proof"] = json!(r["manifest_sha256"].is_string());
    }
    out
}
fn snapshot(hub: &Hub, admin: bool) -> Result<Value> {
    let actor = &hub.cfg.id;
    let mut hosts = hub.hosts()["hosts"].take();
    let mut stats = hub.capacity(actor);
    stats.as_object_mut().unwrap().remove("sessions");
    if !admin {
        stats
            .as_object_mut()
            .unwrap()
            .retain(|k, _| matches!(k.as_str(), "queued" | "capacity" | "free_slots" | "live"));
        for h in hosts.as_array_mut().unwrap() {
            h.as_object_mut().unwrap().remove("catalog");
            if let Some(id) = h["id"].as_str() {
                h["id"] = json!(id.chars().take(8).collect::<String>())
            }
        }
    }
    let leases = {
        let l = guard(&hub.admission.ledger);
        l.active
            .values()
            .chain(l.queue.iter())
            .filter(|s| s.binding.permitted(&hub.cfg, actor))
            .cloned()
            .collect::<Vec<_>>()
    };
    let mut runs = Vec::new();
    for lease in leases {
        let mut v = row(&lease.receipt(), admin, true);
        v["watch"] = json!(hub.views.enabled() && !lease.closed.load(Ordering::Acquire));
        if admin {
            v["progress"] = lease.feed.status();
        }
        runs.push(v);
    }
    let sessions = runs.clone();
    if admin {
        // Limit disk work per refresh. Receipt checks bind each file to the
        // current project. Never expose a raw receipt or a filesystem path.
        let mut files = Vec::new();
        for entry in std::fs::read_dir(hub.root.join("results"))? {
            let entry = entry?;
            let sid = entry.file_name().to_string_lossy().into_owned();
            if entry.file_type()?.is_dir()
                && crate::session_id(&sid).is_ok()
                && !runs.iter().any(|r| r["id"] == sid)
            {
                files.push((entry.metadata()?.modified()?, sid));
            }
        }
        files.sort_unstable_by(|a, b| b.cmp(a));
        for (_, sid) in files.into_iter().take(100) {
            if let Ok(r) = hub.receipt(actor, &sid)
                && r["id"] == sid
            {
                let active = !matches!(r["phase"].as_str(), Some("returned" | "quarantined"));
                let mut v = row(&r, true, active);
                v["releasable"] = json!(false);
                runs.push(v);
            }
        }
        runs.sort_by(|a, b| {
            b["created"]
                .as_f64()
                .partial_cmp(&a["created"].as_f64())
                .unwrap_or(std::cmp::Ordering::Equal)
        });
    }
    Ok(
        json!({"project":hub.cfg.project,"admin":admin,"hosts":hosts,"stats":stats,"runs":runs,"sessions":sessions}),
    )
}
pub(super) async fn api(hub: Arc<Hub>, request: Request, hash: String) -> Result<Response> {
    let admin = authorize(&hub, &hash)?;
    let path = request
        .uri()
        .path()
        .trim_start_matches("/console/api/")
        .to_owned();
    let parts = path.split('/').collect::<Vec<_>>();
    if request.method() == "GET" {
        match parts.as_slice() {
            ["snapshot"] => {
                return service::blocking(move || snapshot(&hub, admin))
                    .await
                    .map(service::json);
            }
            ["files", sid] if admin => {
                let sid = sid.to_string();
                return service::blocking(move || proof::listing(&hub, &hub.cfg.id, &sid))
                    .await
                    .map(service::json);
            }
            ["files", sid, name] if admin => {
                return proof::download(
                    &hub,
                    &hub.cfg.id,
                    sid,
                    name,
                    service::header(request.headers(), "range"),
                )
                .await;
            }
            _ => return Err(forbidden()),
        }
    }
    let h = request.headers();
    if !admin
        || request.method() != "POST"
        || service::header(h, "origin").is_none()
        || service::header(h, "content-type") != Some("application/json")
        || service::header(h, "x-tapirun-console") != Some("1")
    {
        return Err(forbidden());
    }
    let body: Value =
        serde_json::from_slice(&service::bytes(request, 1024).await?).map_err(|_| invalid())?;
    service::blocking(move || {
        if !authorize(&hub, &hash)? {
            return Err(forbidden());
        }
        let sid = || body["id"].as_str().ok_or_else(invalid);
        match path.as_str() {
            "launch" => {
                let key = crate::session_id(sid()?)?;
                let providers = body["providers"].as_array().ok_or_else(invalid)?;
                let spec = json!({"providers":providers,"regression":body["regression"]});
                hub.start_mission(&hub.cfg.id, spec, Default::default(), Some(key))
            }
            "policy" => hub.live_policy(&body),
            "detach" => hub.detach(sid()?),
            "release" => {
                let lease = hub.lookup(&hub.cfg.id, sid()?)?;
                if lease.detached {
                    return Err(forbidden());
                }
                hub.release(&lease)
            }
            _ => Err(missing()),
        }
    })
    .await
    .map(service::json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::{
        fixture::Server,
        tests::{browser, manual},
    };
    #[test]
    fn management_sessions_require_owner_code_origin_and_revocation() {
        let s = Server::new(&["ios"]);
        let c = browser();
        let lease = manual(&s, &s.hub.cfg.id, "ios");
        lease.change(json!({"error":{"message":"secret-text","code":"example"},"recording":"private-recording"})).unwrap();
        let login = |admin: bool| {
            let path = if admin {
                "local/console/admin"
            } else {
                "local/console"
            };
            let code = s.client().post(path, Value::Null).unwrap();
            assert_eq!(code["read_only"], !admin);
            let res = c
                .post(format!("{}/console/access", s.origin))
                .header("origin", &s.origin)
                .form(&[("code", &code["code"])])
                .send()
                .unwrap();
            assert_eq!(res.status(), 303);
            res.headers()["set-cookie"]
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_string()
        };
        let agent = s.hub.issue_agent().unwrap();
        let res = c
            .post(format!("{}/v1/local/console/admin", s.origin))
            .bearer_auth(agent["token"].as_str().unwrap())
            .json(&Value::Null)
            .send()
            .unwrap();
        assert!(!res.status().is_success());
        let viewer = login(false);
        let admin = login(true);
        let get = |cookie: &str, path: &str| {
            c.get(format!("{}/console/api/{path}", s.origin))
                .header("cookie", cookie)
                .send()
                .unwrap()
        };
        let change = |cookie: &str, origin: &str| {
            c.post(format!("{}/console/api/policy", s.origin))
                .header("cookie", cookie)
                .header("origin", origin)
                .json(&json!({"live":false}))
        };
        let set = |cookie: &str, origin: &str| {
            change(cookie, origin)
                .header("x-tapirun-console", "1")
                .send()
                .unwrap()
                .status()
                .as_u16()
        };
        assert_eq!(get("", "snapshot").status(), 401);
        let board = get(&viewer, "snapshot").json::<Value>().unwrap();
        assert_eq!(board["admin"], false);
        assert!(board["runs"][0]["error"].is_null());
        assert!(board["hosts"][0]["catalog"].is_null());
        assert!(!board.to_string().contains("private-recording"));
        assert_eq!(get(&viewer, &format!("files/{}", lease.id())).status(), 403);
        assert_eq!(set(&viewer, &s.origin), 403);
        assert_eq!(set(&admin, "http://elsewhere.test"), 403);
        assert_eq!(change(&admin, &s.origin).send().unwrap().status(), 403);
        assert!(s.hub.views.enabled());
        assert_eq!(set(&admin, &s.origin), 200);
        assert!(!s.hub.views.enabled());
        let board = get(&admin, "snapshot").json::<Value>().unwrap();
        assert_eq!(board["admin"], true);
        assert_eq!(board["runs"][0]["error"], "example");
        assert!(!board.to_string().contains("secret-text"));
        let file = proof::save(&lease, "info.json", b"{}").unwrap();
        proof::manifest(&lease).unwrap();
        assert_eq!(
            get(&admin, &format!("files/{}", lease.id()))
                .json::<Value>()
                .unwrap()["artifacts"][0],
            file
        );
        let url = format!("files/{}/info.json", lease.id());
        assert_eq!(get(&admin, &url).text().unwrap(), "{}");
        std::fs::write(lease.directory.join("files/info.json"), b"[]").unwrap();
        assert!(!get(&admin, &url).status().is_success());
        s.hub.revoke_console();
        assert_eq!(get(&admin, "snapshot").status(), 401);
        assert_eq!(set(&admin, &s.origin), 401);
    }
}
