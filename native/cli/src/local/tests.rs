use super::{
    admission::{Binding, Lease, Pressure, guard},
    fixture::{OWN_APP, Server, until},
    *,
};
use axum::body::Bytes;
use reqwest::{blocking::Client as Http, redirect::Policy};
use std::fs;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

pub(super) fn browser() -> Http {
    Http::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
}
pub(super) fn jpeg(color: u8) -> Bytes {
    let mut bytes = Vec::new();
    image::codecs::jpeg::JpegEncoder::new(&mut bytes)
        .encode(&[color; 48], 4, 4, image::ExtendedColorType::Rgb8)
        .unwrap();
    bytes.into()
}
pub(super) fn subscribe(s: &Server, c: &Http, actor: &str, sessions: Value) -> String {
    let ticket = s
        .hub
        .issue_viewer(actor, &json!({"sessions":sessions}))
        .unwrap();
    let code = ticket["code"].as_str().unwrap();
    let access = || {
        c.post(format!("{}/live/access", s.origin))
            .form(&[("code", code)])
            .send()
            .unwrap()
    };
    let r = access();
    assert_eq!(r.status(), 303);
    assert_eq!(r.headers()["location"], "/live/");
    assert!(!r.headers()["location"].to_str().unwrap().contains(code));
    let cookie = r.headers()["set-cookie"].to_str().unwrap();
    assert!(
        cookie.contains("HttpOnly")
            && cookie.contains("SameSite=Strict")
            && cookie.contains("Path=/live/")
    );
    assert_eq!(access().status(), 401);
    cookie.split(';').next().unwrap().into()
}
pub(super) fn manual(s: &Server, actor: &str, p: &str) -> Arc<Lease> {
    let b = Binding::new(&s.hub.cfg, actor, p, None).unwrap();
    let session = Lease::new(s.temp.path(), b, false).unwrap();
    session
        .change(json!({"state":"ready","phase":"testing","app":"<Sentiers>"}))
        .unwrap();
    let mut l = guard(&s.hub.admission.ledger);
    l.active.insert(session.id().into(), session.clone());
    session
}
#[test]
fn live_read_only_binding_replay_revocation_and_legacy() {
    let s = Server::new(&[]);
    let http = browser();
    let actor = &s.hub.cfg.id;
    let a = manual(&s, actor, "ios");
    let b = manual(&s, actor, "android");
    let other = id().unwrap();
    assert_eq!(
        s.hub
            .issue_viewer(&other, &json!({"sessions":[a.id()]}))
            .unwrap_err()
            .status,
        404
    );
    let cookie = subscribe(&s, &http, actor, json!([a.id(), b.id()]));
    let url = |path: &str| format!("{}/live/{path}", s.origin);
    let get = |path: &str| {
        http.get(url(path))
            .header("cookie", &cookie)
            .send()
            .unwrap()
    };
    for path in ["state", "frames/anything", "replay/anything"] {
        assert_eq!(http.get(url(path)).send().unwrap().status(), 401);
    }
    let html = get("").text().unwrap();
    assert!(
        html.contains("&lt;Sentiers&gt;")
            && !html.contains("<Sentiers>")
            && html.contains(">All</a>")
    );
    assert_eq!(html.matches("<article ").count(), 2);
    assert_eq!(
        get(&format!("?view={}", a.id()))
            .text()
            .unwrap()
            .matches("<article ")
            .count(),
        1
    );
    let fallback = get("?preview=1").text().unwrap();
    assert!(
        fallback.contains("Waiting for a picture")
            && fallback.contains("refresh")
            && !fallback.contains("<script")
    );
    assert_eq!(
        http.post(url("state"))
            .header("cookie", &cookie)
            .send()
            .unwrap()
            .status(),
        405
    );
    assert_eq!(
        http.post(format!("{}/v1/sessions/{}/actions", s.origin, a.id()))
            .header("cookie", &cookie)
            .json(&json!({"op":"tap"}))
            .send()
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        http.get(url("state"))
            .header("cookie", &cookie)
            .header("origin", "http://localhost:666")
            .send()
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.get(url("state"))
            .header("cookie", &cookie)
            .header("host", "elsewhere.invalid")
            .send()
            .unwrap()
            .status(),
        403
    );
    let path = format!("frames/{}", a.id());
    assert_eq!(get(&format!("frames/{}", id().unwrap())).status(), 404);
    assert_eq!(get(&format!("replay/{}", a.id())).status(), 404);
    a.feed.request();
    let first = jpeg(56);
    assert!(a.feed.publish(first.clone(), "live").unwrap());
    assert!(!a.feed.publish(first.clone(), "live").unwrap());
    assert!(a.feed.publish(Bytes::from_static(b"bad"), "live").is_err());
    a.feed.progress(
        9,
        24,
        "type",
        Some(&json!({"text":"hidden","size":[100,200],"x":30,"y":50})),
    );
    let state = get("state").json::<Value>().unwrap();
    assert!(!state.to_string().contains("hidden"));
    assert_eq!(
        state["runs"][0]["stream"]["touch"],
        json!({"x":0.3,"y":0.25})
    );
    let r = get(&path);
    assert_eq!(r.headers()["content-type"], "image/jpeg");
    let cursor = r.headers()["x-frame-id"].to_str().unwrap().to_string();
    assert_eq!(r.bytes().unwrap(), first);
    let old = format!(
        "{}/v1/missions/{}/live/{}",
        s.origin, a.binding.mission, a.binding.run
    );
    let r = http.get(&old).bearer_auth(&s.token).send().unwrap();
    assert!(r.headers().contains_key("x-frame-at"));
    assert_eq!(r.headers()["etag"], format!("\"{cursor}\""));
    assert_eq!(r.bytes().unwrap(), first);
    assert_eq!(get(&format!("{path}?after={cursor}")).status(), 204);
    let waiting = http
        .get(url(&format!("{path}?after={cursor}")))
        .header("cookie", &cookie);
    let start = Instant::now();
    let task = thread::spawn(move || waiting.send().unwrap().status());
    thread::sleep(Duration::from_millis(60));
    s.hub.revoke_viewers(actor, a.id()).unwrap();
    assert_eq!(task.join().unwrap(), 401);
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(get("state").status(), 401);
    assert_eq!(get(&format!("frames/{}", b.id())).status(), 401);
    let next = subscribe(&s, &http, actor, json!([a.id()]));
    let movie = proof::save(&a, "movie.mp4", b"range test bytes").unwrap();
    a.change(json!({"video":movie})).unwrap();
    proof::manifest(&a).unwrap();
    s.hub.release(&a).unwrap();
    assert!(!a.feed.publish(jpeg(70), "live").unwrap());
    let replay = url(&format!("replay/{}", a.id()));
    assert_eq!(http.get(&replay).send().unwrap().status(), 401);
    let partial = http
        .get(&replay)
        .header("cookie", &next)
        .header("range", "bytes=0-4")
        .send()
        .unwrap();
    assert_eq!(partial.status(), 206);
    assert_eq!(partial.text().unwrap(), "range");
    let replacement = manual(&s, actor, "ios");
    replacement.feed.request();
    replacement.feed.publish(jpeg(215), "live").unwrap();
    assert_eq!(
        http.get(url(&path))
            .header("cookie", &next)
            .send()
            .unwrap()
            .status(),
        204
    );
    assert_eq!(
        http.get(url(&format!("frames/{}", replacement.id())))
            .header("cookie", &next)
            .send()
            .unwrap()
            .status(),
        404
    );
    s.hub.live_policy(&json!({"live":false})).unwrap();
    assert_eq!(
        http.get(&replay)
            .header("cookie", &next)
            .send()
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        s.hub
            .issue_viewer(actor, &json!({"sessions":[b.id()]}))
            .unwrap_err()
            .status,
        403
    );
    s.hub.live_policy(&json!({"live":true})).unwrap();
    assert_eq!(
        http.get(&replay)
            .header("cookie", &next)
            .send()
            .unwrap()
            .status(),
        401
    );
}
/// The default page has no script. It reloads one second after each load.
#[test]
fn a_still_screen_stays_visible_at_the_pace_of_the_preview_page() {
    let s = Server::new(&["ios"]);
    fs::write(s.temp.path().join("still"), "").unwrap();
    let actor = &s.hub.cfg.id;
    let lease = s.create(actor, "ios", false);
    let http = browser();
    let visit = |cookie: &str| {
        let page = http
            .get(format!("{}/live/?preview=1", s.origin))
            .header("cookie", cookie)
            .send()
            .unwrap();
        let status = page.status().as_u16();
        let html = page.text().unwrap();
        assert!(!html.contains("src=\"frames/"), "the picture is inline");
        (status, html.contains("src=\"data:image/jpeg;base64,"), html)
    };
    let reload = || thread::sleep(Duration::from_millis(1100));
    let first = subscribe(&s, &http, actor, json!([lease.id()]));
    let mut seen = Vec::new();
    for _ in 0..6 {
        seen.push(visit(&first).1);
        reload();
    }
    // Capture needs 900 ms to start. It must then survive every reload.
    assert_eq!(seen, [false, true, true, true, true, true]);
    assert_eq!(lease.feed.status()["frames"], 1);
    // A second person opens the page long after the only picture was taken.
    let late = subscribe(&s, &http, actor, json!([lease.id()]));
    assert!(visit(&late).1);
    assert_eq!(lease.feed.status()["frames"], 1);
    // Nobody watches any more. Capture stops and forgets the picture.
    until(8, || lease.feed.cursor().is_none());
    assert!(!visit(&late).1);
    reload();
    assert!(visit(&late).1);
    s.hub.revoke_viewers(actor, lease.id()).unwrap();
    assert_eq!(visit(&late).0, 401);
    assert!(lease.feed.cursor().is_none());
    let next = subscribe(&s, &http, actor, json!([lease.id()]));
    visit(&next);
    reload();
    assert!(visit(&next).1);
    s.hub.release(&lease).unwrap();
    let (_, picture, html) = visit(&next);
    assert!(!picture && html.contains("Device released"));
    // The next session on this slot has its own viewers.
    let other = s.create(actor, "ios", false);
    other.feed.request();
    until(4, || other.feed.cursor().is_some());
    assert!(!visit(&next).1);
    s.hub.release(&other).unwrap();
}
#[test]
fn a_failed_capture_explains_itself_on_the_page() {
    let s = Server::new(&["ios"]);
    fs::write(s.temp.path().join("broken"), "").unwrap();
    let actor = &s.hub.cfg.id;
    let lease = s.create(actor, "ios", false);
    let http = browser();
    let cookie = subscribe(&s, &http, actor, json!([lease.id()]));
    let get = |path: &str| {
        http.get(format!("{}/live/{path}", s.origin))
            .header("cookie", &cookie)
            .send()
            .unwrap()
    };
    let waiting = get("?preview=1").text().unwrap();
    assert!(waiting.contains("Waiting for a picture"));
    until(4, || {
        lease.feed.request();
        lease.feed.status()["reason"].is_string()
    });
    let page = get("?preview=1").text().unwrap();
    assert!(page.contains("No picture. The test screen is unreadable."));
    assert!(page.contains("<img hidden") && !page.contains("src=\"data:"));
    assert_eq!(get(&format!("frames/{}", lease.id())).status(), 204);
    s.hub.release(&lease).unwrap();
}
#[test]
fn authenticating_a_viewer_never_crosses_a_binding() {
    let s = Server::new(&[]);
    let owner = &s.hub.cfg.id;
    let l = manual(&s, owner, "ios");
    let http = browser();
    let cookie = subscribe(&s, &http, owner, json!([l.id()]));
    let original = json!(l.binding);
    for field in [
        "org", "project", "owner", "sid", "mission", "run", "attempt", "provider",
    ] {
        let mut b = original.clone();
        b[field] = if field == "attempt" {
            json!(2)
        } else {
            json!(id().unwrap())
        };
        l.change(json!({"binding":b})).unwrap();
        let r = http
            .get(format!("{}/live/state", s.origin))
            .header("cookie", &cookie)
            .send()
            .unwrap();
        assert_eq!(r.status(), 404, "{field}");
        l.change(json!({"binding":original})).unwrap();
    }
}
#[test]
fn a_reservation_can_be_watched_before_its_device_is_ready() {
    let s = Server::new(&["ios"]);
    let c = s.client();
    let capacity = || c.get("capacity").unwrap()["free_slots"].clone();
    guard(&s.hub.admission.ledger).memory.state = Pressure::PauseBoots;
    let spec = json!({"provider":"ios","wait_seconds":10});
    let mut early = None;
    let sid = mission::reserve(&c, &spec, None, |sid| {
        assert_eq!(viewer(&c, Some(sid), None).unwrap()["read_only"], true);
        early = Some(c.get(&format!("local/receipts/{sid}")).unwrap());
        guard(&s.hub.admission.ledger).memory.state = Pressure::Normal;
        s.hub.admission.wake.notify_all();
    })
    .unwrap();
    let early = early.unwrap();
    assert_eq!(
        (&early["id"], &early["state"]),
        (&json!(sid), &json!("creating"))
    );
    let watch = mission::Watch::start(&c, &sid, 1);
    let opened = open_session(&c, &json!({"provider":"ios"}), Some("again")).unwrap();
    let again = open_session(&c, &json!({"provider":"ios"}), Some("again")).unwrap();
    assert_eq!(
        (&opened["id"], &opened["state"]),
        (&again["id"], &json!("ready"))
    );
    assert_eq!(c.selected(None).unwrap(), opened["id"].as_str().unwrap());
    // Both slots are taken. The refusal is the service's, and leaves nothing.
    let full = open_session(&c, &json!({"provider":"ios"}), None).unwrap_err();
    assert_eq!(full.code, "capacity");
    assert_eq!(capacity(), 0);
    c.delete(&format!("sessions/{sid}")).unwrap();
    drop(watch);
    c.destroy(opened["id"].as_str().unwrap()).unwrap();
    assert_eq!(capacity(), 2);
    let ended = open_session(&c, &json!({"provider":"ios"}), Some("again")).unwrap_err();
    assert_eq!(ended.code, "already_accepted");
    assert_eq!(capacity(), 2);
}
#[test]
fn queue_pressure_idempotency_lost_http_response_and_quarantine() {
    let s = Server::new(&["ios", "android"]);
    let client = s.client();
    let actor = &s.hub.cfg.id;
    guard(&s.hub.admission.ledger).memory.state = Pressure::PauseBoots;
    assert_eq!(
        s.hub.capacity(actor)["can_start"],
        json!({"ios":false,"android":false})
    );
    let body = json!({"provider":"ios","wait_seconds":5});
    let key = id().unwrap();
    let post = || {
        crate::json_response(
            client
                .request(reqwest::Method::POST, "reservations")
                .header("idempotency-key", &key)
                .json(&body),
        )
        .unwrap()
    };
    let first = post();
    let sid = first["id"].as_str().unwrap();
    assert_eq!(post()["id"], sid);
    let receipt = || s.hub.receipt(actor, sid).unwrap();
    until(2, || receipt()["waiting"] == "memory_pressure");
    assert!(receipt().get("position").is_none());
    assert!(s.hub.host.sessions.lock().unwrap().is_empty());
    guard(&s.hub.admission.ledger).memory.state = Pressure::Normal;
    s.hub.admission.wake.notify_all();
    until(2, || receipt()["state"] == "ready");
    let l = s.hub.lookup(actor, sid).unwrap();
    fs::write(l.directory.join("slow"), "").unwrap();
    let response = browser()
        .delete(format!("{}/v1/sessions/{sid}", s.origin))
        .bearer_auth(&s.token)
        .timeout(Duration::from_millis(90))
        .send();
    assert!(response.unwrap_err().is_timeout());
    assert!(l.directory.join("destroyed").is_file());
    s.hub.release(&l).unwrap();
    until(3, || receipt()["clean"] == true);
    assert_eq!(receipt()["phase"], "returned");
    assert_eq!(post()["clean"], true);
    assert_eq!(
        client
            .delete(&format!("sessions/{sid}"))
            .unwrap_err()
            .status,
        404
    );
    assert_eq!(s.hub.capacity(actor)["free_slots"], 2);
    let uncertain = s.create(actor, "android", false);
    fs::write(uncertain.directory.join("uncertain"), "").unwrap();
    assert_eq!(
        s.hub.release(&uncertain).unwrap_err().code,
        "cleanup_uncertain"
    );
    assert_eq!(uncertain.receipt()["phase"], "quarantined");
    assert_eq!(s.hub.capacity(actor)["free_slots"], 1);
    assert_eq!(
        client.post("local/stop", Value::Null).unwrap_err().code,
        "sessions_active"
    );
}

fn mobile(c: &Client, action: &str, args: Value) -> Result<Value> {
    agent::call(
        c,
        &agent::catalog(),
        &json!({"name":format!("tapirun_{action}"),"arguments":args}),
    )
}

#[test]
fn mobile_connections_only_release_their_interactive_devices() {
    let s = Server::new(&["ios", "android"]);
    let owner = s.client();
    let (a, ga) = agent::open(&owner).unwrap();
    let (b, gb) = agent::open(&owner).unwrap();
    assert_eq!(agent::catalog().len(), 8);
    assert_eq!(
        mobile(&a, "providers", json!({})).unwrap()["capacity"]["free_slots"],
        2
    );
    assert!(mobile(&a, "create", json!({"provider":"ios","slots":3})).is_err());
    for spec in [
        json!({"provider":"ios","wait_seconds":301}),
        json!({"provider":"ios","wait_seconds":1.5}),
        json!({"provider":"vm"}),
        json!({"provider":"android","template":"invalid"}),
        json!({"provider":"ios","template":"a".repeat(32),"path":"local.app"}),
    ] {
        assert!(mobile(&a, "create", spec).is_err());
    }
    assert!(s.hub.host.sessions.lock().unwrap().is_empty());
    let sa = mobile(&a, "create", json!({"provider":"ios","live":true})).unwrap();
    let sb = mobile(&b, "create", json!({"provider":"android"})).unwrap();
    let sid = sa["id"].as_str().unwrap();
    assert_ne!(sa["id"], sb["id"]);
    assert_eq!(sa["live"]["read_only"], true);
    assert_eq!(
        mobile(&a, "providers", json!({})).unwrap()["capacity"]["free_slots"],
        0
    );
    for cmd in ["inspect", "follow", "destroy"] {
        assert_eq!(
            mobile(&b, cmd, json!({"session":sid})).unwrap_err().status,
            404
        );
    }
    assert!(a.post("local/stop", Value::Null).is_err());
    assert!(a.post("local/policy", json!({"live":false})).is_err());
    assert!(a.post("local/agents", Value::Null).is_err());
    assert!(a.post("local/console", Value::Null).is_err());
    assert!(
        a.post("local/templates", json!({"provider":"ios","name":"no"}))
            .is_err()
    );
    let c = browser();
    let access = c
        .post(format!("{}/live/access", s.origin))
        .form(&[("code", sa["live"]["code"].as_str().unwrap())])
        .send()
        .unwrap();
    let cookie = access.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let status = || {
        c.get(format!("{}/live/state", s.origin))
            .header("cookie", cookie)
            .send()
            .unwrap()
            .status()
            .as_u16()
    };
    assert_eq!(status(), 200);
    drop(ga);
    assert_eq!(status(), 401);
    assert_eq!(a.get("health").unwrap_err().status, 401);
    assert_eq!(
        owner.get(&format!("local/receipts/{sid}")).unwrap()["clean"],
        true
    );
    assert!(
        mobile(&b, "inspect", json!({}))
            .unwrap()
            .to_string()
            .contains("Lac d’Anterne")
    );
    assert_eq!(
        mobile(
            &b,
            "action",
            json!({"step":{"op":"tap","target":{"text":"Lac d’Antern"}}})
        )
        .unwrap_err()
        .code,
        "not_found"
    );
    assert!(
        mobile(&b, "inspect", json!({}))
            .unwrap()
            .to_string()
            .contains("Où partir ?")
    );
    assert_eq!(
        mobile(
            &b,
            "action",
            json!({"step":{"op":"tap","target":{"text":"Lac d’Anterne"}}})
        )
        .unwrap()["op"],
        "tap"
    );
    assert!(
        mobile(&b, "inspect", json!({}))
            .unwrap()
            .to_string()
            .contains("Ajouter aux favoris")
    );
    assert_eq!(
        mobile(&b, "destroy", json!({})).unwrap()["state"],
        "destroyed"
    );
    drop(gb);
    assert_eq!(owner.get("capacity").unwrap()["free_slots"], 2);
}

#[test]
#[ignore = "uses the system ffmpeg and ffprobe binaries"]
fn detached_mission_survives_agent_close_and_detects_modified_proof() {
    let s = Server::new(&["ios", "android"]);
    let owner = s.client();
    let (a, ga) = agent::open(&owner).unwrap();
    let m = mobile(
        &a,
        "scenario",
        json!({"providers":["ios","android"],"live":true}),
    )
    .unwrap();
    let mid = m["id"].as_str().unwrap();
    assert_eq!(m["runs"].as_array().unwrap().len(), 2);
    assert_eq!(m["live"]["read_only"], true);
    let status = || owner.get(&format!("missions/{mid}")).unwrap();
    until(2, || status()["runs"][0]["phase"] == "testing");
    drop(ga);
    let (b, _gb) = agent::open(&owner).unwrap();
    assert_eq!(
        mobile(&b, "follow", json!({"mission":mid}))
            .unwrap_err()
            .status,
        404
    );
    assert_eq!(
        mobile(&b, "results", json!({"mission":mid}))
            .unwrap_err()
            .code,
        "mission_active"
    );
    until(60, || status()["closed"] == true);
    let report = mobile(&b, "results", json!({})).unwrap();
    assert_eq!(report["id"], mid);
    assert_eq!(report["clean"], true);
    for run in report["runs"].as_array().unwrap() {
        assert_eq!(
            run["passed"], true,
            "{} {} {}",
            run["provider"], run["error"], run["diagnostic"]
        );
        assert_eq!(run["steps"].as_array().unwrap().len(), 24);
    }
    assert_eq!(report["passed"], true, "{}", report["issues"]);
    let root = s.temp.path().to_owned();
    drop(_gb);
    drop(b);
    let r = &report["runs"][0];
    let receipt = root
        .join("results")
        .join(r["id"].as_str().unwrap())
        .join("receipt.json");
    let original = read_json(&receipt).unwrap();
    let mut modified = original.clone();
    modified["steps"][22]["matched"]["label"] = json!("Another favorite");
    store(&receipt, &modified).unwrap();
    assert_eq!(
        proof::review(&root, Some(mid)).unwrap_err().code,
        "integrity_error"
    );
    store(&receipt, &original).unwrap();
    assert_eq!(proof::review(&root, None).unwrap(), report);
    fs::write(r["video_path"].as_str().unwrap(), b"changed").unwrap();
    let changed = proof::review(&root, None).unwrap();
    assert_eq!(changed["complete"], false);
    assert_eq!(changed["passed"], false);
    assert_eq!(changed["issues"][0]["error"], "integrity_error");
}

pub(super) fn own_app(platforms: Option<&str>) -> Vec<u8> {
    use std::io::Write;
    let mut info = json!({"CFBundleIdentifier":OWN_APP,"CFBundleExecutable":"Own"});
    if let Some(p) = platforms {
        info["CFBundleSupportedPlatforms"] = json!([p]);
    }
    let mut plist = Vec::new();
    plist::to_writer_xml(&mut plist, &info).unwrap();
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in [("Info.plist", plist.as_slice()), ("Own", b"synthetic")] {
        zip.start_file(
            format!("Own.app/{name}"),
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        zip.write_all(data).unwrap();
    }
    zip.finish().unwrap().into_inner()
}
pub(super) fn own_plan() -> Value {
    json!({"scenario":{"bundle":OWN_APP,"steps":[
        {"op":"wait","target":{"text":"Où partir ?"}},
        {"op":"tap","target":{"text":"Lac d’Anterne"}},
        {"op":"tap","target":{"text":"Préparer ma sortie"}},
        {"op":"type","text":"hidden words","sensitive":true},
        {"op":"wait","target":{"identifier":"Increment"}},
        {"op":"wait","target":{"text":"1 MARCHEURS"}},
        {"op":"screenshot"}]},"pace_ms":0})
}
fn offer(s: &Server, token: &str, key: &str, spec: &Value, app: &[u8]) -> (u16, Value) {
    let mut body = spec.to_string().into_bytes();
    let size = body.len();
    body.extend(app);
    let r = browser()
        .post(format!("{}/v1/local/missions", s.origin))
        .bearer_auth(token)
        .header("x-plan-bytes", size)
        .header("idempotency-key", key)
        .body(body)
        .send()
        .unwrap();
    (r.status().as_u16(), r.json().unwrap())
}
fn entries(root: &Path, folder: &str) -> usize {
    fs::read_dir(root.join(folder)).unwrap().count()
}
fn copy(from: &Path, to: &Path) {
    private_dir(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let path = entry.unwrap().path();
        let dest = to.join(path.file_name().unwrap());
        if path.is_dir() {
            copy(&path, &dest);
        } else {
            // Receipts are replaced while we read. Their temporary files vanish.
            let _ = fs::copy(path, dest);
        }
    }
}

#[test]
#[ignore = "uses the system ffmpeg and ffprobe binaries"]
fn own_app_missions_keep_their_evidence_after_the_client_is_gone() {
    let s = Server::new(&["ios"]);
    let root = s.temp.path();
    let owner = s.client();
    let (a, session) = agent::open(&owner).unwrap();
    let app = root.join("Own.zip");
    fs::write(&app, own_app(Some("iPhoneSimulator"))).unwrap();
    let start = |scenario: &Value| {
        let m = mobile(
            &a,
            "scenario",
            json!({"path":app,"scenario":scenario,"live":true}),
        )
        .unwrap();
        assert_eq!(m["live"]["read_only"], true);
        assert_eq!(m["runs"][0]["app"], OWN_APP);
        m["id"].as_str().unwrap().to_owned()
    };
    let plan = own_plan();
    let good = start(&plan["scenario"]);
    let mut wrong = plan["scenario"].clone();
    wrong["steps"][5]["target"]["text"] = json!("7 marcheurs");
    wrong["steps"][5]["timeout"] = json!(0.2);
    let bad = start(&wrong);
    drop(session);
    let result = mission::follow(&owner, &good).unwrap();
    assert_eq!(result["passed"], true, "{result}");
    assert_eq!(result["complete"], true);
    assert_eq!(result["clean"], true);
    let run = &result["runs"][0];
    assert_eq!(run["app"], OWN_APP);
    assert_eq!(run["steps"].as_array().unwrap().len(), 7);
    assert_eq!(run["build_sha256"], digest(fs::read(&app).unwrap()));
    let files = root
        .join("results")
        .join(run["id"].as_str().unwrap())
        .join("files");
    for file in fs::read_dir(&files).unwrap() {
        let data = fs::read(file.unwrap().path()).unwrap();
        assert!(!data.windows(12).any(|w| w == b"hidden words"));
    }
    let failure = mission::follow(&owner, &bad).unwrap();
    assert_eq!(failure["passed"], false);
    assert_eq!(failure["complete"], true, "{}", failure["issues"]);
    assert_eq!(failure["clean"], true);
    let run = &failure["runs"][0];
    assert_eq!(run["error"]["code"], "not_found");
    assert_eq!(run["diagnostic"]["step"], 6);
    assert!(Path::new(run["report_path"].as_str().unwrap()).is_file());
    assert!(Path::new(run["video_path"].as_str().unwrap()).is_file());
    assert_eq!(entries(root, "uploads"), 0);
    assert_eq!(owner.get("capacity").unwrap()["free_slots"], 2);
    assert_eq!(proof::review(root, Some(&good)).unwrap(), result);
    let saved = files.join(proof::SCENARIO);
    let shorter = fs::read_to_string(&saved)
        .unwrap()
        .replace("1 MAR", "2 MAR");
    fs::write(saved, shorter).unwrap();
    let changed = proof::review(root, Some(&good)).unwrap();
    assert_eq!(changed["passed"], false);
    assert_eq!(changed["issues"][0]["error"], "incomplete_scenario");
}

#[test]
fn a_missing_label_is_explained_without_showing_a_secret() {
    let s = Server::new(&["ios"]);
    let lease = Lease::new(
        s.temp.path(),
        Binding::new(&s.hub.cfg, &s.hub.cfg.id, "ios", None).unwrap(),
        false,
    )
    .unwrap();
    s.hub
        .reserve(&lease, json!({"provider":"ios","demo":true}), false)
        .unwrap();
    let call = |op: &str, data: Value| s.hub.operate(&lease, op, data, Bytes::new());
    call("demo-install", Value::Null).unwrap();
    for step in [
        json!({"op":"tap","target":{"text":"Lac d’Anterne"}}),
        json!({"op":"tap","target":{"text":"Préparer ma sortie"}}),
        json!({"op":"type","text":"Camille","sensitive":true}),
        json!({"op":"tap","target":{"text":"Créer ma liste"}}),
    ] {
        call("actions", step).unwrap();
    }
    // The app now shows a title that repeats the private name.
    let wait = |target: Value| {
        call("actions", json!({"op":"wait","timeout":0,"target":target})).unwrap_err()
    };
    let error = wait(json!({"text":"Gourdes"}));
    let seen = "Visible labels: “Gourde”, “0 / 12 équipements”. Inspect or scroll first.";
    assert_eq!((error.code.as_str(), error.status), ("not_found", 404));
    assert_eq!(error.message, format!("“Gourdes” is not on screen. {seen}"));
    let report = call("report", Value::Null).unwrap();
    let html = fs::read_to_string(
        lease
            .directory
            .join("files")
            .join(report["artifact"]["name"].as_str().unwrap()),
    )
    .unwrap();
    assert!(html.contains("<h2>Element not found</h2>") && !html.contains("App failure"));
    assert!(html.contains("<p class=info>fr.sentiers.carnet · iOS"));
    assert!(!html.contains("Camille"));
    assert_eq!(lease.receipt()["category"], "application");
    assert_eq!(
        wait(json!({"text":"camille ","role":"button"})).message,
        format!("The target with role “button” is not on screen. {seen}")
    );
    s.hub.release(&lease).unwrap();
}

#[test]
fn an_unknown_mission_says_how_to_list_the_known_ones() {
    let s = Server::new(&["ios"]);
    let root = s.temp.path().to_str().unwrap();
    let review = |id: Option<&str>| {
        let line = ["tapirun", "--local-profile", root, "local", "review"];
        let args = <Args as clap::Parser>::try_parse_from(line.into_iter().chain(id)).unwrap();
        let crate::Command::Local(command) = &args.command else {
            panic!("expected local")
        };
        let error = command.execute(&args).err().unwrap();
        (error.code, error.message)
    };
    let list = format!("List missions with 'tapirun --local-profile {root} mission list'.");
    assert_eq!(
        review(Some("deadbeef")),
        (
            "session_required".into(),
            format!("Unknown mission “deadbeef”. {list}")
        )
    );
    let absent = "a".repeat(32);
    assert_eq!(
        review(Some(&absent)),
        (
            "not_found".into(),
            format!("Unknown mission “{absent}”. {list}")
        )
    );
    assert!(
        review(None)
            .1
            .starts_with("No mission in this profile yet.")
    );
    // A known mission with damaged evidence is another problem.
    let index = s
        .temp
        .path()
        .join("missions")
        .join(format!("{absent}.json"));
    store(&index, &json!({"id":"other"})).unwrap();
    assert_eq!(review(Some(&absent)).0, "integrity_error");
}

#[test]
fn own_apps_are_refused_before_any_reservation() {
    let s = Server::new(&["ios", "android"]);
    let root = s.temp.path();
    let valid = own_app(Some("iPhoneSimulator"));
    let spec = json!({"providers":["ios"],"plan":own_plan()});
    let with = |pointer: &str, value: Value| {
        let mut changed = spec.clone();
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        changed.pointer_mut(parent).unwrap()[key] = value;
        changed
    };
    for (spec, app, code, reason) in [
        (
            spec.clone(),
            own_app(None),
            "invalid_app",
            "CFBundleSupportedPlatforms",
        ),
        (
            spec.clone(),
            own_app(Some("iPhoneOS")),
            "wrong_platform",
            "iPhoneSimulator",
        ),
        (
            spec.clone(),
            b"not an archive".to_vec(),
            "invalid_app",
            "ZIP",
        ),
        (
            with("/providers", json!(["android"])),
            valid.clone(),
            "invalid_app",
            "AndroidManifest",
        ),
        (
            with("/plan/scenario/bundle", json!("test.other")),
            valid.clone(),
            "wrong_application",
            OWN_APP,
        ),
        (
            with("/plan/scenario/steps", json!([{"op":"fly"}])),
            valid.clone(),
            "invalid_arguments",
            "Step 1",
        ),
        (
            with("/plan/pace_ms", json!(5001)),
            valid.clone(),
            "invalid_arguments",
            "pace",
        ),
        (
            with("/plan", Value::Null),
            valid.clone(),
            "invalid_arguments",
            "scenario",
        ),
        (
            with("/providers", json!(["ios", "android"])),
            valid.clone(),
            "invalid_request",
            "",
        ),
        (
            with("/template", json!("a".repeat(32))),
            valid.clone(),
            "invalid_request",
            "",
        ),
        (
            with("/regression", json!(true)),
            valid.clone(),
            "invalid_request",
            "",
        ),
        (
            with("/settle_seconds", json!(121)),
            valid.clone(),
            "invalid_request",
            "",
        ),
        (
            with("/device", json!({"provider":"android"})),
            valid.clone(),
            "invalid_request",
            "",
        ),
        (
            with(
                "/device",
                json!({"provider":"ios","template":"a".repeat(32)}),
            ),
            valid.clone(),
            "invalid_request",
            "",
        ),
    ] {
        let (status, reply) = offer(&s, &s.token, "", &spec, &app);
        assert!((400..500).contains(&status), "{reply}");
        assert_eq!(reply["error"]["code"], code, "{reply}");
        let message = reply["error"]["message"].as_str().unwrap();
        assert!(message.contains(reason), "{message}");
    }
    assert!(s.client().post("local/missions", spec).is_err());
    // The agent tool applies the same rules before it sends anything.
    let app = root.join("Own.zip");
    fs::write(&app, own_app(None)).unwrap();
    let (a, _session) = agent::open(&s.client()).unwrap();
    let scenario = &own_plan()["scenario"];
    for (args, code) in [
        (json!({"path":app,"scenario":scenario}), "invalid_app"),
        (
            json!({"path":app,"scenario":scenario,"providers":["android"]}),
            "wrong_platform",
        ),
        (
            json!({"path":app,"scenario":scenario,"session":"a".repeat(32)}),
            "invalid_request",
        ),
        (json!({"path":app}), "invalid_arguments"),
    ] {
        assert_eq!(mobile(&a, "scenario", args).unwrap_err().code, code);
    }
    let create = json!({"provider":"ios","path":app});
    assert_eq!(
        mobile(&a, "create", create).unwrap_err().code,
        "invalid_app"
    );
    for folder in ["results", "missions", "requests", "uploads"] {
        assert_eq!(entries(root, folder), 0, "{folder}");
    }
}

#[test]
fn own_app_submission_survives_a_lost_reply_and_a_killed_service() {
    use std::io::Write;
    let s = Server::new(&["ios"]);
    let root = s.temp.path();
    let owner = s.client();
    // Keep the build waiting for a device.
    guard(&s.hub.admission.ledger).memory.state = Pressure::PauseBoots;
    let agents = [(); 2].map(|_| owner.post("local/agents", Value::Null).unwrap());
    let [a, b] = agents.each_ref().map(|v| v["token"].as_str().unwrap());
    let app = own_app(Some("iPhoneSimulator"));
    let spec = json!({"providers":["ios"],"plan":own_plan()});
    let plan = spec.to_string();
    let mut raw = std::net::TcpStream::connect(s.origin.trim_start_matches("http://")).unwrap();
    write!(raw, "POST /v1/local/missions HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer {a}\r\nIdempotency-Key: once\r\nX-Plan-Bytes: {}\r\nContent-Length: {}\r\n\r\n{plan}", plan.len(), plan.len() + app.len()).unwrap();
    raw.write_all(&app).unwrap();
    until(5, || entries(root, "requests") == 1);
    drop(raw);
    let (status, first) = offer(&s, a, "once", &spec, &app);
    assert_eq!(status, 200, "{first}");
    let mid = first["id"].as_str().unwrap();
    assert_eq!(first["runs"][0]["total"], 7);
    assert_eq!(offer(&s, a, "once", &spec, &app).1["id"], mid);
    let mut other = app.clone();
    other.extend(b"changed");
    let (_, conflict) = offer(&s, a, "once", &spec, &other);
    assert_eq!(conflict["error"]["code"], "idempotency_conflict");
    assert_eq!(entries(root, "results"), 1);
    assert_eq!(entries(root, "uploads"), 1);
    // Another agent can neither read it nor learn that its key was used.
    let sid = first["runs"][0]["session"].as_str().unwrap();
    for path in [format!("missions/{mid}"), format!("local/receipts/{sid}")] {
        let get = |token: &str| {
            browser()
                .get(format!("{}/v1/{path}", s.origin))
                .bearer_auth(token)
                .send()
                .unwrap()
                .status()
        };
        assert_eq!((get(a).as_u16(), get(b).as_u16()), (200, 404));
    }
    let (_, separate) = offer(&s, b, "once", &spec, &app);
    assert_ne!(separate["id"], mid);
    let killed = |stage: &str| {
        let disk = tempfile::tempdir().unwrap();
        let root = disk.path().join("profile");
        copy(s.temp.path(), &root);
        let host = super::fixture::host(&root, &s.hub.cfg, &["ios"]);
        let next = super::service::Hub::new(root.clone(), s.hub.cfg.clone(), s.token.clone(), host)
            .unwrap();
        assert_eq!(entries(&root, "uploads"), 0, "{stage}");
        let m = next.mission(&next.cfg.id, mid).unwrap();
        assert_eq!(m["closed"], true, "{stage}");
        assert_eq!(m["state"], "failed", "{stage}");
        assert_eq!(m["clean"], true, "{stage}");
        assert_eq!(m["runs"][0]["error"]["code"], "interrupted", "{stage}");
        let report = next.result(&next.cfg.id, mid).unwrap();
        assert_eq!(report["passed"], false, "{stage}");
        assert_eq!(report["complete"], false, "{stage}");
        if stage == "testing" {
            let run = &report["runs"][0];
            assert_eq!(run["error"]["code"], "interrupted");
            assert!(run["steps"].is_null());
            assert_eq!(report["issues"][0]["error"], "interrupted");
            assert!(report["verified"].as_u64().unwrap() > 0);
            let files = proof::listing(&next, &next.cfg.id, sid).unwrap();
            let screen = files["artifacts"]
                .as_array()
                .unwrap()
                .iter()
                .find_map(|f| f["name"].as_str().filter(|n| n.starts_with("screen-")))
                .unwrap();
            let dir = root.join("results").join(sid);
            fs::write(dir.join("files").join(screen), b"changed").unwrap();
            let changed = next.result(&next.cfg.id, mid).unwrap();
            let issues = changed["issues"].as_array().unwrap();
            assert!(
                issues.iter().any(|issue| {
                    issue["error"] == "integrity_error" && issue["file"] == screen
                })
            );
            // A recovered run can never use the checkpoint to claim success.
            let path = dir.join("receipt.json");
            let mut forged = read_json(&path).unwrap();
            forged["passed"] = json!(true);
            store(&path, &forged).unwrap();
            assert_eq!(
                next.result(&next.cfg.id, mid).unwrap_err().code,
                "integrity_error"
            );
        }
        assert_eq!(next.capacity(&next.cfg.id)["free_slots"], 2);
        assert!(next.host.sessions.lock().unwrap().is_empty());
    };
    killed("waiting");
    guard(&s.hub.admission.ledger).memory.state = Pressure::Normal;
    s.hub.admission.wake.notify_all();
    // Interrupt after the screenshot has written an intermediate manifest.
    // Catching the start of "testing" alone usually misses this checkpoint.
    until(5, || {
        let run = s.hub.receipt(&s.hub.cfg.id, sid).unwrap();
        run["phase"] == "testing" && run["manifest_sha256"].is_string()
    });
    killed("testing");
    until(60, || {
        s.hub.mission(&s.hub.cfg.id, mid).unwrap()["closed"] == true
            && s.hub
                .mission(&s.hub.cfg.id, separate["id"].as_str().unwrap())
                .unwrap()["closed"]
                == true
    });
    assert_eq!(entries(root, "uploads"), 0);
    assert_eq!(s.hub.capacity(&s.hub.cfg.id)["free_slots"], 2);
}

#[test]
fn prepared_state_is_invalidated_by_project_model_os_profile_hash_and_age() {
    let s = Server::new(&["ios", "android"]);
    let c = s.client();
    let make = || c.post("local/templates", json!({"name":"clean","provider":"ios"}));
    let created = make().unwrap();
    let tid = created["id"].as_str().unwrap();
    assert!(created.get("device").is_none());
    let booked = || {
        std::fs::read_dir(s.temp.path().join("results"))
            .unwrap()
            .count()
    };
    let before = booked();
    assert_eq!(make().unwrap_err().code, "template_exists");
    assert_eq!(booked(), before, "a duplicate model must not boot a device");
    let model = s.temp.path().join("templates").join(tid).join("model.json");
    let initial = read_json(&model).unwrap();
    let (a, guard) = agent::open(&c).unwrap();
    let session = mobile(
        &a,
        "create",
        json!({"provider":"ios","template":tid,"wait_seconds":0}),
    )
    .unwrap();
    assert_eq!(session["prewarmed"], true);
    assert_eq!(mobile(&a, "follow", json!({})).unwrap()["template"], tid);
    assert_eq!(
        mobile(&a, "destroy", json!({})).unwrap()["state"],
        "destroyed"
    );
    drop(guard);
    let run = || {
        let lease = Lease::new(
            s.temp.path(),
            Binding::new(&s.hub.cfg, &s.hub.cfg.id, "ios", None).unwrap(),
            false,
        )
        .unwrap();
        s.hub.reserve(
            &lease,
            json!({"provider":"ios","template":tid,"demo":true}),
            false,
        )?;
        Ok::<_, Error>(lease)
    };
    for (field, val) in [
        ("org", json!("other")),
        ("project", json!("other")),
        ("version", json!(0)),
        ("provider", json!("android")),
        ("os", json!("next")),
        ("os_version", json!("future")),
        ("model", json!("other")),
        ("sha256", json!("changed")),
        ("synthetic", json!(false)),
        ("expires", json!(now() - 0.1)),
    ] {
        let mut bad = initial.clone();
        bad[field] = val;
        store(&model, &bad).unwrap();
        let err = run().err().unwrap();
        assert_eq!(
            err.code,
            if matches!(field, "org" | "project") {
                "not_found"
            } else {
                "stale_template"
            }
        );
        assert_eq!(s.hub.capacity(&s.hub.cfg.id)["free_slots"], 2);
    }
    store(&model, &initial).unwrap();
    let remove = || c.delete(&format!("local/templates/{tid}"));
    for _ in 0..2 {
        let l = run().unwrap();
        assert_eq!(remove().unwrap_err().code, "template_busy");
        s.hub
            .operate(&l, "demo-install", Value::Null, Bytes::new())
            .unwrap();
        let inspect = || {
            s.hub
                .operate(&l, "inspect", json!({}), Bytes::new())
                .unwrap()
                .to_string()
        };
        assert!(inspect().contains("Où partir ?"));
        for text in ["Lac d’Anterne", "Ajouter aux favoris"] {
            s.hub
                .operate(
                    &l,
                    "actions",
                    json!({"op":"tap","target":{"text":text}}),
                    Bytes::new(),
                )
                .unwrap();
        }
        assert!(inspect().contains("Retirer des favoris"));
        s.hub.release(&l).unwrap();
    }
    assert_eq!(remove().unwrap()["removed"], true);
    assert!(run().is_err());
}

#[cfg(any(feature = "live-web", tapirun_embedded_kit))]
#[test]
#[ignore = "uses the Rust acceptance harness and isolated headless Chrome"]
fn headless_viewer_follows_liveness_without_device_input() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU8, Ordering};
    let s = Server::new(&[]);
    let actor = &s.hub.cfg.id;
    let a = manual(&s, actor, "ios");
    let b = manual(&s, actor, "android");
    for l in [&a, &b] {
        l.change(json!({"app":"Sentiers"})).unwrap();
    }
    let mut link = s
        .hub
        .issue_viewer(actor, &json!({"sessions":[a.id(),b.id()]}))
        .unwrap();
    link["url"] = json!(format!("{}/live", s.origin));
    link["console"] = s.hub.console_ticket().unwrap();
    let frame = |shift: u32| {
        let img = image::RgbImage::from_fn(380, 840, |x, y| {
            let stripe = ((x + shift + y / 2) / 38).is_multiple_of(2);
            image::Rgb(if stripe {
                [25, 104, 89]
            } else {
                [245, 212, 137]
            })
        });
        let mut bytes = Vec::new();
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut bytes, 78)
            .encode_image(&img)
            .unwrap();
        Bytes::from(bytes)
    };
    let frames = [frame(0), frame(24)];
    let mut child = Command::new(std::env::var_os("TAPIRUN_WEB_TEST").expect("TAPIRUN_WEB_TEST"))
        .arg("browser-fixture")
        .arg("--out")
        .arg(std::env::var_os("TAPIRUN_BROWSER_OUT").expect("TAPIRUN_BROWSER_OUT"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let output = BufReader::new(child.stdout.take().unwrap());
    writeln!(input, "{link}").unwrap();
    let mode = AtomicU8::new(0);
    thread::scope(|scope| {
        scope.spawn(|| {
            let mut n = 0;
            let deadline = Instant::now() + Duration::from_secs(60);
            while Instant::now() < deadline {
                match mode.load(Ordering::Acquire) {
                    0 => {
                        a.feed.progress(
                            4,
                            24,
                            "tap",
                            Some(&json!({"size":[380,840],"x":90,"y":240})),
                        );
                        b.feed.progress(9, 24, "type", None);
                        a.feed.publish(frames[n % 2].clone(), "live").unwrap();
                        b.feed.publish(frames[1 - n % 2].clone(), "live").unwrap();
                        n += 1;
                    }
                    1 => {
                        a.feed.beat();
                        b.feed.beat();
                    }
                    2 => (),
                    _ => break,
                }
                thread::sleep(Duration::from_millis(60));
            }
        });
        for line in output.lines() {
            let line = line.unwrap();
            match line.as_str() {
                "fixed" => mode.store(1, Ordering::Release),
                "silence" => mode.store(2, Ordering::Release),
                "motion" => mode.store(0, Ordering::Release),
                "revoke" => {
                    s.hub.revoke_viewers(actor, a.id()).unwrap();
                }
                "done" => break,
                _ => panic!("invalid fixture event"),
            }
            writeln!(input, "ok").unwrap();
        }
        mode.store(3, Ordering::Release);
    });
    let status = child.wait().unwrap();
    assert!(status.success(), "{status}");
    for l in [a, b] {
        assert_eq!(l.receipt()["steps"], Value::Null);
        s.hub.release(&l).unwrap();
    }
}

#[test]
fn inventory_login_is_single_use_and_audience_scoped_even_between_tabs() {
    let s = Server::new(&[]);
    let owner = &s.hub.cfg.id;
    let a = manual(&s, owner, "ios");
    let b = manual(&s, owner, "android");
    let http = browser();
    let code = s.client().post("local/console", Value::Null).unwrap();
    let url = |path: &str| format!("{}/console/{path}", s.origin);
    let access = || {
        http.post(url("access"))
            .header("origin", &s.origin)
            .form(&[("code", &code["code"])])
            .send()
            .unwrap()
    };
    let login = access();
    assert_eq!(login.status(), 303);
    let cookie = login.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    assert_eq!(access().status(), 401);
    let get = |url: &str, cookie: &str| http.get(url).header("cookie", cookie).send().unwrap();
    let page = get(&url(""), cookie).text().unwrap();
    assert!(page.contains(a.id()) && page.contains(b.id()) && page.contains("&lt;Sentiers&gt;"));
    assert!(!page.contains(&s.token));
    assert_eq!(
        get(&format!("{}/live/state", s.origin), cookie).status(),
        401
    );
    let watch = |session: &str| {
        http.post(url("watch"))
            .header("cookie", cookie)
            .form(&[("session", session)])
    };
    assert_eq!(watch(a.id()).send().unwrap().status(), 403);
    assert_eq!(
        watch(a.id())
            .header("origin", "http://elsewhere.test")
            .send()
            .unwrap()
            .status(),
        403
    );
    let select = |id: &str| {
        let r = watch(id).header("origin", &s.origin).send().unwrap();
        assert_eq!(r.status(), 303);
        let location = r.headers()["location"].to_str().unwrap();
        assert!(location.starts_with("/live/v/") && !location.contains(id));
        let path = format!("{}{}state", s.origin, location);
        let value = r.headers()["set-cookie"].to_str().unwrap();
        assert!(value.contains(&format!("Path={location};")));
        (path, value.split(';').next().unwrap().to_string())
    };
    let (first, ca) = select(a.id());
    let (second, cb) = select(b.id());
    assert_ne!(first, second);
    assert_eq!(
        get(&first, &ca).json::<Value>().unwrap()["runs"][0]["id"],
        a.id()
    );
    assert_eq!(get(&first, &cb).status(), 401);
    assert_eq!(get(&second, &ca).status(), 401);
    assert_eq!(get(&url(""), &ca).status(), 401);
    assert_eq!(get(&format!("{}/v1/hosts", s.origin), cookie).status(), 401);
    s.hub.revoke_viewers(owner, a.id()).unwrap();
    assert_eq!(get(&first, &ca).status(), 401);
    assert_eq!(get(&second, &cb).status(), 200);
    let independent = subscribe(&s, &http, owner, json!([b.id()]));
    s.client().delete("local/console").unwrap();
    assert_eq!(get(&second, &cb).status(), 401);
    assert_eq!(get(&url(""), cookie).status(), 401);
    assert_eq!(
        get(&format!("{}/live/state", s.origin), &independent).status(),
        200
    );
}
