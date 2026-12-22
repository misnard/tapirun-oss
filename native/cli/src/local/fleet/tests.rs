use super::super::fixture::{self, Server, until};
use super::*;
use reqwest::{Method, blocking::Client as Http};
use std::sync::atomic::{AtomicBool, Ordering};
use std::{fs, thread};

fn http() -> Http {
    Http::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap()
}
struct Paired {
    id: String,
    secret: String,
    signer: signing::Signer,
    base: String,
    instance: String,
    peer: Arc<client::Remote>,
    root: tempfile::TempDir,
}
impl Paired {
    fn new(s: &Server, provider: &str, live: bool) -> Self {
        let mut cfg = s.hub.cfg.clone();
        cfg.provider = provider.into();
        cfg.slots = 1;
        cfg.live = live;
        let root = tempfile::tempdir().unwrap();
        for dir in ["cache", "results", "returns"] {
            private_dir(&root.path().join(dir)).unwrap();
        }
        let inv = s
            .hub
            .invite(&json!({"provider":provider,"slots":1}))
            .unwrap();
        let secret = key().unwrap();
        let token = inv["invite"].as_str().unwrap();
        let controller = signing::read_key(&inv["controller_key"]).unwrap();
        let fields = json!({"version":2,"org":cfg.id,"project":cfg.project,"provider":provider,"slots":1,"public_key":signing::public(&secret).unwrap()});
        let join = |data: &Value, key: &str| {
            signing::Signer::new(key, controller)
                .unwrap()
                .prepare(
                    http()
                        .post(format!("{}/v1/private/worker/join", s.origin))
                        .json(data),
                )
                .unwrap()
                .send()
                .unwrap()
        };
        assert_eq!(join(&fields, "bad").status(), 401);
        let mut excessive = fields.clone();
        excessive["slots"] = json!(2);
        assert_eq!(join(&excessive, token).status(), 403);
        let accepted = join(&fields, token)
            .error_for_status()
            .unwrap()
            .json::<Value>()
            .unwrap();
        let wid = accepted["id"].as_str().unwrap().to_string();
        assert_eq!(join(&fields, token).status(), 401);
        let saved = fs::read_to_string(s.temp.path().join("workers.json")).unwrap();
        assert!(!saved.contains(&secret) && !saved.contains(token));
        let state = json!({"controller_key":controller,"signing_secret":secret,"id":wid,"controller":s.origin});
        let peer =
            client::Remote::new(fixture::host(root.path(), &cfg, &[provider]), &state).unwrap();
        let base = format!("{}/v1/private/worker/{wid}", s.origin);
        Self {
            id: wid,
            signer: signing::Signer::new(&secret, controller).unwrap(),
            secret,
            base,
            instance: id().unwrap(),
            peer,
            root,
        }
    }
    fn post(&self, path: &str, data: &Value) -> Result<Value> {
        self.signer
            .json(http().post(format!("{}/{path}", self.base)).json(data))
    }
    fn poll(&self) -> Value {
        self.post("pull",&json!({"instance":self.instance,"memory":"normal","catalog":{"ios":[{"id":"test","models":[{"id":"a"}]}]},"live":true})).unwrap()
    }
    fn start(&self, s: &Server) -> Running {
        let flag = Arc::new(AtomicBool::new(false));
        let stop = flag.clone();
        let peer = self.peer.clone();
        let thread = thread::spawn(move || peer.listen(stop));
        until(3, || {
            guard(&s.hub.fleet.registry).online(&self.id).is_some()
        });
        Running {
            flag,
            thread: Some(thread),
        }
    }
}
struct Running {
    flag: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<Result<()>>>,
}
impl Drop for Running {
    fn drop(&mut self) {
        self.flag.store(true, Ordering::Release);
        let result = self.thread.take().unwrap().join().unwrap();
        if !thread::panicking() {
            result.unwrap();
        }
    }
}

#[test]
fn worker_proofs_are_single_use_and_bound_to_the_exact_request() {
    let s = Server::new(&[]);
    let p = Paired::new(&s, "ios", true);
    let url = format!("{}/leave", p.base);
    let request = || http().post(&url).json(&json!({"instance":p.instance}));
    let signed = || p.signer.prepare(request()).unwrap();
    let original = signed();
    let copy = original.try_clone().unwrap();
    let wire = copy.try_clone().unwrap().build().unwrap();
    assert!(!wire.headers().contains_key("authorization"));
    assert!(
        wire.headers()
            .values()
            .all(|v| !v.to_str().unwrap().contains(&p.secret))
    );
    assert!(!String::from_utf8_lossy(wire.body().unwrap().as_bytes().unwrap()).contains(&p.secret));
    assert_eq!(original.send().unwrap().status(), 200);
    assert_eq!(copy.send().unwrap().status(), 401);
    assert_eq!(
        request().bearer_auth(&p.secret).send().unwrap().status(),
        401
    );
    assert_eq!(signed().body("{}").send().unwrap().status(), 401);
    assert_eq!(signed().header("x-offset", 1).send().unwrap().status(), 401);
    let (client, req) = signed().build_split();
    let mut req = req.unwrap();
    req.url_mut()
        .set_path(&format!("/v1/private/worker/{}/pull", p.id));
    assert_eq!(client.execute(req).unwrap().status(), 401);
    let waiting = signed();
    s.hub.detach(&p.id).unwrap();
    assert_eq!(waiting.send().unwrap().status(), 401);
}

#[test]
fn worker_checks_controller_before_sharing_any_payload() {
    let s = Server::new(&[]);
    let p = Paired::new(&s, "ios", true);
    let other = Server::new(&[]);
    let wrong = http()
        .post(format!("{}/v1/private/worker/{}/pull", other.origin, p.id))
        .json(&json!({"catalog":"private"}));
    assert_eq!(p.signer.prepare(wrong).unwrap_err().code, "unauthorized");
    let legacy: Identity = serde_json::from_value(
        json!({"provider":"ios","slots":1,"hash":digest(&p.secret),"joined":1}),
    )
    .unwrap();
    guard(&s.hub.fleet.registry)
        .saved
        .insert(p.id.clone(), legacy);
    assert_eq!(p.post("pull", &json!({})).unwrap_err().status, 401);
    s.hub.detach(&p.id).unwrap();
}

#[test]
fn quota_identity_retry_disconnect_and_return_receipt() {
    let s = Server::new(&[]);
    let c = s.client();
    assert_eq!(
        s.hub
            .invite(&json!({"provider":"ios","slots":3}))
            .unwrap_err()
            .code,
        "owner_limit"
    );
    let p = Paired::new(&s, "ios", true);
    let worker = p.start(&s);
    assert_eq!(c.get("hosts").unwrap()["hosts"][0]["slots"], 1);
    assert_eq!(
        c.get("capacity").unwrap()["can_start"],
        json!({"ios":true,"android":false})
    );
    assert_eq!(
        p.post("pull", &json!({"instance":p.instance,"memory":"normal"}))
            .unwrap_err()
            .code,
        "worker_busy"
    );
    assert_eq!(
        http()
            .get(format!("{}/v1/sessions", s.origin))
            .bearer_auth(&p.secret)
            .send()
            .unwrap()
            .status(),
        401
    );
    let spec = json!({"provider":"ios","host":p.id});
    let key = "preserve-this-claim";
    let created = c.create(&spec, false, Some(key)).unwrap();
    let sid = created["id"].as_str().unwrap();
    assert_eq!(c.get("capacity").unwrap()["can_start"]["ios"], false);
    assert_eq!(c.create(&spec, false, Some(key)).unwrap()["id"], sid);
    assert_eq!(c.create(&spec, false, None).unwrap_err().status, 429);
    assert_eq!(s.hub.detach(&p.id).unwrap_err().code, "worker_busy");
    let agent = &s.hub.cfg.id;
    let lease = s.hub.lookup(agent, sid).unwrap();
    s.hub
        .operate(&lease, "demo-install", Value::Null, Bytes::new())
        .unwrap();
    assert!(
        s.hub
            .operate(&lease, "inspect", json!({}), Bytes::new())
            .unwrap()
            .to_string()
            .contains("Lac d’Anterne")
    );
    assert_eq!(
        fs::read_dir(p.root.path().join("results")).unwrap().count(),
        1
    );
    // Stop the outbound connection before the controller receives the return.
    drop(worker);
    assert!(
        p.root
            .path()
            .join("results")
            .join(sid)
            .join("destroyed")
            .exists()
    );
    assert_eq!(s.hub.release(&lease).unwrap_err().code, "cleanup_uncertain");
    assert_eq!(lease.receipt()["phase"], "quarantined");
    assert_eq!(s.hub.capacity(agent)["quarantined"], 1);
    let fake = json!({"binding":{ "org":s.hub.cfg.id,"project":s.hub.cfg.project,"owner":agent,"sid":sid,"mission":sid,"run":id().unwrap(),"attempt":1,"provider":"ios"},"clean":true});
    assert_eq!(p.post("returned", &fake).unwrap_err().status, 403);
    let restarted = p.start(&s);
    until(4, || s.hub.receipt(agent, sid).unwrap()["clean"] == true);
    assert_eq!(s.hub.capacity(agent)["free_slots"], 2);
    assert_eq!(
        p.post("returned", &json!({"binding":lease.binding,"clean":true}))
            .unwrap()["closed"],
        true
    );
    assert_eq!(s.hub.receipt(agent, sid).unwrap()["phase"], "returned");
    assert!(c.destroy(sid).is_err());
    drop(restarted);
    s.hub.detach(&p.id).unwrap();
    assert_eq!(p.post("pull", &json!({})).unwrap_err().status, 401);
}

#[test]
fn lost_ack_claim_is_unique_and_interrupted_upload_is_not_published() {
    let s = Server::new(&[]);
    let p = Paired::new(&s, "ios", true);
    let other = Paired::new(&s, "ios", true);
    p.poll();
    let b = Binding::new(&s.hub.cfg, &s.hub.cfg.id, "ios", None).unwrap();
    let lease = Lease::new(s.temp.path(), b, false).unwrap();
    let payload = b"private evidence";
    thread::scope(|scope| {
        let run = scope.spawn(|| {
            s.hub.fleet.dispatch(
                &p.id,
                &lease,
                "replay",
                json!({"gesture":"once"}),
                Bytes::new(),
            )
        });
        until(2, || s.hub.fleet.pending());
        let reply = p.poll();
        let job = reply["offers"][0]["id"].as_str().unwrap();
        let claim = id().unwrap();
        let route = format!("claim/{job}");
        let msg = json!({"claim":claim});
        assert_eq!(other.post(&route, &msg).unwrap_err().status, 404);
        assert_eq!(p.post(&route, &msg).unwrap(), p.post(&route, &msg).unwrap());
        assert_eq!(
            p.post(&route, &json!({"claim":id().unwrap()}))
                .unwrap_err()
                .code,
            "delivered"
        );
        assert_eq!(p.poll()["offers"], json!([]));
        let upload = |offset, body: &[u8]| {
            p.signer
                .prepare(
                    http()
                        .request(Method::PUT, format!("{}/artifact/{job}/part.json", p.base))
                        .header("x-offset", offset)
                        .header("x-bytes", payload.len())
                        .header("x-sha256", digest(payload))
                        .body(body.to_vec()),
                )
                .unwrap()
                .send()
                .unwrap()
        };
        assert_eq!(upload(0, &payload[..4]).status(), 200);
        assert_eq!(upload(0, &payload[..4]).status(), 200);
        assert_ne!(upload(0, b"xxxx").status(), 200);
        assert_ne!(upload(8, &payload[8..]).status(), 200);
        assert_eq!(upload(4, &payload[4..]).status(), 200);
        assert!(!lease.directory.join("files/part.json").exists());
        let d = json!({"name":"part.json","bytes":payload.len(),"sha256":digest(payload),"type":"application/json"});
        let end = json!({"claim":claim,"binding":lease.binding,"result":{},"files":[d]});
        let finish = format!("finish/{job}");
        let mut wrong = end.clone();
        wrong["claim"] = json!(id().unwrap());
        assert_eq!(p.post(&finish, &wrong).unwrap_err().status, 403);
        assert_eq!(p.post(&finish, &end).unwrap()["accepted"], true);
        assert_eq!(run.join().unwrap().unwrap(), json!({}));
        assert_eq!(
            fs::read(lease.directory.join("files/part.json")).unwrap(),
            payload
        );
        assert_eq!(p.post(&finish, &end).unwrap()["accepted"], true);
        assert_eq!(other.post(&finish, &end).unwrap_err().status, 404);
        assert_eq!(p.post(&finish, &wrong).unwrap_err().status, 403);
        assert_eq!(
            fs::read(lease.directory.join("files/part.json")).unwrap(),
            payload
        );
    });
    thread::scope(|scope| {
        let run = scope.spawn(|| {
            s.hub
                .fleet
                .dispatch(&p.id, &lease, "replay", Value::Null, Bytes::new())
        });
        until(2, || s.hub.fleet.pending());
        let reply = p.poll();
        let job = reply["offers"][0]["id"].as_str().unwrap();
        let claim = id().unwrap();
        p.post(&format!("claim/{job}"), &json!({"claim":claim}))
            .unwrap();
        let status = p
            .signer
            .prepare(
                http()
                    .put(format!("{}/artifact/{job}/incomplete.json", p.base))
                    .header("x-offset", 0)
                    .header("x-bytes", payload.len())
                    .header("x-sha256", digest(payload))
                    .body(payload[..4].to_vec()),
            )
            .unwrap()
            .send()
            .unwrap()
            .status();
        assert_eq!(status, 200);
        let abort =
            json!({"claim":claim,"binding":lease.binding,"transfer_failed":true,"files":[]});
        assert_eq!(
            p.post(&format!("finish/{job}"), &abort).unwrap()["accepted"],
            true
        );
        assert_eq!(
            run.join().unwrap().unwrap_err().code,
            "evidence_transfer_failed"
        );
        assert!(!lease.directory.join("files/incomplete.json").exists());
        assert!(!lease.directory.join("incoming").join(job).exists());
        assert_eq!(p.poll()["offers"], json!([]));
    });
    thread::scope(|scope| {
        let run = scope.spawn(|| {
            s.hub
                .fleet
                .dispatch(&p.id, &lease, "create", Value::Null, Bytes::new())
        });
        until(2, || s.hub.fleet.pending());
        let reply = p.poll();
        let job = reply["offers"][0]["id"].as_str().unwrap();
        p.post(&format!("claim/{job}"), &json!({"claim":id().unwrap()}))
            .unwrap();
        p.post("leave", &json!({"instance":p.instance})).unwrap();
        assert_eq!(run.join().unwrap().unwrap_err().code, "worker_lost");
        assert_eq!(p.poll()["offers"], json!([]));
    });
}

#[test]
#[ignore = "uses the system ffmpeg and ffprobe binaries"]
fn one_mission_local_and_outbound_live_artifacts_and_replay() {
    let s = Server::new(&["ios"]);
    let p = Paired::new(&s, "android", true);
    let _worker = p.start(&s);
    let c = s.client();
    let result =
        mission::submit(&c, json!({"providers":["ios","android"],"live":true}), None).unwrap();
    let mid = result["id"].as_str().unwrap();
    let sid = result["runs"][1]["session"].as_str().unwrap();
    let run = result["runs"][1]["id"].as_str().unwrap();
    let url = format!("{}/v1/missions/{mid}/live/{run}", s.origin);
    let mut frames = 0;
    let mut last = String::new();
    let opened = Instant::now();
    loop {
        let endpoint = if last.is_empty() {
            url.clone()
        } else {
            format!("{url}?after={last}")
        };
        let r = http().get(endpoint).bearer_auth(&s.token).send().unwrap();
        if r.status() == 200 {
            last = r.headers()["x-frame-id"].to_str().unwrap().to_string();
            assert!(live::valid_jpeg(&r.bytes().unwrap()));
            frames += 1;
        } else {
            thread::sleep(Duration::from_millis(100));
        }
        if frames >= 10 || opened.elapsed() > Duration::from_secs(6) {
            break;
        }
    }
    let submission = mission::follow(&c, mid).unwrap();
    assert_eq!(submission["clean"], true);
    for r in submission["runs"].as_array().unwrap() {
        assert_eq!(
            r["passed"], true,
            "{} {} {}",
            r["provider"], r["error"], r["diagnostic"]
        );
        assert_eq!(
            r["host"],
            if r["provider"] == "ios" {
                "local"
            } else {
                &p.id
            }
        );
        assert_eq!(r["steps"].as_array().unwrap().len(), 24);
    }
    assert_eq!(submission["passed"], true, "{}", submission["issues"]);
    assert_eq!(submission["runs"][1]["id"], sid);
    assert_eq!(proof::review(s.temp.path(), Some(mid)).unwrap(), submission);
    assert!(frames >= 10, "only {frames} frames across the relay");
    assert_eq!(s.hub.capacity(&s.hub.cfg.id)["free_slots"], 2);
}
#[test]
#[ignore = "uses the system ffmpeg and ffprobe binaries"]
fn an_own_app_mission_runs_on_an_outbound_worker() {
    use super::super::tests::{own_app, own_plan};
    let s = Server::new(&[]);
    let p = Paired::new(&s, "ios", true);
    let _worker = p.start(&s);
    let spec = json!({"providers":["ios"],"plan":own_plan(),"device":{"provider":"ios","host":p.id,"wait_seconds":5}});
    let app = own_app(Some("iPhoneSimulator"));
    let owner = &s.hub.cfg.id;
    let m = s
        .hub
        .start_mission(owner, spec, app.into(), Some("once"))
        .unwrap();
    let result = mission::follow(&s.client(), m["id"].as_str().unwrap()).unwrap();
    assert_eq!(result["passed"], true, "{result}");
    assert_eq!(result["clean"], true);
    assert_eq!(result["runs"][0]["host"], p.id);
}
#[test]
fn dropped_frame_channel_cannot_refresh_an_older_picture() {
    use super::super::tests::{browser, jpeg, manual, subscribe};
    let s = Server::new(&[]);
    let actor = &s.hub.cfg.id;
    let p = Paired::new(&s, "ios", true);
    let sibling = Paired::new(&s, "ios", true);
    p.poll();
    sibling.poll();
    let lease = manual(&s, actor, "ios");
    *guard(&lease.target) = Some(p.id.clone());
    let sid = lease.id();
    let run = &lease.binding.run;
    let first = id().unwrap();
    let later = id().unwrap();
    let c = browser();
    let connect = || subscribe(&s, &c, actor, json!([sid]));
    let cookie = connect();
    let get = |q: &str, cookie: &str| {
        c.get(format!("{}/live/{q}", s.origin))
            .header("cookie", cookie)
            .send()
            .unwrap()
    };
    let state = |cookie: &str| {
        get("state", cookie).json::<Value>().unwrap()["runs"][0]["stream"]["mode"].clone()
    };
    let beat = |cursor: &str| {
        p.post("pull",&json!({"instance":p.instance,"memory":"normal","live":true,
        "sessions":{(sid):{"binding":lease.binding,"cursor":cursor,"status":{"age_ms":0,"step":1,"total":2,"gesture":"tap"}}}})).unwrap()
    };
    let send = |worker: &Paired, attempt: &str, cursor: &str, color: u8| {
        worker
            .signer
            .prepare(
                http()
                    .put(format!("{}/frame/{sid}/{attempt}", worker.base))
                    .header("x-source-frame", cursor)
                    .header("x-live-mode", "live")
                    .body(jpeg(color)),
            )
            .unwrap()
            .send()
            .unwrap()
    };
    let path = format!("frames/{sid}");
    lease.feed.request();
    assert_eq!(send(&sibling, run, &first, 22).status(), 403);
    assert_eq!(send(&p, &id().unwrap(), &first, 22).status(), 403);
    assert_eq!(send(&p, run, &first, 22).status(), 200);
    assert_eq!(get(&path, &cookie).bytes().unwrap(), jpeg(22));
    // Only the status channel works. A changed capture has not reached
    // the controller. A live status must not conceal the missing frame.
    for _ in 0..11 {
        lease.feed.request();
        beat(&later);
        thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(state(&cookie), "interrupted");
    assert_eq!(get(&path, &cookie).status(), 204);
    let recovery = Instant::now();
    assert_eq!(send(&p, run, &later, 88).status(), 200);
    assert_eq!(get(&path, &cookie).bytes().unwrap(), jpeg(88));
    assert!(recovery.elapsed() < Duration::from_secs(5));
    assert_eq!(beat(&later)["cursors"][sid], later);
    assert_eq!(state(&cookie), "live");
    assert!(guard(&s.hub.fleet.jobs).is_empty());
    s.hub.revoke_viewers(actor, sid).unwrap();
    assert_eq!(get(&path, &cookie).status(), 401);
    let next = connect();
    lease.feed.request();
    // Revocation discarded the same static frame locally. A new viewer
    // needs that frame again even if nothing moved on the device.
    assert_eq!(beat(&later)["cursors"][sid], "");
    assert_eq!(send(&p, run, &later, 88).status(), 200);
    assert_eq!(get(&path, &next).bytes().unwrap(), jpeg(88));
    assert_eq!(get(&path, &cookie).status(), 401);
    assert_eq!(beat(&later)["offers"], json!([]));
}
