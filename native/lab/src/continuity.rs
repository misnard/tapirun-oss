//! Exercise the existing control protocol without contacting a configured service.
//! Only private scratch copies are opened for writing. The two binaries must
//! have their respective historical Python runtimes installed alongside them.
use super::*;
use anyhow::bail;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::blocking::{RequestBuilder, Response};
use rusqlite::{Connection, OpenFlags, params};
use rustix::process::{Pid, Signal, kill_process};
use std::collections::BTreeMap;
use std::net::TcpListener;
use std::os::unix::fs::DirBuilderExt;
use std::process::{Child, Stdio};

#[derive(Args)]
pub struct Continuity {
    #[arg(long)]
    reference: PathBuf,
    #[arg(long)]
    candidate: PathBuf,
    /// Two stopped, sanitized fixture databases. Never use a live volume.
    #[arg(long)]
    samples: PathBuf,
    #[arg(long)]
    movie: PathBuf,
    #[arg(long)]
    out: PathBuf,
    /// Frozen OpenAPI 3.1 contract for both versions.
    #[arg(long)]
    openapi: PathBuf,
}

fn private(p: &Path) -> Result<()> {
    fs::DirBuilder::new().mode(0o700).create(p)?;
    Ok(())
}
fn digest(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut value = [0; N];
    getrandom::fill(&mut value)
        .map_err(|_| anyhow::anyhow!("Could not generate test credential"))?;
    Ok(value)
}
fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().with_context(|| format!("Missing field {k}"))
}
fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    private(to)?;
    for item in fs::read_dir(from)? {
        let item = item?;
        let file = to.join(item.file_name());
        if item.file_type()?.is_dir() {
            copy_tree(&item.path(), &file)?
        } else {
            ensure!(
                item.file_type()?.is_file(),
                "Unexpected link or socket in stopped copy"
            );
            fs::copy(item.path(), file)?;
        }
    }
    Ok(())
}
fn hashes(path: &Path) -> Result<BTreeMap<PathBuf, String>> {
    let mut data = BTreeMap::new();
    for item in fs::read_dir(path)? {
        let item = item?;
        if item.file_type()?.is_dir() {
            for (p, s) in hashes(&item.path())? {
                data.insert(Path::new(&item.file_name()).join(p), s);
            }
        } else {
            ensure!(item.file_type()?.is_file());
            data.insert(item.file_name().into(), digest(&fs::read(item.path())?));
        }
    }
    Ok(data)
}
fn inspect(path: &Path) -> Result<Value> {
    let mut save = Vec::new();
    for (name, version, table, count) in [
        ("control/control.sqlite", 10, "credentials", 1),
        ("receipts.sqlite", 4, "receipts", 1),
    ] {
        let file = path.join(name);
        let db = Connection::open_with_flags(&file, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let scalar = |q: &str| db.query_row(q, [], |r| r.get::<_, i64>(0));
        ensure!(
            scalar("PRAGMA user_version")? == version
                && scalar(&format!("SELECT COUNT(*) FROM {table}"))? == count
        );
        ensure!(db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))? == "ok");
        if version == 10 {
            ensure!(scalar("SELECT COUNT(*) FROM leases")? == 0);
        }
        save.push(
            json!({"name":name,"version":version,"rows":count,"sha256":digest(&fs::read(file)?)}),
        );
    }
    Ok(json!(save))
}
struct Server {
    child: Child,
    url: String,
    c: Client,
}
impl Drop for Server {
    fn drop(&mut self) {
        if self.child.try_wait().is_ok_and(|s| s.is_none()) {
            let _ = kill_process(Pid::from_child(&self.child), Signal::TERM);
            let _ = self.child.wait();
        }
    }
}
impl Server {
    fn stop(mut self) -> Result<()> {
        ensure!(
            self.child.try_wait()?.is_none(),
            "Control process stopped unexpectedly"
        );
        kill_process(Pid::from_child(&self.child), Signal::TERM)?;
        let end = Instant::now() + Duration::from_secs(18);
        while self.child.try_wait()?.is_none() {
            if Instant::now() >= end {
                self.child.kill()?;
                self.child.wait()?;
                bail!("Server did not drain");
            }
            thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    }
    fn request(&self, method: &str, route: &str, key: &str) -> Result<RequestBuilder> {
        let r = self
            .c
            .request(method.parse()?, format!("{}/v1/{route}", self.url));
        Ok(if key.is_empty() {
            r
        } else {
            r.bearer_auth(key)
        })
    }
    fn checked(&self, r: RequestBuilder, expected: u16) -> Result<Response> {
        let response = r.send()?;
        ensure!(
            response.status() == expected,
            "{} returned {}, expected {expected}",
            response.url().path(),
            response.status()
        );
        Ok(response)
    }
    fn get(&self, route: &str, key: &str) -> Result<Value> {
        Ok(self
            .checked(self.request("GET", route, key)?, 200)?
            .json()?)
    }
    fn post(&self, route: &str, key: &str, body: &Value) -> Result<Value> {
        let expected = match route {
            "invitations" | "invitations/accept" | "worker/register" => 201,
            _ => 200,
        };
        Ok(self
            .checked(self.request("POST", route, key)?.json(body), expected)?
            .json()?)
    }
    fn invite(&self, owner: &str) -> Result<Value> {
        let code = self.post(
            "invitations",
            owner,
            &json!({"name":"Tester","role":"viewer"}),
        )?;
        self.post("invitations/accept", "", &json!({"code":code["code"]}))
    }
    fn upload(&self, auth: &Seed, name: &str, kind: &str, bytes: &[u8]) -> Result<String> {
        const BLOCK: usize = 256 * 1024;
        let spec = json!({"name":name,"kind":kind,"bytes":bytes.len(),"session":auth.session,"sha256":digest(bytes)});
        let ticket = self.post("worker/uploads", &auth.worker, &spec)?;
        let id = field(&ticket, "id")?;
        for (i, buf) in bytes.chunks(BLOCK).enumerate() {
            let route = format!("worker/uploads/{id}?offset={}", i * BLOCK);
            let put = || -> Result<RequestBuilder> {
                Ok(self
                    .request("PUT", &route, &auth.worker)?
                    .header("X-SHA256", digest(buf))
                    .body(buf.to_vec()))
            };
            let reply = self.checked(put()?, 200)?.json::<Value>()?;
            ensure!(reply["offset"] == i * BLOCK + buf.len());
            if i == 0 && bytes.len() > BLOCK {
                // A lost response must not append the same bytes twice.
                self.checked(put()?, 409)?;
                let resumed = self.post("worker/uploads", &auth.worker, &spec)?;
                ensure!(resumed["id"] == id && resumed["offset"] == BLOCK);
            } else if (i + 1) * BLOCK >= bytes.len() {
                ensure!(!reply["completed"].is_null());
                self.checked(put()?, 200)?;
            }
        }
        Ok(id.into())
    }
}
struct Seed {
    owner: String,
    who: Value,
    viewer: String,
    revoked: String,
    worker: String,
    host: String,
    session: String,
}
struct State {
    auth: Seed,
    movie: Vec<u8>,
    metadata: Vec<u8>,
    artifact: String,
    link: Value,
}
impl Continuity {
    fn command(&self, bin: &Path, root: &Path) -> Command {
        let mut c = Command::new(bin);
        c.env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("HOME", self.out.join("home"))
            .env("IOS_REPLAY_HOME", self.out.join("home/replay"))
            .env("TAPIRUN_CONTROL_HOME", root)
            .env("TAPIRUN_WORKER_HOME", self.out.join("home/worker"))
            .env("TMPDIR", self.out.join("tmp"))
            .current_dir(&self.out)
            .stdin(Stdio::null());
        c
    }
    fn start(&self, bin: &Path, root: &Path, name: &str) -> Result<Server> {
        let c = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(8))
            .build()?;
        let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
        let log = fs::File::create_new(self.out.join(format!("{name}.log")))?;
        let child = self
            .command(bin, root)
            .args(["--json", "control", "start", "--port", &port.to_string()])
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()?;
        let mut server = Server {
            child,
            c,
            url: format!("http://127.0.0.1:{port}"),
        };
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            ensure!(server.child.try_wait()?.is_none(), "Could not start {name}");
            let query = server.request("GET", "whoami", "")?;
            if query.send().is_ok_and(|r| r.status() == 401) {
                break;
            }
            ensure!(Instant::now() < end, "Control plane was not ready");
            thread::sleep(Duration::from_millis(100));
        }
        Ok(server)
    }
    fn seed(&self, root: &Path) -> Result<State> {
        let result = self
            .command(&self.reference, root)
            .args(["--json", "control", "init"])
            .output()?;
        ensure!(result.status.success(), "Could not initialize reference");
        let owner = fs::read_to_string(root.join("owner.key"))?
            .trim()
            .to_string();
        let api = self.start(&self.reference, root, "create")?;
        let who = api.get("whoami", &owner)?;
        ensure!(who["role"] == "owner");
        api.checked(
            api.request("PATCH", "organization", &owner)?.json(
                &json!({"pricing":"metered","included":1,"rates":{"ios":7,"android":5,"vm":2}}),
            ),
            200,
        )?;
        let viewer = field(&api.invite(&owner)?, "token")?.to_owned();
        let revoke = api.invite(&owner)?;
        api.checked(
            api.request(
                "DELETE",
                &format!("members/{}", field(&revoke, "user")?),
                &owner,
            )?,
            200,
        )?;
        let revoked = field(&revoke, "token")?.to_owned();
        let code = api.post("hosts/codes", &owner, &json!({}))?;
        let worker = URL_SAFE_NO_PAD.encode(random::<36>()?);
        let spec = json!({"name":"Lab","code":code["code"],"protocol":1,"fingerprint":digest(worker.as_bytes())});
        let host = field(&api.post("worker/register", "", &spec)?, "id")?.to_string();
        api.checked(api.request("POST", "worker/register", "")?.json(&spec), 401)?;
        api.stop()?;
        let session = digest(&random::<16>()?)[..32].to_owned();
        // Insert an already closed lease on a stopped test controller. No
        // compute provider or payment service is reachable by these fixtures.
        let db = Connection::open_with_flags(
            root.join("control.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_WRITE,
        )?;
        let t = now();
        db.execute("INSERT INTO leases(id,sid,org,worker,provider,state,spec,project,agent,cpu,memory,disk,priority,queued,scheduled,ready,ended,rate,pricing,placement_ms) VALUES(?,?,?,?,'ios','destroyed','{}','demo',?,2,1024,1024,0,?,?,?,?,7,'metered',0.678)",
            params![&digest(&random::<16>()?)[..32],session,field(&who,"organization")?,host,field(&who,"key")?,t-110.,t-108.,t-95.,t])?;
        db.execute("INSERT INTO jobs(id,org,credential,lease,worker,method,path,params,media,state,created,expires,started,ended,status,signature)
            SELECT id,org,agent,id,worker,'POST','sessions','{}','application/json','done',queued,?,scheduled,ready,201,? FROM leases WHERE sid=?",
            params![t+3600.,digest(&random::<16>()?),session])?;
        drop(db);
        let auth = Seed {
            owner,
            who,
            viewer,
            revoked,
            worker,
            host,
            session,
        };
        let api = self.start(&self.reference, root, "seed")?;
        let movie = fs::read(&self.movie)?;
        ensure!(movie.len() > 256 * 1024 && &movie[4..8] == b"ftyp");
        let metadata = serde_json::to_vec(
            &json!({"width":360,"height":780,"duration":2,"touches":true,
            "sha256":digest(&movie),"events":[{"video_time":0.5,"op":"type","step":{"text":"confidential"}}],"bundle":"confidential.app"}),
        )?;
        // The historical contract follows the latest retained object as a replay.
        api.upload(&auth, "video-001.json", "metadata", &metadata)?;
        let artifact = api.upload(&auth, "video-001.mp4", "video", &movie)?;
        let link = api.post(
            &format!("artifacts/{artifact}/replay"),
            &auth.owner,
            &json!({"title":"Sentiers"}),
        )?;
        api.stop()?;
        Ok(State {
            auth,
            movie,
            metadata,
            artifact,
            link,
        })
    }
    fn clients(&self, root: &Path, api: &Server, auth: &Seed) -> Result<()> {
        for b in [&self.reference, &self.candidate] {
            let result = self
                .command(b, root)
                .env("IOS_REPLAY_URL", &api.url)
                .env("IOS_REPLAY_TOKEN_FILE", root.join("owner.key"))
                .args(["--json", "whoami"])
                .output()?;
            ensure!(
                result.status.success() && parse(&result)? == auth.who,
                "Historical identity mismatch"
            );
        }
        Ok(())
    }
    /// Walk documented GETs with existing identities on a populated tenant.
    /// Missing projects and guest-only resources are negative cases.
    fn schema(&self, api: &Server, state: &State, name: &str) -> Result<Value> {
        let doc = read(&self.openapi)?;
        ensure!(
            doc["openapi"]
                .as_str()
                .is_some_and(|s| s.starts_with("3.1."))
        );
        let auth = &state.auth;
        let job = api.get("history", &auth.owner)?;
        let jid = field(&job["sessions"][0], "request_id")?;
        let (rid, proof) = field(&state.link, "url")?
            .strip_prefix("/replay#")
            .and_then(|v| v.split_once('.'))
            .context("Incomplete replay")?;
        let absent = &digest(&random::<16>()?)[..32];
        let mut results = BTreeMap::new();
        let mut valid = 0;
        for (path, methods) in doc["paths"].as_object().context("OpenAPI paths")? {
            let schema =
                &methods["get"]["responses"]["200"]["content"]["application/json"]["schema"];
            if schema.is_null()
                || path.starts_with("/v1/worker/")
                || path.starts_with("/v1/shared/")
                || (path.starts_with("/v1/sessions/") && !path.ends_with("/artifacts"))
            {
                continue;
            }
            let mut route = path
                .strip_prefix("/v1/")
                .context("Unknown API prefix")?
                .to_owned();
            for (pattern, value) in [
                ("{wid}", &auth.host[..]),
                ("{aid}", &state.artifact),
                ("{sid}", &auth.session),
                ("{jid}", jid),
                ("{ref}", absent),
                ("{rid}", rid),
                ("{mid}", absent),
                ("{number}", "2"),
                ("{pid}", absent),
                ("{provider}", "ios"),
            ] {
                route = route.replace(pattern, value);
            }
            ensure!(!route.contains(['{', '}']), "Unhandled path {path}");
            let expected = match path.as_str() {
                "/v1/agent-links/{ref}" => 403,
                "/v1/projects/{pid}/build-missions/{provider}/approval" => {
                    route.push_str(&format!("?sha256={}", digest(&state.movie)));
                    403
                }
                "/v1/missions/{mid}/source" => {
                    route.push_str("?provider=vm&path=main.c");
                    404
                }
                "/v1/missions/{mid}" | "/v1/missions/{mid}/proposals/{number}" => 404,
                _ => 200,
            };
            let mut req = api.request("GET", &route, &auth.owner)?;
            if path == "/v1/replays/{rid}" {
                api.checked(req, 404)?;
                req = api
                    .request("GET", &route, "")?
                    .header("Authorization", format!("Replay {proof}"));
            }
            let response = api.checked(req, expected)?;
            if expected == 200 {
                let value = response.json::<Value>()?;
                let mut spec = schema.clone();
                spec["components"] = doc["components"].clone();
                let validator = jsonschema::draft202012::new(&spec)
                    .map_err(|_| anyhow::anyhow!("Invalid schema for {path}"))?;
                if let Err(e) = validator.validate(&value) {
                    bail!(
                        "Schema mismatch on {path} at {} using {}",
                        e.instance_path(),
                        e.schema_path()
                    );
                }
                valid += 1;
            }
            results.insert(path, expected);
        }
        ensure!(valid >= 27, "Missing public read contracts");
        save(
            &self.out.join(format!("{name}-schema.json")),
            &json!(results),
        )?;
        Ok(json!({"valid":valid,"negative":results.len()-valid}))
    }
    fn verify(
        &self,
        root: &Path,
        bin: &Path,
        state: &State,
        name: &str,
        downloaded: u64,
    ) -> Result<Value> {
        let api = self.start(bin, root, name)?;
        let auth = &state.auth;
        self.clients(root, &api, auth)?;
        ensure!(api.get("whoami", &auth.viewer)?["role"] == "viewer");
        api.checked(api.request("GET", "whoami", &auth.revoked)?, 401)?;
        api.checked(
            api.request("POST", "hosts/codes", &auth.viewer)?
                .json(&json!({})),
            403,
        )?;
        // A protocol-1 worker without Live support. Advertise the tiny
        // synthetic inventory only on the private loopback fixture.
        let heartbeat = json!({"protocol":1,"boot":&digest(auth.worker.as_bytes())[..32],
            "capacity":{"system":"Darwin","arch":"arm64","version":"fixture","health":"healthy",
                "cores":8,"cpu_percent":5,"memory_mib":16000,"available_mib":10000,
                "disk_mib":90000,"free_mib":50000,"virtualization":["vz"],"xcode":[],
                "providers":[{"id":"ios","kind":"simulator","status":"enabled","capabilities":["inspect"]}],
                "devices":{"ios":{"runtimes":[{"id":"fixture","version":"18","models":[{"id":"test","name":"test"}]}]}},
                "inventory":{"capacity":1,"sessions":[],"queued":0}}});
        api.post("worker/heartbeat", &auth.worker, &heartbeat)?;
        let hosts = api.get("hosts", &auth.owner)?;
        ensure!(hosts["hosts"][0]["id"] == auth.host);
        ensure!(
            api.get(&format!("artifacts/{}/replay", state.artifact), &auth.owner)? == state.link,
            "Changed link"
        );
        let (rid, proof) = field(&state.link, "url")?
            .strip_prefix("/replay#")
            .and_then(|v| v.split_once('.'))
            .context("Incomplete replay")?;
        let path = format!("replays/{rid}");
        let play = |route: &str| -> Result<RequestBuilder> {
            Ok(api
                .request("GET", route, "")?
                .header("Authorization", format!("Replay {proof}")))
        };
        api.checked(play("whoami")?, 401)?;
        api.checked(api.request("GET", &path, "")?, 404)?;
        let reply = api.checked(play(&path)?, 200)?;
        ensure!(
            reply.headers()["x-robots-tag"]
                .to_str()?
                .contains("noindex")
        );
        let cookie = reply.headers()["set-cookie"]
            .to_str()?
            .split(';')
            .next()
            .context("Missing cookie")?
            .to_owned();
        let body = reply.text()?;
        ensure!(
            !body.contains("confidential")
                && !body.contains(proof)
                && !body.contains(&auth.session)
        );
        let replay: Value = serde_json::from_str(&body)?;
        ensure!(
            replay["title"] == "Sentiers"
                && replay["track"]["events"] == json!([{"op":"type","time":0.5}])
        );
        let summary = api.get("usage", &auth.owner)?;
        ensure!(
            summary["mode"] == "test"
                && summary["minutes"] == 2
                && summary["sessions"] == 1
                && summary["active"] == 0
                && summary["estimated_cents"] == 7,
            "Changed usage"
        );
        ensure!(
            summary["upload_bytes"] == state.movie.len() + state.metadata.len()
                && summary["download_bytes"] == downloaded,
            "Changed byte counts, {} read before range",
            summary["download_bytes"]
        );
        let video = api.checked(
            api.request("GET", &format!("{path}/video"), "")?
                .header("Cookie", cookie)
                .header("Range", "bytes=1-3"),
            206,
        )?;
        ensure!(&video.bytes()?[..] == &state.movie[1..4]);
        let mut total = downloaded;
        until(4, || {
            total = api
                .get("usage", &auth.owner)
                .ok()
                .and_then(|v| v["download_bytes"].as_u64())
                .unwrap_or_default();
            total == downloaded + 3
        })
        .with_context(|| {
            format!(
                "Download receipt expected {}, last seen {total}",
                downloaded + 3
            )
        })?;
        let schema = self.schema(&api, state, name)?;
        api.stop()?;
        let db = Connection::open_with_flags(
            root.join("control.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        ensure!(
            db.query_row(
                "SELECT count(*) FROM transfers WHERE direction='upload'",
                [],
                |r| r.get::<_, usize>(0)
            )? == 2
        );
        ensure!(db.query_row("SELECT count(*) FROM leases", [], |r| r.get::<_, usize>(0))? == 1);
        Ok(
            json!({"stage":name,"read_before":downloaded,"read_after":total,"uploaded":summary["upload_bytes"],"sessions":1,"minutes":2,"cents_in_test_mode":7,"both_clients":true,"same_credentials":true,"revoked_rejected":true,"same_link":true,"range":206,"schema":schema}),
        )
    }
    pub fn run(self) -> Result<()> {
        ensure!(
            self.out.is_absolute() && self.reference.is_absolute() && self.candidate.is_absolute()
        );
        private(&self.out)?;
        private(&self.out.join("home"))?;
        private(&self.out.join("tmp"))?;
        let files = hashes(&self.samples)?;
        let sample = self.out.join("stopped");
        copy_tree(&self.samples, &sample)?;
        let db = inspect(&sample)?;
        for binary in [&self.reference, &self.candidate, &self.reference] {
            let result = self
                .command(binary, &sample.join("control"))
                .args(["--json", "control", "init"])
                .output()?;
            ensure!(
                !result.status.success()
                    && parse(&result)?["error"]["code"] == "already_initialized",
                "Accepted reinitialization of test controller"
            );
            ensure!(inspect(&sample)? == db, "Changed the sample databases");
        }
        let root = self.out.join("before");
        let state = self.seed(&root)?;
        let mut stages = vec![self.verify(&root, &self.reference, &state, "reference", 0)?];
        let before = hashes(&root)?;
        let target = self.out.join("candidate");
        copy_tree(&root, &target)?;
        ensure!(hashes(&target)? == before);
        stages.push(self.verify(&target, &self.candidate, &state, "candidate", 3)?);
        stages.push(self.verify(&target, &self.reference, &state, "downgrade", 6)?);
        let restored = self.out.join("restored");
        copy_tree(&root, &restored)?;
        ensure!(hashes(&restored)? == before);
        stages.push(self.verify(&restored, &self.reference, &state, "restore", 3)?);
        ensure!(hashes(&root)? == before && hashes(&self.samples)? == files);
        let report = json!({"initial":db,"snapshot_files":before.len(),"snapshot_unchanged":true,"movie_sha256":digest(&state.movie),"steps":stages,"test_only":true,
            "reference_sha256":digest(&fs::read(&self.reference)?),"candidate_sha256":digest(&fs::read(&self.candidate)?)});
        save(&self.out.join("result.json"), &report)?;
        println!(
            "{}",
            json!({"success":true,"stages":stages.len(),"snapshot_files":before.len()})
        );
        Ok(())
    }
}
