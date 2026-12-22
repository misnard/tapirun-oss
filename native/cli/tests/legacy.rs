//! HTTP contract common to the historical mobile daemon and the private Rust profile.
//! No toolchain or personal device is required. Run the exact same vectors against
//! the original executable with TAPIRUN_REFERENCE_CLI=/absolute/path/to/tapirun.
use reqwest::blocking::Client;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use std::{env, fs, thread};

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn requests(base: &str, key: &str) {
    let c = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap();
    let sid = "a".repeat(32);
    let response = c.get(format!("{base}/v1/providers")).send().unwrap();
    assert_eq!(response.status(), 401);
    assert_eq!(
        response.json::<Value>().unwrap()["error"]["code"],
        "unauthorized"
    );
    let get = |path: &str| {
        c.get(format!("{base}/v1/{path}"))
            .bearer_auth(key)
            .send()
            .unwrap()
    };
    let providers = get("providers");
    assert_eq!(providers.status(), 200);
    assert_eq!(providers.headers()["cache-control"], "private, no-store");
    assert_eq!(providers.headers()["x-content-type-options"], "nosniff");
    assert_eq!(providers.headers()["referrer-policy"], "no-referrer");
    let catalog = providers.json::<Value>().unwrap();
    for (i, (id, kind, state)) in [
        ("ios", "simulator", "unavailable"),
        ("android", "emulator", "unavailable"),
        ("vm", "vm", "planned"),
    ]
    .into_iter()
    .enumerate()
    {
        let p = &catalog["providers"][i];
        assert_eq!(p["id"], id);
        assert_eq!(p["kind"], kind);
        assert_eq!(p["status"], state);
        assert_eq!(p["capabilities"], json!([]));
    }
    let before = get("sessions").json::<Value>().unwrap();
    for (k, v) in [
        ("sessions", json!([])),
        ("queued", json!(0)),
        ("reserved", json!(0)),
        ("warm_profiles", json!([])),
    ] {
        assert_eq!(before[k], v);
    }
    assert!(before["capacity"].is_u64());
    for (body, status, code) in [
        (json!({}), 409, "provider_unavailable"),
        (json!({"provider":"ios"}), 409, "provider_unavailable"),
        (json!({"provider":"android"}), 409, "provider_unavailable"),
        (json!({"provider":"invalid"}), 422, "invalid_request"),
    ] {
        let response = c
            .post(format!("{base}/v1/sessions"))
            .bearer_auth(key)
            .json(&body)
            .send()
            .unwrap();
        assert_eq!(response.status(), status, "{body}");
        let e = response.json::<Value>().unwrap();
        assert_eq!(e["error"]["code"], code, "{e}");
        if body == json!({}) {
            assert!(e["error"]["message"].as_str().unwrap().contains("ios"));
        }
    }
    for response in [
        get(&format!("sessions/{sid}")),
        c.delete(format!("{base}/v1/sessions/{sid}"))
            .bearer_auth(key)
            .send()
            .unwrap(),
    ] {
        assert_eq!(response.status(), 404);
        assert!(response.json::<Value>().unwrap()["error"]["code"].is_string());
    }
    // Raw requests pin framing rules independently of client library defaults.
    for (length, status) in [("", 411), ("Content-Length: 1048577\r\n", 413)] {
        let mut tcp = TcpStream::connect(base.strip_prefix("http://").unwrap()).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        write!(tcp,"POST /v1/sessions HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {key}\r\n{length}Connection: close\r\n\r\n",&base[7..]).unwrap();
        let mut out = String::new();
        tcp.read_to_string(&mut out).unwrap();
        assert!(out.starts_with(&format!("HTTP/1.1 {status} ")), "{out}");
    }
    // An interrupted body never books capacity or poisons subsequent reads.
    let mut tcp = TcpStream::connect(&base[7..]).unwrap();
    write!(tcp,"POST /v1/sessions HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {key}\r\nContent-Length: 99\r\n\r\n{{",&base[7..]).unwrap();
    drop(tcp);
    assert_eq!(get("sessions").json::<Value>().unwrap(), before);
}

// Exercise the real parsers, credential selection and response envelopes
// as well as direct HTTP. Both clients use an empty private home.
fn clients(base: &str, file: &std::path::Path) {
    let root = tempfile::tempdir().unwrap();
    let mut programs = vec![std::ffi::OsString::from(CLI)];
    if let Some(old) = env::var_os("TAPIRUN_REFERENCE_CLI") {
        programs.push(old);
    }
    for binary in programs {
        let run = |args: &[&str]| {
            let out = Command::new(&binary)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", root.path())
                .env("IOS_REPLAY_HOME", root.path().join("client"))
                .env("IOS_REPLAY_URL", base)
                .env("IOS_REPLAY_TOKEN_FILE", file)
                .args(["--json"])
                .args(args)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            let data =
                serde_json::from_slice::<Value>(&out.stdout).expect("one JSON object on stdout");
            (out.status.success(), data)
        };
        let (ok, data) = run(&["providers"]);
        assert!(
            ok && data["providers"].is_array(),
            "provider contract: {}",
            data["error"]
        );
        let (ok, data) = run(&["sessions"]);
        assert!(
            ok && data["sessions"] == json!([]),
            "sessions contract: {}",
            data["error"]
        );
        let (ok, data) = run(&["create", "ios"]);
        assert!(
            !ok && data["error"]["code"] == "provider_unavailable",
            "failed create contract: {}",
            data["error"]
        );
        assert_eq!(run(&["sessions"]).1["sessions"], json!([]));
    }
}

#[test]
#[ignore = "explicit comparison with an installed RC14 reference in a fresh directory"]
fn reference_contract() {
    let root = tempfile::tempdir().unwrap();
    let bin = env::var_os("TAPIRUN_REFERENCE_CLI").expect("set reference");
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut process = Process(
        Command::new(bin)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", root.path())
            .env("IOS_REPLAY_HOME", root.path())
            .env("TAPIRUN_RUST", "0")
            .env("TAPIRUN_PROVIDERS", "android")
            .args(["serve", "--port", &addr.port().to_string(), "--json"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    while TcpStream::connect(addr).is_err() {
        assert!(process.0.try_wait().unwrap().is_none() && Instant::now() < deadline);
        thread::sleep(Duration::from_millis(40));
    }
    let mut ready = String::new();
    BufReader::new(process.0.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    let url = format!("http://{addr}");
    assert_eq!(
        serde_json::from_str::<Value>(&ready).unwrap(),
        json!({"event":"ready","url":url})
    );
    requests(
        &url,
        fs::read_to_string(root.path().join("token"))
            .unwrap()
            .trim(),
    );
    clients(&url, &root.path().join("token"));
    drop(process);
    assert!(TcpStream::connect(addr).is_err());
}

const CLI: &str = env!("CARGO_BIN_EXE_tapirun");
struct Profile {
    home: std::path::PathBuf,
    path: std::path::PathBuf,
}
impl Profile {
    fn new(home: &std::path::Path, name: &str) -> Self {
        Self {
            home: home.into(),
            path: home.join(name),
        }
    }
    fn command(&self) -> Command {
        let mut c = Command::new(CLI);
        c.env_clear()
            .env("HOME", &self.home)
            .env("PATH", self.home.join("empty-path"))
            .arg("--local-profile")
            .arg(&self.path)
            .arg("--json")
            .stdin(Stdio::null());
        c
    }
    fn run(&self, args: &[&str], ok: bool) -> Value {
        let result = self.command().args(args).output().unwrap();
        let data = String::from_utf8(result.stdout).unwrap();
        let diag = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.success(), ok, "{args:?} {data} {diag}");
        assert_eq!(data.lines().count(), 1, "{args:?} {data} {diag}");
        serde_json::from_str(&data).unwrap()
    }
    fn success(&self, args: &[&str]) -> Value {
        self.run(args, true)
    }
    fn setup(&self) -> String {
        self.success(&["setup", "--provider", "controller"])["url"]
            .as_str()
            .unwrap()
            .into()
    }
}
impl Drop for Profile {
    fn drop(&mut self) {
        if self.path.join("local.json").exists() {
            let _ = self.command().args(["local", "stop"]).output();
        }
    }
}

#[test]
fn rust_profile_matches_the_reference_and_owns_only_its_settings() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let a = Profile::new(home.path(), "alpha");
    let other = Profile::new(home.path(), "other");
    let foreign = TcpListener::bind("127.0.0.1:0").unwrap();
    let sibling = other.setup();
    let agent = home.path().join("agent");
    fs::create_dir(&agent).unwrap();
    fs::set_permissions(&agent, fs::Permissions::from_mode(0o700)).unwrap();
    let claude = agent.join(".claude.json");
    let codex = agent.join("config.toml");
    let original = json!({"color":"blue","mcpServers":{"custom":{"command":"/bin/other"}}});
    let config =
        "# retained comment\nmodel = \"other\"\n[mcp_servers.extra]\ncommand = \"/bin/other\"\n";
    fs::write(&codex, config).unwrap();
    fs::write(&claude, original.to_string()).unwrap();
    let opts = [
        "setup",
        "--provider",
        "controller",
        "--agent",
        "codex",
        "--agent-dir",
        agent.to_str().unwrap(),
    ];
    assert_eq!(
        a.success(&[&opts[..], &["--preview"]].concat())["preview"],
        true
    );
    assert!(!a.path.exists());
    let first = a.success(&opts);
    assert_eq!(first["agent"]["applied"], false);
    assert_eq!(fs::read_to_string(&codex).unwrap(), config);
    let url = first["url"].as_str().unwrap();
    assert!(url.starts_with("http://127.0.0.1:"));
    assert_ne!(url, sibling);
    assert_eq!(a.setup(), url);
    let key = fs::read_to_string(a.path.join("token")).unwrap();
    assert_eq!(
        fs::metadata(a.path.join("token"))
            .unwrap()
            .permissions()
            .mode()
            & 0o077,
        0
    );
    requests(url, key.trim());
    clients(url, &a.path.join("token"));
    for name in ["codex", "claude"] {
        let apply = [
            "setup",
            "--agent",
            name,
            "--agent-dir",
            agent.to_str().unwrap(),
            "--apply",
        ];
        for _ in 0..2 {
            let answer = a.success(&apply);
            assert_eq!(answer["url"], url);
            assert_eq!(answer["agent"]["applied"], true);
            assert_eq!(
                answer["agent"]["mcp_server"]["tapirun"]["args"][3],
                "--mobile"
            );
            assert!(!answer.to_string().contains(key.trim()));
        }
    }
    let text = fs::read_to_string(&codex).unwrap();
    assert_eq!(text.matches("[mcp_servers.tapirun]").count(), 1);
    assert!(text.starts_with(config));
    let state: Value = serde_json::from_slice(&fs::read(&claude).unwrap()).unwrap();
    assert_eq!(
        state["mcpServers"]["custom"],
        original["mcpServers"]["custom"]
    );
    assert_eq!(state["mcpServers"]["tapirun"]["args"][3], "--mobile");
    let artifact = a.path.join("results/evidence.txt");
    fs::write(&artifact, "must survive").unwrap();
    let path = a.path.join("listener.json");
    let listener = fs::read(&path).unwrap();
    let mut fake: Value = serde_json::from_slice(&listener).unwrap();
    fake["port"] = json!(sibling.rsplit_once(':').unwrap().1.parse::<u16>().unwrap());
    fs::write(&path, fake.to_string()).unwrap();
    assert_eq!(
        a.run(&["local", "uninstall"], false)["error"]["code"],
        "service_mismatch"
    );
    fs::write(&path, listener).unwrap();
    assert_eq!(a.success(&["local", "uninstall"])["removed"], true);
    assert!(!a.path.join("token").exists());
    assert_eq!(fs::read_to_string(&codex).unwrap(), config);
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&claude).unwrap()).unwrap(),
        original
    );
    assert_eq!(fs::read_to_string(artifact).unwrap(), "must survive");
    assert!(TcpStream::connect(&url[7..]).is_err());
    assert_eq!(other.success(&["local", "status"])["url"], sibling);
    assert!(TcpStream::connect(foreign.local_addr().unwrap()).is_ok());
    other.success(&["local", "uninstall"]);
}
#[test]
fn rejected_agent_edit_never_starts_an_unrequested_listener() {
    let home = tempfile::tempdir().unwrap();
    let a = Profile::new(home.path(), "rejected");
    let agent = home.path().join("config.toml");
    let original = "[mcp_servers.tapirun]\ncommand = \"/already/owned\"\n";
    fs::write(&agent, original).unwrap();
    for mode in ["--preview", "--apply"] {
        let response = a.run(
            &[
                "setup",
                "--provider",
                "controller",
                "--agent",
                "codex",
                "--agent-dir",
                home.path().to_str().unwrap(),
                mode,
            ],
            false,
        );
        assert_eq!(response["error"]["code"], "profile_conflict");
        assert_eq!(fs::read_to_string(&agent).unwrap(), original);
        assert!(!a.path.join("token").exists());
        assert!(!a.path.join("local.json").exists());
        assert!(!a.path.join("listener.json").exists());
    }
}

/// A real SIGKILL can leave a stale listener and a partial local receipt.
/// Use synthetic records, never a mobile toolchain or an externally owned PID.
#[test]
fn abrupt_exit_reconciles_once_and_never_reuses_an_uncertain_slot() {
    let home = tempfile::tempdir().unwrap();
    let a = Profile::new(home.path(), "crash");
    a.setup();
    a.success(&["local", "stop"]);
    let read =
        |path: &std::path::Path| serde_json::from_slice::<Value>(&fs::read(path).unwrap()).unwrap();
    let cfg = read(&a.path.join("local.json"));
    let start = || {
        let mut p = Process(a.command().arg("local-daemon").spawn().unwrap());
        let end = Instant::now() + Duration::from_secs(8);
        let path = a.path.join("listener.json");
        while !path.is_file() || read(&path)["pid"] != p.0.id() {
            assert!(
                Instant::now() < end && p.0.try_wait().unwrap().is_none(),
                "profile never started"
            );
            thread::sleep(Duration::from_millis(25));
        }
        let status = a.success(&["local", "status"]);
        assert_eq!(status["running"], true);
        (p, status["capacity"].clone())
    };
    let (p, initial) = start();
    assert_eq!(initial["free_slots"], 1);
    let insert = |ch: &str, phase: &str| {
        let sid = ch.repeat(32);
        let dir = a.path.join("results").join(&sid);
        fs::create_dir(&dir).unwrap();
        let data = json!({"id":sid,"provider":"android","project":cfg["project"],"phase":phase,"state":"creating","clean":false,
            "detached":true,"binding":{"org":cfg["id"],"owner":cfg["id"],"project":cfg["project"],"provider":"android",
            "mission":sid,"sid":sid,"run":"d".repeat(32),"attempt":1}});
        fs::write(dir.join("receipt.json"), data.to_string()).unwrap();
        dir
    };
    let queued = insert("1", "waiting");
    let collecting = insert("2", "collecting");
    let partial = collecting.join("partial.mp4");
    fs::write(&partial, b"unverified").unwrap();
    let work = collecting.join("work");
    fs::create_dir(&work).unwrap();
    let sid = "2".repeat(32);
    let record = work.join("android.json");
    let metadata =
        |pids: Vec<u32>| json!({"sid":sid,"name":format!("tapirun-{sid}"),"pids":pids}).to_string();
    fs::write(&record, metadata(vec![std::process::id()])).unwrap();
    drop(p);
    assert!(a.path.join("listener.json").exists());
    // No listener is available to reject the uninstall on behalf of the
    // unfinished session. Its identity must still survive to reconcile it.
    let key = fs::read(a.path.join("token")).unwrap();
    assert_eq!(
        a.run(&["local", "uninstall"], false)["error"]["code"],
        "sessions_active"
    );
    assert_eq!(fs::read(a.path.join("token")).unwrap(), key);
    assert_eq!(read(&a.path.join("local.json")), cfg);
    let (p, l) = start();
    assert_eq!(l["free_slots"], 0);
    assert_eq!(l["quarantined"], 1);
    assert_eq!(
        a.run(&["local", "uninstall"], false)["error"]["code"],
        "sessions_active"
    );
    let row = |dir: &std::path::Path| read(&dir.join("receipt.json"));
    let interrupted = row(&queued);
    assert_eq!(interrupted["phase"], "returned");
    assert_eq!(interrupted["clean"], true);
    for r in [&interrupted, &row(&collecting)] {
        assert_eq!(r["category"], "interruption");
        assert_eq!(r["passed"], false);
        assert_eq!(r["settled"], true);
        assert_eq!(r["recovered"], true);
    }
    assert_eq!(row(&collecting)["phase"], "quarantined");
    assert_eq!(row(&collecting)["clean"], false);
    assert!(work.is_dir());
    drop(p);
    // Closed test processes are now confirmed absent in the synthetic manifest.
    fs::write(&record, metadata(vec![])).unwrap();
    let (p, l) = start();
    assert_eq!(l["free_slots"], 1);
    assert_eq!(row(&collecting)["phase"], "returned");
    assert_eq!(row(&collecting)["passed"], false);
    assert!(!work.exists());
    assert_eq!(row(&queued), interrupted);
    let reconciled = row(&collecting);
    drop(p);
    let (p, l) = start();
    assert_eq!(l["free_slots"], 1);
    assert_eq!(row(&collecting), reconciled);
    a.success(&["local", "uninstall"]);
    assert_eq!(fs::read(partial).unwrap(), b"unverified");
    drop(p);
}
#[test]
fn offline_provisioning_never_exposes_unqualified_hardware() {
    let home = tempfile::tempdir().unwrap();
    let owner = Profile::new(home.path(), "owner");
    let worker = Profile::new(home.path(), "linux");
    let other = Profile::new(home.path(), "duplicate");
    let path = home.path().join("invite.json");
    let path = path.to_str().unwrap();
    owner.setup();
    owner.success(&[
        "worker",
        "invite",
        "--provider",
        "android",
        "--slots",
        "1",
        "--file",
        path,
    ]);
    let join = [
        "worker",
        "join",
        "--invite-file",
        path,
        "--provider",
        "android",
        "--slots",
        "1",
        "--pair-only",
    ];
    let deferred = [&join[..], &["--defer-checks"]].concat();
    assert_eq!(
        worker.run(&join, false)["error"]["code"],
        "provider_unavailable"
    );
    assert_eq!(owner.success(&["hosts", "list"])["hosts"], json!([]));
    let identity = worker.success(&deferred);
    assert_eq!(identity["online"], false);
    assert_eq!(identity["checked"], false);
    assert_eq!(other.run(&deferred, false)["error"]["code"], "unauthorized");
    let inventory = owner.success(&["hosts", "list"]);
    assert_eq!(inventory["hosts"][0]["id"], identity["id"]);
    assert_eq!(inventory["hosts"][0]["online"], false);
    assert_eq!(inventory["hosts"][0]["slots"], 1);
    assert_eq!(inventory["hosts"][0]["catalog"], Value::Null);
    let capacity = owner.success(&["local", "status"])["capacity"].clone();
    assert_eq!(capacity["free_slots"], 1);
    assert_eq!(capacity["can_start"], json!({"ios":false,"android":false}));
    assert_eq!(
        worker.run(&["worker", "listen"], false)["error"]["code"],
        "provider_unavailable"
    );
    assert_eq!(
        owner.run(&["create", "android"], false)["error"]["code"],
        "provider_unavailable"
    );
    owner.success(&["worker", "detach", identity["id"].as_str().unwrap()]);
    assert_eq!(owner.success(&["hosts", "list"])["hosts"], json!([]));
    owner.success(&["local", "uninstall"]);
}

/// Mission evidence as the historical controller returns it, with hostile labels.
/// The Python client produced the manifest digests below from the same bytes.
const MISSION: &str = r##"{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","project":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","attempt":2,"state":"succeeded",
"name":"Demo & <script>$runs</script>","reason":"receipt","clean":true,"created":1e-6,"ended":1234.125,"minutes":2,"runs":[
{"id":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","attempt":2,"state":"passed","clean":true,"provider":"ios","session":"cccccccccccccccccccccccccccccccc","model":"iPhone","system":"18.5",
"video":{"name":"demo.mp4","sha256":"67905ad3cc2dd52b1f5f6a6d2814de0396618b29b4238b9af5207aeb69936e6d"},
"diagnosis":{"title":"Test","during":"launch","hint":"<script>","last_tap":"Details"},
"assertions":[{"label":"<svg>","passed":true,"actual":"ok","expected":"ok"},
{"label":"Trail","passed":false,"actual":null,"expected":{"target":{"text":"Où partir ?"},"present":true,"selected":false},"last_tap":"<tap>","observation":"absent"}],
"artifacts":[
{"id":"dddddddddddddddddddddddddddddddd","sid":"cccccccccccccccccccccccccccccccc","name":"demo.mp4","kind":"video","bytes":4,"completed":1.1,"sha256":"67905ad3cc2dd52b1f5f6a6d2814de0396618b29b4238b9af5207aeb69936e6d"},
{"id":"11111111111111111111111111111111","sid":"cccccccccccccccccccccccccccccccc","name":"report.html","kind":"report","bytes":4,"completed":1.1,"sha256":"c5a1c182c87ac852d7d4621a27899d9d002b02dd501be9355d1fc4f58e9ccc7f"}]}]}"##;

#[test]
fn mission_files_match_the_reference_manifest_and_an_english_review() {
    use std::os::unix::fs::PermissionsExt;
    let detail: Value = serde_json::from_str(MISSION).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let served = detail.clone();
    thread::spawn(move || {
        for tcp in listener.incoming() {
            let mut tcp = tcp.unwrap();
            let mut lines = BufReader::new(tcp.try_clone().unwrap()).lines();
            let request = lines.next().unwrap().unwrap();
            while lines.next().is_some_and(|l| !l.unwrap().is_empty()) {}
            let path = request.strip_prefix("GET /v1/").expect("read-only client");
            let path = path.split([' ', '?']).next().unwrap();
            let mut extra = String::new();
            let body = if let Some(id) = path.strip_prefix("artifacts/") {
                let item = served["runs"][0]["artifacts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|a| id.starts_with(a["id"].as_str().unwrap()))
                    .unwrap();
                extra = format!("X-Sha256: {}\r\n", item["sha256"].as_str().unwrap());
                match (id.ends_with("/download"), item["name"] == "demo.mp4") {
                    (false, _) => item.to_string(),
                    (_, true) => "clip".into(),
                    _ => "<b/>".into(),
                }
            } else if path == "missions" {
                json!({"missions":[served]}).to_string()
            } else {
                served.to_string()
            };
            write!(
                tcp,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    let home = tempfile::tempdir().unwrap();
    let id = detail["id"].as_str().unwrap();
    let run = |args: &[&str]| {
        let out = Command::new(CLI)
            .env_clear()
            .env("HOME", home.path())
            .env("IOS_REPLAY_HOME", home.path())
            .env("IOS_REPLAY_URL", &url)
            .env("IOS_REPLAY_TOKEN", "S".repeat(48))
            .env("IOS_REPLAY_OUTPUT_DIR", home.path().join("out"))
            .args(["--json", "mission"])
            .args(args)
            .output()
            .unwrap();
        let data = String::from_utf8(out.stdout).unwrap();
        assert!(out.status.success(), "{args:?} {data}");
        serde_json::from_str::<Value>(&data).unwrap()
    };
    for (args, sha) in [
        (
            ["collect", id].as_slice(),
            "6204d2e2208304f604e9ce71d5e24902b0be75d513d401f4bf5a53e16e3d80ea",
        ),
        (
            &["review", "--mission", id],
            "3969ab4b1b30ee572a408833f53bb2394d95c84284f82b0e6bad08799a8baf09",
        ),
        (
            &["review", "--project", detail["project"].as_str().unwrap()],
            "3969ab4b1b30ee572a408833f53bb2394d95c84284f82b0e6bad08799a8baf09",
        ),
    ] {
        let result = run(args);
        assert_eq!(result["verified"], 2);
        assert_eq!(result["manifest_sha256"], sha, "{args:?}");
        for key in ["manifest", "review"] {
            let mode = fs::metadata(result[key].as_str().unwrap()).unwrap();
            assert_eq!(mode.permissions().mode() & 0o777, 0o600);
        }
        if args[0] == "review" {
            assert_eq!(result["complete"], true);
            assert_eq!(result["issues"], json!([]));
            assert_eq!(
                result["videos"],
                json!([detail["runs"][0]["artifacts"][0]["id"]])
            );
        }
        let html = fs::read_to_string(result["review"].as_str().unwrap()).unwrap();
        for text in [
            r#"<html lang="en">"#,
            "<video ",
            "report.html",
            "Demo &amp; &lt;script&gt;$runs",
            "Mission · Private copy",
            "Resources released",
            "Expected <b>Où partir ? · present · not selected</b> · Observed <b>tapped “&lt;tap&gt;” · confirmed absent</b>",
            "Test · detected during launch · last confirmed tap on “Details”. &lt;script&gt;",
        ] {
            assert!(html.contains(text), "{text}");
        }
        assert!(!html.contains("<script>") && !html.contains(r#"/report.html" target="#));
    }
}

#[test]
fn commands_find_the_default_profile_unless_a_historical_host_is_configured() {
    let home = tempfile::tempdir().unwrap();
    let whoami = |url: Option<&str>| {
        let mut c = Command::new(CLI);
        c.env_clear().env("HOME", home.path());
        if let Some(url) = url {
            c.env("IOS_REPLAY_URL", url);
        }
        let out = c.args(["--json", "whoami"]).output().unwrap();
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    assert_eq!(whoami(None)["error"]["code"], "missing_token");
    let p = Profile::new(home.path(), ".tapirun/local/default");
    let url = p.setup();
    let cfg: Value = serde_json::from_slice(&fs::read(p.path.join("local.json")).unwrap()).unwrap();
    assert_eq!(whoami(None)["org"], cfg["id"]);
    // Even the address of the local service means that the caller chose a host.
    assert_eq!(whoami(Some(&url))["error"]["code"], "missing_token");
    let old = home.path().join(".ios-replay");
    fs::create_dir(&old).unwrap();
    fs::write(old.join("token"), "").unwrap();
    assert!(whoami(None)["error"].is_object());
}
