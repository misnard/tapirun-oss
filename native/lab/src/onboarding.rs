//! Exercise the kit exactly as downloaded, including stdio, without changing
//! real agent preferences. Only localhost is used for distribution.
use super::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
#[path = "four.rs"]
mod four;
pub use four::Four;

#[derive(Args)]
pub struct FirstVisit {
    #[arg(long)]
    dir: PathBuf,
    /// Use a locally signed release archive without prebuilt demo apps.
    #[arg(long)]
    release: bool,
    /// Pin obtained separately from the directory under test.
    #[arg(long)]
    fingerprint: String,
    #[arg(long)]
    out: PathBuf,
    #[arg(long,value_parser=["ios","android","controller"])]
    provider: String,
    #[arg(long,value_parser=["codex","claude"])]
    agent: String,
}

fn private_dir(path: &Path) -> Result<()> {
    fs::create_dir(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn fetch(file: &Path) -> Result<Vec<u8>> {
    let source = fs::read(file)?;
    let len = source.len();
    let socket = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}/kit", socket.local_addr()?);
    socket.set_nonblocking(true)?;
    let sender = thread::spawn(move || -> Result<()> {
        let start = Instant::now();
        let mut stream = loop {
            match socket.accept() {
                Ok((s, _)) => break s,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && start.elapsed() < Duration::from_secs(8) =>
                {
                    thread::sleep(Duration::from_millis(1))
                }
                Err(e) => return Err(e.into()),
            }
        };
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(8)))?;
        stream.set_write_timeout(Some(Duration::from_secs(8)))?;
        let mut header = BufReader::new((&mut stream).take(8192));
        let mut line = String::new();
        header.read_line(&mut line)?;
        ensure!(line == "GET /kit HTTP/1.1\r\n");
        loop {
            line.clear();
            ensure!(header.read_line(&mut line)? > 0);
            if line == "\r\n" {
                break;
            }
        }
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\nContent-Type: application/octet-stream\r\n\r\n"
        )?;
        stream.write_all(&source)?;
        Ok(())
    });
    let body = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(12))
        .build()?
        .get(url)
        .send()?
        .error_for_status()?
        .bytes()?;
    sender
        .join()
        .map_err(|_| anyhow::anyhow!("local archive server"))??;
    ensure!(body.len() == len);
    Ok(body.to_vec())
}

struct Mcp {
    child: Child,
    index: usize,
    lines: Receiver<String>,
}
impl Mcp {
    fn connect(command: &mut Command, mobile: bool) -> Result<Self> {
        command.arg("mcp");
        if mobile {
            command.arg("--mobile");
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let out = child.stdout.take().context("missing stdout")?;
        let (tx, lines) = mpsc::sync_channel(2);
        thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut s = Self {
            child,
            index: 0,
            lines,
        };
        let response=s.call("initialize",json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"local-lab","version":"1"}}))?;
        ensure!(response["capabilities"]["tools"].is_object());
        s.write(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))?;
        let tools = s.call("tools/list", json!({}))?;
        let tools = tools["tools"].as_array().context("no tools")?;
        if mobile {
            ensure!(tools.len() == 8);
            for name in [
                "providers",
                "create",
                "inspect",
                "action",
                "scenario",
                "follow",
                "results",
                "destroy",
            ] {
                ensure!(tools.iter().any(|t| t["name"] == format!("tapirun_{name}")));
            }
        } else {
            ensure!(
                tools.len() == 74,
                "expected full catalog, got {}",
                tools.len()
            );
            ensure!(
                tools
                    .iter()
                    .any(|t| t["name"].as_str().is_some_and(|s| s.starts_with("ios_")))
            );
        }
        Ok(s)
    }
    fn write(&mut self, req: Value) -> Result<()> {
        let input = self.child.stdin.as_mut().context("closed stdio")?;
        writeln!(input, "{req}")?;
        input.flush()?;
        Ok(())
    }
    fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        self.index += 1;
        self.write(json!({"jsonrpc":"2.0","id":self.index,"method":method,"params":params}))?;
        let line = self
            .lines
            .recv_timeout(Duration::from_secs(360))
            .with_context(|| format!("MCP {method}"))?;
        let mut response: Value = serde_json::from_str(&line)?;
        ensure!(
            response["id"] == self.index
                && response["jsonrpc"] == "2.0"
                && response.get("result").is_some(),
            "Invalid MCP response to {method}"
        );
        Ok(response["result"].take())
    }
    fn tool(&mut self, name: &str, params: Value) -> Result<Value> {
        let mut result = self.call(
            "tools/call",
            json!({"name":format!("tapirun_{name}"),"arguments":params}),
        )?;
        ensure!(
            result["isError"] == false,
            "MCP {name} failed: {}",
            result["structuredContent"]["error"]["code"]
        );
        Ok(result["structuredContent"].take())
    }
    fn denied(&mut self, name: &str, params: Value) -> Result<()> {
        let reply = self.call(
            "tools/call",
            json!({"name":format!("tapirun_{name}"),"arguments":params}),
        )?;
        ensure!(
            reply["isError"] == true
                && matches!(
                    reply["structuredContent"]["error"]["code"].as_str(),
                    Some("forbidden" | "not_found" | "unauthorized")
                ),
            "unexpected access to {name}: {}",
            reply["structuredContent"]["error"]["code"]
        );
        Ok(())
    }
    fn close(mut self) -> Result<()> {
        self.child.stdin.take();
        until(45, || self.child.try_wait().ok().flatten().is_some())?;
        ensure!(self.child.wait()?.success(), "MCP did not stop cleanly");
        Ok(())
    }
}
impl Drop for Mcp {
    fn drop(&mut self) {
        self.child.stdin.take();
        if until(15, || self.child.try_wait().ok().flatten().is_some()).is_err() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

fn proof(data: &Value) -> Result<()> {
    ensure!(
        data["clean"] == true && data["passed"] == true && data["complete"] == true,
        "mission {} did not pass",
        data["id"]
    );
    for run in data["runs"].as_array().context("missing runs")? {
        ensure!(
            run["steps"]
                .as_array()
                .is_some_and(|s| s.len() == 24 && s.iter().all(|v| v["ok"] == true))
        );
        let film = run["video_path"].as_str().context("no MP4")?;
        let html = fs::read_to_string(run["report_path"].as_str().context("no HTML")?)?;
        ensure!(html.contains("data:video/mp4;base64,") && html.contains("Test passed"));
        let verify = Command::new("ffmpeg")
            .args([
                "-nostdin", "-v", "error", "-xerror", "-threads", "2", "-i", film, "-f", "null",
                "-",
            ])
            .output()?;
        ensure!(verify.status.success(), "video decoding failed");
    }
    Ok(())
}

const VERSION: &str = "tapirun-1.0.0-rc.17";
impl FirstVisit {
    fn fetch(&self) -> Result<(PathBuf, Value)> {
        let platform = match (std::env::consts::OS, std::env::consts::ARCH) {
            ("macos", "aarch64") => "macos-arm64",
            ("linux", "aarch64") => "linux-arm64",
            ("linux", "x86_64") => "linux-x86_64",
            _ => anyhow::bail!("no kit for this host"),
        };
        let suffix = if self.release { "" } else { "-local.1" };
        let folder = format!("{VERSION}{suffix}-{platform}");
        let file = format!("{folder}.tar.gz");
        let download = Instant::now();
        let key = fetch(&self.dir.join("candidate.pub"))?;
        ensure!(sha(&key) == self.fingerprint, "wrong signing identity");
        let sig = fetch(&self.dir.join(format!("{file}.sig")))?;
        let payload = fetch(&self.dir.join(&file))?;
        let elapsed = download.elapsed().as_secs_f64();
        let bytes = key.len() + sig.len() + payload.len();
        fs::write(self.out.join("candidate.pub"), key)?;
        fs::write(self.out.join("archive.sig"), sig)?;
        fs::write(self.out.join(&file), &payload)?;
        let verified = Command::new("openssl")
            .current_dir(&self.out)
            .args([
                "dgst",
                "-sha256",
                "-verify",
                "candidate.pub",
                "-signature",
                "archive.sig",
                &file,
            ])
            .output()?;
        ensure!(verified.status.success(), "archive signature failed");
        ensure!(
            Command::new("tar")
                .current_dir(&self.out)
                .args(["-xzf", &file])
                .status()?
                .success()
        );
        let meta = json!({"platform":platform,"archive":file,"archive_sha256":sha(&payload),"key_sha256":self.fingerprint,
            "download":"HTTP on isolated loopback","seconds":elapsed,"bytes":bytes,
            "mbit_s":bytes as f64*8./elapsed/1e6,"signature_checked":true});
        Ok((self.out.join(folder).join("bin/tapirun"), meta))
    }
    fn cmd(&self, binary: &Path) -> Command {
        let mut c = Command::new(binary);
        c.env_clear()
            .env("HOME", self.out.join("home"))
            .env("ANDROID_USER_HOME", self.out.join("home/.android"))
            .current_dir(&self.out)
            .arg("--json");
        for key in [
            "PATH",
            "USER",
            "LOGNAME",
            "LANG",
            "JAVA_HOME",
            "ANDROID_HOME",
            "ANDROID_SDK_ROOT",
            "GRADLE_USER_HOME",
            "TMPDIR",
            "DEVELOPER_DIR",
        ] {
            if let Some(value) = std::env::var_os(key) {
                c.env(key, value);
            }
        }
        c
    }
    fn evaluate(&self, binary: &Path, start: Instant, mut log: Value) -> Result<Value> {
        let cli = |args: &[&str]| -> Result<Value> {
            let result = self.cmd(binary).args(args).output()?;
            let answer = parse(&result)?;
            ensure!(
                result.status.success(),
                "CLI {}: {}",
                args[0],
                answer["error"]
            );
            Ok(answer)
        };
        let directory = self.out.join("agent");
        private_dir(&directory)?;
        let agent_dir = directory.to_str().context("agent path")?;
        let args = [
            "setup",
            "--provider",
            &self.provider,
            "--agent",
            &self.agent,
            "--agent-dir",
            agent_dir,
        ];
        let mut preview = args.to_vec();
        preview.push("--preview");
        let plan = cli(&preview)?;
        ensure!(
            plan["preview"] == true
                && plan["agent"]["applied"] == false
                && !self
                    .out
                    .join("home/.tapirun/local/default/local.json")
                    .exists()
        );
        let mut apply = args.to_vec();
        apply.push("--apply");
        let config = cli(&apply)?;
        ensure!(
            config["agent"]["applied"] == true
                && config["telemetry"] == false
                && config["engine"] == "rust"
        );
        let entry = &config["agent"]["mcp_server"]["tapirun"];
        ensure!(
            entry["command"] == json!(binary)
                && entry["args"][2] == "mcp"
                && entry["args"][3] == "--mobile"
        );
        ensure!(cli(&apply)?["url"] == config["url"]);
        log["agent"] = json!(self.agent);
        log["checks"] = config["checks"].clone();
        log["setup_ms"] = json!(start.elapsed().as_millis());
        if self.release && self.provider == "android" {
            // The public archive includes source only. Use the same offline
            // build a developer with a populated Gradle cache would run.
            let demo = cli(&["local", "build-demo", "--provider", "android"])?;
            log["demo_sha256"] = demo["sha256"].clone();
            log["demo_ready_ms"] = json!(start.elapsed().as_millis());
        }
        let mut command = self.cmd(binary);
        command
            .arg("--local-profile")
            .arg(entry["args"][1].as_str().context("missing profile")?);
        let mut mcp = Mcp::connect(&mut command, true)?;
        mcp.tool("providers", json!({}))?;
        log["mcp_ready_ms"] = json!(start.elapsed().as_millis());
        if self.provider != "controller" {
            let mission = mcp.tool("scenario", json!({"providers":[self.provider],"live":true}))?;
            let mid = mission["id"].as_str().context("no mission ID")?;
            eprintln!("{} mission {mid} · first visit", self.provider);
            let mut web = browser::Browser::new()?;
            web.resize(1260, 920)?;
            web.open(&mission["live"], None)?;
            let mut closed = false;
            let limit = Instant::now() + Duration::from_secs(420);
            let mut live_seen = false;
            while !closed && Instant::now() < limit {
                let state = mcp.tool("follow", json!({"mission":mid}))?;
                if !live_seen && state["runs"][0]["phase"] == "testing" {
                    web.wait_for(
                        "article[data-frame][data-mode=live][data-phase=testing]",
                        1,
                        5000,
                    )?;
                    web.snapshot(&self.out.join("live.png"))?;
                    live_seen = true;
                }
                closed = state["closed"] == true;
                if !closed {
                    thread::sleep(Duration::from_millis(250));
                }
            }
            ensure!(closed, "the mission did not close");
            let result = mcp.tool("results", json!({"mission":mid}))?;
            save(&self.out.join("first.json"), &result)?;
            proof(&result)?;
            log["verdict_and_verified_mp4_ms"] = json!(start.elapsed().as_millis());
            log["mission"] = json!(mid);
            ensure!(live_seen, "no live proof");
            web.wait_for(
                "article[data-mode='ended'] [data-replay]:not([hidden])",
                1,
                10000,
            )?;
            let path = Path::new(
                result["runs"][0]["report_path"]
                    .as_str()
                    .context("missing report")?,
            );
            let url = reqwest::Url::from_file_path(path)
                .map_err(|_| anyhow::anyhow!("invalid local report"))?;
            web.rpc("Page.navigate", json!({"url":url.as_str()}))?;
            web.wait_for("video[controls]", 1, 4000)?;
            web.wait_for("li", 24, 4000)?;
            web.snapshot(&self.out.join("report.png"))?;
            log["html_verified_ms"] = json!(start.elapsed().as_millis());
            save(&self.out.join("first-timing.json"), &log)?;
        }
        mcp.close()?;
        let mut full = self.cmd(binary);
        full.args(["--local-profile", "default"]);
        Mcp::connect(&mut full, false)?.close()?;
        log["tools"] = json!({"mobile":8,"full":74});
        if self.provider != "controller" {
            let mut next = Mcp::connect(&mut self.cmd(binary), true)?;
            let result = next.tool("results", json!({}))?;
            ensure!(result["id"] == log["mission"] && result["complete"] == true);
            next.close()?;
            let followup = cli(&["demo", "--provider", &self.provider])?;
            save(&self.out.join("local-cli.json"), &followup)?;
            proof(&followup)?;
            ensure!(followup["id"] != result["id"]);
            cli(&["local", "stop"])?;
            for item in [&result, &followup] {
                let mid = item["id"].as_str().context("no mission id")?;
                ensure!(cli(&["local", "review", mid])? == *item);
            }
            ensure!(cli(&["local", "status"])?["running"] == false);
            log["offline_cli_mission"] = followup["id"].clone();
            log["review_while_stopped"] = json!(true);
        }
        let uninstall = cli(&["local", "uninstall"])?;
        ensure!(uninstall["removed"] == true);
        for f in fs::read_dir(&directory)? {
            let p = f?.path();
            if p.is_file() {
                ensure!(!fs::read_to_string(p)?.contains("tapirun"));
            }
        }
        if self.provider != "controller" {
            let report = cli(&["local", "review"])?;
            ensure!(report["id"] == log["offline_cli_mission"]);
            proof(&report)?;
        }
        log["uninstalled"] = json!(true);
        log["automated"] = json!(true);
        save(&self.out.join("timing.json"), &log)?;
        if self.provider != "controller" {
            ensure!(
                log["html_verified_ms"].as_u64().unwrap_or(u64::MAX) < 300000,
                "first run exceeded five minutes"
            );
        }
        Ok(log)
    }
    pub fn run(&self) -> Result<()> {
        ensure!(self.out.is_absolute());
        private_dir(&self.out)?;
        private_dir(&self.out.join("home"))?;
        let start = Instant::now();
        let (binary, meta) = self.fetch()?;
        save(&self.out.join("download.json"), &meta)?;
        let result = self.evaluate(&binary, start, meta);
        if result.is_err() {
            let _ = self.cmd(&binary).args(["local", "stop"]).output();
        }
        let done = result?;
        println!(
            "{}",
            json!({"platform":done["platform"],"verified_ms":done["html_verified_ms"],"agent":self.agent,"provider":self.provider})
        );
        Ok(())
    }
}

#[derive(Args)]
pub struct Agents {
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    binary: PathBuf,
}
impl Agents {
    pub fn run(&self) -> Result<()> {
        ensure!(self.out.is_absolute() && self.binary.is_absolute());
        private_dir(&self.out)?;
        let profile = Profile {
            out: self.out.clone(),
            binary: self.binary.clone(),
            profile: self.out.join("agents"),
            provider: "both".into(),
        };
        profile.call(&["setup", "--provider", "both", "--slots", "2"])?;
        let result = self.test(&profile);
        let stopped = profile.call(&["local", "stop"]);
        result?;
        stopped?;
        Ok(())
    }
    fn test(&self, p: &Profile) -> Result<()> {
        let mut a = Mcp::connect(&mut p.command(), true)?;
        let mut b = Mcp::connect(&mut p.command(), true)?;
        let (first, second) = thread::scope(|s| -> Result<_> {
            let ios = s.spawn(|| a.tool("create", json!({"provider":"ios","live":true})));
            let android = s.spawn(|| b.tool("create", json!({"provider":"android","live":true})));
            Ok((ios.join().unwrap()?, android.join().unwrap()?))
        })?;
        let sa = first["id"].as_str().context("missing iOS session")?;
        let sb = second["id"].as_str().context("missing Android session")?;
        ensure!(
            sa != sb && first["live"]["read_only"] == true && second["live"]["read_only"] == true
        );
        ensure!(a.tool("providers", json!({}))?["capacity"]["free_slots"] == 0);
        for name in ["inspect", "follow", "destroy"] {
            a.denied(name, json!({"session":sb}))?;
            b.denied(name, json!({"session":sa}))?;
        }
        let mut one = browser::Browser::new()?;
        let readable = "article[data-frame]:is([data-mode=live],[data-mode=preview])";
        one.resize(1152, 890)?;
        one.open(&first["live"], None)?;
        one.wait_for("article[data-frame][data-mode=live]", 1, 5000)?;
        let mut both = browser::Browser::new()?;
        both.resize(1440, 950)?;
        let permission = p.call(&["--session", sa, "live", "--alongside", sb])?;
        both.open(&permission, None)?;
        if let Err(e) = both.wait_for(readable, 2, 6000) {
            both.snapshot(&self.out.join("interactive-failure.png"))?;
            return Err(e.context("viewing the two interactive sessions"));
        }
        let initial = both.attribute(&format!(r#"article[data-id="{sb}"]"#), "data-mode")?;
        let first_android = both.attribute(&format!(r#"article[data-id="{sb}"]"#), "data-frame")?;
        both.snapshot(&self.out.join("interactive.png"))?;
        for agent in [&mut a, &mut b] {
            let inspect = agent.tool("inspect", json!({}))?;
            ensure!(inspect.to_string().contains("Où partir ?"));
            let step = json!({"op":"tap","target":{"text":"Lac d’Anterne"}});
            agent.tool("action", json!({"step":step}))?;
            agent.tool(
                "action",
                json!({"step":{"op":"wait","target":{"text":"Ajouter aux favoris"}}}),
            )?;
        }
        both.wait_for(
            &format!(r#"{readable}[data-id="{sb}"]:not([data-frame="{first_android}"])"#),
            1,
            4000,
        )?;
        let begin = Instant::now();
        p.call(&["--session", sa, "live", "--revoke"])?;
        one.wait_for("article[data-mode=denied]:not([data-frame])", 1, 2000)?;
        both.wait_for("article[data-mode=denied]:not([data-frame])", 2, 2000)?;
        let revoked = begin.elapsed().as_millis();
        ensure!(revoked <= 2000, "revocation took {revoked} ms");
        let permission = b.tool("inspect", json!({"live":true}))?;
        one.open(&permission, None)?;
        // Android stops emitting video on a static screen. A current,
        // independently sampled preview is legitimate. Prove a new frame
        // arrives when the surviving agent next changes the favorite.
        if let Err(e) = one.wait_for(readable, 1, 5000) {
            one.snapshot(&self.out.join("reconnect-failure.png"))?;
            return Err(e.context("reopening Android"));
        }
        let reopened = one.attribute("article", "data-mode")?;
        one.snapshot(&self.out.join("reopened.png"))?;
        a.close()?;
        ensure!(p.call(&["local", "follow", sa])?["clean"] == true);
        ensure!(b.tool("providers", json!({}))?["capacity"]["free_slots"] == 1);
        ensure!(
            b.tool("inspect", json!({}))?
                .to_string()
                .contains("Ajouter aux favoris")
        );
        one.wait_for(readable, 1, 2000)?;
        let before = one.attribute("article", "data-frame")?;
        ensure!(before.len() == 32 && before.bytes().all(|v| v.is_ascii_hexdigit()));
        b.tool(
            "action",
            json!({"step":{"op":"tap","target":{"text":"Ajouter aux favoris"}}}),
        )?;
        b.tool(
            "action",
            json!({"step":{"op":"wait","target":{"text":"Retirer des favoris"}}}),
        )?;
        one.wait_for(
            &format!(r#"{readable}:not([data-frame="{before}"])"#),
            1,
            4000,
        )?;
        let changed = one.attribute("article", "data-mode")?;
        ensure!(one.read_only() && both.read_only());
        one.snapshot(&self.out.join("remaining.png"))?;
        ensure!(b.tool("destroy", json!({}))?["state"] == "destroyed");
        b.close()?;
        ensure!(p.call(&["local", "follow", sb])?["clean"] == true);
        let mut sender = Mcp::connect(&mut p.command(), true)?;
        let m = sender.tool(
            "scenario",
            json!({"providers":["ios","android"],"live":true}),
        )?;
        let mid = m["id"].as_str().context("missing mission")?;
        sender.close()?;
        let mut fresh = Mcp::connect(&mut p.command(), true)?;
        fresh.denied("follow", json!({"mission":mid}))?;
        let result = p.call(&["local", "follow", mid])?;
        proof(&result)?;
        let replay = fresh.tool("results", json!({}))?;
        ensure!(result == replay);
        save(&self.out.join("detached.json"), &replay)?;
        fresh.close()?;
        ensure!(p.call(&["local", "status"])?["capacity"]["reserved"] == 0);
        let data = json!({"denied_cross_session_requests":6,"revoke_ms":revoked,"initial_android":initial,"reopened":reopened,"changed":changed,"read_only":true,"sessions":[sa,sb],"detached":mid,"reused":true,"clean":true});
        save(&self.out.join("summary.json"), &data)?;
        println!("{data}");
        Ok(())
    }
}
