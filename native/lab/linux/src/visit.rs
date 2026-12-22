//! Fresh Linux x86-64 client and agent against the private ARM64 controller.
//! The HTTP origin, downloads, agent directory, controller and credentials only
//! exist inside the RAM disk. Never report invitation or browser credentials.
use super::*;
use std::io::{BufRead, BufReader};
use std::net::{TcpListener, TcpStream};
use std::{
    thread,
    time::{Duration, Instant},
};

const ARCHIVE: &str = "tapirun-1.0.0-rc.17-local.1-linux-x86_64.tar.gz";
const CLI: &str = "/opt/install/tapirun-1.0.0-rc.17-local.1-linux-x86_64/bin/tapirun";
const CONTROLLER: &str = "/home/arm64";

fn download(file: &str) -> Result<u64> {
    let source = fs::read(Path::new("/kit").join(file))?;
    ensure!(!source.is_empty() && source.len() < 96 << 20);
    let len = source.len();
    let socket = TcpListener::bind("127.0.0.1:0")?;
    let addr = socket.local_addr()?;
    let wait = Some(Duration::from_secs(8));
    let sender = thread::spawn(move || -> Result<()> {
        let (mut client, _) = socket.accept()?;
        client.set_read_timeout(wait)?;
        client.set_write_timeout(wait)?;
        let mut line = String::new();
        let mut headers = BufReader::new((&mut client).take(8192));
        headers.read_line(&mut line)?;
        ensure!(line == "GET /download HTTP/1.1\r\n");
        loop {
            line.clear();
            ensure!(headers.read_line(&mut line)? > 0);
            if line == "\r\n" {
                break;
            }
        }
        write!(
            client,
            "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
        )?;
        client.write_all(&source)?;
        Ok(())
    });
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(8))?;
    stream.set_read_timeout(wait)?;
    write!(
        stream,
        "GET /download HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    for row in [
        "HTTP/1.1 200 OK\r\n",
        &format!("Content-Length: {len}\r\n"),
        "Connection: close\r\n",
        "\r\n",
    ] {
        line.clear();
        reader.read_line(&mut line)?;
        ensure!(line == row);
    }
    let mut dest = fs::File::create_new(Path::new("/download").join(file))?;
    ensure!(io::copy(&mut reader.take(len as u64 + 1), &mut dest)? == len as u64);
    sender
        .join()
        .map_err(|_| anyhow::anyhow!("local HTTP origin failed"))??;
    Ok(len as u64)
}

fn openssl(args: &[&str]) -> Result<String> {
    let r = Command::new("/usr/bin/openssl")
        .env_clear()
        .current_dir("/download")
        .args(args)
        .output()?;
    ensure!(
        r.status.success(),
        "OpenSSL failed: {}",
        String::from_utf8_lossy(&r.stderr)
    );
    Ok(String::from_utf8(r.stdout)?)
}
fn sha(file: &str) -> Result<String> {
    let result = openssl(&["dgst", "-sha256", "-r", file])?;
    Ok(result
        .split_whitespace()
        .next()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .context("checksum")?
        .into())
}

fn client(profile: &str) -> Command {
    let mut cmd = Command::new("/usr/bin/qemu-x86_64-static");
    cmd.env_clear()
        .env("PATH", "/empty")
        .env("HOME", "/home/fresh")
        .env("TMPDIR", "/tmp")
        .arg(CLI)
        .args(["--local-profile", profile, "--json"]);
    cmd
}
fn call(profile: &str, args: &[&str], success: bool) -> Result<Value> {
    let output = client(profile).args(args).output()?;
    let value: Value = serde_json::from_slice(&output.stdout).with_context(|| {
        format!(
            "{} · expected one JSON result, status {}",
            args[0], output.status
        )
    })?;
    ensure!(
        output.status.success() == success,
        "{} did not return expected status, code {}",
        args[0],
        value["error"]["code"]
    );
    Ok(value)
}
fn mcp(tool: &str, arguments: Value) -> Result<Value> {
    let mut child = client(CONTROLLER)
        .args(["mcp", "--mobile"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut input = child.stdin.take().context("missing stdin")?;
    for msg in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fresh","version":"1"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":tool,"arguments":arguments}}),
    ] {
        writeln!(input, "{msg}")?;
    }
    drop(input);
    let out = child.wait_with_output()?;
    let responses = String::from_utf8(out.stdout)?
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<Result<Vec<_>, _>>()?;
    ensure!(
        out.status.success()
            && responses.len() == 3
            && responses[1]["result"]["tools"]
                .as_array()
                .is_some_and(|v| v.len() == 8),
        "MCP initialization"
    );
    let result = &responses[2]["result"];
    ensure!(
        result["isError"] == false,
        "tool {tool} failed with {}",
        result["structuredContent"]["error"]["code"]
    );
    Ok(result["structuredContent"].clone())
}

fn verify(v: &Value, count: usize) -> Result<()> {
    ensure!(
        v["clean"] == true && v["passed"] == true && v["complete"] == true,
        "mission {} did not pass",
        v["id"]
    );
    let runs = v["runs"]
        .as_array()
        .filter(|r| r.len() == count)
        .context("run count")?;
    for r in runs {
        ensure!(
            r["steps"]
                .as_array()
                .is_some_and(|s| s.len() == 24 && s.iter().all(|v| v["ok"] == true)),
            "missing assertions"
        );
        let frames = r["movie"]["decoded"].as_u64().context("no decoded video")?;
        ensure!(frames > 0 && r["movie"]["frames"] == frames);
        for kind in ["report", "video"] {
            let path = r[format!("{kind}_path")].as_str().context("missing path")?;
            ensure!(Path::new(path).starts_with("/home/arm64/results"));
            ensure!(r[kind]["sha256"] == sha(path)?, "changed {kind}");
            if kind == "report" {
                let body = fs::read_to_string(path)?;
                ensure!(body.contains("data:video/mp4;base64,") && body.contains("Test passed"));
            }
        }
    }
    Ok(())
}

pub(super) struct Visit {
    started: Instant,
    metrics: Value,
}
impl Visit {
    pub fn install(pin: &str) -> Result<Self> {
        ensure!(pin.len() == 64 && pin.bytes().all(|b| b.is_ascii_hexdigit()));
        for dir in ["/download", "/opt/install", "/home/fresh"] {
            fs::create_dir(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        let started = Instant::now();
        let sig = format!("{ARCHIVE}.sig");
        let bytes = download("candidate.pub")? + download(ARCHIVE)? + download(&sig)?;
        let secs = started.elapsed().as_secs_f64();
        ensure!(
            sha("candidate.pub")? == pin,
            "key does not match independent fingerprint"
        );
        openssl(&[
            "dgst",
            "-sha256",
            "-verify",
            "candidate.pub",
            "-signature",
            &sig,
            ARCHIVE,
        ])?;
        let archive_sha = sha(ARCHIVE)?;
        ensure!(
            Command::new("/usr/bin/busybox")
                .env_clear()
                .current_dir("/download")
                .args(["tar", "-xzf", ARCHIVE, "-C", "/opt/install"])
                .status()?
                .success(),
            "archive extraction"
        );
        let setup = [
            "setup",
            "--provider",
            "controller",
            "--agent",
            "claude",
            "--agent-dir",
            "/home/fresh",
        ];
        let preview = call(CONTROLLER, &[&setup[..], &["--preview"]].concat(), true)?;
        ensure!(
            preview["agent"]["applied"] == false && !Path::new("/home/fresh/.claude.json").exists()
        );
        let apply = || call(CONTROLLER, &[&setup[..], &["--apply"]].concat(), true);
        let installed = apply()?;
        ensure!(
            installed["agent"]["applied"] == true
                && installed["url"] == apply()?["url"]
                && installed["telemetry"] == false
        );
        let config: Value = serde_json::from_slice(&fs::read("/home/fresh/.claude.json")?)?;
        ensure!(config["mcpServers"]["tapirun"]["command"] == CLI);
        ensure!(mcp("tapirun_providers", json!({}))?["capacity"]["capacity"] == 2);
        let metrics = json!({"platform":"Linux x86_64 (QEMU user)","controller":"Linux ARM64","sdk_hosts":"Mac",
            "agent":"Claude configuration, MCP stdio","tools":8,"automated":true,"archive":ARCHIVE,"archive_sha256":archive_sha,"key_sha256":pin,
            "download":"HTTP on isolated guest loopback","bytes":bytes,"seconds":secs,"mbit_s":bytes as f64*8./secs/1e6,
            "signature_checked":true,"mcp_ready_ms":started.elapsed().as_millis()});
        println!("LINUX KIT {metrics}");
        Ok(Self { started, metrics })
    }

    pub fn enroll(&self, owner: &Bin) -> Result<()> {
        let file = "/home/fresh/invitation.json";
        owner.call(
            &[
                "worker",
                "invite",
                "--provider",
                "android",
                "--slots",
                "1",
                "--file",
                file,
            ],
            true,
        )?;
        let args = [
            "worker",
            "join",
            "--invite-file",
            file,
            "--provider",
            "android",
            "--slots",
            "1",
            "--pair-only",
            "--defer-checks",
        ];
        let worker = call("/home/staged", &args, true)?;
        ensure!(worker["checked"] == false && worker["online"] == false && worker["slots"] == 1);
        ensure!(call("/home/duplicate", &args, false)?["error"]["code"] == "unauthorized");
        ensure!(
            call("/home/staged", &["worker", "listen"], false)?["error"]["code"]
                == "provider_unavailable"
        );
        fs::remove_file(file)?;
        let inventory = owner.call(&["hosts", "list"], true)?;
        ensure!(
            inventory["hosts"][0]["id"] == worker["id"]
                && inventory["hosts"][0]["online"] == false
                && inventory["hosts"][0]["catalog"].is_null()
        );
        println!("LINUX ENROLL PASS offline identity, duplicate refused, missing SDK blocked");
        Ok(())
    }

    pub fn exercise(mut self) -> Result<Value> {
        let end = Instant::now() + Duration::from_secs(90);
        loop {
            let status = call(CONTROLLER, &["hosts", "list"], true)?;
            if status["hosts"]
                .as_array()
                .is_some_and(|h| h.iter().filter(|p| p["online"] == true).count() == 2)
            {
                break;
            }
            ensure!(Instant::now() < end, "no workers");
            thread::sleep(Duration::from_millis(300));
        }
        self.metrics["workers_ready_ms"] = json!(self.started.elapsed().as_millis());
        let mission = mcp("tapirun_scenario", json!({"providers":["ios","android"]}))?;
        let id = mission["id"].as_str().context("missing mission")?;
        println!("LINUX MISSION {id}");
        let result = call(CONTROLLER, &["local", "follow", id], true)?;
        verify(&result, 2)?;
        self.metrics["mission"] = json!(id);
        self.metrics["film_and_html_ms"] = json!(self.started.elapsed().as_millis());
        ensure!(
            self.started.elapsed() < Duration::from_secs(300),
            "over five minutes"
        );
        let fresh = mcp("tapirun_results", json!({"mission":id}))?;
        ensure!(fresh == result, "changed result across MCP clients");
        println!("LINUX VERDICT {}", self.metrics);
        let next = call(CONTROLLER, &["demo", "--provider", "android"], true)?;
        verify(&next, 1)?;
        ensure!(next["id"] != id);
        self.metrics["second_cli"] = next["id"].clone();
        Ok(self.metrics)
    }
}
