//! Isolated, short-lived test topology only. The VM has no network interface.
//! A private Unix socket maps guest virtio-vsock to host loopback.
use super::*;
use rustix::process::{Pid, Signal, kill_process};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::{
    fs::{OpenOptionsExt, PermissionsExt},
    net::UnixStream,
};
use std::process::{Child, Stdio};
use std::sync::{Arc, Mutex};

#[derive(Args)]
pub struct Team {
    #[arg(long)]
    binary: PathBuf,
    #[arg(long)]
    vfkit: PathBuf,
    #[arg(long)]
    kernel: PathBuf,
    #[arg(long)]
    root: PathBuf,
    #[arg(long)]
    out: PathBuf,
    /// Verify two credentials and inventory without allocating mobile devices.
    #[arg(long)]
    inventory_only: bool,
    /// Also run a fresh x86-64 client from the archive and detached signature
    /// staged in /kit. Pass the independently recorded public key SHA-256.
    #[arg(long)]
    linux_key: Option<String>,
}
fn random(len: usize) -> Result<String> {
    let mut bytes = vec![0; len];
    getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("no OS randomness"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
fn pipe(mut peer: TcpStream, pool: &Channels) -> io::Result<()> {
    // Darwin propagates O_NONBLOCK from the listening descriptor. An
    // accepted socket can legitimately arrive before the first HTTP byte.
    peer.set_nonblocking(false)?;
    // The test hypervisor can stall the second unframed HTTP message.
    // Use a single HTTP/1.1 exchange per frame, including any body, and
    // ask the guest to advertise connection closure to the actual clients.
    // The clients under test use a known Content-Length for every upload.
    let timeout = Some(Duration::from_secs(8));
    peer.set_read_timeout(timeout)?;
    peer.set_write_timeout(timeout)?;
    let mut request = Vec::new();
    let mut reader = BufReader::new((&mut peer).take(4 << 20));
    let mut size = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0
            || request.len() + line.len() > 65536
            || !line.ends_with("\r\n")
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if line == "\r\n" {
            break;
        }
        if let Some((header, value)) = line.split_once(':') {
            if header.eq_ignore_ascii_case("connection") {
                continue;
            }
            if header.eq_ignore_ascii_case("transfer-encoding") {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if header.eq_ignore_ascii_case("content-length") {
                if size.is_some() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                size = Some(
                    value
                        .trim()
                        .parse::<usize>()
                        .ok()
                        .filter(|n| *n <= 3 << 20)
                        .ok_or(io::ErrorKind::InvalidData)?,
                );
            }
        }
        request.extend_from_slice(line.as_bytes());
    }
    request.extend_from_slice(b"Connection: close\r\n\r\n");
    let start = request.len();
    request.resize(start + size.unwrap_or(0), 0);
    reader.read_exact(&mut request[start..])?;
    peer.write_all(&pool.exchange(&request)?)?;
    let _ = peer.shutdown(Shutdown::Both);
    Ok(())
}
struct Channels {
    path: PathBuf,
    idle: Mutex<Vec<UnixStream>>,
}
impl Channels {
    fn open(&self) -> io::Result<UnixStream> {
        if let Some(v) = self.idle.lock().unwrap().pop() {
            return Ok(v);
        }
        for _ in 0..50 {
            match UnixStream::connect(&self.path) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5))
                }
                other => return other,
            }
        }
        Err(io::Error::other("no available vsock channel"))
    }
    fn exchange(&self, request: &[u8]) -> io::Result<Vec<u8>> {
        let timeout = Some(Duration::from_secs(12));
        let mut guest = self.open()?;
        guest.set_nonblocking(false)?;
        guest.set_read_timeout(timeout)?;
        guest.set_write_timeout(timeout)?;
        let mut wire = Vec::with_capacity(request.len() + 4);
        wire.extend_from_slice(&(request.len() as u32).to_be_bytes());
        wire.extend_from_slice(request);
        guest
            .write_all(&wire)
            .inspect_err(|e| eprintln!("send {}: {e}", wire.len()))?;
        let mut prefix = [0; 4];
        guest
            .read_exact(&mut prefix)
            .inspect_err(|e| eprintln!("header {}: {e}", wire.len()))?;
        let size = u32::from_be_bytes(prefix) as usize;
        if size > 32 << 20 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut reply = vec![0; size];
        guest
            .read_exact(&mut reply)
            .inspect_err(|e| eprintln!("receive {size}: {e}"))?;
        let mut idle = self.idle.lock().unwrap();
        if idle.len() < 32 {
            idle.push(guest);
        }
        Ok(reply)
    }
}
struct Machine {
    child: Child,
    stop: Arc<AtomicBool>,
    _temp: tempfile::TempDir,
}
impl Drop for Machine {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
struct Worker {
    child: Child,
    id: String,
}
impl Drop for Worker {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = kill_process(Pid::from_child(&self.child), Signal::TERM);
            let _ = self.child.wait();
        }
    }
}
fn private(path: &Path, data: &str) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(data.as_bytes())?;
    Ok(())
}
impl Team {
    fn controller(&self) -> Result<(Machine, Profile, Client, String, String)> {
        let temp = tempfile::Builder::new()
            .prefix("sb-vz-")
            .tempdir_in("/tmp")?;
        let image = temp.path().join("guest.cpio");
        let sock = temp.path().join("relay.sock");
        let profile = temp.path().join("operator");
        fs::create_dir(&profile)?;
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o700))?;
        let id = random(16)?;
        let token = random(32)?;
        let cfg = json!({"version":1,"id":id,"project":"sentiers","provider":"controller","port":0,"slots":2,"live":true,
            "min_free_mib":128,"warm_free_mib":256,"prewarm":0});
        if let Some(pin) = &self.linux_key {
            ensure!(
                pin.len() == 64
                    && pin.bytes().all(|b| b.is_ascii_hexdigit())
                    && self.root.join("kit/candidate.pub").is_file()
            );
        }
        ramdisk::assemble(
            &self.root,
            &image,
            Some(
                &json!({"profile":cfg,"token":token,"linux_key":self.linux_key,"inventory_only":self.inventory_only}),
            ),
        )?;
        let console = self.out.join("guest.console");
        let nested = self.root.join("vm/Image").exists();
        let (cpus, memory) = if nested { ("3", "3072") } else { ("2", "2048") };
        let child = Command::new(&self.vfkit)
            .args(["--cpus", cpus, "--memory", memory, "--nested", "--kernel"])
            .arg(&self.kernel)
            .arg("--initrd")
            .arg(&image)
            .args([
                "--kernel-cmdline",
                "console=hvc0 panic=0 tapirun.disposable=1",
                "--device",
                "virtio-rng",
                "--device",
            ])
            .arg(format!("virtio-serial,logFilePath={}", console.display()))
            .arg("--device")
            .arg(format!(
                "virtio-vsock,port=48213,socketURL={},connect",
                sock.display()
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(fs::File::create(self.out.join("hypervisor.log"))?)
            .spawn()?;
        let stop = Arc::new(AtomicBool::new(false));
        let mut machine = Machine {
            child,
            stop: stop.clone(),
            _temp: temp,
        };
        until(75, || {
            fs::read_to_string(&console)
                .unwrap_or_default()
                .contains("TEAM READY")
                || machine.child.try_wait().ok().flatten().is_some()
        })?;
        ensure!(
            machine.child.try_wait()?.is_none(),
            "guest stopped during startup"
        );
        ensure!(sock.exists(), "no vsock listener");
        let pool = Arc::new(Channels {
            path: sock,
            idle: Default::default(),
        });
        for size in [8192, 16 << 10, 64 << 10, 256 << 10, 2 << 20, 3 << 20] {
            let mut probe = vec![0; size];
            getrandom::fill(&mut probe).map_err(|_| anyhow::anyhow!("no OS randomness"))?;
            probe[..4].copy_from_slice(b"\0LAB");
            let reply = pool
                .exchange(&probe)
                .with_context(|| format!("VM echo {size} bytes"))?;
            ensure!(probe == reply, "corrupted VM echo, {size} bytes");
            eprintln!("Verified {size} bytes through vsock");
        }
        thread::scope(|s| -> Result<()> {
            let tasks = (0..6)
                .map(|i| {
                    let pool = pool.clone();
                    s.spawn(move || -> Result<()> {
                        for n in 0..8 {
                            let mut probe = vec![i * 10 + n; 524288 + usize::from(n) * 1024];
                            probe[..4].copy_from_slice(b"\0LAB");
                            ensure!(pool.exchange(&probe)? == probe);
                        }
                        Ok(())
                    })
                })
                .collect::<Vec<_>>();
            for task in tasks {
                task.join().unwrap()?;
            }
            Ok(())
        })?;
        eprintln!("Verified 48 concurrent payloads on 6 channels");
        let socket = TcpListener::bind("127.0.0.1:0")?;
        socket.set_nonblocking(true)?;
        let address = socket.local_addr()?;
        thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                if let Ok((conn, _)) = socket.accept() {
                    let pool = pool.clone();
                    thread::spawn(move || {
                        if let Err(error) = pipe(conn, &pool)
                            && !matches!(
                                error.kind(),
                                io::ErrorKind::InvalidData
                                    | io::ErrorKind::BrokenPipe
                                    | io::ErrorKind::ConnectionReset
                            )
                        {
                            eprintln!("Relay error {error}");
                        }
                    });
                } else {
                    thread::sleep(Duration::from_millis(3));
                }
            }
        });
        let origin = format!("http://{address}");
        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(30))
            .build()?;
        let health = client
            .get(format!("{origin}/v1/health"))
            .bearer_auth(&token)
            .send()?
            .error_for_status()?
            .json::<Value>()?;
        ensure!(health["engine"] == "rust");
        private(&profile.join("local.json"), &cfg.to_string())?;
        private(&profile.join("token"), &token)?;
        private(
            &profile.join("listener.json"),
            &json!({"profile":id,"port":address.port()}).to_string(),
        )?;
        let e = Profile {
            binary: self.binary.clone(),
            profile,
            out: self.out.clone(),
            provider: "ios".into(),
        };
        let status = e.call(&["local", "status"])?;
        ensure!(
            status["running"] == true
                && status["url"] == origin
                && status["capacity"]["capacity"] == 2
        );
        Ok((machine, e, client, origin, token))
    }
    fn join(&self, controller: &Profile, provider: &str) -> Result<Worker> {
        let dir = self.out.join(provider);
        fs::create_dir(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        let file = dir.join("invitation.json");
        let path = file.to_str().context("non UTF8")?;
        controller.call(&[
            "worker",
            "invite",
            "--slots",
            "1",
            "--provider",
            provider,
            "--file",
            path,
        ])?;
        let e = Profile {
            binary: self.binary.clone(),
            out: self.out.clone(),
            profile: dir.clone(),
            provider: provider.into(),
        };
        let reply = e.call(&[
            "worker",
            "join",
            "--invite-file",
            path,
            "--slots",
            "1",
            "--provider",
            provider,
            "--pair-only",
        ])?;
        fs::remove_file(file)?;
        let id = reply["id"].as_str().context("pairing")?.to_owned();
        let child = e
            .command()
            .args(["worker", "listen"])
            .stdin(Stdio::null())
            .stdout(fs::File::create(dir.join("stop.json"))?)
            .stderr(fs::File::create(dir.join("connection.log"))?)
            .spawn()?;
        Ok(Worker { child, id })
    }
    pub fn run(&self) -> Result<()> {
        ensure!(self.out.is_absolute() && self.binary.is_absolute());
        fs::create_dir(&self.out)?;
        fs::set_permissions(&self.out, fs::Permissions::from_mode(0o700))?;
        let (mut vm, e, client, origin, token) = self.controller()?;
        eprintln!("Linux controller ready over private socket");
        let mut workers = Vec::new();
        for p in ["ios", "android"] {
            workers.push(self.join(&e, p)?);
        }
        let get = |path: &str| {
            client
                .get(format!("{origin}/v1/{path}"))
                .timeout(Duration::from_secs(3))
                .bearer_auth(&token)
                .send()?
                .error_for_status()?
                .json::<Value>()
        };
        let valid = |data: &Value| {
            data["hosts"].as_array().is_some_and(|peers| {
                peers.len() == 2 + usize::from(self.linux_key.is_some())
                    && peers.iter().all(|p| p["slots"] == 1 && p["local"] == false)
                    && ["ios", "android"].iter().all(|kind| {
                        peers.iter().any(|p| {
                            p["provider"] == *kind
                                && p["online"] == true
                                && p["catalog"].is_object()
                        })
                    })
                    && (self.linux_key.is_none()
                        || peers.iter().any(|p| {
                            p["online"] == false && p["catalog"].is_null() && p["used"] == 0
                        }))
            })
        };
        until(12, || {
            get("hosts")
                .inspect_err(|err| eprintln!("inventory failure {err:?}"))
                .inspect(|v| {
                    let _ = save(&self.out.join("last-inventory.json"), v);
                })
                .is_ok_and(|data| valid(&data))
        })?;
        let inventory = get("hosts")?;
        save(&self.out.join("hosts.json"), &inventory)?;
        eprintln!("Both Mac workers online, one slot each");
        let reusable = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(3))
            .build()?;
        for _ in 0..12 {
            let hosts = reusable
                .get(format!("{origin}/v1/hosts"))
                .bearer_auth(&token)
                .send()?
                .error_for_status()?
                .json::<Value>()?;
            ensure!(valid(&hosts));
        }
        let result = if self.inventory_only {
            Ok(())
        } else {
            self.mission(&e, &client, &origin, &token)
        };
        let mut ids = workers.iter().map(|w| w.id.clone()).collect::<Vec<_>>();
        if self.linux_key.is_some() {
            let staged = inventory["hosts"]
                .as_array()
                .and_then(|peers| peers.iter().find(|p| p["online"] == false))
                .context("missing offline worker")?;
            ids.push(staged["id"].as_str().context("staged worker ID")?.into());
            if !self.inventory_only {
                until(480, || {
                    self.guest_event("LINUX VISIT OK ").is_some()
                        || self.guest_event("LINUX VISIT ERROR ").is_some()
                        || vm.child.try_wait().ok().flatten().is_some()
                })?;
                if let Some(data) = self.guest_event("LINUX VISIT OK ") {
                    save(
                        &self.out.join("linux-timing.json"),
                        &serde_json::from_str(&data)?,
                    )?;
                }
            }
        }
        drop(workers);
        for id in ids {
            if let Err(error) = e.call(&["worker", "detach", &id]) {
                eprintln!("Worker detach failed: {error}");
                return result.and(Err(error));
            }
        }
        ensure!(get("hosts")?["hosts"] == json!([]));
        client
            .post(format!("{origin}/v1/local/stop"))
            .json(&Value::Null)
            .bearer_auth(&token)
            .send()?
            .error_for_status()?;
        until(45, || vm.child.try_wait().ok().flatten().is_some())?;
        let console = fs::read_to_string(self.out.join("guest.console"))?;
        ensure!(
            console.contains("TEAM OFFLINE") && console.contains("TAPIRUN-LAB Ok(Ok(()))"),
            "guest did not pass its offline review"
        );
        result?;
        if self.linux_key.is_some() {
            ensure!(console.contains("LINUX ENROLL PASS"));
            if !self.inventory_only {
                let timing = read(&self.out.join("linux-timing.json"))?;
                ensure!(timing["mission"] == read(&self.out.join("mission.json"))?["id"]);
                for key in ["mission", "second_cli"] {
                    let id = timing[key].as_str().context("mission ID")?;
                    ensure!(console.contains(&format!("OFFLINE REVIEW {id} ")));
                }
            }
        }
        let overlap = console.contains("KVM ANDROID OVERLAP PASS");
        if self.root.join("vm/Image").exists() {
            ensure!(
                console.contains("KVM PASS fresh boot"),
                "KVM attestation or restore missing"
            );
            ensure!(
                self.inventory_only || overlap,
                "no KVM probe during Android testing"
            );
        }
        println!(
            "{}",
            json!({"controller":"Linux ARM64","kvm":console.contains("KVM API 12"),"workers":2,
            "android_on_mac_overlap_kvm":overlap,"detached":true,"full":!self.inventory_only})
        );
        Ok(())
    }
    fn guest_event(&self, prefix: &str) -> Option<String> {
        fs::read_to_string(self.out.join("guest.console"))
            .ok()?
            .lines()
            .find_map(|s| s.strip_prefix(prefix).map(str::to_owned))
    }
    fn mission(&self, e: &Profile, client: &Client, origin: &str, token: &str) -> Result<()> {
        let m = if self.linux_key.is_some() {
            // The Linux MCP client is the sole creator. Read as the project
            // owner, then authorize the two existing attempts from the CLI.
            until(45, || {
                self.guest_event("LINUX MISSION ").is_some()
                    || self.guest_event("LINUX VISIT ERROR ").is_some()
            })?;
            let mid = self
                .guest_event("LINUX MISSION ")
                .context("no Linux mission")?;
            ensure!(mid.len() == 32 && mid.bytes().all(|c| c.is_ascii_hexdigit()));
            let mut active = client
                .get(format!("{origin}/v1/missions/{mid}"))
                .bearer_auth(token)
                .send()?
                .error_for_status()?
                .json::<Value>()?;
            let sid = |i: usize| active["runs"][i]["session"].as_str().context("session");
            let link = e.call(&["--session", sid(0)?, "live", "--alongside", sid(1)?])?;
            active["live"] = link;
            active
        } else {
            e.call(&["demo", "--provider", "both", "--live", "--detach"])?
        };
        let mid = m["id"].as_str().context("no mission ID")?;
        save(
            &self.out.join("mission.json"),
            &json!({"id":mid,"runs":m["runs"]}),
        )?;
        let (result, screenshot) = thread::scope(|s| {
            let viewer = s.spawn(|| -> Result<()> {
                let mut b = browser::Browser::new()?;
                b.resize(1440, 940)?;
                b.open(&m["live"], None)?;
                b.wait_for(
                    "article[data-frame][data-mode=live][data-phase=testing]",
                    2,
                    120000,
                )?;
                b.snapshot(&self.out.join("live.png"))?;
                b.wait_for(
                    "article[data-mode='ended'] [data-replay]:not([hidden])",
                    2,
                    240000,
                )?;
                b.snapshot(&self.out.join("replay.png"))?;
                Ok(())
            });
            let out = e.command().args(["local", "follow", mid]).output();
            (out, viewer.join().unwrap())
        });
        let output = result?;
        fs::write(self.out.join("progress.log"), &output.stderr)?;
        let data = parse(&output)?;
        save(&self.out.join("result.json"), &data)?;
        for r in data["runs"].as_array().context("missing runs")? {
            let sid = r["id"].as_str().context("sid")?;
            let base = format!("{origin}/v1/sessions/{sid}/artifacts");
            let list = client
                .get(&base)
                .bearer_auth(token)
                .send()?
                .error_for_status()?
                .json::<Value>()?;
            let dir = self.out.join(sid);
            fs::create_dir(&dir)?;
            save(&dir.join("files.json"), &list)?;
            for f in list["artifacts"].as_array().context("missing files")? {
                let name = f["name"].as_str().context("file")?;
                ensure!(
                    name.as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_alphanumeric)
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                );
                let bytes = client
                    .get(format!("{base}/{name}"))
                    .bearer_auth(token)
                    .send()?
                    .error_for_status()?
                    .bytes()?;
                let hash = Sha256::digest(&bytes)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>();
                ensure!(f["bytes"] == bytes.len() && f["sha256"] == hash);
                fs::write(dir.join(name), bytes)?;
            }
        }
        ensure!(
            data["passed"] == true && data["clean"] == true && data["complete"] == true,
            "mission failed, see private evidence"
        );
        screenshot
    }
}
