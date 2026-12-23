//! An isolated AVD and ADB server. Each operation is pinned to one transport
//! after confirming the generated serial and AVD name, never a default device.
mod sdk;
use super::*;
pub(in crate::local::device) use sdk::runtimes;
use sdk::{PROFILES, Sdk};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::sleep;

// On ext4, a normal file copy can turn a 500 MiB template into 6 GiB of writes.
// Prefer a private copy-on-write clone. Where cloning is unavailable, preserve
// empty regions without sharing a writable inode with the original AVD.
#[cfg(target_os = "linux")]
fn copy_partition(source: &Path, destination: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let input = tapirun_artifact::read_file(source)?;
    let output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(destination)?;
    if rustix::fs::ioctl_ficlone(&output, &input).is_ok() {
        return Ok(());
    }
    write_sparse(&input, &output)
}

#[cfg(not(target_os = "linux"))]
fn copy_partition(source: &Path, destination: &Path) -> std::io::Result<()> {
    // Keep the native APFS clone on macOS.
    fs::copy(source, destination).map(|_| ())
}

#[cfg(any(target_os = "linux", test))]
fn write_sparse(input: &fs::File, output: &fs::File) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    let size = input.metadata()?.len();
    let mut offset = 0;
    let mut block = vec![0u8; 64 * 1024];
    let zero = vec![0u8; block.len()];
    output.set_len(0)?;
    while offset < size {
        let len = (size - offset).min(block.len() as u64) as usize;
        input.read_exact_at(&mut block[..len], offset)?;
        if block[..len] != zero[..len] {
            output.write_all_at(&block[..len], offset)?;
        }
        offset += len as u64;
    }
    output.set_len(size)
}

fn allocate() -> Result<(UdpSocket, u16, u16)> {
    for p in (5554..5586).step_by(2).rev() {
        if let (Ok(lock), Ok(_console), Ok(_data)) = (
            UdpSocket::bind(("127.0.0.1", p)),
            TcpListener::bind(("127.0.0.1", p)),
            TcpListener::bind(("127.0.0.1", p + 1)),
        ) {
            return Ok((
                lock,
                p,
                TcpListener::bind("127.0.0.1:0")?.local_addr()?.port(),
            ));
        }
    }
    Err(Error::new(
        "android_ports",
        "No private emulator port pair is available.",
        429,
    ))
}
// With SwiftShader the guest shares the CPU with the live encoder. Use a
// one-third-scale preview on the 1080 x 2400 phone. The independent emulator
// recording and screenshots still use the full device resolution.
fn live_encoding(swiftshader: bool) -> (&'static str, &'static str) {
    if swiftshader {
        ("360x800", "1400000")
    } else {
        ("432x960", "1800000")
    }
}

#[derive(Clone)]
pub(in crate::local) struct Endpoint {
    sdk: Sdk,
    server: u16,
    port: u16,
    transport: String,
    name: String,
    serial: String,
    swiftshader: bool,
    alive: Arc<AtomicBool>,
    children: Arc<Mutex<Vec<Child>>>,
}
impl Endpoint {
    fn with_env(&self, program: &str) -> Command {
        let mut c = self.sdk.command(self.sdk.root.join(program));
        c.env("ANDROID_ADB_SERVER_PORT", self.server.to_string())
            .env(
                "ADB_SERVER_SOCKET",
                format!("tcp:localhost:{}", self.server),
            );
        c
    }
    fn adb(&self) -> Result<Command> {
        if !self.alive.load(Ordering::Acquire) {
            return Err(mismatch());
        }
        let mut children = guard(&self.children);
        if children.len() != 2 {
            return Err(mismatch());
        }
        for child in children.iter_mut() {
            if child.try_wait()?.is_some() {
                return Err(mismatch());
            }
        }
        let mut c = self.with_env("platform-tools/adb");
        c.arg("-P").arg(self.server.to_string());
        Ok(c)
    }
    fn console(&self, cmd: &[&str]) -> Result<String> {
        text(
            self.adb()?
                .args(["-s", &format!("emulator-{}", self.port), "emu"])
                .args(cmd),
            12,
        )
    }
    pub fn require(&self) -> Result<()> {
        if self.transport.is_empty()
            || self.console(&["avd", "name"])?.lines().next() != Some(&self.name)
        {
            return Err(mismatch());
        }
        let serial = text(
            self.adb()?
                .args(["-t", &self.transport, "shell", "getprop", "ro.serialno"]),
            6,
        )?;
        if serial != self.serial {
            return Err(mismatch());
        }
        Ok(())
    }
    fn command(&self) -> Result<Command> {
        self.require()?;
        let mut c = self.adb()?;
        c.args(["-t", &self.transport]);
        Ok(c)
    }
    pub fn live_stream(&self) -> Result<Command> {
        let (size, bitrate) = live_encoding(self.swiftshader);
        let mut command = self.command()?;
        command
            .args(["exec-out", "screenrecord", "--output-format=h264"])
            .args(["--size", size, "--bit-rate", bitrate, "-"]);
        Ok(command)
    }
    fn shell(&self, cmd: &[&str]) -> Result<String> {
        self.shell_with_timeout(cmd, 45)
    }
    fn shell_with_timeout(&self, cmd: &[&str], seconds: u64) -> Result<String> {
        if cmd.iter().any(|a| {
            a.is_empty()
                || !a
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.:/-+,=".contains(&c))
        }) {
            return Err(invalid());
        }
        text(self.command()?.arg("shell").args(cmd), seconds)
    }
    pub fn screenshot(&self) -> Result<Vec<u8>> {
        run(self.command()?.args(["exec-out", "screencap", "-p"]), 12)
    }
    pub fn start_record(&self, file: &Path) -> Result<()> {
        self.require()?;
        let r = self.console(&[
            "screenrecord",
            "start",
            "--fps",
            "30",
            "--bit-rate",
            "6M",
            "--time-limit",
            "1800",
            file.to_str().ok_or_else(invalid)?,
        ])?;
        if !r.ends_with("OK") {
            return Err(Error::new(
                "capture_failed",
                "Emulator rejected screen recording.",
                502,
            ));
        }
        Ok(())
    }
    pub fn stop_record(&self) -> Result<()> {
        self.require()?;
        if !self.console(&["screenrecord", "stop"])?.ends_with("OK") {
            return Err(Error::new(
                "capture_failed",
                "Emulator did not finalize recording.",
                502,
            ));
        }
        Ok(())
    }
}
pub(super) fn recover(work: &Path, sid: &str) -> Result<()> {
    let path = work.join("android.json");
    if !path.exists() {
        return Ok(());
    }
    let record = read_json(&path)?;
    if record["sid"] != sid || record["name"] != format!("tapirun-{sid}") {
        return Err(mismatch());
    }
    // Never use a PID read from disk to kill a process. If its identity cannot
    // be reconstructed after a hard crash, quarantine the slot and the private AVD.
    for pid in record["pids"].as_array().ok_or_else(mismatch)? {
        let pid = pid
            .as_i64()
            .and_then(|n| i32::try_from(n).ok())
            .filter(|n| *n > 1)
            .and_then(rustix::process::Pid::from_raw)
            .ok_or_else(mismatch)?;
        if rustix::process::test_kill_process(pid) != Err(rustix::io::Errno::SRCH) {
            return Err(mismatch());
        }
    }
    Ok(())
}
pub(in crate::local) struct Android {
    endpoint: Endpoint,
    work: PathBuf,
    avd: PathBuf,
    lock: Option<UdpSocket>,
    instrumentation: Option<Child>,
    bridge: Option<BufReader<TcpStream>>,
    active: String,
    since: String,
    withheld: Vec<String>,
}
impl Android {
    pub fn start(
        root: &Path,
        work: &Path,
        sid: &str,
        r: &Value,
        m: &Value,
        seed: Option<&Value>,
    ) -> Result<(Box<dyn Driver>, Value)> {
        crate::session_id(sid)?;
        let started = Instant::now();
        let info = crate::doctor::check(Some("android"))?;
        let sdk = Sdk::new(work.join("android-home"))?;
        let name = format!("tapirun-{sid}");
        let serial = format!("sb{}", &sid[..16]);
        let avds = sdk.home.join(".android/avd");
        let avd = avds.join(format!("{name}.avd"));
        private_dir(&avd)?;
        let (device, width, height, density) = PROFILES
            .iter()
            .find(|p| m["id"] == p.1)
            .map(|p| (p.1, p.2, p.3, p.4))
            .ok_or_else(invalid)?;
        let image = r["id"].as_str().ok_or_else(invalid)?.replace(';', "/");
        let abi = r["abi"].as_str().ok_or_else(invalid)?;
        let tag = r["tag"].as_str().ok_or_else(invalid)?;
        let arch = if abi == "arm64-v8a" {
            "arm64"
        } else {
            "x86_64"
        };
        let gpu = info["gpu"].as_str().ok_or_else(missing)?;
        if avd.to_string_lossy().contains(['\n', '\r']) {
            return Err(invalid());
        }
        fs::write(
            avds.join(format!("{name}.ini")),
            format!(
                "avd.ini.encoding=UTF-8\npath={}\ntarget=android-{}\n",
                avd.display(),
                r["api"]
            ),
        )?;
        let config = format!(
            "AvdId={name}\navd.ini.displayname={name}\nimage.sysdir.1={image}/\nabi.type={abi}\nhw.cpu.arch={arch}\ntag.id={tag}\ntag.display={tag}\nhw.device.name={device}\nPlayStore.enabled={}\nhw.lcd.width={width}\nhw.lcd.height={height}\nhw.lcd.density={density}\nhw.ramSize={}\nhw.cpu.ncore=2\nhw.gpu.enabled=yes\nhw.gpu.mode={gpu}\nhw.camera.front=none\nhw.camera.back=none\nhw.audioInput=no\nhw.audioOutput=no\nhw.sdCard=no\ndisk.dataPartition.size=3G\nshowDeviceFrame=no\nfastboot.forceColdBoot=yes\n",
            tag == "google_apis_playstore",
            info["ram_mib"]
        );
        fs::write(avd.join("config.ini"), config)?;
        if let Some(seed) = seed {
            let seed_id = crate::session_id(seed["id"].as_str().ok_or_else(missing)?)?;
            let folder = root.join("templates").join(seed_id);
            let stale = || {
                conflict(
                    "stale_template",
                    "The prepared Android state is incomplete or changed. Prepare it again.",
                )
            };
            if seed["device"]["layout"] != 2 {
                return Err(stale());
            }
            for partition in ["userdata-qemu.img", "encryptionkey.img"] {
                let src = folder.join(partition);
                let mut file = tapirun_artifact::read_file(&src).map_err(|_| stale())?;
                if seed["device"]["partitions"][partition] != tapirun_artifact::checksum(&mut file)?
                {
                    return Err(stale());
                }
                copy_partition(&src, &avd.join(partition))?;
            }
        }
        let apk = sdk.driver(&root.join("cache"))?;
        let (lock, port, server) = allocate()?;
        let endpoint = Endpoint {
            sdk,
            name,
            serial,
            swiftshader: gpu == "swiftshader",
            port,
            server,
            transport: String::new(),
            alive: Arc::new(AtomicBool::new(true)),
            children: Default::default(),
        };
        let mut android = Self {
            endpoint,
            work: work.into(),
            avd,
            lock: Some(lock),
            instrumentation: None,
            bridge: None,
            active: String::new(),
            since: String::new(),
            withheld: Vec::new(),
        };
        android.boot(sid, &info, tag, device)?;
        let boot_ms = started.elapsed().as_millis();
        android.connect(&apk)?;
        Ok((
            Box::new(android),
            json!({"model":m["name"],"android":r["version"],"boot_ms":boot_ms,"runner_ms":started.elapsed().as_millis()-boot_ms,"ready_ms":started.elapsed().as_millis()}),
        ))
    }
    fn child(&self, sid: &str, mut cmd: Command, name: &str) -> Result<()> {
        let log = fs::File::create(self.work.join(format!("{name}.log")))?;
        let child = spawn(cmd.stdout(log.try_clone()?).stderr(log))?;
        let mut children = guard(&self.endpoint.children);
        children.push(child);
        let pids = children.iter().map(Child::id).collect::<Vec<_>>();
        store(
            &self.work.join("android.json"),
            &json!({"sid":sid,"name":self.endpoint.name,"pids":pids}),
        )
    }
    fn boot(&mut self, sid: &str, info: &Value, tag: &str, profile: &str) -> Result<()> {
        let ep = &self.endpoint;
        let mut server = ep.with_env("platform-tools/adb");
        server.args([
            "-L",
            &format!("tcp:localhost:{}", ep.server),
            "--one-device",
            &ep.name,
            "server",
            "nodaemon",
        ]);
        self.child(sid, server, "adb")?;
        let end = Instant::now() + Duration::from_secs(5);
        while TcpStream::connect(("127.0.0.1", ep.server)).is_err() {
            if Instant::now() >= end || guard(&ep.children)[0].try_wait()?.is_some() {
                return Err(Error::new(
                    "adb_start",
                    "Private ADB server unavailable.",
                    503,
                ));
            }
            sleep(Duration::from_millis(50));
        }
        let mut emulator = ep.with_env("emulator/emulator");
        emulator.args([
            "-avd",
            &ep.name,
            "-port",
            &ep.port.to_string(),
            "-android-serialno",
            &ep.serial,
            "-no-window",
            "-no-boot-anim",
            "-no-audio",
            "-no-metrics",
            "-gpu",
            info["gpu"].as_str().unwrap(),
            "-accel",
            "on",
            "-no-sim",
            "-no-snapshot",
        ]);
        if info["lowram"] == true {
            emulator.arg("-lowram");
        }
        if info["vulkan"] == "off" {
            emulator.args(["-feature", "-Vulkan"]);
        }
        self.child(sid, emulator, "emulator")?;
        let serial = format!("emulator-{}", ep.port);
        let deadline = Instant::now() + Duration::from_secs(180);
        while Instant::now() < deadline {
            let ep = &self.endpoint;
            sleep(Duration::from_millis(400));
            if guard(&ep.children)[1].try_wait()?.is_some() {
                return Err(Error::new(
                    "emulator_start",
                    "The private emulator exited before boot completed.",
                    502,
                ));
            }
            let Ok(name) = ep.console(&["avd", "name"]) else {
                continue;
            };
            if name.lines().next() != Some(&ep.name) {
                return Err(mismatch());
            }
            let devices = match text(ep.adb()?.args(["devices", "-l"]), 4) {
                Err(e) if transient(&e) => continue,
                other => other?,
            };
            let Some(tid) = transport_id(&devices, &serial) else {
                continue;
            };
            let prop =
                |property: &str| text(ep.adb()?.args(["-t", tid, "shell", "getprop", property]), 5);
            let Ok(value) = prop("ro.serialno") else {
                continue;
            };
            if !value.is_empty() && value != ep.serial {
                return Err(mismatch());
            }
            if value != ep.serial || prop("sys.boot_completed").as_deref().ok() != Some("1") {
                continue;
            }
            // The framework still restarts services after sys.boot_completed.
            // Retry only boot probes and idempotent device setup. Never retry
            // actions, installs or an ownership mismatch here.
            let overlays = match text(
                ep.adb()?
                    .args(["-t", tid, "shell", "cmd", "overlay", "list", "--user", "0"]),
                6,
            ) {
                Err(e) if transient(&e) => continue,
                other => other?,
            };
            if pending(&overlays, profile) {
                continue;
            }
            let tid = tid.to_string();
            self.endpoint.transport = tid;
            match self.ready(tag) {
                Err(e) if transient(&e) => continue,
                other => return other,
            }
        }
        Err(Error::new(
            "boot_timeout",
            "Private emulator did not boot in time.",
            504,
        ))
    }
    fn ready(&self, tag: &str) -> Result<()> {
        let ep = &self.endpoint;
        ep.shell(&["settings", "put", "global", "hide_error_dialogs", "1"])?;
        ep.shell(&[
            "settings",
            "put",
            "system",
            "screen_off_timeout",
            "2147483647",
        ])?;
        ep.shell(&["input", "keyevent", "KEYCODE_WAKEUP"])?;
        ep.shell(&["wm", "dismiss-keyguard"])?;
        if matches!(tag, "google_atd" | "aosp_atd") {
            ep.shell(&["setprop", "debug.hwui.drawing_enabled", "1"])?;
            if ep.shell(&["getprop", "debug.hwui.drawing_enabled"])? != "1" {
                return Err(Error::new("atd_rendering", "ATD drawing unavailable.", 502));
            }
        }
        Ok(())
    }
    fn connect(&mut self, apk: &Path) -> Result<()> {
        self.install(apk, "dev.tapirun.driver")?;
        let nonce = random::<24>()?;
        let forward = text(
            self.endpoint.command()?.args([
                "forward",
                "tcp:0",
                &format!("localabstract:tapirun.{nonce}"),
            ]),
            15,
        )?;
        let port = forward.parse::<u16>().map_err(|_| invalid())?;
        self.instrumentation = Some(spawn(self.endpoint.command()?.args([
            "shell",
            "am",
            "instrument",
            "-w",
            "-e",
            "nonce",
            &nonce,
            "dev.tapirun.driver/.Bridge",
        ]))?);
        let deadline = Instant::now() + Duration::from_secs(45);
        while Instant::now() < deadline
            && self.instrumentation.as_mut().unwrap().try_wait()?.is_none()
        {
            if let Ok(mut sock) = TcpStream::connect(("127.0.0.1", port)) {
                sock.set_read_timeout(Some(Duration::from_secs(2)))?;
                sock.set_write_timeout(Some(Duration::from_secs(5)))?;
                let mut reply = [0; 6];
                if writeln!(sock, "{nonce}").is_ok()
                    && sock.read_exact(&mut reply).is_ok()
                    && &reply == b"ready\n"
                {
                    sock.set_read_timeout(Some(Duration::from_secs(35)))?;
                    self.bridge = Some(BufReader::new(sock));
                    return Ok(());
                }
            }
            sleep(Duration::from_millis(150));
        }
        Err(Error::new(
            "runner_failed",
            "Android UI driver did not respond.",
            502,
        ))
    }
    fn shutdown(&mut self) -> Result<()> {
        if let Some(mut reader) = self.bridge.take() {
            let _ = reader.get_mut().write_all(b"{\"op\":\"close\"}\n");
        }
        if let Some(mut child) = self.instrumentation.take() {
            stop_child(&mut child)?;
        }
        let ep = &self.endpoint;
        let graceful = ep.require().is_ok() && ep.console(&["kill"]).is_ok();
        ep.alive.store(false, Ordering::Release);
        let mut children = guard(&ep.children);
        if graceful && children.len() == 2 {
            let _ = wait_child(&mut children[1], Duration::from_secs(20));
        }
        for child in children.iter_mut().rev() {
            stop_child(child)?;
        }
        children.clear();
        self.lock.take();
        if self.work.join("android.json").exists() {
            fs::remove_file(self.work.join("android.json"))?
        }
        Ok(())
    }
}
fn transient(e: &Error) -> bool {
    matches!(e.code.as_str(), "tool_failed" | "tool_timeout")
}
// A successful install can precede the launcher becoming visible. Only probe
// the package manager again. The caller starts the activity exactly once.
fn launcher(id: &str, mut lookup: impl FnMut(u64) -> Result<String>) -> Result<String> {
    let start = Instant::now();
    for (attempt, delay) in [0, 80, 160, 320, 640].into_iter().enumerate() {
        if attempt != 0 {
            let delay = Duration::from_millis(delay);
            if start.elapsed() + delay > Duration::from_secs(2) {
                break;
            }
            sleep(delay);
        }
        let response = lookup(if attempt == 0 { 45 } else { 2 })?;
        let name = response.lines().last().unwrap_or_default();
        if matches!(name, "" | "No activity found") {
            let state = if name.is_empty() {
                "empty"
            } else {
                "not found"
            };
            eprintln!("Android launcher query {} returned {state}", attempt + 1);
            continue;
        }
        if let Some((owner, class)) = name.split_once('/')
            && owner == id
            && !class.is_empty()
            && class
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._$".contains(&c))
        {
            if attempt != 0 {
                eprintln!(
                    "Android launcher resolved after {} queries in {} ms",
                    attempt + 1,
                    start.elapsed().as_millis()
                );
            }
            return Ok(name.to_owned());
        }
        // A foreign component or malformed answer is not a readiness signal.
        eprintln!("Android launcher query rejected a mismatched or invalid component");
        break;
    }
    Err(Error::new(
        "no_activity",
        "No launchable Android activity in this package.",
        422,
    ))
}
fn pending(overlays: &str, profile: &str) -> bool {
    let internal = format!("[ ] com.android.internal.emulation.{profile}");
    let ui = format!("[ ] com.android.systemui.emulation.{profile}");
    overlays
        .lines()
        .map(str::trim)
        .any(|line| line == internal || line == ui)
}
fn transport_id<'a>(devices: &'a str, serial: &str) -> Option<&'a str> {
    let mut found = devices.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        if fields.next()? != serial || fields.next()? != "device" {
            return None;
        }
        fields
            .find_map(|s| s.strip_prefix("transport_id:"))
            .filter(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()))
    });
    let tid = found.next()?;
    found.next().is_none().then_some(tid)
}
impl Drop for Android {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
impl Driver for Android {
    fn android(&self) -> bool {
        true
    }
    fn withheld(&mut self) -> &mut Vec<String> {
        &mut self.withheld
    }
    fn call(&mut self, command: &Value) -> Result<Value> {
        let stopped = || Error::new("runner_stopped", "Android UI driver stopped.", 503);
        if self
            .instrumentation
            .as_mut()
            .ok_or_else(stopped)?
            .try_wait()?
            .is_some()
        {
            return Err(stopped());
        }
        let mut reader = self.bridge.take().ok_or_else(stopped)?;
        let started = now();
        let data = (|| -> std::io::Result<Vec<u8>> {
            writeln!(reader.get_mut(), "{command}")?;
            let mut raw = Vec::new();
            reader.by_ref().take(12 << 20).read_until(b'\n', &mut raw)?;
            Ok(raw)
        })()
        .map_err(|_| {
            Error::new(
                "runner_failed",
                "Android UI connection lost. Inspect before retrying.",
                502,
            )
        })?;
        let mut reply: Value = serde_json::from_slice(&data).map_err(|_| stopped())?;
        if data.last() != Some(&b'\n') || !reply.is_object() {
            return Err(stopped());
        }
        self.bridge = Some(reader);
        if reply.get("error").is_some() {
            return Err(conflict(
                "ui_failed",
                "Android did not confirm the requested operation. Inspect before retrying.",
            ));
        }
        if matches!(command["op"].as_str(), Some("tap" | "press" | "drag")) {
            reply["started"] = json!(started);
        }
        Ok(reply)
    }
    fn system(&mut self, s: &Value) -> Result<Value> {
        let ep = &self.endpoint;
        match s["op"].as_str() {
            Some("key") => {
                let code = match s["key"].as_str() {
                    Some("return") => "66",
                    Some("delete") => "67",
                    Some("space") => "62",
                    Some("back") => "4",
                    Some("home") => "3",
                    Some("recents") => "187",
                    _ => return Err(invalid()),
                };
                ep.shell(&["input", "keyevent", code])?;
            }
            Some("appearance") => {
                ep.shell(&[
                    "cmd",
                    "uimode",
                    "night",
                    if s["mode"] == "dark" { "yes" } else { "no" },
                ])?;
            }
            Some("rotate") => {
                let turn = match s["orientation"].as_str() {
                    Some("portrait") => "0",
                    Some("left") => "1",
                    Some("right") => "3",
                    _ => return Err(invalid()),
                };
                let command = if ep.shell(&["wm", "help"])?.contains("set-user-rotation") {
                    "set-user-rotation"
                } else {
                    "user-rotation"
                };
                ep.shell(&["wm", command, "lock", turn])?;
            }
            Some("location") => {
                let enabled = s["latitude"].is_number();
                ep.shell(&[
                    "cmd",
                    "location",
                    "set-location-enabled",
                    if enabled { "true" } else { "false" },
                ])?;
                if enabled
                    && !ep
                        .console(&[
                            "geo",
                            "fix",
                            &s["longitude"].to_string(),
                            &s["latitude"].to_string(),
                        ])?
                        .ends_with("OK")
                {
                    return Err(Error::new("gps_failed", "Emulator rejected location.", 502));
                }
            }
            Some("permission") if s["bundle"] == self.active => {
                let permissions: &[&str] = match s["service"].as_str() {
                    Some("camera") => &["CAMERA"],
                    Some("calendar") => &["READ_CALENDAR"],
                    Some("contacts") => &["READ_CONTACTS"],
                    Some("location") => &["ACCESS_COARSE_LOCATION", "ACCESS_FINE_LOCATION"],
                    Some("location-always") => &["ACCESS_BACKGROUND_LOCATION"],
                    Some("photos") => &["READ_MEDIA_IMAGES"],
                    Some("motion") => &["ACTIVITY_RECOGNITION"],
                    Some("microphone") => &["RECORD_AUDIO"],
                    Some("notifications") => &["POST_NOTIFICATIONS"],
                    _ => return Err(unsupported()),
                };
                if s["action"] == "reset"
                    && !ep
                        .shell(&["pm", "help"])?
                        .contains("clear-permission-flags")
                {
                    return Err(unsupported());
                }
                for p in permissions {
                    let perm = format!("android.permission.{p}");
                    ep.shell(&[
                        "pm",
                        if s["action"] == "grant" {
                            "grant"
                        } else {
                            "revoke"
                        },
                        &self.active,
                        &perm,
                    ])?;
                    if s["action"] == "reset" {
                        ep.shell(&[
                            "pm",
                            "clear-permission-flags",
                            &self.active,
                            &perm,
                            "user-set",
                            "user-fixed",
                        ])?;
                    }
                }
            }
            _ => return Err(unsupported()),
        }
        Ok(json!({}))
    }
    fn install(&mut self, build: &Path, _bundle: &str) -> Result<()> {
        if !text(
            self.endpoint
                .command()?
                .args(["install", "-r", "-t"])
                .arg(build),
            120,
        )?
        .contains("Success")
        {
            return Err(Error::new(
                "install_failed",
                "Android Package Manager rejected the APK.",
                422,
            ));
        }
        Ok(())
    }
    fn launch(&mut self, id: &str) -> Result<u32> {
        let id = bundle(id, true)?;
        let activity = launcher(id, |timeout| {
            self.endpoint.shell_with_timeout(
                &[
                    "cmd",
                    "package",
                    "resolve-activity",
                    "--brief",
                    "-a",
                    "android.intent.action.MAIN",
                    "-c",
                    "android.intent.category.LAUNCHER",
                    "-p",
                    id,
                ],
                timeout,
            )
        })?;
        let component = format!("'{}'", activity);
        let since = text(
            self.endpoint.command()?.args(["shell", "date", "+%s.%N"]),
            6,
        )?;
        if since.len() > 32 || !since.bytes().all(|c| c.is_ascii_digit() || c == b'.') {
            return Err(invalid());
        }
        self.since = since;
        let mut cmd = self.endpoint.command()?;
        let output = text(
            cmd.args(["shell", "am", "start", "-W", "-S", "-n", &component]),
            45,
        )?;
        if !output.contains("Status: ok") {
            return Err(Error::new(
                "launch_failed",
                "Activity Manager rejected the app.",
                502,
            ));
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            let reply = self.call(&json!({"op":"inspect"}))?;
            if reply["package"] == id
                || matches!(
                    reply["package"].as_str(),
                    Some(
                        "com.google.android.permissioncontroller"
                            | "com.android.permissioncontroller"
                    )
                )
            {
                let pid = self
                    .endpoint
                    .shell(&["pidof", id])?
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(missing)?;
                self.active = id.into();
                return Ok(pid);
            }
            sleep(Duration::from_millis(150));
        }
        Err(conflict(
            "unexpected_exit",
            "The app did not appear in the foreground.",
        ))
    }
    fn app(&mut self, op: &str, id: &str) -> Result<Value> {
        let id = bundle(id, true)?;
        match op {
            "stop" => {
                self.endpoint.shell(&["am", "force-stop", id])?;
            }
            "uninstall" => {
                text(self.endpoint.command()?.args(["uninstall", id]), 60)?;
            }
            "reset" => {
                if self.endpoint.shell(&["pm", "clear", id])? != "Success" {
                    return Err(conflict(
                        "reset_failed",
                        "Package data could not be cleared.",
                    ));
                }
            }
            _ => return Err(unsupported()),
        }
        self.active.clear();
        Ok(json!({"bundle":id,"stopped":true}))
    }
    fn logs(&mut self, id: &str, pid: u32, limit: usize, unified: bool) -> Result<Value> {
        if id != self.active || self.since.is_empty() {
            return Err(missing());
        }
        self.endpoint.require()?;
        let id = bundle(id, true)?;
        let events = self.endpoint.shell(&[
            "logcat",
            "-d",
            "-b",
            "events",
            "-T",
            &self.since,
            "-v",
            "threadtime",
            "am_crash:I",
            "am_anr:I",
            "am_kill:I",
        ])?;
        let running = self
            .endpoint
            .shell(&["pidof", id])
            .unwrap_or_default()
            .split_whitespace()
            .any(|p| p.parse::<u32>().ok() == Some(pid));
        let mut data = diagnostics::android_state(&events, id, pid, running);
        let filter = if unified { "all" } else { "main,system,crash" };
        let text = self.endpoint.shell(&[
            "logcat",
            "-b",
            filter,
            "-d",
            "-T",
            &self.since,
            "--pid",
            &pid.to_string(),
            "-v",
            "threadtime",
        ])?;
        data["lines"] = diagnostics::lines(&text, limit);
        Ok(data)
    }
    fn screen(&self) -> Result<capture::Screen> {
        Ok(capture::Screen::Android(self.endpoint.clone()))
    }
    fn prepare(&mut self, dir: &Path) -> Result<Value> {
        self.endpoint.shell(&["sync"])?;
        self.shutdown()?;
        // Android stores parts of an AVD's state in independent overlays.
        // Always capture and restore the matching pair while powered off.
        let tools = self.endpoint.sdk.root.join("emulator");
        let program = [
            tools.join("qemu-img"),
            tools.join("bin64/qemu-img"),
            tools.join("qemu/linux-x86_64/qemu-img"),
            tools.join("qemu/darwin-aarch64/qemu-img"),
            tools.join("qemu/darwin-x86_64/qemu-img"),
        ]
        .into_iter()
        .find(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("qemu-img"));
        let mut partitions = json!({});
        for partition in ["userdata-qemu.img", "encryptionkey.img"] {
            let img = self.avd.join(partition);
            let delta = self.avd.join(format!("{partition}.qcow2"));
            let dest = dir.join(partition);
            if !img.is_file() || img.is_symlink() || delta.is_symlink() {
                return Err(mismatch());
            }
            if delta.is_file() {
                run(
                    clean(&program)
                        .args(["convert", "-f", "qcow2", "-O", "raw"])
                        .arg(delta)
                        .arg(&dest),
                    150,
                )?;
            } else {
                copy_partition(&img, &dest)?;
            }
            partitions[partition] = json!(tapirun_artifact::checksum(
                &mut tapirun_artifact::read_file(&dest)?
            )?);
        }
        Ok(json!({"layout":2,"partitions":partitions}))
    }
    fn destroy(&mut self) -> Result<()> {
        self.shutdown()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn software_rendering_uses_a_smaller_live_stream() {
        assert_eq!(live_encoding(true), ("360x800", "1400000"));
        assert_eq!(live_encoding(false), ("432x960", "1800000"));
    }

    #[test]
    fn sparse_partition_preserves_holes_and_the_last_partial_block() {
        use std::os::unix::fs::{FileExt, MetadataExt};
        for size in [0, 7, 4 * 1024 * 1024 + 19] {
            let mut input = tempfile::tempfile().unwrap();
            input.set_len(size).unwrap();
            let mut output = tempfile::tempfile().unwrap();
            output.write_all_at(b"old", 0).unwrap();
            if size > 7 {
                input.write_all_at(b"boundary", 512 * 1024 - 4).unwrap();
            }
            write_sparse(&input, &output).unwrap();
            assert_eq!(output.metadata().unwrap().len(), size);
            assert_eq!(
                tapirun_artifact::checksum(&mut input).unwrap(),
                tapirun_artifact::checksum(&mut output).unwrap()
            );
            if size > 7 && input.metadata().unwrap().blocks() * 512 < size / 2 {
                assert!(output.metadata().unwrap().blocks() * 512 < size / 2);
            }
        }
    }

    #[test]
    fn partition_copy_is_private_and_exact() {
        use std::os::unix::fs::FileExt;
        let dir = tempfile::tempdir().unwrap();
        let from = dir.path().join("seed.img");
        let to = dir.path().join("work.img");
        let original = fs::File::create(&from).unwrap();
        original.write_all_at(b"tail", 1024 * 1024).unwrap();
        copy_partition(&from, &to).unwrap();
        assert_eq!(fs::read(&to).unwrap(), fs::read(&from).unwrap());
        fs::write(&to, b"changed").unwrap();
        assert_eq!(original.metadata().unwrap().len(), 1024 * 1024 + 4);
    }

    #[test]
    fn launcher_waits_for_visibility_before_the_single_start() {
        let mut probes = vec![];
        let activity = launcher("dev.demo", |timeout| {
            probes.push(timeout);
            Ok(match probes.len() {
                1 => "",
                2 => "No activity found",
                3 => "priority=0 isDefault=false\ndev.demo/.Main$Nested",
                _ => panic!("a resolved component must not be queried again"),
            }
            .into())
        })
        .unwrap();
        assert_eq!(activity, "dev.demo/.Main$Nested");
        assert_eq!(probes, [45, 2, 2]);
        let mut count = 0;
        let err = launcher("dev.demo", |_| {
            count += 1;
            Ok("No activity found".into())
        })
        .unwrap_err();
        assert_eq!(count, 5);
        assert_eq!(err.code, "no_activity");
    }

    #[test]
    fn launcher_never_retries_a_foreign_component_or_lost_device() {
        for value in [
            "other.app/.Main",
            "dev.demo/",
            "dev.demo/A/B",
            "dev.demo/.Main other",
            "dev.demo/.Main'",
        ] {
            let mut calls = 0;
            let result = launcher("dev.demo", |_| {
                calls += 1;
                Ok(value.into())
            });
            assert_eq!(result.unwrap_err().code, "no_activity");
            assert_eq!(calls, 1);
        }
        let mut calls = 0;
        let result = launcher("dev.demo", |_| {
            calls += 1;
            Err(mismatch())
        });
        assert_eq!(result.unwrap_err().code, "ownership_mismatch");
        assert_eq!(calls, 1);
        assert_eq!(
            launcher("dev.demo", |_| Ok("dev.demo/dev.demo.Main".into())).unwrap(),
            "dev.demo/dev.demo.Main"
        );
    }

    #[test]
    fn wait_only_for_the_selected_profile_and_retry_only_tool_outages() {
        assert!(pending(
            "  [ ] com.android.internal.emulation.shiba\n",
            "shiba"
        ));
        assert!(pending("[ ] com.android.systemui.emulation.shiba", "shiba"));
        assert!(!pending(
            "[ ] com.android.systemui.emulation.shiba\n[x] com.android.internal.emulation.husky",
            "husky"
        ));
        assert!(!pending("", "tablet"));
        assert!(!transient(&mismatch()));
        assert!(transient(&Error::new("tool_failed", "ADB not ready", 502)));
    }
    #[test]
    fn no_fallback_to_attached_or_ambiguous_transports() {
        let text = "other device usb:123 transport_id:5\nemulator-5554 offline transport_id:3\nemulator-5580 device transport_id:71";
        assert_eq!(transport_id(text, "emulator-5580"), Some("71"));
        assert_eq!(transport_id(text, "emulator-5554"), None);
        assert!(transport_id(&format!("{text}\n{text}"), "emulator-5580").is_none());
    }
}
