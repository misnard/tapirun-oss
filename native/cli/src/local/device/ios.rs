//! CoreSimulator and XCTest host side. The embedded XCTest source is shipped
//! unchanged. Only the runner's mailbox is used for automation.
use super::*;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::thread::sleep;
const DRIVER: &str = "dev.iosreplay.Driver.xctrunner";
const SOURCES: &[(&str, &[u8])] = &[
    (
        "ReplayDriver.swift",
        include_bytes!("../../../../../src/ios_replay/driver/ReplayDriver.swift"),
    ),
    (
        "ReplayDriver.xcodeproj/project.pbxproj",
        include_bytes!(
            "../../../../../src/ios_replay/driver/ReplayDriver.xcodeproj/project.pbxproj"
        ),
    ),
    (
        "ReplayDriver.xcodeproj/xcshareddata/xcschemes/ReplayDriver.xcscheme",
        include_bytes!(
            "../../../../../src/ios_replay/driver/ReplayDriver.xcodeproj/xcshareddata/xcschemes/ReplayDriver.xcscheme"
        ),
    ),
];
fn sim(args: &[&str], timeout: u64) -> Result<String> {
    text(clean("xcrun").arg("simctl").args(args), timeout)
}
fn list(what: &str) -> Result<Value> {
    serde_json::from_str(&sim(&["list", what, "--json"], 30)?)
        .map_err(|_| Error::invalid_response("Invalid simctl inventory."))
}
pub(super) fn runtimes() -> Result<Vec<Value>> {
    catalog(&list("runtimes")?)
}
fn catalog(data: &Value) -> Result<Vec<Value>> {
    let mut available = Vec::new();
    for r in data["runtimes"].as_array().ok_or_else(invalid)? {
        if r["isAvailable"] != true
            || !r["identifier"]
                .as_str()
                .is_some_and(|s| s.contains(".iOS-"))
        {
            continue;
        }
        let Some(v) = r["version"].as_str() else {
            continue;
        };
        let version = v
            .split('.')
            .filter_map(|s| s.parse::<u32>().ok())
            .collect::<Vec<_>>();
        if version.first() < Some(&17) {
            continue;
        }
        let mut models = Vec::new();
        for m in r["supportedDeviceTypes"].as_array().into_iter().flatten() {
            if matches!(m["productFamily"].as_str(), Some("iPhone" | "iPad"))
                && m["identifier"].is_string()
                && m["name"].is_string()
            {
                models.push(json!({"name":m["name"],"id":m["identifier"]}));
            }
        }
        if !models.is_empty() {
            available.push((
                version,
                json!({"version":v,"id":r["identifier"],"models":models}),
            ));
        }
    }
    available.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(available.into_iter().map(|(_, r)| r).collect())
}
fn valid_udid(udid: &str) -> bool {
    udid.len() == 36
        && udid.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
#[derive(Clone)]
pub(in crate::local) struct Owned {
    sid: String,
    pub udid: String,
}
impl Owned {
    fn new(sid: &str, udid: &str) -> Result<Self> {
        if crate::session_id(sid).is_err() || !valid_udid(udid) {
            return Err(mismatch());
        }
        Ok(Self {
            sid: sid.into(),
            udid: udid.to_ascii_uppercase(),
        })
    }
    fn receipt(&self) -> Value {
        json!({"sid":self.sid,"udid":self.udid,"name":format!("ios-replay-{}",self.sid)})
    }
    pub fn checked(sid: &str, data: &Value) -> Result<Self> {
        let target = Self::new(sid, data["udid"].as_str().ok_or_else(mismatch)?)?;
        if data != &target.receipt() {
            return Err(mismatch());
        }
        Ok(target)
    }
    fn in_inventory(&self, devices: &Value) -> Result<Option<Value>> {
        let expected = format!("ios-replay-{}", self.sid);
        let mut match_device = None;
        for group in devices["devices"]
            .as_object()
            .ok_or_else(mismatch)?
            .values()
        {
            for device in group.as_array().ok_or_else(mismatch)? {
                let id = device["udid"].as_str().ok_or_else(mismatch)?;
                if id.eq_ignore_ascii_case(&self.udid) {
                    if match_device.is_some() || device["name"] != expected {
                        return Err(mismatch());
                    }
                    match_device = Some(device.clone());
                }
            }
        }
        Ok(match_device)
    }
    pub fn require(&self) -> Result<Value> {
        self.in_inventory(&list("devices")?)?
            .ok_or_else(|| Error::new("device_gone", "This simulator no longer exists.", 410))
    }
    #[cfg(target_os = "macos")]
    pub fn internal_port(&self) -> Result<String> {
        let output = sim(&["io", &self.udid, "enumerate"], 8)?;
        let screen = output
            .split("Port:\n")
            .find(|s| {
                s.lines().any(|l| l.trim() == "Display class: 0")
                    && s.lines().any(|l| l.trim() == "Class: Display")
            })
            .ok_or_else(mismatch)?;
        let uuid = screen
            .lines()
            .find_map(|s| s.trim().strip_prefix("UUID: "))
            .filter(|s| valid_udid(s))
            .ok_or_else(mismatch)?;
        Ok(uuid.into())
    }
    fn delete(&self) -> Result<()> {
        if self.in_inventory(&list("devices")?)?.is_some() {
            sim(&["delete", &self.udid], 90)?;
            if self.in_inventory(&list("devices")?)?.is_some() {
                return Err(mismatch());
            }
        }
        Ok(())
    }
    fn clone_to(&self, sid: &str) -> Result<Self> {
        if sid == self.sid
            || crate::session_id(sid).is_err()
            || self.require()?["state"] != "Shutdown"
        {
            return Err(mismatch());
        }
        Self::new(
            sid,
            &sim(&["clone", &self.udid, &format!("ios-replay-{sid}")], 90)?,
        )
    }
    pub fn screenshot(&self) -> Result<Vec<u8>> {
        self.require()?;
        // Xcode 26.6 documents "-" as stdout but creates a file named "-"
        // in the caller's directory. Keep each capture private and unique.
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("frame.png");
        run(
            clean("xcrun")
                .args([
                    "simctl",
                    "io",
                    &self.udid,
                    "screenshot",
                    "--type=png",
                    "--mask=ignored",
                ])
                .arg(&file),
            12,
        )?;
        let handle = tapirun_artifact::read_file(&file)?;
        if handle.metadata()?.len() > 32 << 20 {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        handle.take((32 << 20) + 1).read_to_end(&mut bytes)?;
        Ok(bytes)
    }
}
pub(super) fn recover(work: &Path, sid: &str) -> Result<()> {
    let path = work.join("ios.json");
    if path.exists() {
        Owned::checked(sid, &read_json(&path)?)?.delete()?;
    }
    Ok(())
}
pub(in crate::local) fn discard_seed(sid: &str, data: &Value) -> Result<()> {
    Owned::checked(sid, data)?.delete()
}

static BUILD: Mutex<()> = Mutex::new(());
fn compile(cache: &Path) -> Result<PathBuf> {
    let version = text(clean("xcodebuild").arg("-version"), 30)?;
    let hash = digest(format!(
        "{version}/{}",
        SOURCES.iter().map(|(_, s)| digest(s)).collect::<String>()
    ));
    let folder = cache.join(format!("xc-{}", &hash[..20]));
    let project = folder.join("project");
    let products = folder.join("derived/Build/Products");
    let _exclusive = guard(&BUILD);
    let stamp = folder.join("built.json");
    if stamp.is_file() {
        let meta = read_json(&stamp)?;
        let name = meta["file"]
            .as_str()
            .filter(|s| !s.contains('/') && s.ends_with(".xctestrun"))
            .ok_or_else(mismatch)?;
        if products.join(name).is_file() {
            return Ok(products.join(name));
        }
    }
    for (name, data) in SOURCES {
        let f = project.join(name);
        private_dir(f.parent().unwrap())?;
        fs::write(f, data)?;
    }
    // XCTest resolves paths relative to the xctestrun file. Retain the
    // products alone. Keep indexes and compiler caches in a per-build tempdir
    // so a profile does not accumulate a full DerivedData tree per Xcode.
    let derived = tempfile::tempdir_in(&folder)?;
    let mut c = clean("xcodebuild");
    c.args(["build-for-testing", "-project"])
        .arg(project.join("ReplayDriver.xcodeproj"))
        .args([
            "-scheme",
            "ReplayDriver",
            "-destination",
            "generic/platform=iOS Simulator",
            "-derivedDataPath",
        ])
        .arg(derived.path())
        .args(["-quiet", "-jobs", "2", "COMPILER_INDEX_STORE_ENABLE=NO"])
        .arg(format!("SYMROOT={}", products.display()))
        .stderr(fs::File::create(folder.join("build.log"))?);
    if !crate::tool::run(&mut c, 240)?.success() {
        return Err(Error::new(
            "build_failed",
            "XCTest build failed. Check Xcode and the cached build log.",
            503,
        ));
    }
    let path = fs::read_dir(&products)?
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.starts_with("ReplayDriver_") && s.ends_with(".xctestrun"))
        })
        .ok_or_else(missing)?;
    store(
        &stamp,
        &json!({"file":path.file_name().unwrap().to_string_lossy()}),
    )?;
    Ok(path)
}
fn uuid() -> Result<String> {
    let s = id()?.to_ascii_uppercase();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &s[..8],
        &s[8..12],
        &s[12..16],
        &s[16..20],
        &s[20..]
    ))
}
pub(in crate::local) struct Ios {
    device: Owned,
    work: PathBuf,
    runner: Option<Child>,
    mailbox: Option<PathBuf>,
    active: String,
    ready: String,
    launched: Option<diagnostics::Launch>,
    withheld: Vec<String>,
}
fn ready_since(dir: &Path, since: SystemTime) -> Option<String> {
    let path = dir.join("ready");
    let file = tapirun_artifact::read_file(&path).ok()?;
    let meta = file.metadata().ok()?;
    if meta.modified().ok()? < since || meta.len() != 36 {
        return None;
    }
    let mut s = String::new();
    file.take(37).read_to_string(&mut s).ok()?;
    valid_udid(&s).then_some(s)
}
impl Ios {
    pub fn start(
        root: &Path,
        work: &Path,
        sid: &str,
        r: &Value,
        m: &Value,
        seed: Option<&Value>,
    ) -> Result<(Box<dyn Driver>, Value)> {
        crate::session_id(sid)?;
        let start = Instant::now();
        let receipt = work.join("ios.json");
        store(&receipt, &json!({"sid":sid,"pending":true}))?;
        let device = if let Some(seed) = seed {
            Owned::checked(seed["id"].as_str().ok_or_else(mismatch)?, &seed["device"])?
                .clone_to(sid)?
        } else {
            let udid = sim(
                &[
                    "create",
                    &format!("ios-replay-{sid}"),
                    m["id"].as_str().ok_or_else(invalid)?,
                    r["id"].as_str().ok_or_else(invalid)?,
                ],
                60,
            )?;
            Owned::new(sid, &udid)?
        };
        if let Err(e) = store(&receipt, &device.receipt()) {
            let _ = device.delete();
            return Err(e);
        }
        device.require()?;
        let (target, boot) = std::thread::scope(|s| -> Result<_> {
            let build = s.spawn(|| compile(&root.join("cache")));
            sim(&["bootstatus", &device.udid, "-b"], 180)?;
            let boot = start.elapsed().as_millis();
            Ok((build.join().map_err(|_| invalid())??, boot))
        })?;
        let mut ios = Self {
            device,
            work: work.into(),
            runner: None,
            mailbox: None,
            active: String::new(),
            ready: String::new(),
            launched: None,
            withheld: Vec::new(),
        };
        ios.connect(&target)?;
        Ok((
            Box::new(ios),
            json!({"ios":r["version"],"model":m["name"],"ready_ms":start.elapsed().as_millis(),"runner_ms":start.elapsed().as_millis()-boot,"boot_ms":boot}),
        ))
    }
    fn box_path(&self) -> Option<PathBuf> {
        let path =
            PathBuf::from(sim(&["get_app_container", &self.device.udid, DRIVER, "data"], 5).ok()?);
        if !path.is_absolute()
            || !path.iter().any(|p| p == self.device.udid.as_str())
            || path.is_symlink()
        {
            return None;
        }
        let dir = path.join("Documents/ios-replay");
        if dir.is_symlink() || path.join("Documents").is_symlink() {
            return None;
        }
        Some(dir)
    }
    fn connect(&mut self, run: &Path) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(150);
        for attempt in 0..2 {
            self.device.require()?;
            self.mailbox = self.box_path();
            if let Some(dir) = &self.mailbox {
                for name in ["ready", "request.json"] {
                    let _ = fs::remove_file(dir.join(name));
                }
            }
            let started = SystemTime::now();
            let log = fs::File::create(self.work.join(format!("xctest-{attempt}.log")))?;
            self.runner = Some(spawn(
                clean("xcodebuild")
                    .args(["test-without-building", "-xctestrun"])
                    .arg(run)
                    .stdout(log.try_clone()?)
                    .stderr(log)
                    .args([
                        "-destination",
                        &format!("id={}", self.device.udid),
                        "-parallel-testing-enabled",
                        "NO",
                        "-test-timeouts-enabled",
                        "NO",
                        "-collect-test-diagnostics",
                        "never",
                        "-resultBundlePath",
                    ])
                    .arg(self.work.join(format!("{}.xcresult", id()?))),
            )?);
            while Instant::now() < deadline {
                if let Some(status) = self.runner.as_mut().unwrap().try_wait()? {
                    if attempt == 0
                        && status.code().is_some_and(|s| s > 0)
                        && self
                            .mailbox
                            .as_ref()
                            .is_none_or(|d| !d.join("ready").is_file())
                    {
                        sleep(Duration::from_secs(1));
                        break;
                    }
                    return Err(Error::new(
                        "runner_failed",
                        "XCTest exited before its runner was ready.",
                        502,
                    ));
                }
                if let Some(marker) = self.mailbox.as_ref().and_then(|d| ready_since(d, started)) {
                    self.ready = marker;
                    return Ok(());
                }
                self.mailbox = self.box_path();
                sleep(Duration::from_millis(300));
            }
        }
        Err(Error::new(
            "runner_timeout",
            "Timed out waiting for the XCTest runner.",
            504,
        ))
    }
    fn close(&mut self) -> Result<()> {
        if let Some(mut runner) = self.runner.take()
            && runner.try_wait()?.is_none()
        {
            if let Some(dir) = self.mailbox.take()
                && dir.is_dir()
                && ready_since(&dir, UNIX_EPOCH).as_ref() == Some(&self.ready)
            {
                let _ = store(
                    &dir.join("request.json"),
                    &json!({"id":uuid()?,"bundle":"","op":"quit"}),
                );
            }
            if wait_child(&mut runner, Duration::from_secs(5)).is_err() {
                stop_child(&mut runner)?;
            }
        }
        Ok(())
    }
}
impl Drop for Ios {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
impl Driver for Ios {
    fn android(&self) -> bool {
        false
    }
    fn withheld(&mut self) -> &mut Vec<String> {
        &mut self.withheld
    }
    fn call(&mut self, data: &Value) -> Result<Value> {
        let stopped = || {
            Error::new(
                "runner_stopped",
                "XCTest is unavailable. Check the session.",
                503,
            )
        };
        let dir = self.mailbox.as_ref().ok_or_else(stopped)?;
        let process = self.runner.as_mut().ok_or_else(stopped)?;
        if ready_since(dir, UNIX_EPOCH).as_ref() != Some(&self.ready)
            || process.try_wait()?.is_some()
        {
            return Err(stopped());
        }
        let uid = uuid()?;
        let mut request = data.clone();
        request["bundle"] = json!(bundle(&self.active, false)?);
        request["id"] = json!(uid);
        let output = dir.join(format!("{uid}.json"));
        store(&dir.join("request.json"), &request)?;
        let deadline =
            Instant::now() + Duration::from_secs(if data["op"] == "type" { 60 } else { 30 });
        while Instant::now() < deadline {
            if output.is_file() {
                let response = read_json(&output)?;
                fs::remove_file(output)?;
                if let Some(msg) = response["error"].as_str() {
                    return Err(conflict(
                        "ui_failed",
                        if data["op"] == "type" {
                            "Check that an input field has focus."
                        } else if msg.contains("foreground") {
                            "Application is not in the foreground."
                        } else {
                            "The requested UI operation failed."
                        },
                    ));
                }
                return response["result"]
                    .as_object()
                    .map(|o| Value::Object(o.clone()))
                    .ok_or_else(stopped);
            }
            if process.try_wait()?.is_some() {
                return Err(Error::new(
                    "runner_failed",
                    "XCTest stopped. Check state before retrying.",
                    502,
                ));
            }
            sleep(Duration::from_millis(15));
        }
        self.close()?;
        Err(Error::new(
            "ui_timeout",
            "Command outcome unknown. Inspect before repeating an action.",
            504,
        ))
    }
    fn system(&mut self, s: &Value) -> Result<Value> {
        self.device.require()?;
        let field = |k: &str| s[k].as_str().ok_or_else(invalid);
        let udid = &self.device.udid;
        match field("op")? {
            "rotate" => return self.call(&json!({"op":"rotate","text":s["orientation"]})),
            "appearance" => sim(&["ui", udid, "appearance", field("mode")?], 20)?,
            "permission" if s["bundle"] == self.active => sim(
                &[
                    "privacy",
                    udid,
                    field("action")?,
                    field("service")?,
                    &self.active,
                ],
                20,
            )?,
            "location" if s["latitude"].is_null() => sim(&["location", udid, "clear"], 20)?,
            "location" => sim(
                &[
                    "location",
                    udid,
                    "set",
                    &format!("{},{}", s["latitude"], s["longitude"]),
                ],
                20,
            )?,
            _ => return Err(unsupported()),
        };
        Ok(json!({}))
    }
    fn install(&mut self, build: &Path, _bundle: &str) -> Result<()> {
        self.device.require()?;
        let dir = tempfile::tempdir_in(&self.work)?;
        let mut zip =
            zip::ZipArchive::new(tapirun_artifact::read_file(build)?).map_err(|_| invalid())?;
        let mut app = None;
        let mut total = 0u64;
        for i in 0..zip.len() {
            let strict = zip::ZipReadOptions::new().enforce_header_consistency(true);
            let mut item = zip
                .by_index_with_options(i, strict)
                .map_err(|_| invalid())?;
            let relative = item.enclosed_name().ok_or_else(invalid)?;
            let root = relative
                .components()
                .next()
                .ok_or_else(invalid)?
                .as_os_str();
            if root == "__MACOSX" || root == ".DS_Store" {
                continue;
            }
            if !root.to_str().is_some_and(|s| s.ends_with(".app")) || item.is_symlink() {
                return Err(invalid());
            }
            let name = dir.path().join(root);
            if app.as_ref().is_some_and(|v| v != &name) {
                return Err(invalid());
            }
            app = Some(name);
            let dest = dir.path().join(relative);
            if item.is_dir() {
                fs::create_dir_all(dest)?;
                continue;
            }
            fs::create_dir_all(dest.parent().ok_or_else(invalid)?)?;
            let mut out = fs::File::create_new(&dest)?;
            let size = item.size();
            total = total.checked_add(size).ok_or_else(invalid)?;
            if total > 1 << 30
                || std::io::copy(&mut item.by_ref().take(size + 1), &mut out)? != size
            {
                return Err(invalid());
            }
            out.flush()?;
            fs::set_permissions(
                dest,
                fs::Permissions::from_mode(if item.unix_mode().unwrap_or_default() & 0o111 != 0 {
                    0o700
                } else {
                    0o600
                }),
            )?;
        }
        run(
            clean("xcrun")
                .args(["simctl", "install", &self.device.udid])
                .arg(app.ok_or_else(invalid)?),
            120,
        )?;
        Ok(())
    }
    fn launch(&mut self, id: &str) -> Result<u32> {
        self.device.require()?;
        let launch = diagnostics::Launch::new(&self.work)?;
        let result = sim(
            &[
                "launch",
                "--terminate-running-process",
                &format!("--stdout={}", launch.stdout.display()),
                &format!("--stderr={}", launch.stderr.display()),
                &self.device.udid,
                bundle(id, false)?,
            ],
            45,
        )?;
        let pid = result
            .rsplit_once(':')
            .and_then(|(_, p)| p.trim().parse::<u32>().ok())
            .ok_or_else(invalid)?;
        self.active = id.into();
        self.launched = Some(launch);
        self.call(&json!({"op":"await_foreground"}))?;
        Ok(pid)
    }
    fn app(&mut self, op: &str, id: &str) -> Result<Value> {
        self.device.require()?;
        let proc = match op {
            "stop" => "terminate",
            "uninstall" => "uninstall",
            _ => return Err(unsupported()),
        };
        sim(&[proc, &self.device.udid, bundle(id, false)?], 45)?;
        self.active.clear();
        Ok(json!({"bundle":id,"stopped":true}))
    }
    fn logs(&mut self, id: &str, pid: u32, limit: usize, unified: bool) -> Result<Value> {
        if self.active != id {
            return Err(missing());
        }
        self.device.require()?;
        let launch = self.launched.as_ref().ok_or_else(missing)?;
        let udid = &self.device.udid;
        let list = sim(&["spawn", udid, "launchctl", "list"], 12)?;
        let running = list.lines().any(|line| {
            line.split_ascii_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                == Some(pid)
                && (line.contains(&format!(":{id}[")) || line.ends_with(&format!(":{id}")))
        });
        let extra = if unified && running {
            let seconds = (now() - launch.started + 1.).clamp(1., 60.) as u32;
            sim(
                &[
                    "spawn",
                    udid,
                    "log",
                    "show",
                    "--style",
                    "compact",
                    "--last",
                    &format!("{seconds}s"),
                    "--process",
                    &pid.to_string(),
                ],
                15,
            )
            .ok()
        } else {
            None
        };
        let reports = std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|p| p.join("Library/Logs/DiagnosticReports"));
        let mut result = launch.logs(
            udid,
            id,
            pid,
            running,
            reports.as_deref(),
            limit,
            extra.as_deref(),
        );
        if unified && extra.is_none() {
            result["warning"] = json!("Unified log unavailable for this process.");
        }
        Ok(result)
    }
    fn screen(&self) -> Result<capture::Screen> {
        Ok(capture::Screen::Ios(self.device.clone()))
    }
    fn prepare(&mut self, dir: &Path) -> Result<Value> {
        let mailbox = self.mailbox.clone();
        self.close()?;
        if let Some(path) = mailbox {
            for name in ["ready", "request.json"] {
                match fs::remove_file(path.join(name)) {
                    Ok(()) => (),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e.into()),
                }
            }
        }
        if self.device.require()?["state"] != "Shutdown" {
            sim(&["shutdown", &self.device.udid], 60)?;
        }
        let seed = self.device.clone_to(
            dir.file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(invalid)?,
        )?;
        let data = seed.receipt();
        if let Err(e) = store(&dir.join("seed.json"), &data) {
            let _ = seed.delete();
            return Err(e);
        }
        seed.require()?;
        Ok(data)
    }
    fn destroy(&mut self) -> Result<()> {
        self.close()?;
        self.device.delete()?;
        fs::remove_file(self.work.join("ios.json"))?;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_cloned_or_symlinked_runner_marker_is_not_a_new_boot() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("ready");
        let first = uuid().unwrap();
        fs::write(&path, &first).unwrap();
        let boot = SystemTime::now() + Duration::from_secs(2);
        assert_eq!(ready_since(root.path(), boot), None);
        assert_eq!(
            ready_since(root.path(), UNIX_EPOCH).as_deref(),
            Some(first.as_str())
        );
        fs::rename(&path, root.path().join("original")).unwrap();
        std::os::unix::fs::symlink("original", &path).unwrap();
        assert_eq!(ready_since(root.path(), UNIX_EPOCH), None);
    }
    #[test]
    fn no_magic_targets_or_renamed_devices() {
        let s = "b".repeat(32);
        let id = "01234567-ABCD-0000-AAAA-0123456789AB";
        for bad in ["all", "booted", "unavailable", "", &format!("{id}\n")] {
            assert!(Owned::new(&s, bad).is_err());
        }
        let d = Owned::new(&s, id).unwrap();
        let inv = |name: &str| json!({"devices":{"iOS":[{"udid":id,"name":name}]}});
        assert!(d.in_inventory(&inv("renamed")).is_err());
        assert!(
            d.in_inventory(&inv(&format!("ios-replay-{s}")))
                .unwrap()
                .is_some()
        );
        assert!(Owned::checked(&"a".repeat(32), &d.receipt()).is_err());
    }
    #[test]
    fn rc14_runtime_selection() {
        let items=catalog(&json!({"runtimes":[{"isAvailable":true,"version":"26.2","identifier":"x.iOS-26-2","supportedDeviceTypes":[{"productFamily":"iPhone","name":"iPhone Air","identifier":"id"}]},
            {"isAvailable":true,"identifier":"x.iOS-16-3","version":"16.3"},{"isAvailable":true,"identifier":"x.watchOS-26-2"},{"isAvailable":false,"identifier":"x.iOS-26-0"}]})).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["models"][0]["name"], "iPhone Air");
    }
}
