pub(super) mod android;
mod diagnostics;
pub(super) mod ios;
pub(super) mod sample;
use super::{
    admission::{Lease, guard},
    profile::Config,
    *,
};
use axum::body::Bytes;
use std::collections::BTreeMap;
use std::io::{Read, Seek};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub(super) trait Driver: Send {
    fn android(&self) -> bool;
    /// Normalized texts typed as sensitive in this session. No message may show them.
    fn withheld(&mut self) -> &mut Vec<String>;
    fn call(&mut self, command: &Value) -> Result<Value>;
    fn system(&mut self, step: &Value) -> Result<Value>;
    fn install(&mut self, build: &Path, bundle: &str) -> Result<()>;
    fn launch(&mut self, bundle: &str) -> Result<u32>;
    fn app(&mut self, op: &str, bundle: &str) -> Result<Value>;
    fn logs(&mut self, bundle: &str, pid: u32, limit: usize, unified: bool) -> Result<Value>;
    fn screen(&self) -> Result<capture::Screen>;
    fn prepare(&mut self, dir: &Path) -> Result<Value>;
    fn destroy(&mut self) -> Result<()>;
}

pub(super) fn clean(cmd: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut c = Command::new(cmd);
    c.env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    for name in [
        "HOME",
        "USER",
        "LOGNAME",
        "PATH",
        "TMPDIR",
        "LANG",
        "DEVELOPER_DIR",
        "__CF_USER_TEXT_ENCODING",
    ] {
        if let Some(v) = std::env::var_os(name) {
            c.env(name, v);
        }
    }
    if cfg!(target_os = "macos") && std::env::var_os("DEVELOPER_DIR").is_none() {
        c.env(
            "DEVELOPER_DIR",
            "/Applications/Xcode.app/Contents/Developer",
        );
    }
    c
}
fn tool_error(command: &Command, error: std::io::Error) -> Error {
    let name = Path::new(command.get_program())
        .file_name()
        .unwrap_or_default()
        .to_string_lossy();
    if error.kind() == std::io::ErrorKind::NotFound {
        Error::new("missing_tool", format!("Missing {name}."), 503)
    } else {
        Error::new("tool_failed", format!("{name} could not start."), 502)
    }
}
pub(super) fn run(c: &mut Command, seconds: u64) -> Result<Vec<u8>> {
    let mut output = tempfile::tempfile()?;
    let status = crate::tool::capture(c, seconds, &output, 32 << 20).map_err(|e| {
        if e.code == "local_error" && e.message.contains("No such file") {
            Error::new("missing_tool", "Missing platform tool.", 503)
        } else {
            e
        }
    })?;
    if !status.success() {
        let name = Path::new(c.get_program())
            .file_name()
            .unwrap_or_default()
            .to_string_lossy();
        return Err(Error::new(
            "tool_failed",
            format!("{name} exited with {status}. Check the SDK and the device receipt."),
            502,
        ));
    }
    output.rewind()?;
    let mut data = Vec::new();
    output.read_to_end(&mut data)?;
    Ok(data)
}
pub(super) fn text(c: &mut Command, seconds: u64) -> Result<String> {
    Ok(String::from_utf8_lossy(&run(c, seconds)?).trim().to_owned())
}
pub(super) fn spawn(c: &mut Command) -> Result<Child> {
    c.spawn().map_err(|e| tool_error(c, e))
}
pub(super) fn wait_child(c: &mut Child, limit: Duration) -> Result<std::process::ExitStatus> {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if let Some(status) = c.try_wait()? {
            return Ok(status);
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    Err(Error::new(
        "tool_timeout",
        "Child process has not exited.",
        504,
    ))
}
pub(super) fn stop_child(c: &mut Child) -> Result<()> {
    use rustix::process::{Pid, Signal, kill_process_group};
    if c.try_wait()?.is_none() {
        let _ = kill_process_group(Pid::from_child(c), Signal::TERM);
        if wait_child(c, Duration::from_secs(3)).is_err() {
            let _ = kill_process_group(Pid::from_child(c), Signal::KILL);
            let _ = c.kill();
            c.wait()?;
        }
    }
    Ok(())
}
pub(super) fn mismatch() -> Error {
    conflict(
        "ownership_mismatch",
        "Cannot prove ownership. Refusing to manage this device.",
    )
}
fn unsupported() -> Error {
    Error::new(
        "unsupported_action",
        "Unsupported action on this device.",
        422,
    )
}
pub(super) fn bundle(value: &str, android: bool) -> Result<&str> {
    if !crate::app::bundle_id(value)
        || value.eq_ignore_ascii_case("dev.tapirun.driver")
        || (android
            && (!value.contains('.')
                || !value.split('.').all(|s| {
                    s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                })))
    {
        return Err(Error::new(
            "invalid_bundle",
            "Invalid or reserved application identifier.",
            422,
        ));
    }
    Ok(value)
}
type Devices = Mutex<BTreeMap<String, Arc<Mutex<operator::Phone>>>>;
pub(super) fn compatible(provider: &str, runtime: &Value, spec: &Value) -> bool {
    let Some(os) = spec[provider].as_str() else {
        return true;
    };
    if runtime["id"] == os || runtime["version"] == os {
        return true;
    }
    let api = os.strip_prefix("android-").unwrap_or(os);
    provider == "android"
        && !api.starts_with('0')
        && api.bytes().all(|b| b.is_ascii_digit())
        && api.parse::<u64>().is_ok_and(|n| runtime["api"] == n)
}
pub(super) struct Host {
    pub root: PathBuf,
    pub cfg: Config,
    pub catalog: Value,
    pub sessions: Devices,
    #[cfg(test)]
    pub simulated: bool,
}
impl Host {
    pub fn detect(root: &Path, cfg: &Config) -> Result<Self> {
        let mut catalog = json!({});
        for p in ["ios", "android"] {
            if (cfg.provider == p || matches!(cfg.provider.as_str(), "both" | "auto"))
                && crate::doctor::check(Some(p)).is_ok()
            {
                let runtimes = if p == "ios" {
                    ios::runtimes()?
                } else {
                    android::runtimes()?
                };
                if !runtimes.is_empty() {
                    catalog[p] = json!(runtimes);
                }
            }
        }
        Ok(Self {
            root: root.into(),
            cfg: cfg.clone(),
            catalog,
            sessions: Default::default(),
            #[cfg(test)]
            simulated: false,
        })
    }
    pub fn recover(&self, dir: &Path, sid: &str, record: &Value) -> Result<()> {
        if dir.file_name().and_then(|s| s.to_str()) != Some(sid)
            || record["binding"]["org"] != self.cfg.id
        {
            return Err(mismatch());
        }
        let work = dir.join("work");
        if work.is_symlink() {
            return Err(mismatch());
        }
        if !work.exists() {
            return Ok(());
        }
        match record["provider"].as_str() {
            Some("ios") => ios::recover(&work, sid)?,
            Some("android") => android::recover(&work, sid)?,
            _ => return Err(mismatch()),
        }
        std::fs::remove_dir_all(work)?;
        Ok(())
    }
    pub fn choose(&self, p: &str, spec: &Value) -> Result<(Value, Value)> {
        let runtimes = self.catalog[p].as_array().ok_or_else(missing)?;
        for r in runtimes {
            if !compatible(p, r, spec) {
                continue;
            }
            let Some(models) = r["models"].as_array() else {
                continue;
            };
            let model = if let Some(name) = spec["model"].as_str() {
                models.iter().find(|m| m["name"] == name || m["id"] == name)
            } else if p == "ios" {
                ["iPhone 17 Pro", "iPhone 16 Pro", "iPhone 15 Pro"]
                    .into_iter()
                    .find_map(|name| models.iter().find(|m| m["name"] == name))
                    .or_else(|| {
                        models
                            .iter()
                            .find(|m| m["name"].as_str().is_some_and(|s| s.starts_with("iPhone")))
                    })
                    .or_else(|| models.first())
            } else {
                models.first()
            };
            if let Some(m) = model {
                return Ok((r.clone(), m.clone()));
            }
        }
        Err(Error::new(
            "device_unavailable",
            "No compatible runtime or profile.",
            422,
        ))
    }

    pub fn check_template_slot(&self, name: &str, provider: &str) -> Result<()> {
        let all = self.templates()?;
        let all = all["templates"].as_array().ok_or_else(missing)?;
        if all.len() >= self.cfg.prewarm as usize {
            return Err(conflict(
                "template_limit",
                "The prepared state limit is reached.",
            ));
        }
        if all
            .iter()
            .any(|e| e["name"] == name && e["provider"] == provider)
        {
            return Err(conflict("template_exists", "Choose a new template name."));
        }
        Ok(())
    }
    pub fn templates(&self) -> Result<Value> {
        let mut items = Vec::new();
        for f in std::fs::read_dir(self.root.join("templates"))? {
            let f = f?;
            if !f.file_type()?.is_dir() {
                continue;
            }
            let path = f.path().join("model.json");
            if path.exists() {
                let mut m = read_json(&path)?;
                if m["org"] == self.cfg.id && m["project"] == self.cfg.project {
                    m.as_object_mut().ok_or_else(invalid)?.remove("device");
                    items.push(m);
                }
            }
        }
        Ok(json!({"templates":items,"limit":self.cfg.prewarm}))
    }
    pub fn remove_template(&self, sid: &str) -> Result<Value> {
        let folder = self.root.join("templates").join(crate::session_id(sid)?);
        if folder.is_symlink() {
            return Err(mismatch());
        }
        let m = read_json(&folder.join("model.json"))?;
        if m["id"] != sid || m["org"] != self.cfg.id || m["project"] != self.cfg.project {
            return Err(missing());
        }
        if m["provider"] == "ios" && m["device"]["udid"].is_string() {
            ios::discard_seed(sid, &m["device"])?;
        }
        std::fs::remove_dir_all(folder)?;
        Ok(json!({"removed":true,"id":sid}))
    }
    pub fn seed(&self, sid: &str, p: &str, r: &Value, m: &Value, hash: &str) -> Result<Value> {
        let dir = self.root.join("templates").join(crate::session_id(sid)?);
        if dir.is_symlink() {
            return Err(mismatch());
        }
        let entry = read_json(&dir.join("model.json"))?;
        if entry["org"] != self.cfg.id || entry["project"] != self.cfg.project {
            return Err(missing());
        }
        if entry["id"] != sid
            || entry["version"] != 1
            || entry["os"] != r["id"]
            || entry["os_version"] != r["version"]
            || entry["model"] != m["id"]
            || entry["provider"] != p
            || entry["sha256"] != hash
            || entry["bundle"] != sample::BUNDLE
            || entry["synthetic"] != true
            || entry["expires"].as_f64().is_none_or(|t| t <= now())
        {
            return Err(conflict(
                "stale_template",
                "Prepare the model again for this project, profile, OS and approved build.",
            ));
        }
        Ok(entry)
    }
    pub fn execute(
        &self,
        lease: &Arc<Lease>,
        op: &str,
        data: Value,
        upload: Bytes,
    ) -> Result<Value> {
        let sid = lease.id();
        if op == "create" {
            let (phone, info) = operator::Phone::create(self, lease, &data).map_err(|error| {
                let error = diagnostics::startup(&lease.directory, &lease.binding.provider, error);
                let _ = lease.fail(&error, false);
                error
            })?;
            guard(&self.sessions).insert(sid.into(), Arc::new(Mutex::new(phone)));
            return Ok(info);
        }
        if op == "destroy" {
            let session = guard(&self.sessions).remove(sid);
            if let Some(session) = session {
                guard(&session).close()?;
            }
            self.recover(&lease.directory, sid, &lease.receipt())?;
            return Ok(json!({"clean":true}));
        }
        let session = guard(&self.sessions)
            .get(sid)
            .cloned()
            .ok_or_else(missing)?;
        guard(&session).execute(self, lease, op, data, upload)
    }
}
