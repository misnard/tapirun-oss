use super::*;
use crate::{client::read_private, enrollment::profile::Profile};
use reqwest::blocking::Client as Http;
use ring::hmac;
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::os::unix::{fs::OpenOptionsExt, process::CommandExt};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(clap::Args)]
pub struct Setup {
    /// Platforms to check and use. 'controller' runs no device on this machine.
    #[arg(long,value_parser=["auto","ios","android","both","controller"])]
    provider: Option<String>,
    /// Project name for the sessions and results of this profile.
    #[arg(long)]
    project: Option<String>,
    /// How many devices can run at the same time, from 1 to 4.
    #[arg(long,value_parser=clap::value_parser!(u8).range(1..=4))]
    slots: Option<u8>,
    /// Local port of the service. A free one is chosen by default.
    #[arg(long)]
    port: Option<u16>,
    /// Show the MCP entry for this coding agent. Add --apply to write it.
    #[arg(long,value_parser=["codex","claude"])]
    agent: Option<String>,
    /// Configuration directory of the agent, if it is not the default one.
    #[arg(long, requires = "agent")]
    agent_dir: Option<PathBuf>,
    /// Write the MCP entry to the agent's configuration.
    #[arg(long, requires = "agent")]
    apply: bool,
    /// Turn Live off for this profile.
    #[arg(long)]
    no_live: bool,
    /// Run the checks and print the plan without creating or starting anything.
    #[arg(long)]
    preview: bool,
    /// Start no new device below this much available memory, in MiB.
    #[arg(long)]
    min_free_mib: Option<u64>,
    /// Prepare no device in advance below this much available memory, in MiB.
    #[arg(long)]
    warm_free_mib: Option<u64>,
    /// How many devices to prepare in advance, from 0 to 4.
    #[arg(long,value_parser=clap::value_parser!(u8).range(0..=4))]
    prewarm: Option<u8>,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
pub(super) struct Config {
    pub version: u32,
    pub id: String,
    pub project: String,
    pub provider: String,
    pub port: u16,
    pub slots: u8,
    pub live: bool,
    pub min_free_mib: u64,
    pub warm_free_mib: u64,
    pub prewarm: u8,
}
impl Config {
    pub fn read(root: &Path) -> Result<Self> {
        let file = root.join("local.json");
        if !file.is_file() {
            return Err(Error::bad(
                "setup_required",
                "Run tapirun setup for this profile.",
            ));
        }
        private_dir(root)?;
        serde_json::from_str::<Self>(&read_private(&file, true)?)
            .ok()
            .filter(|c| {
                c.version == 1
                    && safe_name(&c.project)
                    && crate::session_id(&c.id).is_ok()
                    && (1..=4).contains(&c.slots)
                    && c.prewarm <= 4
                    && matches!(
                        c.provider.as_str(),
                        "controller" | "auto" | "both" | "ios" | "android"
                    )
                    && c.min_free_mib < c.warm_free_mib
            })
            .ok_or_else(|| Error::bad("invalid_profile", "Invalid or incompatible local profile."))
    }
}
pub(super) fn root(args: &Args) -> Result<PathBuf> {
    let value = args
        .local_profile
        .as_deref()
        .unwrap_or_else(|| Path::new("default"));
    if value.is_absolute()
        && value.parent().is_some()
        && value
            .components()
            .all(|c| !matches!(c, std::path::Component::ParentDir))
    {
        return Ok(value.to_owned());
    }
    if !value.to_str().is_some_and(safe_name) {
        return Err(Error::invalid("Use a profile name or absolute directory."));
    }
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(invalid)?;
    Ok(home.join(".tapirun/local").join(value))
}

fn lock(root: &Path, name: &str) -> Result<File> {
    private_dir(root)?;
    let f = OpenOptions::new()
        .create(true)
        .mode(0o600)
        .append(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(root.join(name))?;
    if !f.metadata()?.is_file() {
        return Err(invalid());
    }
    flock(&f, FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| conflict("profile_busy", "This profile is already in use."))?;
    Ok(f)
}
pub(super) fn singleton(root: &Path) -> Result<File> {
    lock(root, "service.lock")
}
pub(super) fn token(root: &Path) -> Result<String> {
    Ok(read_private(&root.join("token"), false)?.trim().to_owned())
}
pub(super) fn signature(key: &str, challenge: &str) -> String {
    let signing = hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes());
    tapirun_artifact::hex(
        hmac::sign(&signing, format!("tapirun-local-v1/{challenge}").as_bytes()).as_ref(),
    )
}

fn active(root: &Path, cfg: &Config) -> Result<Client> {
    let meta = read_json(&root.join("listener.json"))?;
    if meta["profile"] != cfg.id {
        return Err(missing());
    }
    let port = meta["port"]
        .as_u64()
        .filter(|n| (1..=65535).contains(n))
        .ok_or_else(invalid)?;
    let url = format!("http://127.0.0.1:{port}");
    let secret = token(root)?;
    // A stale port might now belong to another application. Prove service ownership
    // before ever sending a profile credential, including for shutdown.
    let challenge = id()?;
    let result = Http::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
        .build()?
        .get(format!("{url}/identity/{challenge}"))
        .send()?;
    if result.status() != 200
        || result.content_length() != Some(64)
        || result.text()? != signature(&secret, &challenge)
    {
        return Err(conflict(
            "service_mismatch",
            "The listener does not belong to this profile.",
        ));
    }
    Client::for_profile(url, secret, root)
}

pub(super) fn connect(root: &Path) -> Result<Client> {
    let cfg = Config::read(root)?;
    if let Ok(client) = active(root, &cfg) {
        return Ok(client);
    }
    let _guard = lock(root, "setup.lock")?;
    start(root, &cfg)
}
fn start(root: &Path, cfg: &Config) -> Result<Client> {
    if let Ok(client) = active(root, cfg) {
        return Ok(client);
    }
    // No signalling by PID, even after an interrupted launch.
    drop(singleton(root)?);
    let log = OpenOptions::new()
        .create(true)
        .mode(0o600)
        .append(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(root.join("service.log"))?;
    let mut command = Command::new(env::current_exe()?);
    command.env_clear();
    for k in [
        "PATH",
        "HOME",
        "TMPDIR",
        "LANG",
        "LOGNAME",
        "USER",
        "DEVELOPER_DIR",
        "JAVA_HOME",
        "ANDROID_HOME",
        "ANDROID_SDK_ROOT",
        "IMAGEIO_FFMPEG_EXE",
        "TAPIRUN_ANDROID_RAM_MIB",
        "TAPIRUN_ANDROID_GPU",
        "TAPIRUN_ANDROID_VULKAN",
    ] {
        if let Some(value) = env::var_os(k) {
            command.env(k, value);
        }
    }
    let mut child = command
        .arg("--local-profile")
        .arg(root)
        .arg("local-daemon")
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log)
        .process_group(0)
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(40);
    while Instant::now() < deadline {
        if let Some(_status) = child.try_wait()? {
            break;
        }
        if let Ok(client) = active(root, cfg) {
            return Ok(client);
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    if child.try_wait()?.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    Err(Error::new(
        "startup_failed",
        format!("Check the port and {}/service.log", root.display()),
        503,
    ))
}
fn settings(root: &Path, opts: &Setup) -> Result<Config> {
    let old = root
        .join("local.json")
        .try_exists()?
        .then(|| Config::read(root))
        .transpose()?;
    let mut cfg = old.clone().unwrap_or(Config {
        version: 1,
        id: id()?,
        project: "default".into(),
        provider: "auto".into(),
        port: 0,
        slots: 1,
        live: true,
        min_free_mib: 1536,
        warm_free_mib: 3072,
        prewarm: 1,
    });
    if let Some(v) = &opts.provider {
        cfg.provider = v.clone();
    }
    if let Some(v) = &opts.project {
        cfg.project = v.clone();
    }
    if let Some(v) = opts.port {
        cfg.port = v;
    }
    if let Some(v) = opts.slots {
        cfg.slots = v;
    }
    if let Some(v) = opts.prewarm {
        cfg.prewarm = v;
    }
    if let Some(v) = opts.min_free_mib {
        cfg.min_free_mib = v;
    }
    if let Some(v) = opts.warm_free_mib {
        cfg.warm_free_mib = v;
    }
    if opts.no_live {
        cfg.live = false;
    }
    if !safe_name(&cfg.project) || cfg.warm_free_mib <= cfg.min_free_mib || cfg.min_free_mib < 128 {
        return Err(Error::invalid(
            "Use a simple project name, warm threshold > boot threshold >= 128 MiB.",
        ));
    }
    if let Some(previous) = &old {
        if previous.project != cfg.project {
            return Err(conflict(
                "project_mismatch",
                "Use a separate profile for another project.",
            ));
        }
        if previous != &cfg && root.join("service.lock").try_exists()? && singleton(root).is_err() {
            return Err(conflict(
                "service_running",
                "Stop this profile before changing its limits.",
            ));
        }
    }
    Ok(cfg)
}
// Read and validate before creating credentials or binding a port. The
// enrollment writer also compares the bytes again at publication time.
struct AgentEdit {
    profile: Profile,
    plan: crate::enrollment::profile::Plan,
    path: PathBuf,
    receipt: Option<Value>,
    display: Value,
}
impl AgentEdit {
    fn finish(self) -> Result<Value> {
        if self.display["applied"] == true {
            eprintln!(
                "MCP {} · {}",
                self.profile.agent, self.display["mcp_server"]["tapirun"]
            );
            if let Some(state) = self.receipt {
                store(&self.path, &state)?;
            }
            self.profile.publish(self.plan)?;
        }
        Ok(self.display)
    }
}
fn plan_agent(root: &Path, opts: &Setup) -> Result<Option<AgentEdit>> {
    let Some(name) = &opts.agent else {
        return Ok(None);
    };
    let profile = Profile::new(name, opts.agent_dir.as_deref())?;
    let path = root.join(format!("agent-{name}.json"));
    let state = if path.exists() {
        read_json(&path)?
    } else {
        Value::Null
    };
    let mut entry =
        json!({"command":env::current_exe()?,"args":["--local-profile",root,"mcp","--mobile"]});
    if name == "claude" {
        entry["type"] = json!("stdio");
        entry["env"] = json!({});
    } else {
        entry["tool_timeout_sec"] = json!(360);
    }
    if !state.is_null()
        && (state["entry"] != entry || state["directory"] != json!(profile.directory()))
    {
        return Err(conflict(
            "profile_conflict",
            "This agent is already associated with another location.",
        ));
    }
    let plan = profile.plan(&entry, &state, false)?;
    let apply = opts.apply && !opts.preview;
    let display = json!({"agent":name,"directory":profile.directory(),"mcp_server":{"tapirun":entry},"applied":apply});
    let receipt = state.is_null().then(|| {
        json!({"entry":entry,"directory":profile.directory(),
        "new_file":plan.new_file,"new_map":plan.new_map})
    });
    Ok(Some(AgentEdit {
        profile,
        plan,
        path,
        receipt,
        display,
    }))
}
pub(super) fn setup(root: &Path, opts: &Setup) -> Result<Value> {
    if !root.join("local.json").is_file()
        && root.exists()
        && fs::read_dir(root)?.any(|e| e.is_ok_and(|f| f.file_name() != "setup.lock"))
    {
        return Err(conflict(
            "profile_conflict",
            "Choose a fresh profile directory.",
        ));
    }
    let _lock = (!opts.preview)
        .then(|| lock(root, "setup.lock"))
        .transpose()?;
    let cfg = settings(root, opts)?;
    let agent = plan_agent(root, opts)?;
    let mut checks = match cfg.provider.as_str() {
        "controller" => json!({"controller":true,"ok":true}),
        "auto" => crate::doctor::check(None)?,
        "both" => {
            json!({"ios":crate::doctor::check(Some("ios"))?,"android":crate::doctor::check(Some("android"))?,"ok":true})
        }
        p => crate::doctor::check(Some(p))?,
    };
    if cfg.provider != "controller" {
        if checks["ok"] != true {
            return Err(Error::new(
                "provider_unavailable",
                "No mobile SDK is ready. Check doctor --local or use setup --provider controller for a private fleet.",
                503,
            ));
        }
        checks["recording"] = capture::preflight()?;
    }
    let policy = root.join("policy.json");
    let enabled = if !opts.no_live && policy.exists() {
        read_json(&policy)?["live"] == true
    } else {
        cfg.live
    };
    let mut result = json!({"profile":root,"project":cfg.project,"slots":cfg.slots,"listen":"127.0.0.1","port":cfg.port,"checks":checks,"live":enabled,"preview":opts.preview,
        "retained":["private service credentials","results","templates"],"telemetry":false,"engine":"rust"});
    if !opts.preview {
        eprintln!(
            "Tapirun · 127.0.0.1 · port {} · private credentials, templates and evidence in {}",
            if cfg.port == 0 {
                "automatic".into()
            } else {
                cfg.port.to_string()
            },
            root.display()
        );
        if !root.join("token").exists() {
            transport::keygen(&root.join("token"))?;
        }
        store(&root.join("local.json"), &json!(cfg))?;
        let client = start(root, &cfg)?;
        if opts.no_live {
            client.post("local/policy", json!({"live":false}))?;
        }
        result["url"] = json!(client.origin);
        result["console"] = json!(format!("{}/console", client.origin));
        result["providers"] = client.get("providers")?["providers"].clone();
    }
    result["agent"] = agent
        .map(AgentEdit::finish)
        .transpose()?
        .unwrap_or(Value::Null);
    Ok(result)
}
pub(super) fn status(root: &Path) -> Result<Value> {
    let cfg = Config::read(root)?;
    match active(root, &cfg) {
        Ok(c) => {
            Ok(json!({"running":true,"url":c.origin,"profile":root,"capacity":c.get("capacity")?}))
        }
        Err(_) if singleton(root).is_ok() => Ok(json!({"running":false,"profile":root})),
        Err(e) => Err(e),
    }
}
/// A stopped or crashed daemon cannot veto an uninstall. Preserve the
/// controller identity needed for recovery, including remote returns.
fn require_returns(root: &Path) -> Result<()> {
    let results = root.join("results");
    if !results.try_exists()? {
        return Ok(());
    }
    for item in fs::read_dir(results)? {
        let item = item?;
        let name = item.file_name();
        let sid = name.to_str().unwrap_or_default();
        if crate::session_id(sid).is_err() {
            continue;
        }
        if !item.file_type()?.is_dir() {
            return Err(invalid());
        }
        let record = read_json(&item.path().join("receipt.json"))?;
        if record["id"] != sid || record["clean"] != true {
            return Err(conflict(
                "sessions_active",
                "A session has no confirmed return. Restart this profile with setup and reconcile it before uninstalling.",
            ));
        }
    }
    Ok(())
}
pub(super) fn stop(root: &Path, remove: bool) -> Result<Value> {
    let cfg = Config::read(root)?;
    let _lock = lock(root, "setup.lock")?;
    let mut plans = Vec::new();
    if remove {
        if root.join("templates").is_dir() && fs::read_dir(root.join("templates"))?.next().is_some()
        {
            return Err(conflict(
                "templates_present",
                "Remove prepared devices with template list and template remove before uninstalling this profile.",
            ));
        }
        for name in ["codex", "claude"] {
            let path = root.join(format!("agent-{name}.json"));
            if path.exists() {
                let state = read_json(&path)?;
                let profile = Profile::new(
                    name,
                    Some(Path::new(state["directory"].as_str().ok_or_else(invalid)?)),
                )?;
                let plan = profile.plan(&state["entry"], &state, true)?;
                plans.push((profile, plan, path));
            }
        }
    }
    if singleton(root).is_err() {
        let c = active(root, &cfg)?;
        c.post("local/stop", Value::Null)?;
        let end = Instant::now() + Duration::from_secs(12);
        while singleton(root).is_err() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(60));
        }
    }
    let _exclusive = singleton(root)?;
    if remove {
        require_returns(root)?;
        for (profile, plan, path) in plans {
            profile.publish(plan)?;
            fs::remove_file(path)?;
        }
        for file in [
            "token",
            "listener.json",
            "local.json",
            "workers.json",
            "invites.json",
            "policy.json",
        ] {
            let path = root.join(file);
            if path.exists() {
                fs::remove_file(path)?;
            }
        }
    }
    Ok(json!({"running":false,"removed":remove,"retained":root.join("results")}))
}
