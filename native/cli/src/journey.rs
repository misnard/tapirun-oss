//! Saved mobile scenarios, with optional disposable session ownership.
use crate::cloud::Device;
use crate::{
    Args, Client, Error, Result, client::expand, download, interrupted, local, mobile, quote,
    save_media, session_id,
};
use serde_json::{Value, json};
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf, absolute};
use std::time::{Duration, Instant};

#[derive(clap::Subcommand)]
pub enum Command {
    /// Test your own app. Runs a scenario on a new device, then saves a video and a report.
    #[command(
        display_order = 3,
        override_usage = "tapirun run [OPTIONS] --scenario <SCENARIO> <--app <APP>|--project <PROJECT>>",
        after_help = "Example: tapirun run --app MyApp.app --scenario scenario.json --video out/test.mp4"
    )]
    Run(Box<Run>),
    /// Run and record a scenario on the app that is already open.
    Replay {
        /// Scenario file (JSON).
        path: PathBuf,
        #[command(flatten)]
        recording: Recording,
        /// Keep the pauses saved in the scenario.
        #[arg(long)]
        preserve_delays: bool,
    },
}

#[derive(clap::Args)]
pub struct Recording {
    /// Pause before each step except 'wait', from 0 to 5000 ms.
    #[arg(long, default_value_t = 450)]
    pub(crate) pace_ms: i32,
    /// Frame of the video.
    #[arg(long, default_value = "native", value_parser = ["native", "story", "square", "wide"])]
    pub(crate) canvas: String,
    /// Show the taps in the video.
    #[arg(long)]
    pub(crate) touches: bool,
    /// Cut the idle time from the video.
    #[arg(long)]
    pub(crate) trim_idle: bool,
}

#[derive(clap::Args)]
#[command(next_display_order = 10)]
#[command(group(clap::ArgGroup::new("source").args(["app", "project", "product"]).required(true)))]
pub struct Run {
    #[command(flatten)]
    sharing: crate::replay_link::ShareOptions,
    #[command(flatten)]
    device: Device,
    #[command(flatten)]
    recording: Recording,
    /// Platform to test on.
    #[arg(long, display_order = 4, value_parser = ["ios","android"], default_value = "ios")]
    provider: String,
    /// App to test. Simulator .app or .zip for iOS, .apk for Android.
    #[arg(long, display_order = 1)]
    app: Option<PathBuf>,
    /// Build this Xcode or Gradle project and test the result, instead of --app.
    #[arg(long)]
    project: Option<PathBuf>,
    #[arg(long, hide = true)]
    product: Option<String>,
    /// SSH alias of the machine that builds the project.
    #[arg(long)]
    build_host: Option<String>,
    /// Gradle module to build (Android).
    #[arg(long)]
    module: Option<String>,
    /// Xcode scheme to build (iOS).
    #[arg(long)]
    scheme: Option<String>,
    /// Scenario file (JSON), with the steps to run.
    #[arg(long, display_order = 2)]
    scenario: PathBuf,
    /// New .mp4 file. The HTML report is saved beside it. Not used with --detach.
    #[arg(long, display_order = 3)]
    video: Option<PathBuf>,
    /// Wait before opening the app, up to 120 seconds.
    #[arg(long, default_value_t = 0.0)]
    settle_seconds: f64,
    /// How long to wait for a free slot, up to 300 seconds [default: 90, or 300 with --detach].
    #[arg(long)]
    wait_seconds: Option<f64>,
    /// Print an address and a one-time code to watch the test.
    #[arg(long, display_order = 5)]
    live: bool,
    /// Return a mission ID at once. The test goes on in the service.
    #[arg(long, display_order = 6)]
    detach: bool,
}

impl Command {
    pub fn execute(&self, client: &Client, args: &Args) -> Result<Value> {
        match self {
            Self::Replay {
                path,
                recording,
                preserve_delays,
            } => {
                let sid = client.selected(args.session.as_deref())?;
                let plan = recording.plan(path, *preserve_delays)?;
                let movie = client.post(&format!("sessions/{sid}/replay"), plan)?;
                save_media(client, args, &sid, movie)
            }
            Self::Run(run) => run.execute(client, args),
        }
    }
}

impl Run {
    /// Checked before a credential is read or a remote host is contacted.
    pub fn check(&self, args: &Args) -> Result<()> {
        if (self.live || self.detach) && args.local_profile.is_none() {
            return Err(Error::bad(
                "usage",
                "--live and --detach need a local profile. Run tapirun setup first, and omit --url and --guest.",
            ));
        }
        Ok(())
    }

    fn execute(&self, client: &Client, args: &Args) -> Result<Value> {
        if args.session.is_some() || args.output.is_some() || args.no_download {
            return Err(Error::bad(
                "usage",
                "run owns a fresh session and uses --video for its files.",
            ));
        }
        let share = self.sharing.prepare(client)?;
        if self.detach && (self.video.is_some() || share.is_some() || self.product.is_some()) {
            return Err(Error::bad(
                "usage",
                "--detach runs --app or --project and keeps the evidence in the profile. Remove --video, --product and --share-replay.",
            ));
        }
        let plan = self.recording.plan(&self.scenario, false)?;
        let wait = self
            .wait_seconds
            .unwrap_or(if self.detach { 300. } else { 90. });
        let spec = self.device.body(&self.provider, wait)?;
        if self.provider == "android" && (self.product.is_some() || self.scheme.is_some()) {
            return Err(Error::bad(
                "usage",
                "Android uses --app or --project, with optional --module.",
            ));
        }
        if self.module.is_some() && self.provider != "android" {
            return Err(Error::bad(
                "usage",
                "--module selects an Android Gradle module.",
            ));
        }
        if self.project.is_none()
            && (self.build_host.is_some() || self.module.is_some() || self.scheme.is_some())
        {
            return Err(Error::bad(
                "usage",
                "--build-host, --module and --scheme require --project.",
            ));
        }
        if let Some(host) = &self.build_host {
            crate::project::validate_host(host)?;
        }
        if !(0.0..=120.).contains(&self.settle_seconds) {
            return Err(Error::bad(
                "usage",
                "Allow 0 to 120 seconds for first-boot notices.",
            ));
        }
        if let Some(path) = self.app.as_ref().filter(|path| !expand(path).exists()) {
            return Err(mobile::not_found("invalid_app", path));
        }
        if self.detach {
            let log =
                std::env::temp_dir().join(format!("tapirun-{}.build.log", std::process::id()));
            let mobile::Install::Upload(mut app) = self.prepare(&log)? else {
                unreachable!("products are refused above")
            };
            app.verify(&self.provider, &plan["scenario"])?;
            interrupted()?;
            return local::mission::launch(
                client,
                args,
                json!({"providers":[self.provider],"live":self.live,"plan":plan,"device":spec,"settle_seconds":self.settle_seconds}),
                Some(&app),
            );
        }
        let video = absolute(expand(self.video.as_ref().ok_or_else(|| {
            Error::bad("usage", "Choose a .mp4 output file with --video.")
        })?))?;
        let report = video.with_extension("html");
        let prepare_destination = || -> Result<()> {
            if video
                .extension()
                .is_none_or(|s| !s.eq_ignore_ascii_case("mp4"))
            {
                return Err(Error::bad("usage", "Choose a .mp4 output file."));
            }
            for path in [&video, &report] {
                if path.is_symlink() || path.try_exists()? {
                    if self.project.is_some() {
                        return Err(Error::bad(
                            "usage",
                            "Choose an unused .mp4 and .html destination.",
                        ));
                    }
                    return Err(Error::new(
                        "file_exists",
                        format!(
                            "Choose a new output path. {} already exists.",
                            path.display()
                        ),
                        409,
                    ));
                }
            }
            DirBuilder::new().recursive(true).mode(0o700).create(
                video
                    .parent()
                    .ok_or_else(|| Error::bad("usage", "Choose a .mp4 output file."))?,
            )?;
            Ok(())
        };
        if self.project.is_some() {
            prepare_destination()?;
        }
        let mut install = self.prepare(&video.with_extension("build.log"))?;
        // A historical host keeps its own rules. The local service shares ours,
        // so a build it would refuse must not cost a device boot.
        if client.is_local()
            && let mobile::Install::Upload(app) = &mut install
        {
            app.verify(&self.provider, &plan["scenario"])?;
        }
        // Recheck the destinations after running project build scripts.
        prepare_destination()?;
        interrupted()?;

        // Never replace the interactive session pointer. Once the server gives
        // us an ID, all outcomes go through the same single DELETE.
        let mut watch = None;
        let sid = if client.is_local() {
            let total = plan["scenario"]["steps"].as_array().map_or(0, Vec::len);
            local::mission::reserve(client, &spec, None, |sid| {
                if self.live {
                    local::announce(&local::viewer(client, Some(sid), None).unwrap_or(Value::Null));
                }
                watch = Some(local::mission::Watch::start(client, sid, total));
            })?
        } else {
            let created = client.post("sessions", spec)?;
            session_id(created["id"].as_str().unwrap_or_default())
                .map_err(|_| {
                    Error::invalid_response(
                        "Invalid new session ID. Check session list before retrying.",
                    )
                })?
                .to_owned()
        };
        let sid = sid.as_str();
        let mut files = RunFiles {
            client,
            sid,
            defer: share.as_ref().is_some_and(|s| !s.wait.is_zero()),
            pending: Vec::new(),
        };
        let result = self.record(&mut files, plan, &video, install);
        // Attempt a report once, including after a failed launch or assertion.
        // Preserve the primary error if collecting the report also fails.
        files.defer &= result.is_ok();
        let summary = save_report(&mut files, &report);
        let result = result.and_then(|(mut data, name)| {
            summary?;
            interrupted()?;
            data["report"] = json!(report.to_string_lossy());
            Ok((data, name))
        });
        let cleanup = client.delete(&format!("sessions/{sid}"));
        drop(watch);
        if report.is_file() {
            eprintln!("Report · {}", report.display());
        }
        match result {
            Err(mut error) => {
                error.message.push_str(&format!(" (session {sid})"));
                if report.is_file() {
                    error
                        .message
                        .push_str(&format!(" Report: {}", report.display()));
                }
                if let Err(e) = cleanup {
                    error
                        .message
                        .push_str(&format!(" Could not release {sid}: {}", e.message));
                }
                Err(error)
            }
            Ok((mut data, name)) => {
                cleanup.map_err(|e| {
                    Error::new(
                        "cleanup_failed",
                        format!("Check session {sid}: {}", e.message),
                        503,
                    )
                })?;
                // Only an explicitly requested, successful and released run
                // can publish. Retain all run receipts if sharing is declined.
                if let Some(mut share) = share {
                    files.finish(&mut share.wait)?;
                    let hash = data["sha256"].as_str().expect("verified recording");
                    data["replay"] = share.publish(client, sid, &name, hash);
                }
                Ok(data)
            }
        }
    }

    fn prepare(&self, log: &Path) -> Result<mobile::Install> {
        let Some(project) = &self.project else {
            return mobile::prepare_install(self.app.as_deref(), self.product.as_deref());
        };
        if self.build_host.is_none() && self.provider != "android" && !cfg!(target_os = "macos") {
            return Err(Error::bad(
                "mac_required",
                "Specify --build-host with your SSH alias.",
            ));
        }
        crate::project::build(
            project,
            self.build_host.as_deref(),
            self.provider == "android",
            self.module.as_deref().or(self.scheme.as_deref()),
            log,
        )
    }

    fn record(
        &self,
        files: &mut RunFiles<'_>,
        plan: Value,
        video: &Path,
        install: mobile::Install,
    ) -> Result<(Value, String)> {
        let (client, sid) = (files.client, files.sid);
        interrupted()?;
        let app = install.send(client, sid)?;
        let installed = bundle(&app["bundle"])
            .map_err(|_| Error::invalid_response("Invalid installation receipt."))?;
        if plan["scenario"]["bundle"]
            .as_str()
            .is_some_and(|expected| expected != installed)
        {
            return Err(Error::new(
                "wrong_application",
                "The scenario targets another bundle.",
                409,
            ));
        }
        let deadline = Instant::now() + Duration::from_secs_f64(self.settle_seconds);
        loop {
            interrupted()?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            std::thread::sleep(remaining.min(Duration::from_millis(100)));
        }
        client.post(
            &format!("sessions/{sid}/launch"),
            json!({"bundle":installed}),
        )?;
        interrupted()?;
        let result = client.post(&format!("sessions/{sid}/replay"), plan)?;
        let invalid = || Error::invalid_response("Invalid replay receipt.");
        let name = result["video"]["name"].as_str().ok_or_else(invalid)?;
        let hash = result["sha256"].as_str().ok_or_else(invalid)?;
        files.save(name, video, Some(hash))?;
        Ok((
            json!({
                "session":sid, "bundle":installed, "video":video.to_string_lossy(),
                "duration":result["duration"].as_f64().ok_or_else(invalid)?,
                "steps":result["steps"].as_u64().ok_or_else(invalid)?, "sha256":hash,
            }),
            name.to_owned(),
        ))
    }
}

struct RunFiles<'a> {
    client: &'a Client,
    sid: &'a str,
    defer: bool,
    pending: Vec<(String, PathBuf, Option<String>)>,
}

// The worker can acknowledge a job while its upload is queued for retry.
// Never keep a device leased for this wait, or reissue a POST to regenerate a file.
impl RunFiles<'_> {
    fn save(&mut self, name: &str, dest: &Path, hash: Option<&str>) -> Result<()> {
        match download::download(self.client, self.sid, name, Some(dest), hash) {
            Ok(_) => Ok(()),
            Err(e) if self.defer && e.status == 404 && e.code == "not_found" => {
                self.pending
                    .push((name.into(), dest.into(), hash.map(str::to_owned)));
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn finish(self, budget: &mut Duration) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let deadline = Instant::now() + *budget;
        for (name, dest, hash) in self.pending {
            let mut backoff = Duration::from_millis(250);
            loop {
                interrupted()?;
                match download::download(self.client, self.sid, &name, Some(&dest), hash.as_deref())
                {
                    Ok(_) => break,
                    Err(e) if e.status == 404 && e.code == "not_found" => {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            return Err(Error::new(
                                "upload_pending",
                                format!(
                                    "Upload still pending. Check 'tapirun artifacts list --session {}' later. No link created.",
                                    self.sid
                                ),
                                409,
                            ));
                        }
                        std::thread::sleep(backoff.min(remaining));
                        backoff = (backoff * 2).min(Duration::from_secs(2));
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        *budget = deadline.saturating_duration_since(Instant::now());
        Ok(())
    }
}

fn save_report(files: &mut RunFiles<'_>, report: &Path) -> Result<()> {
    let (client, sid) = (files.client, files.sid);
    let summary = client.post(&format!("sessions/{sid}/report"), Value::Null)?;
    let invalid = || Error::invalid_response("Invalid report receipt.");
    let name = summary["artifact"]["name"].as_str().ok_or_else(invalid)?;
    files.save(name, report, None)?;
    let errors = match &summary["errors"] {
        Value::Array(events) => !events.is_empty(),
        count => count.as_u64().ok_or_else(invalid)? > 0,
    };
    if errors {
        return Err(Error::new(
            "run_errors",
            format!("See {} for errors.", report.display()),
            409,
        ));
    }
    Ok(())
}

// Mirror Scenario/Replay before any request. Diagnostics quote field and operation
// names only. A value can be sensitive typed text, so describe what is allowed instead.
const OPERATIONS: &[&str] = &[
    "tap",
    "long_press",
    "wait",
    "swipe",
    "scroll",
    "type",
    "key",
    "screenshot",
    "appearance",
    "rotate",
    "location",
    "permission",
];

fn fields(value: &mut Value, allowed: &[&str], nullable: &[&str]) -> Result<()> {
    let names = || [allowed, nullable].concat().join(", ");
    let map = value
        .as_object_mut()
        .ok_or_else(|| Error::invalid(format!("Expected an object with {}.", names())))?;
    if let Some(key) = map
        .keys()
        .find(|key| !allowed.contains(&key.as_str()) && !nullable.contains(&key.as_str()))
    {
        return Err(Error::invalid(format!(
            "Unknown field {}. Use {}.",
            quote(key, 40),
            names()
        )));
    }
    map.retain(|key, v| !v.is_null() || !nullable.contains(&key.as_str()));
    Ok(())
}

fn default(value: &mut Value, key: &str, fallback: Value) {
    if value.get(key).is_none() {
        value[key] = fallback;
    }
}

fn choice(value: &Value, key: &str, options: &[&str]) -> Result<()> {
    value[key]
        .as_str()
        .filter(|s| options.contains(s))
        .map(|_| ())
        .ok_or_else(|| Error::invalid(format!("Set {key} to {}.", options.join(", "))))
}

fn label(value: &Value, key: &str, limit: usize) -> Result<()> {
    value[key]
        .as_str()
        .filter(|s| (1..=limit).contains(&s.chars().count()))
        .map(|_| ())
        .ok_or_else(|| Error::invalid(format!("Set {key} to a text of 1 to {limit} characters.")))
}

fn bundle(value: &Value) -> Result<&str> {
    value
        .as_str()
        .filter(|s| crate::app::bundle_id(s))
        .ok_or_else(|| Error::invalid("Set bundle to an app identifier like com.example.notes."))
}

fn number(value: &Value) -> Option<f64> {
    match value {
        Value::Bool(v) => Some(f64::from(u8::from(*v))),
        Value::String(s) => {
            let s = s.trim();
            if s.starts_with('_') || s.ends_with('_') || s.contains("__") {
                return None;
            }
            s.replace('_', "").parse().ok()
        }
        _ => value.as_f64(),
    }
}

fn decimal(value: &mut Value, key: &str, min: f64, max: f64) -> Result<()> {
    let n = number(&value[key])
        .filter(|n| (min..=max).contains(n))
        .ok_or_else(|| Error::invalid(format!("Set {key} to a number from {min} to {max}.")))?;
    value[key] = json!(n);
    Ok(())
}

fn integer(value: &mut Value, key: &str, min: u32, max: u32) -> Result<()> {
    let whole = value[key].as_str().is_none_or(|s| {
        let s = s.trim();
        let s = s.strip_prefix(['+', '-']).unwrap_or(s);
        let (whole, fraction) = s.split_once('.').unwrap_or((s, "0"));
        !fraction.is_empty()
            && fraction.bytes().all(|b| b == b'0')
            && whole
                .split('_')
                .all(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
    });
    let n = number(&value[key])
        .filter(|n| whole && (f64::from(min)..=f64::from(max)).contains(n) && n.fract() == 0.)
        .ok_or_else(|| {
            Error::invalid(format!("Set {key} to a whole number from {min} to {max}."))
        })?;
    value[key] = json!(n as u32);
    Ok(())
}

fn boolean(value: &mut Value, key: &str) -> Result<()> {
    let flag = match value.get(key) {
        None => Some(false),
        Some(Value::Bool(b)) => Some(*b),
        Some(Value::String(s)) => match s.to_ascii_lowercase().as_str() {
            "true" | "1" | "t" | "yes" | "y" | "on" => Some(true),
            "false" | "0" | "f" | "no" | "n" | "off" => Some(false),
            _ => None,
        },
        Some(v) => match v.as_f64() {
            Some(0.) => Some(false),
            Some(1.) => Some(true),
            _ => None,
        },
    };
    let flag = flag.ok_or_else(|| Error::invalid(format!("Set {key} to true or false.")))?;
    value[key] = json!(flag);
    Ok(())
}

fn point(value: &mut Value) -> Result<()> {
    fields(value, &["x", "y"], &[])?;
    decimal(value, "x", 0., 10_000.)?;
    decimal(value, "y", 0., 10_000.)
}

fn selector(value: &mut Value) -> Result<()> {
    if !value.is_object() {
        return Err(Error::invalid("Add a target with a text or an identifier."));
    }
    fields(
        value,
        &["contains"],
        &["text", "identifier", "role", "index"],
    )?;
    for (field, max) in [("text", 1024), ("identifier", 1024), ("role", 64)] {
        if value.get(field).is_some() {
            label(value, field, max)?;
        }
    }
    if value.get("index").is_some() {
        integer(value, "index", 0, 10_000)?;
    }
    boolean(value, "contains")?;
    if value.get("text").is_some() == value.get("identifier").is_some() {
        return Err(Error::invalid(
            "Give the target either a text or an identifier.",
        ));
    }
    if value["contains"] == true && value.get("text").is_none() {
        return Err(Error::invalid(
            "contains needs a text. An identifier must match exactly.",
        ));
    }
    Ok(())
}

pub(crate) fn step(value: &mut Value) -> Result<()> {
    let op = value["op"]
        .as_str()
        .ok_or_else(|| Error::invalid(format!("Set op to {}.", OPERATIONS.join(", "))))?
        .to_owned();
    default(value, "pause_ms", json!(0));
    integer(value, "pause_ms", 0, 3_600_000)?;
    match op.as_str() {
        "tap" | "long_press" => {
            fields(
                value,
                &["op", "pause_ms", "target", "duration", "timeout"],
                &[],
            )?;
            default(value, "duration", json!(0.8));
            default(value, "timeout", json!(4));
            decimal(value, "duration", 0.1, 5.)?;
            decimal(value, "timeout", 0., 30.)?;
            let target = &mut value["target"];
            if target.get("x").is_some() {
                point(target)
            } else {
                selector(target)
            }
        }
        "wait" => {
            fields(value, &["op", "pause_ms", "target", "timeout"], &[])?;
            default(value, "timeout", json!(8));
            decimal(value, "timeout", 0., 30.)?;
            selector(&mut value["target"])
        }
        "swipe" | "scroll" => {
            fields(
                value,
                &["op", "pause_ms"],
                &["direction", "start", "end", "velocity"],
            )?;
            if value.get("velocity").is_some() {
                decimal(value, "velocity", 200., 5000.)?;
            }
            if value.get("direction").is_some() {
                if value.get("start").is_some() || value.get("end").is_some() {
                    return Err(Error::invalid("Choose a direction or two points."));
                }
                choice(value, "direction", &["up", "down", "left", "right"])
            } else {
                let different = || {
                    Error::invalid("Provide a direction or two different points, start and end.")
                };
                if !value["start"].is_object() || !value["end"].is_object() {
                    return Err(different());
                }
                point(&mut value["start"])?;
                point(&mut value["end"])?;
                if value["start"] == value["end"] {
                    return Err(different());
                }
                Ok(())
            }
        }
        "type" => {
            fields(value, &["op", "pause_ms", "text", "sensitive"], &[])?;
            label(value, "text", 1024)?;
            boolean(value, "sensitive")
        }
        "key" => {
            fields(value, &["op", "pause_ms", "key"], &[])?;
            choice(
                value,
                "key",
                &["return", "delete", "space", "back", "home", "recents"],
            )
        }
        "screenshot" => {
            fields(value, &["op", "pause_ms", "format"], &["width"])?;
            default(value, "format", json!("png"));
            if value.get("width").is_some() {
                integer(value, "width", 128, 4096)?;
            }
            choice(value, "format", &["png", "jpeg"])
        }
        "appearance" => {
            fields(value, &["op", "pause_ms", "mode"], &[])?;
            choice(value, "mode", &["dark", "light"])
        }
        "rotate" => {
            fields(value, &["op", "pause_ms", "orientation"], &[])?;
            choice(value, "orientation", &["portrait", "left", "right"])
        }
        "location" => {
            fields(value, &["op", "pause_ms"], &["latitude", "longitude"])?;
            if value.get("latitude").is_some() || value.get("longitude").is_some() {
                decimal(value, "latitude", -90., 90.)?;
                decimal(value, "longitude", -180., 180.)?;
            }
            Ok(())
        }
        "permission" => {
            fields(
                value,
                &["op", "pause_ms", "action", "service", "bundle"],
                &[],
            )?;
            bundle(&value["bundle"])?;
            choice(value, "action", &["grant", "revoke", "reset"])?;
            choice(
                value,
                "service",
                &[
                    "camera",
                    "notifications",
                    "calendar",
                    "contacts",
                    "location",
                    "location-always",
                    "photos",
                    "photos-add",
                    "microphone",
                    "motion",
                    "reminders",
                ],
            )
        }
        _ => Err(Error::invalid(format!(
            "Unknown operation {}. Use {}.",
            quote(&op, 40),
            OPERATIONS.join(", ")
        ))),
    }
}

/// Shared by the client and the local service, which must agree on what a
/// valid test is before one of them reserves a device.
pub(crate) fn plan(mut data: Value) -> Result<Value> {
    fields(
        &mut data,
        &[
            "scenario",
            "pace_ms",
            "canvas",
            "touches",
            "trim_idle",
            "preserve_delays",
        ],
        &[],
    )?;
    default(&mut data, "pace_ms", json!(450));
    integer(&mut data, "pace_ms", 0, 5000)?;
    default(&mut data, "canvas", json!("native"));
    choice(&data, "canvas", &["native", "story", "square", "wide"])?;
    for key in ["touches", "trim_idle", "preserve_delays"] {
        boolean(&mut data, key)?;
    }
    let scenario = &mut data["scenario"];
    fields(scenario, &["version", "steps"], &["bundle"])?;
    default(scenario, "version", json!(1));
    if scenario["version"].is_string() || number(&scenario["version"]) != Some(1.) {
        return Err(Error::invalid("Set version to 1, or leave it out."));
    }
    scenario["version"] = json!(1);
    if let Some(id) = scenario.get("bundle") {
        bundle(id)?;
    }
    let steps = scenario["steps"]
        .as_array_mut()
        .filter(|steps| (1..=200).contains(&steps.len()))
        .ok_or_else(|| Error::invalid("Add 1 to 200 steps to the scenario."))?;
    for (i, action) in steps.iter_mut().enumerate() {
        step(action).map_err(|e| Error::invalid(format!("Step {}. {}", i + 1, e.message)))?;
    }
    Ok(data)
}

impl Recording {
    pub(crate) fn plan(&self, path: &Path, preserve_delays: bool) -> Result<Value> {
        let file = path.display();
        let bytes = fs::read(path).map_err(|e| {
            let reason = e.to_string();
            let reason = reason.split(" (os error").next().unwrap_or_default();
            Error::bad(
                "local_error",
                format!("Cannot read the scenario {file}: {reason}."),
            )
        })?;
        // The parser reports what it expected and where, never the text it read.
        let scenario: Value = serde_json::from_slice(&bytes)
            .map_err(|e| Error::invalid(format!("Invalid JSON in {file}: {e}.")))?;
        plan(json!({
            "scenario":scenario, "pace_ms":self.pace_ms, "canvas":self.canvas,
            "touches":self.touches, "trim_idle":self.trim_idle, "preserve_delays":preserve_delays,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn live_and_detach_are_refused_away_from_a_local_profile() {
        let check = |options: &[&str]| {
            let run = ["tapirun", "run", "--app", "A.app", "--scenario", "s.json"];
            let args = Args::try_parse_from(run.iter().chain(options)).unwrap();
            let crate::Command::Journey(Command::Run(run)) = &args.command else {
                panic!("expected run")
            };
            run.check(&args).map_err(|e| (e.code, e.status))
        };
        let usage = Err(("usage".to_owned(), 400));
        for flag in ["--live", "--detach"] {
            assert_eq!(check(&[flag]), usage);
            assert_eq!(check(&[flag, "--url", "https://example.invalid"]), usage);
            assert_eq!(check(&[flag, "--guest", "/guest"]), usage);
            assert_eq!(check(&[flag, "--local-profile", "default"]), Ok(()));
        }
        assert_eq!(check(&["--url", "https://example.invalid"]), Ok(()));
    }
    fn refused(action: Value) -> String {
        let error = plan(json!({"scenario":{"steps":[{"op":"screenshot"}, action]}}))
            .err()
            .unwrap();
        assert_eq!(
            (error.code.as_str(), error.status),
            ("invalid_arguments", 400)
        );
        error.message
    }

    #[test]
    fn scenario_errors_quote_names_and_list_what_is_valid() {
        for (action, expected) in [
            (
                json!({"op":"tapp"}),
                "Step 2. Unknown operation “tapp”. Use tap, long_press, wait, swipe, scroll, type, key, screenshot, appearance, rotate, location, permission.",
            ),
            (
                json!({"op":"type","txt":"a"}),
                "Step 2. Unknown field “txt”. Use op, pause_ms, text, sensitive.",
            ),
            (
                json!({"op":"wait","target":{"label":"a"}}),
                "Step 2. Unknown field “label”. Use contains, text, identifier, role, index.",
            ),
            (
                json!({"op":"tap"}),
                "Step 2. Add a target with a text or an identifier.",
            ),
            (
                json!({"op":"wait","target":{"text":"a"},"timeout":31}),
                "Step 2. Set timeout to a number from 0 to 30.",
            ),
            (
                json!({"op":"screenshot","width":1.5}),
                "Step 2. Set width to a whole number from 128 to 4096.",
            ),
            (
                json!({"op":"key","key":"enter"}),
                "Step 2. Set key to return, delete, space, back, home, recents.",
            ),
            (
                json!({"op":"swipe"}),
                "Step 2. Provide a direction or two different points, start and end.",
            ),
        ] {
            assert_eq!(refused(action), expected);
        }
        for op in OPERATIONS {
            assert!(!refused(json!({"op":op,"other":1})).contains("Unknown operation"));
        }
        // A typed value stays out of the message, whichever field is wrong.
        for action in [
            json!({"op":"type","text":["hunter2"]}),
            json!({"op":"type","text":"hunter2","sensitive":"hunter2"}),
            json!({"op":"type","text":"hunter2","pause_ms":"hunter2"}),
        ] {
            assert!(!refused(action).contains("hunter2"));
        }
        let long = refused(json!({"op":format!("a\u{1b}{}", "b".repeat(90))}));
        assert!(long.contains(&format!("“a {}…”", "b".repeat(38))), "{long}");
    }

    #[test]
    fn file_errors_give_the_path_and_the_position_in_json() {
        let dir = tempfile::tempdir().unwrap();
        let load = |name: &str| {
            let recording = Recording {
                pace_ms: 450,
                canvas: "native".into(),
                touches: false,
                trim_idle: false,
            };
            let error = recording.plan(&dir.path().join(name), false).err().unwrap();
            (error.code, error.message)
        };
        let at = |name: &str| dir.path().join(name).display().to_string();
        assert_eq!(
            load("missing.json"),
            (
                "local_error".into(),
                format!(
                    "Cannot read the scenario {}: No such file or directory.",
                    at("missing.json")
                )
            )
        );
        fs::write(
            dir.path().join("bad.json"),
            "{\n  \"steps\": [\"hunter2\"\n}",
        )
        .unwrap();
        assert_eq!(
            load("bad.json"),
            (
                "invalid_arguments".into(),
                format!(
                    "Invalid JSON in {}: expected `,` or `]` at line 3 column 1.",
                    at("bad.json")
                )
            )
        );
        for (name, code) in [
            ("No.app", "invalid_app"),
            ("no.zip", "invalid_app"),
            ("no.apk", "invalid_apk"),
        ] {
            let path = dir.path().join(name);
            let error = mobile::prepare_install(Some(&path), None).err().unwrap();
            assert_eq!((error.code.as_str(), error.status), (code, 400));
            assert_eq!(
                error.message,
                format!("Application not found: {}.", path.display())
            );
        }
    }
}
