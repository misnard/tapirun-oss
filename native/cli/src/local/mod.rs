//! Single-binary mobile service. The historical controller, guest setup and
//! their service directories are deliberately outside this profile.
mod admission;
pub(crate) mod agent;
mod capture;
mod device;
mod fleet;
mod live;
pub(crate) mod mission;
mod operator;
mod profile;
mod proof;
mod service;
mod ui;

use crate::{Args, Client, Error, Result, client as transport};
use clap::Subcommand;
use serde_json::{Value, json};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Subcommand)]
pub enum Command {
    /// Check the tools on this machine and start the local service. Run this first.
    #[command(display_order = 1)]
    Setup(profile::Setup),
    /// Test the bundled Sentiers app, to see a complete run and its report.
    #[command(display_order = 2)]
    Demo(mission::Demo),
    /// Watch a session in the browser, read-only. Prints an address and a one-time code.
    #[command(display_order = 4)]
    Live {
        /// Show a second session side by side.
        #[arg(long, value_name = "SESSION")]
        alongside: Option<String>,
        /// Close the session's Live views instead of opening one.
        #[arg(long)]
        revoke: bool,
    },
    /// Follow a run, check its results, or manage the local service.
    #[command(subcommand, display_order = 5)]
    Local(Local),
    /// Lend the devices of another machine to a private controller.
    #[command(subcommand, display_order = 90)]
    Worker(fleet::Worker),
    /// Manage prepared Sentiers devices, so the demo starts faster.
    #[command(subcommand, display_order = 91)]
    Template(mission::Template),
    #[command(hide = true)]
    LocalDaemon,
    #[cfg(target_os = "macos")]
    #[command(hide = true)]
    LocalDisplay,
}

#[derive(Subcommand)]
pub enum Local {
    /// Show whether the service is running, its address and its free slots.
    Status,
    /// Print an address and a one-time code to see every session in the browser.
    Console {
        /// Sign everyone out of the console.
        #[arg(long)]
        revoke: bool,
        /// Explicitly grant project management for this browser session.
        #[arg(long, conflicts_with = "revoke", hide = !cfg!(feature = "console-web"))]
        admin: bool,
    },
    /// Stop the service. Results stay on disk.
    Stop,
    /// Remove the service credentials and the agent entry. Results stay on disk.
    Uninstall,
    /// Compile the Sentiers demo app with the SDK on this machine.
    BuildDemo {
        /// Platform to compile for.
        #[arg(long,value_parser=["ios","android"])]
        provider: String,
        /// Let Gradle download missing Android dependencies.
        #[arg(long)]
        allow_downloads: bool,
    },
    /// Check the saved files of a mission and print its result. Works offline.
    Review {
        /// Mission ID. Uses the last mission if omitted.
        id: Option<String>,
    },
    /// Wait for a mission to finish and print its result.
    Follow {
        /// Mission or session ID.
        id: String,
    },
    /// Allow or block Live for this project. 'off' also closes open views.
    Live {
        /// Whether Live is available.
        #[arg(value_parser=["on","off"])]
        mode: String,
    },
}

impl Command {
    pub fn execute(&self, args: &Args) -> Result<Option<Value>> {
        let root = profile::root(args)?;
        let result = match self {
            Self::Setup(options) => profile::setup(&root, options)?,
            Self::LocalDaemon => {
                service::serve(root)?;
                return Ok(None);
            }
            #[cfg(target_os = "macos")]
            Self::LocalDisplay => {
                capture::display()?;
                return Ok(None);
            }
            Self::Local(Local::Status) => profile::status(&root)?,
            Self::Local(Local::Console { revoke, admin }) => {
                let c = client(args)?;
                if *revoke {
                    c.delete("local/console")?
                } else {
                    let endpoint = if *admin {
                        "local/console/admin"
                    } else {
                        "local/console"
                    };
                    let mut data = c.post(endpoint, Value::Null)?;
                    data["url"] = json!(format!("{}/console", c.origin));
                    data
                }
            }
            Self::Local(Local::Stop) => profile::stop(&root, false)?,
            Self::Local(Local::Uninstall) => profile::stop(&root, true)?,
            Self::Local(Local::BuildDemo {
                provider,
                allow_downloads,
            }) => {
                profile::Config::read(&root)?;
                device::sample::build(&root, provider, *allow_downloads)?
            }
            Self::Local(Local::Review { id }) => proof::review(&root, id.as_deref())
                .map_err(|e| unknown(e, &root, id.as_deref(), args))?,
            Self::Local(Local::Follow { id }) => {
                let c = client(args)?;
                let result =
                    mission::follow(&c, id).map_err(|e| unknown(e, &root, Some(id), args))?;
                // An interactive session has a receipt instead of a mission.
                if result["runs"].is_null()
                    && let Some(name) = result["report"]["name"].as_str()
                {
                    let files = root.join("results").join(id).join("files");
                    eprintln!("Report · {}", files.join(name).display());
                }
                result
            }
            Self::Local(Local::Live { mode }) => {
                client(args)?.post("local/policy", json!({"live":mode=="on"}))?
            }
            Self::Worker(cmd) => cmd.run(&root)?,
            Self::Demo(cmd) => cmd.run(&client(args)?, args)?,
            Self::Template(cmd) => cmd.run(&client(args)?)?,
            Self::Live { alongside, revoke } => {
                let c = client(args)?;
                let sid = args.session.clone().or_else(|| c.selected(None).ok());
                if *revoke {
                    let sid = sid.ok_or_else(|| Error::invalid("Select a session to revoke."))?;
                    c.delete(&format!("local/viewers/{}", crate::session_id(&sid)?))?
                } else {
                    viewer(&c, sid.as_deref(), alongside.as_deref())?
                }
            }
        };
        Ok(Some(result))
    }
}

/// Explain a mission this profile has no record of. The code still tells a
/// malformed ID from an absent one, and damaged evidence keeps its own error.
fn unknown(mut error: Error, root: &Path, id: Option<&str>, args: &Args) -> Error {
    let record = format!("{}.json", id.unwrap_or("latest"));
    if matches!(error.code.as_str(), "session_required" | "not_found")
        && !root.join("missions").join(record).is_file()
    {
        let profile = args
            .local_profile
            .as_ref()
            .filter(|p| p.as_os_str() != "default")
            .map_or_else(String::new, |p| format!("--local-profile {} ", p.display()));
        error.message = match id {
            Some(id) => format!(
                "Unknown mission {}. List missions with 'tapirun {profile}mission list'.",
                crate::quote(id, 40)
            ),
            None => {
                format!("No mission in this profile yet. Start one with 'tapirun {profile}demo'.")
            }
        };
    }
    error
}

pub(crate) fn viewer(c: &Client, sid: Option<&str>, other: Option<&str>) -> Result<Value> {
    let mut ids = Vec::new();
    for id in [sid, other].into_iter().flatten() {
        ids.push(crate::session_id(id)?);
    }
    let mut response = c.post("local/viewers", json!({"sessions":ids}))?;
    response["url"] = json!(format!("{}/live", c.origin));
    Ok(response)
}

/// Same wording for every command that opens Live. The test never depends on it.
pub(crate) fn announce(live: &Value) {
    if let (Some(url), Some(code)) = (live["url"].as_str(), live["code"].as_str()) {
        eprintln!("Live · {url} · code {code} (120 s, one use)");
    } else {
        eprintln!("Live unavailable. The test continues.");
    }
}

/// Create an interactive session and report its progress until it is ready.
pub(crate) fn open_session(c: &Client, spec: &Value, key: Option<&str>) -> Result<Value> {
    let mut watch = None;
    let sid = mission::reserve(c, spec, key, |sid| {
        watch = Some(mission::Watch::start(c, sid, 0));
    });
    drop(watch);
    let sid = sid?;
    c.remember(&sid)?;
    c.get(&format!("sessions/{sid}"))
}

/// Client and service both call this before any device is reserved.
pub(crate) fn verify_app(file: &mut File, android: bool, scenario: &Value) -> Result<String> {
    let bundle = crate::mcp::verified_bundle(file, android)?;
    device::bundle(&bundle, android)?;
    if let Some(expected) = scenario["bundle"].as_str()
        && expected != bundle
    {
        return Err(conflict(
            "wrong_application",
            &format!("The scenario targets {expected}, but the app is {bundle}."),
        ));
    }
    Ok(bundle)
}

/// Whether setup already ran for the selected or default profile.
pub fn installed(args: &Args) -> bool {
    profile::root(args).is_ok_and(|root| root.join("local.json").is_file())
}

pub fn client(args: &Args) -> Result<Client> {
    profile::connect(&profile::root(args)?)
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}
fn random<const N: usize>() -> Result<String> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes)
        .map_err(|_| Error::new("random_failed", "Secure random unavailable.", 503))?;
    Ok(tapirun_artifact::hex(&bytes))
}
fn id() -> Result<String> {
    random::<16>()
}
fn key() -> Result<String> {
    random::<32>()
}
fn invalid() -> Error {
    Error::new(
        "invalid_request",
        "Check the requested fields and values.",
        422,
    )
}
fn missing() -> Error {
    Error::new("not_found", "Resource not available in this profile.", 404)
}
fn conflict(code: &str, message: &str) -> Error {
    Error::new(code, message, 409)
}
fn busy() -> Error {
    Error::new(
        "capacity",
        "No free slot. Check capacity or request a bounded wait.",
        429,
    )
}

fn read_json(path: &Path) -> Result<Value> {
    if path.is_symlink() || !path.is_file() {
        return Err(missing());
    }
    serde_json::from_slice(&std::fs::read(path)?)
        .map_err(|_| Error::bad("invalid_state", "Invalid local record."))
}
fn private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    let props = path.symlink_metadata()?;
    if !props.is_dir()
        || props.uid() != rustix::process::getuid().as_raw()
        || props.mode() & 0o077 != 0
    {
        return Err(Error::bad(
            "profile_permissions",
            "Choose an owned, private directory (0700).",
        ));
    }
    Ok(())
}
fn store(path: &Path, value: &Value) -> Result<()> {
    transport::store(path, value)
}
fn digest(data: impl AsRef<[u8]>) -> String {
    use sha2::{Digest, Sha256};
    tapirun_artifact::hex(&Sha256::digest(data))
}
fn safe_name(name: &str) -> bool {
    name.len() <= 64
        && !name.is_empty()
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

#[cfg(test)]
mod fixture;
#[cfg(test)]
mod tests;
