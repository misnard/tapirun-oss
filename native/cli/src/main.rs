//! Native Tapirun client. Only the argument parser may select Python. No
//! network outcome, including a lost receipt, can re-dispatch the command.
#![forbid(unsafe_code)]
mod app;
mod client;
mod cloud;
mod doctor;
mod download;
mod enrollment;
mod journey;
mod local;
mod mcp;
mod mission;
mod mobile;
mod project;
mod prompt;
mod replay_link;
mod tool;
mod vm;

use clap::{CommandFactory, Parser, Subcommand};
use client::{Client, json_response, session_id};
use reqwest::Method;
use serde_json::{Value, json};
use std::env;
use std::ffi::OsString;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};

type Result<T> = std::result::Result<T, Error>;

// A disposable run must release its session even on Ctrl-C. Keep the
// transport usable for cleanup once the interrupted operation returns.
static INTERRUPTED: LazyLock<Arc<AtomicBool>> = LazyLock::new(Default::default);

fn interrupted() -> Result<()> {
    if INTERRUPTED.load(Ordering::Relaxed) {
        return Err(Error::bad(
            "interrupted",
            "Interrupted. Check session list and artifacts before retrying.",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct Error {
    code: String,
    message: String,
    status: u16,
}

impl Error {
    fn new(code: impl Into<String>, message: impl Into<String>, status: u16) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            status,
        }
    }
    fn bad(code: &str, message: impl Into<String>) -> Self {
        Self::new(code, message, 400)
    }
    fn invalid(message: impl Into<String>) -> Self {
        Self::bad("invalid_arguments", message)
    }
    fn invalid_response(message: impl Into<String>) -> Self {
        Self::new("invalid_response", message, 502)
    }
    fn interrupted(timeout: bool) -> Self {
        Self::new(
            if timeout {
                "network_timeout"
            } else {
                "connection_interrupted"
            },
            "Connection interrupted. The server may have completed the command. Inspect the session before retrying.",
            504,
        )
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::bad("local_error", err.to_string())
    }
}
impl From<reqwest::Error> for Error {
    fn from(err: reqwest::Error) -> Self {
        if err.is_connect() && !err.is_timeout() {
            Self::new(
                "connection_failed",
                "Cannot reach the host. Check the daemon, URL and SSH tunnel.",
                503,
            )
        } else {
            Self::interrupted(err.is_timeout())
        }
    }
}

#[derive(Parser)]
#[command(
    version,
    about = "Tapirun runs a scripted test of your iOS or Android app on a temporary simulator or emulator.",
    after_help = "Commands for a hosted controller or a VM still work, but are not listed here.",
    args_override_self = true,
    next_display_order = 10
)]
struct Args {
    /// Print one line of JSON on stdout, for errors too.
    #[arg(long, global = true, help_heading = "Global options")]
    json: bool,
    /// Use the Tapirun server at this address instead of a local profile.
    #[arg(long, global = true, help_heading = "Global options")]
    url: Option<String>,
    /// Use the enrolled guest workspace and its restricted tools.
    #[arg(long, global = true, hide = true)]
    guest: Option<PathBuf>,
    /// Local profile to use, by name or absolute directory [default: default].
    #[arg(long, global = true, conflicts_with_all = ["url", "guest"], help_heading = "Global options")]
    local_profile: Option<PathBuf>,
    /// Session ID to use instead of the last one created.
    #[arg(long, global = true, help_heading = "Global options")]
    session: Option<String>,
    /// Do not download recordings and captures.
    #[arg(long, global = true, help_heading = "Global options")]
    no_download: bool,
    /// Where to save the downloaded file.
    #[arg(short, long, global = true, help_heading = "Global options")]
    output: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(flatten)]
    Local(local::Command),
    #[command(flatten)]
    Cloud(cloud::Command),
    #[command(flatten)]
    Mobile(mobile::Command),
    #[command(flatten)]
    Journey(journey::Command),
    #[command(flatten)]
    Enrollment(enrollment::Command),
    /// Serve Tapirun to a coding agent over stdio (MCP). Your agent starts this command.
    #[command(display_order = 6)]
    Mcp {
        /// Serve the eight tools that test an app with the local profile.
        #[arg(long, conflicts_with_all = ["guest", "url"])]
        mobile: bool,
        /// Retained for compatibility. The built-in catalog is now the default.
        #[arg(long, hide = true)]
        native: bool,
        /// Default observation time for MCP mission calls (seconds).
        #[arg(long, default_value_t = 40, hide = true)]
        mission_wait: i64,
    },
    /// Run the authorized VM welcome check and verify its retained file.
    #[command(hide = true)]
    FirstResult,
    /// Control a private Linux VM.
    #[command(subcommand, hide = true)]
    Vm(vm::Command),
    /// Start a command in the VM and wait for its result.
    #[command(hide = true)]
    Exec {
        id: String,
        line: String,
        #[arg(long, default_value_t = 60)]
        timeout: u32,
    },
    /// List or download the recordings, captures and reports of a session.
    #[command(subcommand)]
    Artifacts(Artifacts),
    /// Authenticate with a private token file or with stdin.
    #[command(hide = true)]
    Login {
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
    /// Forget the saved server credentials.
    #[command(hide = true)]
    Logout,
    /// Generate a private organization key and print its fingerprint.
    #[command(hide = true)]
    Keygen { path: PathBuf },
}

#[derive(Subcommand)]
enum Artifacts {
    /// Inspect, explicitly create or revoke a Cloud mobile replay link.
    #[command(hide = true)]
    Replay(replay_link::Manage),
    /// List the files of the selected session.
    List {
        #[arg(long, hide = true)]
        kind: Option<String>,
        #[arg(long, default_value = "", hide = true)]
        search: String,
        #[arg(long, default_value_t = 200, hide = true)]
        limit: i32,
    },
    /// Download a file from the library of a hosted controller.
    #[command(hide = true)]
    Download { id: String },
    /// Download one file of the selected session.
    Get {
        /// File name, as shown by 'tapirun artifacts list'.
        name: String,
    },
    /// Create a temporary link to a file.
    #[command(hide = true)]
    Share {
        name: String,
        #[arg(long, default_value="local", value_parser=["local","s3","r2"])]
        target: String,
        #[arg(long, default_value_t = 900)]
        expires: u32,
    },
}

impl Artifacts {
    fn execute(&self, client: &Client, args: &Args, legacy_name: bool) -> Result<Value> {
        let selected = args.session.clone().or_else(|| client.session_env());
        match self {
            Self::Replay(command) => return command.execute(client),
            Self::Download { id } => {
                let path = download::retrieve(client, session_id(id)?, args.output.as_deref())?;
                return Ok(json!({"path":path}));
            }
            Self::List {
                kind,
                search,
                limit,
            } if kind.is_some() || !search.is_empty() || (!legacy_name && selected.is_none()) => {
                let mut req = client
                    .request(Method::GET, "artifacts")
                    .query(&[("q", search)])
                    .query(&[("limit", limit)]);
                if let Some(sid) = selected.as_deref() {
                    req = req.query(&[("session", session_id(sid)?)]);
                }
                if let Some(kind) = kind {
                    req = req.query(&[("kind", kind)]);
                }
                match json_response(req) {
                    // Older hosts only have per-session libraries.
                    Err(e)
                        if matches!(e.status, 404 | 405) && kind.is_none() && search.is_empty() => {
                    }
                    result => return result,
                }
            }
            _ => {}
        }
        let sid = client.selected(args.session.as_deref())?;
        match self {
            Self::List { .. } => client.get(&format!("sessions/{sid}/artifacts")),
            Self::Get { name } => {
                let path = download::download(
                    client,
                    &sid,
                    client::file_name(name)?,
                    args.output.as_deref(),
                    None,
                )?;
                Ok(json!({"path": path}))
            }
            Self::Share {
                name,
                target,
                expires,
            } => share(client, &sid, name, target, *expires),
            Self::Download { .. } | Self::Replay(_) => unreachable!(),
        }
    }
}

fn share(client: &Client, sid: &str, name: &str, target: &str, expires: u32) -> Result<Value> {
    if !(1..=86400).contains(&expires) {
        return Err(Error::invalid("Invalid URL lifetime."));
    }
    let name = client::file_name(name)?;
    let mut value = client.post(
        &format!("sessions/{sid}/artifacts/{name}/share"),
        json!({"target":target,"expires":expires}),
    )?;
    if value["target"] == "local" {
        let path = value["url"]
            .as_str()
            .ok_or_else(|| Error::invalid_response("Invalid local URL."))?;
        value["url"] = Value::String(format!("{}{path}", client.origin));
    }
    Ok(value)
}

fn save_media(client: &Client, args: &Args, sid: &str, value: Value) -> Result<Value> {
    if args.no_download {
        return Ok(value);
    }
    save_files(client, args.output.as_ref(), sid, value)
}

fn save_files(
    client: &Client,
    output: Option<&PathBuf>,
    sid: &str,
    mut value: Value,
) -> Result<Value> {
    let keys: &[&str] = if value.get("video").is_some() {
        &["video", "thumbnail", "actions", "metadata"]
    } else if value.get("artifact").is_some() {
        &["artifact"]
    } else {
        return Ok(value);
    };
    let mut files = json!({});
    for (index, &key) in keys.iter().enumerate() {
        let name = client::file_name(value[key]["name"].as_str().unwrap_or_default())?;
        let path = output.map(|dest| {
            if index > 0 && !dest.is_dir() {
                dest.with_file_name(name)
            } else {
                dest.clone()
            }
        });
        let hash = if key == "video" {
            value["sha256"].as_str()
        } else {
            None
        };
        files[key] = json!(download::download(
            client,
            sid,
            name,
            path.as_deref(),
            hash
        )?);
    }
    value["local"] = files;
    Ok(value)
}

fn python() -> Option<PathBuf> {
    let binary = env::current_exe().ok()?;
    let bin = binary.parent()?;
    if !bin.ends_with("bin") || !bin.parent()?.join("pyvenv.cfg").is_file() {
        return None;
    }
    let python = bin.join("python");
    python.is_file().then_some(python)
}

fn delegate(name: &str, argv: &[OsString]) -> Result<Value> {
    let python = python().ok_or_else(|| {
        Error::bad(
            "dependency",
            "This operation requires the Tapirun Python installation alongside the native client.",
        )
    })?;
    let err = std::process::Command::new(python)
        .args([
            "-IB",
            "-c",
            "import sys; sys.argv.pop(0); from ios_replay.cli import main; sys.exit(main())",
            name,
        ])
        .args(&argv[1..])
        .exec();
    Err(err.into())
}

// Match argparse's first pass over global flags. In particular "vm exec"
// has a trailing argument vector where Clap otherwise passes flags through.
// Everything after an explicit "--" belongs to the guest.
fn global_options(argv: &[OsString]) -> (Vec<&OsString>, usize, bool) {
    let mut flags = vec![&argv[0]];
    let mut rest = Vec::new();
    let mut words = argv[1..].iter();
    while let Some(word) = words.next() {
        if word == "--" {
            rest.push(word);
            rest.extend(words);
            break;
        }
        let value = word.to_str().unwrap_or_default();
        let (option, inline) = value
            .split_once('=')
            .map_or((value, false), |(key, _)| (key, true));
        match option {
            "--json" | "--no-download" => flags.push(word),
            "--session" | "--url" | "--guest" | "--local-profile" | "--output" | "-o" => {
                flags.push(word);
                if !inline && let Some(next) = words.next() {
                    flags.push(next);
                }
            }
            _ => rest.push(word),
        }
    }
    // The installed Python parser does not recognize replay sharing. Its
    // help and usage errors must neither hide these options nor echo input.
    let native = match rest.first().and_then(|v| v.to_str()) {
        Some(
            "run" | "setup" | "demo" | "live" | "local" | "template" | "local-daemon"
            | "local-display",
        ) => true,
        Some("worker") => matches!(
            rest.get(1).and_then(|v| v.to_str()),
            Some("join" | "invite" | "detach" | "listen" | "build-demo")
        ),
        Some("mcp") => rest.iter().any(|v| **v == "--mobile"),
        Some("artifacts") => matches!(
            rest.get(1).and_then(|v| v.to_str()),
            Some("replay" | "--help" | "-h")
        ),
        _ => false,
    };
    let own = flags.len();
    flags.extend(rest);
    let local = flags.iter().any(|v| {
        v.to_str()
            .is_some_and(|s| s == "--local-profile" || s.starts_with("--local-profile="))
    });
    (flags, own, native || local)
}

/// Quote outside text on one short line, without terminal control sequences.
fn quote(text: &str, limit: usize) -> String {
    let mut chars = text.chars().map(|c| if c.is_control() { ' ' } else { c });
    let short = chars.by_ref().take(limit).collect::<String>();
    let more = if chars.next().is_some() { "…" } else { "" };
    format!("“{short}{more}”")
}

/// Name the wrong option or command. A value or an extra word can be a secret
/// typed in the wrong place, so neither is ever repeated.
fn usage(name: &str, words: &[&OsString], err: &clap::Error) -> Error {
    use clap::error::{ContextKind as Kind, ContextValue as Context, ErrorKind};
    use std::error::Error as _;
    let list = |kind| match err.get(kind) {
        Some(Context::String(s)) => vec![s.clone()],
        Some(Context::Strings(all)) => all.clone(),
        _ => Vec::new(),
    };
    let mut command = Args::command();
    let mut path = name.to_owned();
    for word in words.iter().filter_map(|w| w.to_str()) {
        if let Some(next) = command.find_subcommand(word) {
            path = format!("{path} {word}");
            command = next.clone();
        }
    }
    let arg = list(Kind::InvalidArg).join(", ");
    let mut message = match err.kind() {
        ErrorKind::InvalidSubcommand => {
            let word = list(Kind::InvalidSubcommand).concat();
            format!("Unknown command {}.", quote(&word, 40))
        }
        ErrorKind::UnknownArgument if arg.starts_with('-') => {
            format!("Unknown option {}.", quote(&arg, 40))
        }
        ErrorKind::UnknownArgument => "Unexpected extra argument.".into(),
        ErrorKind::MissingRequiredArgument => {
            // The group of 'run' also lists an option left out of the help.
            format!("Missing {}.", arg.replace("|--product <PRODUCT>", ""))
        }
        ErrorKind::ArgumentConflict => {
            format!(
                "{arg} cannot be used with {}.",
                list(Kind::PriorArg).join(", ")
            )
        }
        ErrorKind::TooManyValues => format!("{arg} takes no value."),
        ErrorKind::TooFewValues | ErrorKind::WrongNumberOfValues => {
            format!("Missing value for {arg}.")
        }
        ErrorKind::InvalidValue if list(Kind::InvalidValue).concat().is_empty() => {
            format!("Missing value for {arg}.")
        }
        ErrorKind::InvalidValue => format!("Invalid value for {arg}."),
        // Only the parsers of numbers and sizes give a reason. It never quotes text.
        ErrorKind::ValueValidation => match err.source() {
            Some(reason) => {
                let reason = reason.to_string();
                format!("Invalid value for {arg}: {}.", reason.trim_end_matches('.'))
            }
            None => format!("Invalid value for {arg}."),
        },
        ErrorKind::MissingSubcommand | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            // A global option at the end of the line took the command as its value.
            if command.has_subcommands() {
                "Choose a command.".into()
            } else {
                "The last option needs a value.".into()
            }
        }
        _ => "Invalid arguments.".into(),
    };
    let allowed = list(Kind::ValidValue);
    if !allowed.is_empty() {
        message.push_str(&format!(" Use {}.", allowed.join(", ")));
    }
    // Clap puts its best guess last. A command left out of the help is no help.
    let similar = [
        Kind::SuggestedSubcommand,
        Kind::SuggestedArg,
        Kind::SuggestedValue,
    ]
    .into_iter()
    .find_map(|kind| list(kind).pop())
    .filter(|s| command.find_subcommand(s).is_none_or(|c| !c.is_hide_set()));
    if let Some(similar) = similar {
        message.push_str(&format!(" Did you mean {similar}?"));
    }
    Error::bad("usage", format!("{message} See {path} --help."))
}

fn run(name: &str, argv: &[OsString]) -> Result<Option<Value>> {
    if argv.len() == 2 && argv[1] == "--version" {
        println!("{} {}", name, env!("CARGO_PKG_VERSION"));
        return Ok(None);
    }
    let (ordered, own, native) = global_options(argv);
    let flags = argv.iter().take_while(|arg| *arg != "--");
    if !native && python().is_some() && flags.clone().any(|arg| arg == "--help" || arg == "-h") {
        return delegate(name, argv).map(Some);
    }
    let mut args = match Args::try_parse_from(&ordered) {
        Ok(args) => args,
        Err(err) if !err.use_stderr() => {
            print!("{err}");
            return Ok(None);
        }
        Err(_) if !native && python().is_some() => return delegate(name, argv).map(Some),
        Err(err) => return Err(usage(name, &ordered[own..], &err)),
    };
    if let Command::Local(cmd) = &args.command {
        if args.guest.is_some() || args.url.is_some() {
            return Err(Error::invalid(
                "Use a local profile or a private controller invitation.",
            ));
        }
        return cmd.execute(&args);
    }
    if args.local_profile.is_some()
        && matches!(
            args.command,
            Command::Login { .. } | Command::Logout | Command::Enrollment(_)
        )
    {
        return Err(Error::invalid(
            "A local profile uses its own credentials. Use setup to configure it.",
        ));
    }
    if let Command::Enrollment(cmd) = &args.command {
        return cmd.execute(&args).map(Some);
    }
    // After a plain setup, the default profile is the only host there is. Any
    // setting of the historical client keeps its own lookup and errors.
    if args.local_profile.is_none()
        && args.url.is_none()
        && args.guest.is_none()
        && matches!(
            args.command,
            Command::Cloud(_) | Command::Mobile(_) | Command::Journey(_) | Command::Artifacts(_)
        )
        && !client::configured()
        && local::installed(&args)
    {
        args.local_profile = Some("default".into());
    }
    if let Command::Journey(journey::Command::Run(run)) = &args.command {
        run.check(&args)?;
    }
    let url = args.url.as_deref();
    let guest = args
        .guest
        .as_deref()
        .map(|root| mcp::guest::activate(root, url))
        .transpose()?;
    let login_url = guest.as_ref().map(|c| c.origin.clone());
    let load_client = || match guest {
        Some(client) => Ok(client),
        None if args.local_profile.is_some()
            || matches!(args.command, Command::Mcp { mobile: true, .. }) =>
        {
            local::client(&args)
        }
        None => Client::load(args.url.as_deref()),
    };
    match &args.command {
        Command::Login { token_file } => {
            return client::login(
                login_url.as_deref().or(url),
                token_file.as_deref(),
                args.guest.as_deref(),
            )
            .map(Some);
        }
        Command::Mcp {
            mission_wait,
            mobile,
            ..
        } => {
            mcp::serve(load_client()?.session_local(), name, *mission_wait, *mobile)?;
            return Ok(None);
        }
        Command::Logout => return client::logout(args.guest.as_deref()).map(Some),
        Command::Keygen { path } => return client::keygen(path).map(Some),
        Command::Cloud(cmd)
            if args.local_profile.is_none() && cmd.delegated(args.json, python().is_some()) =>
        {
            return delegate(name, argv).map(Some);
        }
        Command::Cloud(cloud::Command::Doctor { local: true, .. })
        | Command::Journey(journey::Command::Run(_)) => {
            for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
                signal_hook::flag::register(signal, Arc::clone(&INTERRUPTED))?;
            }
            interrupted()?;
            if let Command::Cloud(cloud::Command::Doctor { provider, .. }) = &args.command {
                let info = doctor::check(provider.as_deref());
                interrupted()?;
                return info.map(Some);
            }
        }
        _ => {}
    }
    let client = load_client()?;
    let result = match &args.command {
        Command::FirstResult => mcp::pilot::run(&client, args.output.as_deref()),
        Command::Cloud(cmd) => cmd.execute(&client, &args),
        Command::Mobile(cmd) => cmd.execute(&client, &args),
        Command::Journey(cmd) => cmd.execute(&client, &args),
        Command::Vm(cmd) => cmd.execute(&client, &client.selected(args.session.as_deref())?),
        Command::Exec { id, line, timeout } => vm::shell(&client, session_id(id)?, line, *timeout),
        Command::Artifacts(cmd) => cmd.execute(&client, &args, name == "ios-replay"),
        _ => unreachable!(),
    }?;
    Ok(Some(result))
}

fn main() -> ExitCode {
    let argv: Vec<_> = env::args_os().collect();
    let name = if Path::new(&argv[0])
        .file_name()
        .is_some_and(|s| s == "ios-replay" || s == "ios-replay-native")
    {
        "ios-replay"
    } else {
        "tapirun"
    };
    let compact = argv.iter().any(|s| s == "--json");
    match run(name, &argv) {
        Ok(value) => {
            if let Some(value) = value {
                let failed = value["verified"].is_number()
                    && value["runs"].is_array()
                    && (value["passed"] == false
                        || value["complete"] == false
                        || value["clean"] == false);
                if compact {
                    println!("{value}");
                } else {
                    println!("{value:#}");
                }
                if failed {
                    return ExitCode::FAILURE;
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            let value = json!({"error":{"code":err.code,"message":err.message}});
            if compact {
                println!("{value}");
            } else {
                eprintln!("{value}");
            }
            ExitCode::from(if matches!(err.status, 400 | 422) {
                2
            } else {
                1
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_supports_both_positions_for_global_options() {
        Args::command().debug_assert();
        let args =
            Args::try_parse_from(["tapirun", "--json", "session", "show", "--session", "id"])
                .unwrap();
        assert!(args.json);
        assert_eq!(args.session.as_deref(), Some("id"));
        let args = Args::try_parse_from(["ios-replay", "artifacts", "list", "--json"]).unwrap();
        assert!(args.json);
    }
    fn message(line: &str) -> String {
        let argv = line.split(' ').map(OsString::from).collect::<Vec<_>>();
        let (words, own, _) = global_options(&argv);
        let error = Args::try_parse_from(&words).err().unwrap();
        let error = usage("tapirun", &words[own..], &error);
        assert_eq!((error.code.as_str(), error.status), ("usage", 400));
        error.message
    }

    #[test]
    fn usage_errors_name_the_mistake_and_never_repeat_a_value() {
        for (line, expected) in [
            ("tapirun", "Choose a command. See tapirun --help."),
            (
                "tapirun start",
                "Unknown command “start”. See tapirun --help.",
            ),
            (
                "tapirun local folow x",
                "Unknown command “folow”. Did you mean follow? See tapirun local --help.",
            ),
            (
                "tapirun --local-profile demo run --vidoe x",
                "Unknown option “--vidoe”. Did you mean --video? See tapirun run --help.",
            ),
            (
                "tapirun run --app A.app",
                "Missing --scenario <SCENARIO>. See tapirun run --help.",
            ),
            (
                "tapirun run --scenario s.json",
                "Missing <--app <APP>|--project <PROJECT>>. See tapirun run --help.",
            ),
            (
                "tapirun demo --provider SECRET",
                "Invalid value for --provider <PROVIDER>. Use ios, android, both. See tapirun demo --help.",
            ),
            (
                "tapirun setup --slots 9",
                "Invalid value for --slots <SLOTS>: 9 is not in 1..=4. See tapirun setup --help.",
            ),
            (
                "tapirun live --session",
                "The last option needs a value. See tapirun live --help.",
            ),
            (
                "tapirun providers --token=SECRET",
                "Unknown option “--token”. See tapirun providers --help.",
            ),
            (
                "tapirun demo --live=SECRET",
                "--live takes no value. See tapirun demo --help.",
            ),
            (
                "tapirun login SECRET",
                "Unexpected extra argument. See tapirun login --help.",
            ),
            (
                "tapirun setup --port SECRET",
                "Invalid value for --port <PORT>: invalid digit found in string. See tapirun setup --help.",
            ),
        ] {
            assert_eq!(message(line), expected, "{line}");
        }
    }

    #[test]
    fn help_starts_with_the_main_commands_and_describes_everything_it_shows() {
        fn described(command: &clap::Command, path: &str) {
            for arg in command.get_arguments().filter(|a| !a.is_hide_set()) {
                assert!(arg.get_help().is_some(), "{path} {arg}");
            }
            for next in command.get_subcommands().filter(|c| !c.is_hide_set()) {
                let path = format!("{path} {}", next.get_name());
                assert!(next.get_about().is_some(), "{path}");
                described(next, &path);
            }
        }
        let mut command = Args::command();
        described(&command, "tapirun");
        let help = command.render_help().to_string();
        assert!(help.starts_with("Tapirun runs a scripted test of your iOS or Android app"));
        let (_, list) = help.split_once("Commands:\n").unwrap();
        let (list, _) = list.split_once("\n\n").unwrap();
        let names = list
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .collect::<Vec<_>>();
        assert_eq!(names[..6], ["setup", "demo", "run", "live", "local", "mcp"]);
        for hosted in ["vm", "exec", "products", "incidents", "project", "login"] {
            assert!(!names.contains(&hosted), "{hosted}");
            assert!(command.find_subcommand(hosted).is_some(), "{hosted}");
        }
    }
}
