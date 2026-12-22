//! One-use guest credentials, crash-safe enrollment and reversible MCP setup.
//! The private seed is consumed only to sign the public invitation and fresh
//! key fingerprint. It is never persisted in the profile or sent to the server.
mod invite;
mod kit;
mod probe;
pub(crate) mod profile;
mod unique;

use crate::{Args, Error, Result, client, mcp::guest};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use profile::{Profile, conflict};
use reqwest::Method;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tapirun_artifact::hex;
use unique::unique_json;

const RIGHTS: [&str; 3] = ["artifacts", "read", "run"];

#[derive(clap::Subcommand)]
pub enum Command {
    /// Prepare a one-use delegated invitation and signed kit.
    #[command(hide = true)]
    Invite(invite::Offer),
    /// Join a private team with one MCP server.
    #[command(hide = true)]
    Join {
        #[command(flatten)]
        agent: Agent,
        #[arg(long, default_value_t = 40)]
        mission_wait: i64,
        #[arg(long, default_value = ".")]
        invitation: PathBuf,
        #[arg(long)]
        code_file: Option<PathBuf>,
        #[arg(long)]
        fingerprint: String,
    },
    /// Revoke this guest credential and remove its owned MCP entry.
    #[command(hide = true)]
    Leave {
        #[command(flatten)]
        agent: Agent,
    },
}

#[derive(clap::Args)]
pub struct Agent {
    #[arg(long,value_parser=["codex","claude"])]
    agent: Option<String>,
    #[arg(long)]
    profile: Option<PathBuf>,
}

impl Agent {
    fn select(&self) -> Result<Profile> {
        let name = if let Some(name) = &self.agent {
            name.to_owned()
        } else if io::stdin().is_terminal() {
            eprint!("Agent (codex / claude) : ");
            io::stderr().flush()?;
            let mut line = String::new();
            io::stdin().read_line(&mut line)?;
            line.trim().to_ascii_lowercase()
        } else {
            String::new()
        };
        Profile::new(&name, self.profile.as_deref())
    }
}

impl Command {
    pub fn execute(&self, args: &Args) -> Result<Value> {
        let url = args.url.as_deref();
        match self {
            Self::Invite(offer) => offer.execute(args),
            Self::Leave { agent } => {
                let profile = agent.select()?;
                let _lock = lock(&profile.folder)?;
                let state = load(&profile.folder)?;
                leave(&profile, state, url)
            }
            Self::Join {
                agent,
                mission_wait,
                invitation,
                code_file,
                fingerprint,
            } => {
                let profile = agent.select()?;
                let policy = kit::verify(invitation, fingerprint, url)?;
                if policy["projects"] != json!([]) && policy["name"] != profile.agent {
                    return Err(Error::new(
                        "profile_mismatch",
                        "Use the approved agent for this kit.",
                        403,
                    ));
                }
                let _lock = lock(&profile.folder)?;
                let state = load(&profile.folder)?;
                let server = profile.entry(*mission_wait)?;
                enroll(&profile, state, policy, server, code_file.as_deref())
            }
        }
    }
}

fn digest(bytes: impl AsRef<[u8]>) -> String {
    hex(&Sha256::digest(bytes))
}

fn invalid() -> Error {
    Error::new(
        "invalid_code",
        "Invitation expired, revoked, invalid or already used.",
        401,
    )
}

fn lock(dir: &Path) -> Result<File> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    guest::check_output(dir)?;
    let bad = || Error::new("foreign_lock", "Unrecognized service lock.", 409);
    let lock = File::from(
        open(
            dir.join("service.lock"),
            OFlags::CREATE | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|_| bad())?,
    );
    let meta = lock.metadata()?;
    if !meta.is_file() || meta.uid() != rustix::process::getuid().as_raw() || meta.nlink() != 1 {
        return Err(bad());
    }
    flock(&lock, FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| Error::new("already_running", "This directory is already in use.", 409))?;
    Ok(lock)
}

fn private(path: &Path) -> Result<String> {
    client::read_private(path, true)
        .map_err(|_| Error::bad("private_file", "Use a private 0600 file."))
}

fn load(dir: &Path) -> Result<Value> {
    let path = dir.join("access.json");
    if !path.is_symlink() && !path.try_exists()? {
        return Ok(Value::Null);
    }
    unique_json(private(&path)?.as_bytes())
        .filter(Value::is_object)
        .ok_or_else(conflict)
}

fn store(dir: &Path, state: &Value) -> Result<()> {
    client::store(&dir.join("access.json"), state)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn save_key(path: &Path, key: &str) -> Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    writeln!(file, "{key}")?;
    file.sync_all()?;
    Ok(())
}

fn token(dir: &Path, state: &Value) -> Result<String> {
    let text = match state["token"].as_str() {
        Some(s) => s.to_string(),
        None => private(&dir.join("service.key"))?.trim().to_string(),
    };
    if !(32..=128).contains(&text.len())
        || !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return Err(conflict());
    }
    Ok(text)
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

// Signed canonical JSON uses sorted keys, no spaces, ASCII escapes and UTF-16
// surrogate pairs exactly like the historic invitation format.
fn message(policy: &Value, fingerprint: &str) -> String {
    use std::fmt::Write;
    let mut value = json!({"policy":policy,"credential":fingerprint});
    if value["policy"]["projects"] == json!([]) {
        value["policy"].as_object_mut().unwrap().remove("projects");
    }
    value.sort_all_objects();
    let mut out = String::from("stackbrd-join-v1\n");
    for unit in value.to_string().encode_utf16() {
        if unit < 127 {
            out.push(unit as u8 as char);
        } else {
            write!(out, "\\u{unit:04x}").unwrap();
        }
    }
    out
}

fn fresh_secret() -> Result<String> {
    let mut bytes = [0u8; 36];
    getrandom::fill(&mut bytes)
        .map_err(|_| Error::bad("local_error", "Unable to generate a private key."))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn prepare(policy: &Value, code_file: Option<&Path>) -> Result<(String, Value)> {
    let projects = policy["projects"].as_array().ok_or_else(conflict)?.len();
    eprintln!(
        "{} · {} · {}\nService · {} · {} s",
        policy["team"].as_str().unwrap(),
        policy["name"].as_str().unwrap(),
        policy["origin"].as_str().unwrap(),
        RIGHTS.join(", "),
        policy["lifetime"]
    );
    if projects > 0 {
        eprintln!("Access limited to {projects} approved project(s).");
    } else {
        eprintln!("The run permission covers sessions across this whole organization.");
    }
    if policy["expires_at"].as_f64().unwrap_or_default() <= now() {
        return Err(invalid());
    }
    let code = if let Some(path) = code_file {
        private(path)?
    } else if io::stdin().is_terminal() {
        crate::prompt::credential("Private invitation code")?
    } else {
        let mut line = String::new();
        io::stdin().lock().take(1024).read_line(&mut line)?;
        line
    };
    let bytes = URL_SAFE_NO_PAD.decode(code.trim()).map_err(|_| invalid())?;
    let key = Ed25519KeyPair::from_seed_unchecked(&bytes).map_err(|_| invalid())?;
    if URL_SAFE_NO_PAD.encode(&bytes) != code.trim()
        || policy["public_key"] != hex(key.public_key().as_ref())
    {
        return Err(invalid());
    }
    let token = fresh_secret()?;
    let fingerprint = digest(&token);
    let signature = key.sign(message(policy, &fingerprint).as_bytes());
    let proof = json!({"invitation":policy["invitation"],"fingerprint":fingerprint,"proof":hex(signature.as_ref())});
    Ok((token, proof))
}

fn contact(policy: &Value, token: &str, method: Method, proof: Option<&Value>) -> Result<Value> {
    let origin = guest::policy_origin(policy)?;
    let http = reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(Duration::from_secs(15))
        .build()?;
    let request = if let Some(proof) = proof {
        if proof["invitation"] != policy["invitation"]
            || proof["fingerprint"] != digest(token)
            || proof.as_object().is_none_or(|m| m.len() != 3)
            || proof["proof"]
                .as_str()
                .is_none_or(|s| s.len() != 128 || !s.bytes().all(|v| v.is_ascii_hexdigit()))
        {
            return Err(conflict());
        }
        http.post(format!("{origin}/v1/agent-invitations/accept"))
            .json(proof)
    } else {
        let id = policy["invitation"].as_str().unwrap();
        http.request(method, format!("{origin}/v1/agent-links/{id}"))
            .bearer_auth(token)
    };
    client::json_response(request).map_err(|err| {
        if matches!(
            err.code.as_str(),
            "network_timeout" | "connection_failed" | "connection_interrupted"
        ) || err.code.contains(token)
            || err.message.contains(token)
        {
            Error::new(
                "join_interrupted",
                "Restore the client tunnel and repeat this command. Keep the guest directory.",
                503,
            )
        } else {
            err
        }
    })
}

fn enroll(
    profile: &Profile,
    mut state: Value,
    policy: Value,
    server: Value,
    code_file: Option<&Path>,
) -> Result<Value> {
    if state["revoked"] == true {
        return Err(Error::new(
            "removal_pending",
            "Repeat leave to finish removing the profile.",
            409,
        ));
    }
    let plan = profile.plan(&server, &state, false)?;
    let folder = &profile.folder;
    let secret = folder.join("service.key");
    if !state.is_null() && (state["policy"] != policy || state["server"] != server) {
        return Err(conflict());
    }
    if state.is_null() {
        if secret.try_exists()? || secret.is_symlink() {
            return Err(conflict());
        }
        let (key, proof) = prepare(&policy, code_file)?;
        state = json!({"policy":policy,"server":server,"new_file":plan.new_file,"new_map":plan.new_map,"pending":proof,"token":key});
        // Make recovery possible before the first network write.
        store(folder, &state)?;
    }
    let key = token(folder, &state)?;
    let mut previous = None;
    if state.get("receipt").is_some() || state["submitted"] == true {
        match contact(&policy, &key, Method::GET, None) {
            Ok(receipt) => previous = Some(receipt),
            Err(e) if e.status == 401 && state.get("pending").is_some() => {}
            Err(e) => return Err(e),
        }
    }
    let receipt = if let Some(value) = previous {
        value
    } else {
        state["submitted"] = json!(true);
        store(folder, &state)?;
        contact(&policy, &key, Method::POST, Some(&state["pending"]))?
    };
    guest::validate_receipt(&policy, &receipt).map_err(|_| invalid())?;
    if receipt["expires_at"].as_f64().unwrap_or(f64::INFINITY)
        > now() + policy["lifetime"].as_f64().unwrap() + 60.
        || state.get("receipt").is_some_and(|r| *r != receipt)
    {
        return Err(invalid());
    }
    if secret.try_exists()? || secret.is_symlink() {
        if private(&secret)?.trim() != key {
            return Err(conflict());
        }
    } else {
        save_key(&secret, &key)?;
    }
    let fields = state.as_object_mut().ok_or_else(conflict)?;
    fields.remove("token");
    fields.remove("pending");
    state["receipt"] = receipt.clone();
    store(folder, &state)?;
    let capacity = probe::check(&server, &receipt)?;
    profile.publish(plan)?;
    let mut result = receipt;
    let public = json!({"guest":folder,"agent":profile.agent,"server":"tapirun","team":policy["team"],"tools":guest::TOOLS.len(),"capacity":capacity,"permissions":RIGHTS,"configured":true});
    result
        .as_object_mut()
        .unwrap()
        .extend(public.as_object().unwrap().clone());
    Ok(result)
}

fn leave(profile: &Profile, mut state: Value, url: Option<&str>) -> Result<Value> {
    if state.is_null() {
        return Ok(json!({"removed":false,"reason":"not_configured"}));
    }
    let folder = &profile.folder;
    let origin = guest::policy_origin(&state["policy"])?;
    if url.is_some_and(|v| v != origin) || !state["server"].is_object() {
        return Err(conflict());
    }
    if state["revoked"] != true {
        let key = token(folder, &state)?;
        match contact(&state["policy"], &key, Method::DELETE, None) {
            Ok(_) => {}
            Err(error) if error.status == 401 => {}
            Err(error) => return Err(error),
        }
        state
            .as_object_mut()
            .unwrap()
            .retain(|key, _| matches!(key.as_str(), "policy" | "server" | "new_file" | "new_map"));
        state["revoked"] = json!(true);
        store(folder, &state)?;
    }
    if let Err(e) = fs::remove_file(folder.join("service.key"))
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(e.into());
    }
    let plan = profile.plan(&state["server"], &state, true)?;
    profile.publish(plan)?;
    fs::remove_file(folder.join("access.json"))?;
    File::open(folder)?.sync_all()?;
    Ok(json!({"removed":true,"revoked":true,"agent":profile.agent}))
}
