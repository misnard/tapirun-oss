//! Shared authenticated transport and on-disk state of the two historical clients.
use crate::{Error, Result};
use reqwest::blocking::{RequestBuilder, Response};
use reqwest::{Method, Url};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::env;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub fn setting(name: &str) -> Option<String> {
    env::var(name).ok().filter(|s| !s.is_empty())
}

pub fn expand(path: &Path) -> PathBuf {
    if let (Ok(rest), Some(home)) = (path.strip_prefix("~"), env::var_os("HOME")) {
        return PathBuf::from(home).join(rest);
    }
    path.to_owned()
}

fn home() -> PathBuf {
    expand(
        &env::var_os("IOS_REPLAY_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("~/.ios-replay")),
    )
}

/// Whether anything selects a host of the historical client.
pub fn configured() -> bool {
    let root = home();
    [
        "IOS_REPLAY_HOME",
        "IOS_REPLAY_URL",
        "IOS_REPLAY_TOKEN",
        "IOS_REPLAY_TOKEN_FILE",
    ]
    .iter()
    .any(|name| setting(name).is_some())
        || ["cloud-login.json", "token"]
            .iter()
            .any(|name| root.join(name).symlink_metadata().is_ok())
}

pub fn session_id(sid: &str) -> Result<&str> {
    if sid.len() != 32
        || !sid
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(Error::bad(
            "session_required",
            "Create a session or provide a valid session ID.",
        ));
    }
    Ok(sid)
}

pub fn file_name(name: &str) -> Result<&str> {
    if name.len() > 127
        || !name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
    {
        return Err(Error::bad(
            "invalid_filename",
            "Expected an artifact name without a path.",
        ));
    }
    Ok(name)
}

pub(crate) fn endpoint(input: &str) -> Result<(String, bool)> {
    let invalid = || {
        Error::bad(
            "invalid_url",
            "Use a loopback HTTP address through SSH or an HTTPS origin.",
        )
    };
    let origin = input.trim_end_matches('/');
    let (_, authority) = origin.split_once("://").ok_or_else(invalid)?;
    // Reject paths and userinfo before URL normalization. Match loopback from the
    // raw hostname as well, so shorthand IPv4 or escaped hosts never receive a key.
    if authority.contains(['/', '\\', '@', '?', '#', '%'])
        || origin.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(invalid());
    }
    let url = Url::parse(origin).map_err(|_| invalid())?;
    if url.port() == Some(0) || url.host().is_none() {
        return Err(invalid());
    }
    let raw = if let Some(ip) = authority.strip_prefix('[') {
        ip.split_once(']').ok_or_else(invalid)?.0
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    let local = raw.eq_ignore_ascii_case("localhost")
        || raw.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if url.scheme() != "https" && !(url.scheme() == "http" && local) {
        return Err(invalid());
    }
    Ok((origin.to_owned(), local))
}

pub(crate) fn read_private(path: &Path, profile: bool) -> Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    let props = file.metadata()?;
    if !props.is_file()
        || props.mode() & 0o077 != 0
        || props.uid() != rustix::process::getuid().as_raw()
        || props.nlink() != 1
    {
        return Err(Error::bad(
            "token_permissions",
            if profile {
                "Restrict the client profile to mode 0600."
            } else {
                "Restrict the token file to its owner (chmod 600)."
            },
        ));
    }
    let mut value = String::new();
    file.take(16 * 1024 + 1).read_to_string(&mut value)?;
    if value.len() > 16 * 1024 {
        return Err(Error::bad("invalid_token", "Invalid credential file."));
    }
    Ok(value)
}

pub(crate) fn store(path: &Path, value: &Value) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::bad("local_error", "Invalid local path."))?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    write!(tmp, "{value}")?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

pub fn send(request: RequestBuilder) -> Result<Response> {
    let response = request.send()?;
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    if let Ok(value) = response.json::<Value>() {
        let err = &value["error"];
        if let (Some(code), Some(message)) = (err["code"].as_str(), err["message"].as_str()) {
            return Err(Error::new(code, message, status.as_u16()));
        }
    }
    Err(Error::new(
        "http_error",
        format!("Server returned HTTP {}.", status.as_u16()),
        status.as_u16(),
    ))
}

pub fn json_response(request: RequestBuilder) -> Result<Value> {
    let response = send(request)?;
    let bytes = response.bytes()?;
    serde_json::from_slice(&bytes)
        .map_err(|_| Error::invalid_response("The host did not return valid JSON."))
}

// The MCP process owns its current session. It must neither read nor
// replace the CLI's persisted session pointer.
enum SessionPointer {
    Disk(PathBuf),
    Local(RefCell<Option<String>>),
}

pub struct Client {
    http: reqwest::blocking::Client,
    pub origin: String,
    token: String,
    pointer: SessionPointer,
    guest_profile: Option<PathBuf>,
    isolated: bool,
}

fn session_file(root: &Path, origin: &str) -> SessionPointer {
    let hash = tapirun_artifact::hex(&Sha256::digest(origin.as_bytes()));
    SessionPointer::Disk(root.join(format!("session-{}.json", &hash[..16])))
}

impl Client {
    pub fn guest(url: &str, key: &str, root: PathBuf) -> Result<Self> {
        let mut client = Self::new(endpoint(url)?.0, key.to_owned(), 600)?;
        client.pointer = session_file(&root, &client.origin);
        client.guest_profile = Some(root);
        Ok(client)
    }

    pub fn is_guest(&self) -> bool {
        self.guest_profile.is_some()
    }

    pub(crate) fn is_local(&self) -> bool {
        self.isolated
    }

    pub fn output_dir(&self, sid: &str) -> Result<PathBuf> {
        if let Some(root) = &self.guest_profile {
            let output = root.join("results");
            let path = output.join(session_id(sid)?);
            for dir in [root, &output, &path] {
                crate::mcp::guest::check_output(dir)?;
            }
            return Ok(path);
        }
        let dir = env::var_os("IOS_REPLAY_OUTPUT_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("out"));
        Ok(expand(&dir).join(session_id(sid)?))
    }

    pub fn load(url: Option<&str>) -> Result<Self> {
        let root = home();
        let profile = root.join("cloud-login.json");
        let explicit = setting("IOS_REPLAY_TOKEN");
        let token_file = setting("IOS_REPLAY_TOKEN_FILE");
        let mut origin = url
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| setting("IOS_REPLAY_URL"));
        let login = if explicit.is_none() && token_file.is_none() && profile.exists() {
            if profile.is_symlink() {
                return Err(Error::bad(
                    "token_permissions",
                    "Restrict the client profile to mode 0600.",
                ));
            }
            let data: Value = serde_json::from_str(&read_private(&profile, true)?)
                .map_err(|_| Error::bad("invalid_state", "Invalid client profile."))?;
            let saved = data["url"]
                .as_str()
                .ok_or_else(|| Error::bad("invalid_state", "Invalid client profile."))?;
            let current = endpoint(origin.as_deref().unwrap_or(saved))?.0;
            if current != saved {
                return Err(Error::bad(
                    "profile_mismatch",
                    "Log in to this origin or specify a matching token file.",
                ));
            }
            origin = Some(current);
            Some(data["token"].as_str().unwrap_or_default().to_owned())
        } else {
            None
        };
        let (origin, local) = endpoint(origin.as_deref().unwrap_or("http://127.0.0.1:8765"))?;
        let token = if let Some(token) = explicit.or(login) {
            token
        } else {
            if !local && token_file.is_none() {
                return Err(Error::bad(
                    "missing_token",
                    "Configure a specific token file before using a remote HTTPS host.",
                ));
            }
            let path = token_file
                .map(|p| expand(Path::new(&p)))
                .unwrap_or_else(|| root.join("token"));
            read_private(&path, false).map_err(|e| if e.code == "local_error" {
                Error::bad("missing_token","Run tapirun setup to test on this machine. For an existing server, configure IOS_REPLAY_TOKEN_FILE.")
            } else { e })?.trim().to_owned()
        };
        Self::new(origin, token, 600)
    }

    pub(crate) fn for_profile(origin: String, token: String, root: &Path) -> Result<Self> {
        let mut client = Self::new(origin, token, 600)?;
        client.pointer = session_file(root, &client.origin);
        client.isolated = true;
        Ok(client)
    }

    fn new(origin: String, token: String, seconds: u64) -> Result<Self> {
        if !(32..=512).contains(&token.len()) || !token.bytes().all(|c| c.is_ascii_graphic()) {
            return Err(Error::bad(
                "invalid_token",
                "Use a random token with 32 to 512 printable ASCII characters without spaces.",
            ));
        }
        let http = reqwest::blocking::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(seconds))
            .connect_timeout(Duration::from_secs(seconds.min(10)))
            .build()?;
        Ok(Self {
            http,
            pointer: session_file(&home(), &origin),
            origin,
            token,
            guest_profile: None,
            isolated: false,
        })
    }

    pub(crate) fn contains_credential(&self, text: &str) -> bool {
        text.contains(&self.token)
    }

    pub fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.http
            .request(method, format!("{}/v1/{path}", self.origin))
            .bearer_auth(&self.token)
    }
    pub fn get(&self, path: &str) -> Result<Value> {
        json_response(self.request(Method::GET, path))
    }
    pub fn post(&self, path: &str, body: Value) -> Result<Value> {
        let request = self.request(Method::POST, path);
        json_response(if body.is_null() {
            // Both the Cloud admission check and the mobile provider require
            // a single explicit length, including on an empty report request.
            request.header(reqwest::header::CONTENT_LENGTH, "0")
        } else {
            request.json(&body)
        })
    }
    pub fn delete(&self, path: &str) -> Result<Value> {
        json_response(self.request(Method::DELETE, path))
    }

    pub fn session_local(mut self) -> Self {
        self.pointer = SessionPointer::Local(RefCell::new(None));
        self
    }

    fn remembered(&self) -> Result<Option<String>> {
        let path = match &self.pointer {
            SessionPointer::Local(active) => return Ok(active.borrow().clone()),
            SessionPointer::Disk(path) => path,
        };
        if !path.is_file() {
            return Ok(None);
        }
        let data = serde_json::from_reader::<_, Value>(File::open(path)?)
            .ok()
            .filter(Value::is_object)
            .ok_or_else(|| {
                Error::bad(
                    "invalid_state",
                    "Invalid local session record. Pass --session explicitly.",
                )
            })?;
        Ok(data["id"].as_str().map(str::to_owned))
    }
    pub fn session_env(&self) -> Option<String> {
        if self.is_guest() || self.isolated {
            None
        } else {
            setting("IOS_REPLAY_SESSION")
        }
    }

    pub fn selected(&self, explicit: Option<&str>) -> Result<String> {
        let value = match explicit
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| self.session_env())
        {
            Some(id) => id,
            None => self.remembered()?.unwrap_or_default(),
        };
        session_id(&value)?;
        Ok(value)
    }

    pub fn create(&self, spec: &Value, enqueue: bool, key: Option<&str>) -> Result<Value> {
        let mut request = self
            .request(
                Method::POST,
                if enqueue { "reservations" } else { "sessions" },
            )
            .json(spec);
        if let Some(key) = key.filter(|s| !s.is_empty()) {
            request = request.header("Idempotency-Key", key);
        }
        let result = json_response(request)?;
        if !enqueue {
            self.remember(result["id"].as_str().unwrap_or_default())?;
        }
        Ok(result)
    }

    /// Select this session for the commands that follow.
    pub(crate) fn remember(&self, sid: &str) -> Result<()> {
        let sid = session_id(sid)?;
        match &self.pointer {
            SessionPointer::Local(active) => *active.borrow_mut() = Some(sid.to_owned()),
            SessionPointer::Disk(path) => store(path, &json!({"id":sid}))?,
        }
        Ok(())
    }

    /// The same access for another thread, without the session pointer.
    pub(crate) fn observer(&self) -> Self {
        Self {
            http: self.http.clone(),
            origin: self.origin.clone(),
            token: self.token.clone(),
            pointer: SessionPointer::Local(RefCell::new(None)),
            guest_profile: None,
            isolated: self.isolated,
        }
    }

    pub fn destroy(&self, sid: &str) -> Result<Value> {
        let result = self.delete(&format!("sessions/{}", session_id(sid)?))?;
        if self.remembered()?.as_deref() == Some(sid) {
            match &self.pointer {
                SessionPointer::Local(active) => *active.borrow_mut() = None,
                SessionPointer::Disk(path) => remove(path)?,
            }
        }
        Ok(result)
    }
}

fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err.into()),
        _ => Ok(()),
    }
}

pub fn logout(profile: Option<&Path>) -> Result<Value> {
    remove(
        &profile
            .map(Path::to_owned)
            .unwrap_or_else(home)
            .join("cloud-login.json"),
    )?;
    Ok(json!({"logged_out": true}))
}

pub fn login(url: Option<&str>, file: Option<&Path>, profile: Option<&Path>) -> Result<Value> {
    let origin = url
        .map(str::to_owned)
        .or_else(|| setting("IOS_REPLAY_URL"))
        .unwrap_or_else(|| "http://127.0.0.1:8770".into());
    let origin = endpoint(&origin)?.0;
    let token = if let Some(path) = file {
        read_private(path, false)
            .map_err(|_| Error::bad("private_file", "Use a private 0600 file."))?
    } else if io::stdin().is_terminal() {
        crate::prompt::client_key()?
    } else {
        let mut line = String::new();
        io::stdin().lock().take(1024).read_line(&mut line)?;
        line
    };
    let token = token.trim();
    if !(32..=128).contains(&token.len())
        || !token
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
    {
        return Err(Error::invalid("Invalid client key."));
    }
    let client = Client::new(origin.clone(), token.into(), 5)?;
    let mut who = client.get("whoami")?;
    let obj = who
        .as_object_mut()
        .ok_or_else(|| Error::invalid_response("Invalid profile."))?;
    store(
        &profile
            .map(Path::to_owned)
            .unwrap_or_else(home)
            .join("cloud-login.json"),
        &json!({"url":origin, "token":token}),
    )?;
    obj.insert("url".into(), Value::String(origin));
    Ok(who)
}

pub fn keygen(path: &Path) -> Result<Value> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let mut random = [0u8; 36];
    getrandom::fill(&mut random)
        .map_err(|_| Error::bad("local_error", "Unable to generate a private key."))?;
    let token = URL_SAFE_NO_PAD.encode(random);
    let mut stream = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    writeln!(stream, "{token}")?;
    Ok(json!({"file":path,"sha256":tapirun_artifact::hex(&Sha256::digest(token.as_bytes()))}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn loopback_and_https_origins_only() {
        for origin in [
            "http://localhost:8765",
            "http://[::1]:8770/",
            "http://127.0.0.2:1111",
        ] {
            let (base, local) = endpoint(origin).unwrap();
            assert!(local);
            assert_eq!(base, origin.trim_end_matches('/'));
        }
        assert!(!endpoint("https://example.invalid").unwrap().1);
        for bad in [
            "http://127.1",
            "http://[::2]",
            "http://outside.test",
            "https://user@localhost",
            "http://localhost:0",
            "https://host/path/..",
            "https://host?key=value",
            "http://localhost\\@example.invalid",
        ] {
            assert_eq!(endpoint(bad).unwrap_err().code, "invalid_url");
        }
    }

    #[test]
    fn private_key_is_not_returned_or_overwritten() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("token");
        let value = keygen(&path).unwrap();
        let token = read_private(&path, false).unwrap();
        assert_eq!(token.trim().len(), 48);
        assert_eq!(
            value["sha256"],
            tapirun_artifact::hex(&Sha256::digest(token.trim().as_bytes()))
        );
        assert!(!value.to_string().contains(token.trim()));
        assert!(keygen(&path).is_err());
        assert_eq!(read_private(&path, false).unwrap(), token);
    }
}
