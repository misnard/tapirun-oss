//! Explicit, revocable links for one immutable Cloud video. These are
//! distinct from ordinary artifact downloads and the "replay" recorder.
use crate::{Client, Error, Result, client::endpoint, interrupted, json_response, session_id};
use regex::Regex;
use reqwest::Method;
use serde_json::{Value, json};
use std::sync::LazyLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_WAIT: u64 = 30;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(clap::Args)]
pub struct ShareOptions {
    /// After a successful Cloud run, create a link for anyone who has it.
    #[arg(long, help_heading = "Hosted controller")]
    share_replay: bool,
    /// Optional public title for the replay (one line, at most 80 characters).
    #[arg(long, help_heading = "Hosted controller", requires = "share_replay")]
    replay_title: Option<String>,
    /// Seconds to wait for Cloud uploads after release (0–120, default 30).
    #[arg(long, help_heading = "Hosted controller",requires="share_replay",value_parser=clap::value_parser!(u64).range(0..=120))]
    replay_wait: Option<u64>,
    /// Trusted HTTPS console origin for recipients when the API uses a tunnel.
    #[arg(long, help_heading = "Hosted controller", requires = "share_replay")]
    replay_origin: Option<String>,
}

#[derive(clap::Args)]
pub struct Manage {
    /// Cloud video artifact ID. Without any flags, only read its link.
    id: String,
    /// Make this video accessible to anyone with its link.
    #[arg(long, conflicts_with = "revoke")]
    create: bool,
    /// Public title for a new link. An existing link keeps its title.
    #[arg(long, requires = "create", conflicts_with = "revoke")]
    title: Option<String>,
    /// Disable the link while retaining the original video.
    #[arg(long)]
    revoke: bool,
    /// Trusted HTTPS console origin for recipients when the API uses a tunnel.
    #[arg(long, conflicts_with = "revoke")]
    replay_origin: Option<String>,
}

struct Viewer {
    origin: String,
    local_only: bool,
}

impl Viewer {
    fn new(client: &Client, origin: Option<&str>) -> Result<Self> {
        // Only use the override for presentation. An API credential or a link
        // fragment must never be transmitted to the supplied console origin.
        let (origin, local_only) = match origin {
            Some(url) if url.starts_with("https://") && !client.contains_credential(url) => {
                endpoint(url)?
            }
            Some(_) => {
                return Err(Error::bad(
                    "invalid_url",
                    "Use the trusted HTTPS origin of this Tapirun console.",
                ));
            }
            None => endpoint(&client.origin)?,
        };
        Ok(Self { origin, local_only })
    }
}

fn valid_title(title: &str) -> bool {
    title.chars().count() <= 80 && !title.chars().any(|c| c.is_ascii_control())
}

fn check_title(client: &Client, title: Option<&str>) -> Result<()> {
    if title.is_some_and(|s| !valid_title(s) || client.contains_credential(s)) {
        return Err(Error::invalid(
            "Choose a public replay title of at most 80 characters on one line.",
        ));
    }
    Ok(())
}

#[derive(Copy, Clone, PartialEq)]
enum Action<'a> {
    Read,
    Create(Option<&'a str>),
    Revoke,
}

impl Manage {
    pub fn execute(&self, client: &Client) -> Result<Value> {
        let id =
            session_id(&self.id).map_err(|_| Error::invalid("Use a Cloud video artifact ID."))?;
        let viewer = Viewer::new(client, self.replay_origin.as_deref())?;
        check_title(client, self.title.as_deref())?;
        let action = if self.create {
            Action::Create(self.title.as_deref())
        } else if self.revoke {
            Action::Revoke
        } else {
            Action::Read
        };
        viewer.manage(client, id, action)
    }
}

pub struct Share<'a> {
    viewer: Viewer,
    pub(crate) wait: Duration,
    title: Option<&'a str>,
}

impl ShareOptions {
    pub fn prepare(&self, client: &Client) -> Result<Option<Share<'_>>> {
        if !self.share_replay {
            return Ok(None);
        }
        check_title(client, self.replay_title.as_deref())?;
        Ok(Some(Share {
            viewer: Viewer::new(client, self.replay_origin.as_deref())?,
            wait: Duration::from_secs(self.replay_wait.unwrap_or(DEFAULT_WAIT)),
            title: self.replay_title.as_deref(),
        }))
    }
}

fn failure(error: Error) -> Value {
    json!({"code":error.code,"message":error.message})
}

impl Share<'_> {
    pub fn publish(&self, client: &Client, sid: &str, name: &str, hash: &str) -> Value {
        let id = match self.locate(client, sid, name, hash) {
            Ok(id) => id,
            Err(error) => return json!({"error":failure(error)}),
        };
        interrupted()
            .and_then(|_| self.viewer.manage(client, &id, Action::Create(self.title)))
            .unwrap_or_else(|error| json!({"artifact":id,"error":failure(error)}))
    }

    fn locate(&self, client: &Client, sid: &str, name: &str, hash: &str) -> Result<String> {
        static VIDEO: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^video-[0-9]+\.mp4$").unwrap());
        if !VIDEO.is_match(name) {
            return Err(Error::bad(
                "unsupported_video",
                "Only recorded Cloud mobile videos support replay links.",
            ));
        }
        let deadline = Instant::now() + self.wait;
        let mut pause = Duration::from_millis(250);
        let mut mismatch = false;
        loop {
            interrupted()?;
            // With a zero wait there is still one lookup, but no polling.
            let timeout = if self.wait.is_zero() {
                REQUEST_TIMEOUT
            } else {
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(REQUEST_TIMEOUT)
            };
            if timeout.is_zero() {
                break;
            }
            let query = client
                .request(Method::GET, "artifacts")
                .query(&[
                    ("session", sid),
                    ("kind", "video"),
                    ("q", name),
                    ("limit", "1000"),
                ])
                .timeout(timeout);
            let page = json_response(query).map_err(safe_read_error)?;
            let rows = page["artifacts"].as_array().ok_or_else(malformed)?;
            let mut found = None;
            for row in rows {
                if row["sid"] != sid || row["kind"] != "video" || row["name"] != name {
                    continue;
                }
                if row["sha256"] != hash || row["type"] != "video/mp4" {
                    mismatch = true;
                    continue;
                }
                let id = session_id(row["id"].as_str().ok_or_else(malformed)?)
                    .map_err(|_| malformed())?;
                if found.replace(id).is_some() {
                    return Err(Error::new(
                        "ambiguous_video",
                        "Multiple matching Cloud videos. Select a video artifact ID explicitly.",
                        409,
                    ));
                }
            }
            if let Some(id) = found {
                return Ok(id.to_owned());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            std::thread::sleep(pause.min(remaining));
            pause = (pause * 2).min(Duration::from_secs(2));
        }
        if mismatch {
            return Err(Error::new(
                "artifact_mismatch",
                "The Cloud video did not match the verified recording. No link was created.",
                409,
            ));
        }
        Err(Error::new(
            "video_pending",
            format!(
                "No link was created. Check 'tapirun artifacts list --session {sid} --kind video' later, then 'tapirun artifacts replay ID --create'."
            ),
            409,
        ))
    }
}

// Treat messages, error codes, redirects and unexpected fields from the API
// as private. Only recognized status and protocol information reaches users.
fn safe_read_error(e: Error) -> Error {
    let (code, message) = match e.status {
        401 => ("unauthorized", "Check your Cloud credentials."),
        403 => (
            "forbidden",
            "Your account cannot manage replay links for this video.",
        ),
        404 | 410 => (
            "replay_unavailable",
            "The Cloud video or replay service is unavailable.",
        ),
        409 if e.code == "active_lease" => ("active_lease", "Finish the run before sharing it."),
        422 => (
            "invalid_arguments",
            "Check the video ID and optional public title.",
        ),
        429 => ("rate_limited", "Replay requests are temporarily limited."),
        _ => (
            "replay_unavailable",
            "Could not check the Cloud video or replay link.",
        ),
    };
    Error::new(code, message, e.status)
}

fn malformed() -> Error {
    Error::invalid_response("Invalid Cloud replay receipt.")
}

impl Viewer {
    fn manage(&self, client: &Client, id: &str, action: Action<'_>) -> Result<Value> {
        let route = format!("artifacts/{id}/replay");
        let request = match action {
            Action::Read => client.request(Method::GET, &route),
            Action::Revoke => client.request(Method::DELETE, &route),
            Action::Create(title) => {
                let post = client.request(Method::POST, &route);
                match title.map(str::trim).filter(|s| !s.is_empty()) {
                    Some(text) => post.json(&json!({"title":text})),
                    None => post.header(reqwest::header::CONTENT_LENGTH, "0"),
                }
            }
        };
        let response = json_response(request.timeout(REQUEST_TIMEOUT));
        let reply = match response {
            Ok(data) => self.receipt(client, id, action, &data),
            Err(error) if action == Action::Read || (400..500).contains(&error.status) => {
                return Err(safe_read_error(error));
            }
            Err(_) => Err(malformed()),
        };
        if reply.is_ok() || action == Action::Read {
            return reply;
        }
        // One read may recover a lost successful write. Never issue the
        // mutation twice and never follow a link supplied by the server.
        if interrupted().is_ok() {
            let read = client.request(Method::GET, &route).timeout(REQUEST_TIMEOUT);
            if let Ok(data) = json_response(read)
                && let Ok(confirmed) = self.receipt(client, id, action, &data)
            {
                return Ok(confirmed);
            }
        }
        Err(Error::new(
            "replay_unknown",
            format!(
                "Could not confirm the change. Check 'tapirun artifacts replay {id}' before trying again."
            ),
            503,
        ))
    }

    fn receipt(
        &self,
        client: &Client,
        id: &str,
        action: Action<'_>,
        data: &Value,
    ) -> Result<Value> {
        static LINK: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^/replay#[0-9a-f]{32}\.[0-9a-f]{64}$").unwrap());
        if data.get("url") == Some(&Value::Null)
            && data.get("expires_at") == Some(&Value::Null)
            && data.get("title") == Some(&Value::Null)
            && !matches!(action, Action::Create(_))
        {
            return Ok(json!({"artifact":id,"url":null,"expires_at":null,"title":null}));
        }
        let path = data["url"].as_str().ok_or_else(malformed)?;
        let expires = data["expires_at"].as_u64().ok_or_else(malformed)?;
        let title = data.get("title").ok_or_else(malformed)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if action == Action::Revoke
            || !LINK.is_match(path)
            || client.contains_credential(path)
            || expires <= now
            || expires > 253_402_300_799
            || (!title.is_null()
                && title
                    .as_str()
                    .is_none_or(|s| !valid_title(s) || client.contains_credential(s)))
        {
            return Err(malformed());
        }
        let mut link = json!({"artifact":id,"url":format!("{}{path}",self.origin),"expires_at":expires,"title":title});
        if self.local_only {
            link["local_only"] = json!(true);
        }
        Ok(link)
    }
}
