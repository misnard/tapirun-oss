//! Inventory access belongs to the profile owner. A viewer code or a
//! recording never grants access to the project inventory.
use super::*;
use proof::escape;
use std::fmt::Write as _;
#[cfg(feature = "console-web")]
mod dashboard;

struct Grant {
    expires: Instant,
    #[cfg_attr(not(feature = "console-web"), allow(dead_code))]
    admin: bool,
}

#[derive(Default)]
pub(super) struct Access {
    tickets: BTreeMap<String, Grant>,
    browsers: BTreeMap<String, Grant>,
}
impl Access {
    pub(super) fn expire(&mut self) {
        let now = Instant::now();
        self.tickets.retain(|_, g| now < g.expires);
        self.browsers.retain(|_, g| now < g.expires);
    }
    fn redeem(&mut self, code: &str) -> Result<String> {
        self.expire();
        let grant = self
            .tickets
            .remove(&digest(code))
            .ok_or_else(unauthorized)?;
        if self.browsers.len() >= 8 {
            return Err(busy());
        }
        let value = key()?;
        self.browsers.insert(
            digest(&value),
            Grant {
                expires: Instant::now() + Duration::from_secs(900),
                ..grant
            },
        );
        Ok(value)
    }
    pub(super) fn permits(&self, hash: &str) -> bool {
        self.browsers
            .get(hash)
            .is_some_and(|g| Instant::now() < g.expires)
    }
}
impl Hub {
    pub(in crate::local) fn console_ticket(&self) -> Result<Value> {
        self.console_code(false)
    }
    #[cfg(feature = "console-web")]
    pub(in crate::local) fn management_ticket(&self) -> Result<Value> {
        self.console_code(true)
    }
    fn console_code(&self, admin: bool) -> Result<Value> {
        let mut access = guard(&self.views.console);
        access.expire();
        if access.tickets.len() >= 32 {
            return Err(busy());
        }
        let code = random::<12>()?;
        access.tickets.insert(
            digest(&code),
            Grant {
                expires: Instant::now() + Duration::from_secs(120),
                admin,
            },
        );
        Ok(
            json!({"code":code,"read_only":!admin,"expires_in":120,"session_seconds":900,"project":self.cfg.project}),
        )
    }
    pub(in crate::local) fn revoke_console(&self) -> Value {
        let mut access = guard(&self.views.console);
        *access = Access::default();
        self.views.retain(|g| g.console.is_none());
        json!({"revoked":true})
    }
}
fn html(body: &str) -> Response {
    let mut r = page::html(
        "Console",
        r#"<style>
    .fleet{padding:0;max-width:none;margin:0 auto 34px;overflow:hidden}
    .row{display:flex;align-items:center;gap:14px;min-height:74px;padding:14px 20px;overflow-wrap:anywhere}
    .row+.row,.fleet footer{border-top:1px solid var(--line)}
    .row div:first-of-type{flex:1;min-width:100px}.row b,.row small{display:block}.row small{margin:2px 0 0}
    .row input{margin:0;width:19px;height:19px;flex-shrink:0;accent-color:var(--link)}
    label.row{cursor:pointer;font-size:15px;font-weight:400}label.row:hover{background:var(--soft)}
    .fleet button{width:auto}.fleet footer{margin:0;padding:14px 20px}.fleet p{margin:0;padding:24px}
    .logout{background:none;box-shadow:none;padding:0;border:0;margin:0}
    .logout button{font-size:14px;color:var(--link);background:none;width:auto;padding:10px 0}
    .logout button:hover{text-decoration:underline}main>h2{margin-bottom:12px}
    @media(max-width:550px){.row,.fleet footer{padding:14px;gap:9px}.row{flex-wrap:wrap}
    .fleet button{width:100%}.row small{font-size:12px}}
    </style>"#,
        body,
    );
    r.headers_mut()
        .insert("referrer-policy", HeaderValue::from_static("same-origin"));
    r
}
fn login(failed: bool) -> Response {
    let warning = if failed {
        r#"<p role="alert">Code rejected or expired. Get a new one from the terminal.</p>"#
    } else {
        ""
    };
    #[cfg(feature = "console-web")]
    let mut r = dashboard::login(warning);
    #[cfg(not(feature = "console-web"))]
    let mut r = html(&format!(
        r#"<form method="post" action="/console/access" autocomplete="off">
    <h1>Open your private fleet</h1><p>Run <code>tapirun local console</code> on the project host to get a code.</p>{warning}
    <label for="code">One-time code</label><input id="code" type="password" maxlength="24" name="code" autocomplete="off" required spellcheck="false">
    <button>Open the console</button><small>The code expires after two minutes. Read-only access lasts 15 minutes.</small></form>"#
    ));
    if failed {
        *r.status_mut() = StatusCode::UNAUTHORIZED;
    }
    r
}
fn state(phase: &str) -> &'static str {
    match phase {
        "waiting" => "Waiting",
        "starting" => "Starting",
        "preparing" => "Preparing",
        "installing" => "Installing",
        "testing" => "Testing",
        "collecting" => "Collecting evidence",
        "cleaning" => "Releasing device",
        "returned" => "Released",
        "quarantined" => "Needs attention",
        _ => "Ready",
    }
}
fn board(hub: &Hub) -> Response {
    let project = escape(&hub.cfg.project);
    let hosts = hub.hosts();
    let capacity = hub.capacity(&hub.cfg.id);
    let free = capacity["free_slots"].as_u64().unwrap_or_default();
    let queued = capacity["queued"].as_u64().unwrap_or_default();
    let limit = hub.cfg.slots;
    let enabled = hub.views.enabled();
    let note = if enabled {
        "Choose one or two screens. The agent stays in control."
    } else {
        "Live is off for this project."
    };
    let mut body = format!(
        r#"<section><div><h1>{project}</h1><p>Free slots · {free} of {limit} &nbsp; Waiting · {queued}</p></div><a href="/console/">Refresh</a></section>
        <h2>Project sessions</h2><form class="fleet" method="post" action="/console/watch">"#
    );
    let leases = {
        let l = guard(&hub.admission.ledger);
        l.active
            .values()
            .chain(l.queue.iter())
            .filter(|r| r.binding.permitted(&hub.cfg, &hub.cfg.id))
            .cloned()
            .collect::<Vec<_>>()
    };
    if leases.is_empty() {
        body.push_str("<p>No active sessions. Devices reserved by your agent appear here.</p>");
    }
    for l in &leases {
        let r = l.receipt();
        let phase = state(r["phase"].as_str().unwrap_or_default());
        let platform = if l.binding.provider == "ios" {
            "iOS"
        } else {
            "Android"
        };
        let label = escape(
            r["app"]
                .as_str()
                .or_else(|| r["bundle"].as_str())
                .unwrap_or("Interactive session"),
        );
        let model = escape(r["model"].as_str().unwrap_or(platform));
        let sid = l.id();
        let disabled = if !enabled || l.closed.load(Ordering::Acquire) {
            " disabled"
        } else {
            ""
        };
        let _ = write!(
            body,
            r#"<label class="row"><input type="checkbox" name="session" value="{sid}"{disabled}>
            <div><b>{platform} · {label}</b><small>{model} · {} · Attempt {}</small></div><span>{phase}</span></label>"#,
            &sid[..8],
            l.binding.attempt
        );
    }
    let disabled = if !enabled || leases.is_empty() {
        " disabled"
    } else {
        ""
    };
    let _ = write!(
        body,
        r#"<footer><span>{note}</span><button{disabled}>Watch live</button></footer></form>
        <h2>Hosts</h2><article class="fleet">"#
    );
    if let Some(items) = hosts["hosts"].as_array() {
        if items.is_empty() {
            body.push_str("<p>No hosts connected. Connect a worker from the terminal.</p>");
        }
        for item in items {
            let tag = if item["local"] == true {
                "This host".to_owned()
            } else {
                let p = if item["provider"] == "ios" {
                    "iOS"
                } else {
                    "Android"
                };
                let short = item["id"]
                    .as_str()
                    .and_then(|v| v.get(..8))
                    .unwrap_or_default();
                format!("{p} · {}", escape(short))
            };
            let details = if item["online"] != true {
                "Offline"
            } else {
                match item["memory"].as_str() {
                    Some("pause_boots") => "New devices paused · Low memory",
                    Some("pause_warm") => "Prewarming paused · Low memory",
                    _ if item["live"] == true => "Online · Live available",
                    _ => "Online · Live unavailable",
                }
            };
            let _ = write!(
                body,
                r#"<div class="row"><div><b>{tag}</b><small>{details}</small></div><span>Slots in use · {} of {}</span></div>"#,
                item["used"], item["slots"]
            );
        }
    }
    body.push_str(r#"</article><footer><span>Read-only · The app screen may show sensitive data.</span><form class="logout" method="post" action="/console/logout"><button>Sign out</button></form></footer>"#);
    #[cfg(feature = "console-web")]
    return dashboard::page(&body);
    #[cfg(not(feature = "console-web"))]
    html(&body)
}
pub(super) async fn serve(hub: Arc<Hub>, request: Request) -> Result<Response> {
    let path = request.uri().path().to_owned();
    let name = format!("sbc_{}", &hub.cfg.id[..12]);
    let headers = request.headers();
    let hash = service::header(headers, "cookie")
        .unwrap_or_default()
        .split(';')
        .filter_map(|s| s.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| digest(v))
        .unwrap_or_default();
    let valid = guard(&hub.views.console).permits(&hash);
    #[cfg(feature = "console-web")]
    if path.starts_with("/console/api/") {
        return dashboard::api(hub, request, hash).await;
    }
    if request.method() == "GET" {
        return match path.as_str() {
            "/console" => Ok(login(false)),
            "/console/" if valid => Ok(board(&hub)),
            "/console/" => Ok(login(true)),
            #[cfg(feature = "console-web")]
            "/console/console.css"
            | "/console/tapir.webp"
            | "/console/sans.woff2"
            | "/console/mono.woff2" => dashboard::asset(&path),
            #[cfg(feature = "console-web")]
            _ if valid => dashboard::asset(&path),
            _ => Err(missing()),
        };
    }
    if request.method() != "POST"
        || service::header(headers, "origin").is_none()
        || service::header(headers, "content-type")
            .is_none_or(|t| !t.starts_with("application/x-www-form-urlencoded"))
    {
        return Err(forbidden());
    }
    let body = service::bytes(request, 256).await?;
    let fields = url::form_urlencoded::parse(&body);
    match path.as_str() {
        "/console/access" => {
            let code = fields
                .into_iter()
                .find(|(k, _)| k == "code")
                .map(|(_, v)| v.trim().to_owned())
                .ok_or_else(invalid)?;
            let Ok(ticket) = guard(&hub.views.console).redeem(&code) else {
                return Ok(login(true));
            };
            Ok((StatusCode::SEE_OTHER,[(header::LOCATION,"/console/".into()),(header::SET_COOKIE,
                format!("{name}={ticket}; Path=/console/; Max-Age=900; HttpOnly; SameSite=Strict"))]).into_response())
        }
        "/console/watch" if valid => {
            let ids = fields
                .filter(|(k, _)| k == "session")
                .map(|(_, v)| v.into_owned())
                .collect::<Vec<_>>();
            if ids.is_empty() || ids.len() > 2 {
                return Ok(html(
                    r#"<h1>Choose one or two screens.</h1><a href="/console/">Back to sessions</a>"#,
                ));
            }
            let Ok(ticket) = hub.issue_viewer(&hub.cfg.id, &json!({"sessions":ids})) else {
                return Ok(html(
                    r#"<h1>This Live view is no longer available.</h1><a href="/console/">Refresh sessions</a>"#,
                ));
            };
            super::redirect(
                &hub,
                ticket["code"].as_str().ok_or_else(invalid)?,
                true,
                Some(hash),
            )
        }
        "/console/logout" if valid => {
            guard(&hub.views.console).browsers.remove(&hash);
            hub.views.retain(|g| g.console.as_ref() != Some(&hash));
            Ok((
                StatusCode::SEE_OTHER,
                [
                    (header::LOCATION, "/console".into()),
                    (
                        header::SET_COOKIE,
                        format!("{name}=; Path=/console/; Max-Age=0; HttpOnly; SameSite=Strict"),
                    ),
                ],
            )
                .into_response())
        }
        _ => Err(unauthorized()),
    }
}
