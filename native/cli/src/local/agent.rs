use super::{
    admission::guard,
    service::{Hub, unauthorized},
    *,
};
use std::{
    sync::mpsc,
    time::{Duration, Instant},
};
pub(in crate::local) struct Connection {
    pub actor: String,
    last: Instant,
}
impl Hub {
    pub fn issue_agent(&self) -> Result<Value> {
        let mut agents = guard(&self.agents);
        if agents.len() >= 64 {
            return Err(busy());
        }
        let secret = key()?;
        agents.insert(
            digest(&secret),
            Connection {
                actor: id()?,
                last: Instant::now(),
            },
        );
        Ok(json!({"token":secret}))
    }
    pub fn agent_identity(&self, secret: &str) -> Result<String> {
        let mut agents = guard(&self.agents);
        let c = agents
            .get_mut(&digest(secret))
            .filter(|c| c.last.elapsed() < Duration::from_secs(60))
            .ok_or_else(unauthorized)?;
        c.last = Instant::now();
        Ok(c.actor.clone())
    }
    pub fn close_agent(&self, actor: &str) -> Result<Value> {
        guard(&self.agents).retain(|_, v| v.actor != actor);
        self.views.remove_actor(actor);
        let interactive = {
            let active = guard(&self.admission.ledger);
            active
                .active
                .values()
                .chain(active.queue.iter())
                .filter(|l| !l.detached && l.binding.owner == actor)
                .cloned()
                .collect::<Vec<_>>()
        };
        let mut released = Vec::new();
        for l in interactive {
            if self.release(&l).is_ok() {
                released.push(l.id().to_owned());
            }
        }
        Ok(json!({"released":released}))
    }
    pub fn expire_agents(&self) {
        let expired = guard(&self.agents)
            .values()
            .filter(|v| v.last.elapsed() >= Duration::from_secs(60))
            .map(|v| v.actor.clone())
            .collect::<Vec<_>>();
        for actor in expired {
            let _ = self.close_agent(&actor);
        }
    }
}

pub(crate) struct Session {
    signal: mpsc::Sender<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.signal.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
pub(crate) fn open(client: &Client) -> Result<(Client, Session)> {
    let response = client.post("local/agents", Value::Null)?;
    let token = response["token"].as_str().ok_or_else(invalid)?;
    let restricted = || {
        Client::for_profile(client.origin.clone(), token.into(), Path::new("."))
            .map(Client::session_local)
    };
    let agent = restricted()?;
    let heartbeat = restricted()?;
    let (signal, rx) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(Duration::from_secs(15)) {
            if heartbeat.get("health").is_err() {
                break;
            }
        }
        let _ = heartbeat.delete("local/agents/self");
    });
    Ok((
        agent,
        Session {
            signal,
            thread: Some(thread),
        },
    ))
}
pub(crate) fn catalog() -> Vec<Value> {
    let string = json!({"type":"string"});
    let provider = json!({"type":"string","enum":["ios","android"]});
    let sid = json!({"type":"string","description":"An existing 32-character session identifier."});
    let tool = |name: &str, description: &str, properties: Value, required: &[&str]| {
        json!({
            "name":format!("tapirun_{name}"),"description":description,
            "inputSchema":{"type":"object","properties":properties,"required":required,"additionalProperties":false}
        })
    };
    vec![
        tool(
            "providers",
            "Show mobile providers, host limits, and memory pressure.",
            json!({}),
            &[],
        ),
        tool(
            "create",
            "Reserve an interactive session. Launch Sentiers from a fresh device or its approved template, or install an explicit local simulator .app or APK. Use path or template, never both.",
            json!({"provider":provider,"path":string,"template":string,"live":{"type":"boolean"},"wait_seconds":{"type":"integer","minimum":0,"maximum":300,"default":60}}),
            &["provider"],
        ),
        tool(
            "inspect",
            "Read the accessibility tree of this connection's app or request a read-only viewer code.",
            json!({"session":sid,"live":{"type":"boolean"}}),
            &[],
        ),
        tool(
            "action",
            "Perform exactly one validated scenario step. Never repeat an uncertain gesture.",
            json!({"session":sid,"step":{"type":"object","description":"op plus target, direction or text, matching a Tapirun scenario step."}}),
            &["step"],
        ),
        tool(
            "scenario",
            "Run a detached mission: Sentiers on one or both providers, or your own app with path and scenario on one provider. Without path, a scenario runs on this connection's interactive session.",
            json!({"providers":{"type":"array","items":provider,"minItems":1,"maxItems":2,"uniqueItems":true},"live":{"type":"boolean"},"template":string,"session":sid,
                "path":{"type":"string","description":"Local simulator .app or .zip, or .apk. Requires scenario. Omit providers to use the one that fits."},
                "scenario":{"type":"object","description":"Tapirun scenario: version 1, steps, and an optional bundle that must match the app."}}),
            &[],
        ),
        tool(
            "follow",
            "Read a mission or interactive receipt. A disconnected observer never cancels a mission.",
            json!({"mission":string,"session":sid}),
            &[],
        ),
        tool(
            "results",
            "Verify retained results in this project, including after a new conversation. Omit the mission for the latest.",
            json!({"mission":string}),
            &[],
        ),
        tool(
            "destroy",
            "Return one interactive session owned by this connection.",
            json!({"session":sid}),
            &[],
        ),
    ]
}
pub(crate) fn call(client: &Client, tools: &[Value], params: &Value) -> Result<Value> {
    let name = params["name"].as_str().ok_or_else(invalid)?;
    let tool = tools
        .iter()
        .find(|t| t["name"] == name)
        .ok_or_else(invalid)?;
    let empty = json!({});
    let p = params.get("arguments").unwrap_or(&empty);
    if p.as_object().ok_or_else(invalid)?.iter().any(|(k, v)| {
        match tool["inputSchema"]["properties"][k]["type"].as_str() {
            Some("boolean") => !v.is_boolean(),
            Some("string") => !v.is_string(),
            Some("object") => !v.is_object(),
            Some("array") => !v.is_array(),
            Some("integer") => v.as_u64().is_none_or(|n| n > 300),
            _ => true,
        }
    }) || tool["inputSchema"]["required"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| p[r.as_str().unwrap()].is_null())
    {
        return Err(invalid());
    }
    let sid = || client.selected(p["session"].as_str());
    let live = p["live"] == true;
    match name {
        "tapirun_providers" => Ok(
            json!({"providers":client.get("providers")?["providers"],"capacity":client.get("capacity")?}),
        ),
        "tapirun_create" => {
            if !matches!(p["provider"].as_str(), Some("ios" | "android"))
                || p.get("path").is_some() && p.get("template").is_some()
            {
                return Err(invalid());
            }
            let template = p["template"].as_str().map(crate::session_id).transpose()?;
            let wait = p["wait_seconds"].as_u64().unwrap_or(60);
            let install = if let Some(path) = p["path"].as_str() {
                let mut install = crate::mobile::prepare_install(Some(Path::new(path)), None)?;
                if let crate::mobile::Install::Upload(app) = &mut install {
                    app.verify(p["provider"].as_str().unwrap_or_default(), &Value::Null)?;
                }
                install
            } else {
                crate::mobile::Install::Product("Sentiers".into())
            };
            let mut session = client.create(
                &json!({"provider":p["provider"],"wait_seconds":wait,"template":template}),
                false,
                Some(&id()?),
            )?;
            let sid = client.selected(None)?;
            let result = (|| {
                let app = install.send(client, &sid)?;
                client.post(
                    &format!("sessions/{sid}/launch"),
                    json!({"bundle":app["bundle"]}),
                )?;
                session["bundle"] = app["bundle"].clone();
                if live {
                    session["live"] = viewer(client, Some(&sid), None)
                        .unwrap_or_else(|e| json!({"unavailable":e.code}));
                }
                Ok(session)
            })();
            if result.is_err() {
                let _ = client.destroy(&sid);
            }
            result
        }
        "tapirun_inspect" if live => viewer(client, Some(&sid()?), None),
        "tapirun_inspect" => client.get(&format!("sessions/{}/inspect", sid()?)),
        "tapirun_action" => {
            let mut step = p["step"].clone();
            crate::journey::step(&mut step)?;
            client.post(&format!("sessions/{}/actions", sid()?), step)
        }
        "tapirun_scenario" if p["path"].is_string() => {
            if ["session", "template"].iter().any(|k| p.get(k).is_some()) {
                return Err(invalid());
            }
            let plan = crate::journey::plan(
                json!({"scenario":p["scenario"],"touches":true,"trim_idle":true}),
            )?;
            let path = Path::new(p["path"].as_str().unwrap_or_default());
            let crate::mobile::Install::Upload(mut app) =
                crate::mobile::prepare_install(Some(path), None)?
            else {
                return Err(invalid());
            };
            let providers = p
                .get("providers")
                .cloned()
                .unwrap_or_else(|| json!([app.provider()]));
            let [provider] = providers.as_array().ok_or_else(invalid)?.as_slice() else {
                return Err(Error::invalid("Choose one provider for your own app."));
            };
            app.verify(provider.as_str().ok_or_else(invalid)?, &plan["scenario"])?;
            mission::submit(
                client,
                json!({"providers":providers,"live":live,"plan":plan}),
                Some(&app),
            )
        }
        "tapirun_scenario" if p.get("scenario").is_some() => {
            if p.get("providers").is_some() || p.get("template").is_some() {
                return Err(invalid());
            }
            client.post(
                &format!("sessions/{}/replay", sid()?),
                json!({"scenario":p["scenario"],"touches":true}),
            )
        }
        "tapirun_scenario" => {
            if p.get("session").is_some() {
                return Err(invalid());
            }
            let mut spec = p.clone();
            if spec.get("providers").is_none() {
                spec["providers"] = json!(["ios"]);
            }
            mission::submit(client, spec, None)
        }
        "tapirun_follow" if p["mission"].is_string() && !p["session"].is_string() => {
            client.get(&format!(
                "missions/{}",
                crate::session_id(p["mission"].as_str().unwrap())?
            ))
        }
        "tapirun_follow" if !p["mission"].is_string() => {
            client.get(&format!("local/receipts/{}", sid()?))
        }
        "tapirun_results" => client.get(&format!(
            "local/results/{}",
            p["mission"]
                .as_str()
                .map(crate::session_id)
                .transpose()?
                .unwrap_or("latest")
        )),
        "tapirun_destroy" => client.destroy(&sid()?),
        _ => Err(invalid()),
    }
}
