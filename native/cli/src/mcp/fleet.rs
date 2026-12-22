use super::{Arguments, invalid};
use crate::{
    Client, Error, Result,
    cloud::{Create, Device},
    json_response, session_id,
};
use reqwest::Method;
use serde_json::{Value, json};

fn string(args: &Arguments, key: &str) -> Option<String> {
    args.text(key).map(str::to_owned)
}

fn device(args: &Arguments, legacy: bool) -> Device {
    Device {
        model: string(args, if legacy { "model" } else { "device" }),
        ios: string(args, "ios"),
        android: string(args, "android"),
        snapshot: args.flag("snapshot"),
    }
}

fn create(client: &Client, a: &Arguments) -> Result<Value> {
    let optional = |key: &str| {
        (!a.0[key].is_null())
            .then(|| a.number::<u64>(key))
            .transpose()
    };
    if a.text("arch")
        .is_some_and(|s| !matches!(s, "arm64" | "aarch64" | "x86_64" | "amd64"))
    {
        return Err(invalid());
    }
    Create {
        provider: a.required("provider")?.to_owned(),
        device: device(a, false),
        host: string(a, "host"),
        image: string(a, "image"),
        arch: string(a, "arch"),
        cpu: optional("cpu")?
            .map(u32::try_from)
            .transpose()
            .map_err(|_| invalid())?,
        memory: optional("memory_mib")?,
        disk: optional("disk_mib")?,
        priority: optional("priority")?
            .map(u8::try_from)
            .transpose()
            .map_err(|_| invalid())?,
        project: string(a, "project"),
        idempotency_key: string(a, "idempotency_key"),
        enqueue: a.flag("enqueue"),
        wait_seconds: a.0["wait_seconds"].as_f64().ok_or_else(invalid)?,
    }
    .execute(client)
}

fn session(client: &Client, method: &str, legacy: bool, a: &Arguments) -> Result<Value> {
    let op = if method == "session" {
        a.required("operation")?
    } else {
        method
    };
    match op {
        "list" => client.get("sessions"),
        "cool" => client.delete("prewarm"),
        "create" if !legacy => create(client, a),
        "create" | "prewarm" => {
            let wait = if op == "create" {
                a.0["wait_seconds"].as_f64().unwrap_or_default()
            } else {
                0.
            };
            let mut body = device(a, legacy).body(a.text("provider").unwrap_or("ios"), wait)?;
            if legacy {
                body.as_object_mut().unwrap().remove("provider");
            }
            if op == "prewarm" {
                client.post("prewarm", body)
            } else {
                client.create(&body, false, None)
            }
        }
        _ => {
            let sid = client.selected(a.text("session"))?;
            match op {
                "show" => client.get(&format!("sessions/{sid}")),
                "destroy" => client.destroy(&sid),
                "boot" | "shutdown" => client.post(&format!("sessions/{sid}/{op}"), Value::Null),
                _ => Err(invalid()),
            }
        }
    }
}

fn malformed() -> Error {
    Error::invalid_response("Invalid host inventory.")
}
fn rows(data: &Value) -> Result<&Vec<Value>> {
    data.as_array().ok_or_else(malformed)
}
fn names(data: &Value, key: &str) -> Result<Value> {
    let ids = rows(data)?
        .iter()
        .map(|m| m[key].as_str().ok_or_else(malformed))
        .collect::<Result<Vec<_>>>()?;
    Ok(json!(ids))
}
fn project(row: &mut Value, fields: &[&str]) -> Result<()> {
    row.as_object_mut()
        .ok_or_else(malformed)?
        .retain(|k, _| fields.contains(&k.as_str()));
    Ok(())
}

pub fn call(client: &Client, method: &str, legacy: bool, a: &Arguments) -> Result<Value> {
    match method {
        "providers" | "doctor" | "stats" | "products" | "capacity" | "deployment" => {
            client.get(method)
        }
        "identity" => client.get("whoami"),
        "devices" if legacy => {
            let inventory = client.get("devices")?;
            let mut runtimes = Vec::new();
            for runtime in rows(&inventory["runtimes"])? {
                runtimes.push(
                    json!({"ios":runtime["version"],"models":names(&runtime["models"],"name")?}),
                );
            }
            Ok(json!({"runtimes":runtimes}))
        }
        "devices" => json_response(
            client
                .request(Method::GET, "devices")
                .query(&[("provider", a.required("provider")?)]),
        ),
        "job" => {
            let job = format!("jobs/{}", session_id(a.required("job")?)?);
            if a.text("operation") == Some("cancel") {
                client.delete(&job)
            } else {
                client.get(&job)
            }
        }
        "incidents" => {
            let mut request = client.request(Method::GET, "incidents");
            if let Some(worker) = a.text("worker") {
                request = request.query(&[("worker", session_id(worker)?)]);
            }
            let mut data = json_response(request)?;
            for values in data.as_object_mut().ok_or_else(malformed)?.values_mut() {
                values.as_array_mut().ok_or_else(malformed)?.truncate(20);
            }
            Ok(data)
        }
        "history" => {
            let data = json_response(
                client
                    .request(Method::GET, "history")
                    .query(&[("limit", a.number::<i64>("limit")?.clamp(1, 50))]),
            )?;
            let mut sessions = rows(&data["sessions"])?.clone();
            for row in &mut sessions {
                project(
                    row,
                    &["id", "request_id", "provider", "project", "worker", "state"],
                )?;
            }
            Ok(json!({"sessions":sessions}))
        }
        "usage" => {
            let mut data = client.get("usage")?;
            data.as_object_mut()
                .ok_or_else(malformed)?
                .retain(|key, _| !matches!(key.as_str(), "by_agent" | "by_worker" | "by_project"));
            Ok(data)
        }
        "hosts" => {
            if let Some(host) = a.text("host") {
                return client.get(&format!("hosts/{}", session_id(host)?));
            }
            let mut hosts = rows(&client.get("hosts")?["hosts"])?.clone();
            for host in &mut hosts {
                let providers = match host.get("providers") {
                    Some(v) => names(v, "id")?,
                    None => json!([]),
                };
                project(
                    host,
                    &[
                        "id",
                        "name",
                        "state",
                        "active",
                        "capacity",
                        "arch",
                        "system",
                        "last_seen",
                        "connected_since",
                        "qualified",
                        "available",
                        "by_provider",
                        "pending_uploads",
                        "reason",
                        "admission",
                        "graphical_session",
                        "last_ios_command",
                    ],
                )?;
                host["providers"] = providers;
            }
            Ok(json!({"hosts":hosts}))
        }
        "images" => {
            let mut data = client.get("images")?;
            project(&mut data, &["profiles", "vm_sizes", "images"])?;
            if data.get("vm_sizes").is_none() {
                data["vm_sizes"] = json!([]);
            }
            for (provider, images) in data["images"].as_object_mut().ok_or_else(malformed)? {
                for image in images.as_array_mut().ok_or_else(malformed)? {
                    let models = (provider == "vm")
                        .then(|| names(&image["models"], "id"))
                        .transpose()?;
                    project(image, &["id", "version"])?;
                    if let Some(models) = models {
                        image["models"] = models;
                    }
                }
            }
            Ok(data)
        }
        _ => session(client, method, legacy, a),
    }
}
