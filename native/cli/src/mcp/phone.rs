use super::{Arguments, invalid};
use crate::{Client, Error, Result, client, download, journey, json_response, mobile};
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::Method;
use serde_json::{Value, json};
use std::path::Path;

fn action(method: &str, a: &Arguments) -> Result<Value> {
    let mut step = match method {
        "tap" | "wait" => {
            let mut target = a.fields(&["text", "identifier", "role", "index", "contains"]);
            if !a.0["x"].is_null() || !a.0["y"].is_null() {
                if ["text", "identifier", "role", "index"]
                    .iter()
                    .any(|key| !a.0[key].is_null())
                    || a.flag("contains")
                {
                    return Err(Error::bad(
                        "invalid_target",
                        "Choose coordinates or an accessibility selector.",
                    ));
                }
                target = a.fields(&["x", "y"]);
            }
            let mut step = json!({"op":method,"target":target,"timeout":a.0["timeout"]});
            if !a.0["long_press"].is_null() {
                step["op"] = json!("long_press");
                step["duration"] = a.0["long_press"].clone();
            }
            step
        }
        "swipe" => {
            let mut step = a.fields(&["direction", "start", "end", "velocity"]);
            step["op"] = json!(if a.flag("scroll") { "scroll" } else { "swipe" });
            step
        }
        "key" => json!({"op":"key","key":a.required("key")?}),
        "type" => json!({"op":"type","text":a.required("text")?,"sensitive":a.flag("sensitive")}),
        "screenshot" => json!({"op":"screenshot","width":a.0["width"],"format":a.0["format"]}),
        "system"
            if matches!(
                a.0["step"]["op"].as_str(),
                Some("appearance" | "rotate" | "location" | "permission")
            ) =>
        {
            a.0["step"].clone()
        }
        _ => return Err(invalid()),
    };
    journey::step(&mut step)?;
    // Single actions use exclude_defaults. The replay endpoint retains them.
    let timeout = if method == "wait" { 8. } else { 4. };
    let fields = step.as_object_mut().ok_or_else(invalid)?;
    fields.retain(|key, value| match key.as_str() {
        "pause_ms" => value != 0,
        "timeout" => value.as_f64() != Some(timeout),
        "duration" => value.as_f64() != Some(0.8),
        "sensitive" => value != false,
        "format" => value != "png",
        _ => true,
    });
    if step["target"]["contains"] == false {
        step["target"].as_object_mut().unwrap().remove("contains");
    }
    Ok(step)
}

const INLINE_LIMIT: u64 = 4 * 1024 * 1024;

fn image(client: &Client, sid: &str, mut data: Value) -> Result<(Value, Option<Value>)> {
    let file = &data["artifact"];
    let malformed = || Error::invalid_response("Invalid screenshot receipt.");
    let size = file["bytes"].as_u64().ok_or_else(malformed)?;
    if size > INLINE_LIMIT {
        data["hint"] = json!("Use tapirun_artifacts download or request a smaller image.");
        return Ok((data, None));
    }
    let name = client::file_name(file["name"].as_str().ok_or_else(malformed)?)?;
    let mime = file["type"]
        .as_str()
        .filter(|s| matches!(*s, "image/jpeg" | "image/png"))
        .ok_or_else(malformed)?;
    let (path, bytes) = download::screenshot(client, sid, name, size)?;
    let image = json!({"type":"image","data":STANDARD.encode(bytes),"mimeType":mime});
    data["path"] = json!(path);
    Ok((data, Some(image)))
}

pub fn call(client: &Client, method: &str, a: &Arguments) -> Result<(Value, Option<Value>)> {
    let sid = client.selected(a.text("session"))?;
    let post = |part: &str, body: Value| client.post(&format!("sessions/{sid}/{part}"), body);
    let get = |part: &str| client.request(Method::GET, &format!("sessions/{sid}/{part}"));
    let data = match method {
        "install" => {
            let path = a.text("path").filter(|s| !s.is_empty()).map(Path::new);
            let product = a.text("product").filter(|s| !s.is_empty());
            if product.is_some() == path.is_some() {
                return Err(Error::bad(
                    "invalid_product",
                    "Choose a local path or a Mac product.",
                ));
            }
            mobile::prepare_install(path, product)?.send(client, &sid)?
        }
        "app" | "launch" | "uninstall" => {
            let op = if method == "app" {
                a.required("operation")?
            } else {
                method
            };
            let body = a
                .text("bundle")
                .filter(|s| !s.is_empty())
                .map_or(Value::Null, |bundle| json!({"bundle":bundle}));
            post(op, body)?
        }
        "inspect" => json_response(
            get("inspect")
                .query(&[("limit", a.number::<i64>("limit")?)])
                .query(&[("full", a.flag("full"))]),
        )?,
        "logs" => json_response(
            get("logs")
                .query(&[("lines", a.number::<i64>("lines")?)])
                .query(&[("unified", a.flag("unified"))]),
        )?,
        "record" if a.text("operation") == Some("start") => post(
            "record/start",
            a.fields(&["canvas", "touches", "trim_idle"]),
        )?,
        "record" => post("record/stop", Value::Null)?,
        "replay" => {
            let path = client::expand(Path::new(a.required("path")?));
            let plan = journey::Recording {
                pace_ms: a.number("pace_ms")?,
                canvas: a.required("canvas")?.to_owned(),
                touches: a.flag("touches"),
                trim_idle: a.flag("trim_idle"),
            }
            .plan(&path, a.flag("preserve_delays"))?;
            post("replay", plan)?
        }
        "report" => {
            let report = post("report", Value::Null)?;
            if a.flag("download") {
                crate::save_files(client, None, &sid, report)?
            } else {
                report
            }
        }
        "artifacts" if a.text("operation") == Some("list") => json_response(get("artifacts"))?,
        "artifacts" => {
            let name = a.text("name").filter(|s| !s.is_empty()).ok_or_else(|| {
                Error::bad("name_required", "Specify a name from the artifact list.")
            })?;
            let path = download::download(client, &sid, client::file_name(name)?, None, None)?;
            json!({"path":path})
        }
        "share" => crate::share(
            client,
            &sid,
            a.required("name")?,
            a.required("target")?,
            a.number("expires")?,
        )?,
        _ => {
            let data = post("actions", action(method, a)?)?;
            if method == "screenshot" && a.flag("inline") {
                return image(client, &sid, data);
            }
            data
        }
    };
    Ok((data, None))
}
