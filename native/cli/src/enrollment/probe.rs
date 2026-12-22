//! Exercise the actual installed guest command and its selected credentials.
//! Only tools for reading identity and capacity are used for enrollment.
use super::RIGHTS;
use crate::{Error, Result, mcp::guest, tool};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Seek, Write};
use std::process::{Command, Stdio};

fn unavailable() -> Error {
    Error::new(
        "mcp_unavailable",
        "Access saved. Restore the private tunnel and repeat join, or run leave to revoke.",
        409,
    )
}

pub fn check(server: &Value, receipt: &Value) -> Result<Value> {
    perform(server, receipt).map_err(|_| unavailable())
}

fn perform(server: &Value, receipt: &Value) -> Result<Value> {
    let uri = &guest::GUIDE["resource"]["uri"];
    let mut input = tempfile::tempfile()?;
    for (id, method, params) in [
        (
            1,
            "initialize",
            json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"tapirun-join","version":env!("CARGO_PKG_VERSION")}}),
        ),
        (0, "notifications/initialized", json!({})),
        (2, "tools/list", json!({})),
        (3, "resources/list", json!({})),
        (4, "resources/read", json!({"uri":uri})),
        (
            5,
            "tools/call",
            json!({"name":"tapirun_identity","arguments":{}}),
        ),
        (
            6,
            "tools/call",
            json!({"name":"tapirun_capacity","arguments":{}}),
        ),
    ] {
        let mut frame = json!({"jsonrpc":"2.0","method":method,"params":params});
        if id != 0 {
            frame["id"] = json!(id);
        }
        writeln!(input, "{frame}")?;
    }
    input.rewind()?;
    let mut command = Command::new(server["command"].as_str().ok_or_else(unavailable)?);
    for arg in server["args"].as_array().ok_or_else(unavailable)? {
        command.arg(arg.as_str().ok_or_else(unavailable)?);
    }
    command.stderr(Stdio::null());
    let mut output = tempfile::tempfile()?;
    if !tool::exchange(
        &mut command,
        45,
        Stdio::from(input),
        &output,
        4 * 1024 * 1024,
    )?
    .success()
    {
        return Err(unavailable());
    }
    output.rewind()?;
    let mut answers = Vec::new();
    for line in BufReader::new(output).lines() {
        let frame = super::unique_json(line?.as_bytes()).ok_or_else(unavailable)?;
        if frame["jsonrpc"] != "2.0"
            || frame["id"] != answers.len() + 1
            || !frame["result"].is_object()
        {
            return Err(unavailable());
        }
        answers.push(frame["result"].clone());
    }
    let [hello, catalog, resources, guide, identity, capacity] = answers.as_slice() else {
        return Err(unavailable());
    };
    let names = catalog["tools"].as_array().ok_or_else(unavailable)?;
    let links = resources["resources"].as_array().ok_or_else(unavailable)?;
    let contents = guide["contents"].as_array().ok_or_else(unavailable)?;
    let who = &identity["structuredContent"];
    let mut rights = who["permissions"]
        .as_array()
        .ok_or_else(unavailable)?
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(unavailable)?;
    rights.sort_unstable();
    let providers = &capacity["structuredContent"]["by_provider"];
    if hello["serverInfo"]["name"] != "tapirun"
        || names.len() != guest::TOOLS.len()
        || !guest::TOOLS
            .iter()
            .all(|name| names.iter().any(|tool| tool["name"] == *name))
        || !catalog["nextCursor"].is_null()
        || !resources["nextCursor"].is_null()
        || links.len() != 1
        || links[0]["uri"] != *uri
        || contents.len() != 1
        || contents[0]["uri"] != *uri
        || contents[0]["text"] != guest::GUIDE["text"]
        || identity["isError"] == true
        || capacity["isError"] == true
        || ["organization", "user", "key"]
            .iter()
            .any(|key| who[*key] != receipt[*key])
        || who["kind"] != "service"
        || rights != RIGHTS
        || !providers.is_object()
    {
        return Err(unavailable());
    }
    Ok(providers.clone())
}
