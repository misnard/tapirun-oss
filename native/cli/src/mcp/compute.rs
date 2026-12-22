use super::{Arguments, invalid};
use crate::{
    Client, Error, Result, client,
    vm::{self, Command},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, absolute};

pub fn call(client: &Client, method: &str, a: &Arguments) -> Result<Value> {
    let sid = client.selected(a.text("session"))?;
    let route = format!("sessions/{sid}/vm");
    let cmd = match method {
        "status" => Command::Status,
        "snapshot" => Command::Snapshot,
        "restore" => Command::Restore {
            checkpoint: a.required("checkpoint")?.to_owned(),
        },
        "cancel" => Command::Cancel {
            job: a.required("command")?.to_owned(),
        },
        "output" => {
            return vm::page(
                client,
                &route,
                a.required("command")?,
                a.number("out")?,
                a.number("err")?,
                1,
            );
        }
        "exec" => {
            let env = a.0["env"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(key, value)| {
                    if key.contains('=') {
                        return Err(invalid());
                    }
                    Ok(format!("{key}={}", value.as_str().ok_or_else(invalid)?))
                })
                .collect::<Result<Vec<_>>>()?;
            let argv = serde_json::from_value(a.0["argv"].clone()).map_err(|_| invalid())?;
            let command = Command::Exec {
                cwd: a.required("cwd")?.to_owned(),
                env,
                argv,
                timeout: a.number("timeout_seconds")?,
                limit: a.number("output_limit")?,
                stdin: true,
                detach: !a.flag("wait"),
            };
            let mut input = a.required("stdin")?.as_bytes();
            return command.execute_with_input(client, &sid, &mut input);
        }
        "upload" => {
            let data = match (a.text("text"), a.text("data_b64")) {
                (Some(text), None) => text.as_bytes().to_vec(),
                (None, Some(text)) => STANDARD
                    .decode(text)
                    .map_err(|_| Error::invalid("Invalid base64 data."))?,
                _ => return Err(Error::invalid("Provide either text or data_b64.")),
            };
            if data.len() > 16 * 1024 * 1024 {
                return Err(Error::new("file_too_large", "File exceeds 16 MiB.", 413));
            }
            return vm::upload(client, &route, a.required("path")?, data);
        }
        "download" => {
            let path = a.required("path")?;
            if a.flag("inline") {
                let (mut meta, bytes) = vm::download(client, &route, path)?;
                meta["data_b64"] = json!(STANDARD.encode(bytes));
                return Ok(meta);
            }
            let folder = absolute(client.output_dir(&sid)?)?;
            if folder.is_symlink() {
                return Err(Error::new(
                    "private_file",
                    "Check the output directory.",
                    409,
                ));
            }
            std::fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&folder)?;
            let dir = tempfile::Builder::new()
                .prefix("vm-")
                .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .tempdir_in(folder)?;
            let name = Path::new(path)
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| client::file_name(name).is_ok())
                .unwrap_or("download.bin");
            let destination = dir.path().join(name);
            let mut data = Command::Download {
                path: path.to_owned(),
                destination: destination.clone(),
            }
            .execute(client, &sid)?;
            data["local_path"] = json!(destination);
            let _ = dir.keep();
            return Ok(data);
        }
        _ => return Err(invalid()),
    };
    cmd.execute(client, &sid)
}
