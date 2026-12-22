//! Two distinct first-result contracts. Only the fixed welcome project can
//! be used by a mission-only identity. Never retry VM creation or execution.
use super::{
    missions::{active, malformed, read_progress, rows, text},
    results,
};
use crate::{Client, Error, Result, download, json_response, session_id, vm};
use reqwest::Method;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};
use tapirun_artifact::{hex, matches_file};

const WELCOME: &str = "b8d0365477e9250d2efe1a4c82e71cd302723d858492b668e6e7eb4bae739b82";
const WELCOME_BYTES: &[u8] = b"Tapirun OK\n";
const WELCOME_FILE: &str = "tapirun.txt";
const NAME: &str = "architecture.txt";
const GUEST_PATH: &str = "/work/architecture.txt";

pub fn run(client: &Client, destination: Option<&Path>) -> Result<Value> {
    let started = Instant::now();
    let who = client.get("whoami")?;
    let mut result = if who["mission_only"] == true {
        welcome(client, destination)?
    } else {
        service(client, &who, destination)?
    };
    result["mission_seconds"] = json!((started.elapsed().as_secs_f64() * 1000.).round() / 1000.);
    Ok(result)
}

fn welcome(client: &Client, destination: Option<&Path>) -> Result<Value> {
    let data = client.get("projects")?;
    let mut candidates = rows(&data, "projects")?
        .iter()
        .filter(|p| p["fingerprint"] == WELCOME);
    let project = candidates
        .next()
        .filter(|_| candidates.next().is_none())
        .ok_or_else(|| {
            Error::new(
                "welcome_unavailable",
                "Ask the team to check the welcome project.",
                409,
            )
        })?;
    let pid = session_id(text(project, "id")?)?;
    let mut detail=client.post("missions",json!({"project":pid,"reference":"welcome","providers":["vm"],"reason":"Verify my first VM result"}))?;
    let id = session_id(text(&detail, "id")?)?.to_owned();
    let deadline = Instant::now() + Duration::from_secs(190);
    while active(&detail) && Instant::now() < deadline {
        sleep(Duration::from_millis(500));
        detail = read_progress(client, &id, Some(deadline), None)?;
    }
    if detail["state"] != "succeeded"
        || detail["clean"] != true
        || rows(&detail, "runs")?.len() != 1
    {
        let reason = detail["reason"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(text(&detail, "state")?);
        return Err(Error::new(
            "welcome_incomplete",
            format!("Inspect mission {id} ({reason}). Check VM capacity and budget."),
            409,
        ));
    }
    let run = &detail["runs"][0];
    let sha = hex(&Sha256::digest(WELCOME_BYTES));
    let mut items = rows(run, "artifacts")?
        .iter()
        .filter(|f| f["name"] == WELCOME_FILE && f["sid"] == run["session"] && f["sha256"] == sha);
    let item = items
        .next()
        .filter(|_| items.next().is_none() && run["clean"] == true)
        .ok_or_else(|| {
            Error::new(
                "missing_artifact",
                format!("Check the result for mission {id}."),
                409,
            )
        })?;
    let aid = text(item, "id")?;
    let path = download::retrieve_expected(client, aid, destination, Some(item))?;
    if !matches_file(&path, WELCOME_BYTES.len() as u64, &sha)? {
        return Err(Error::new(
            "checksum_mismatch",
            "Check the retained welcome file.",
            502,
        ));
    }
    Ok(
        json!({"mission":id,"project":pid,"session":run["session"],"returned":true,"artifact":aid,"name":WELCOME_FILE,"bytes":item["bytes"],"sha256":sha,"path":path,"verified":true}),
    )
}

fn ready(client: &Client, who: &Value) -> Result<String> {
    let required = ["read", "run", "artifacts"];
    if who["kind"] != "service"
        || !who["permissions"].as_array().is_some_and(|p| {
            required.iter().all(|k| p.iter().any(|v| v == k))
                && p.iter().all(|v| required.iter().any(|k| v == k))
        })
    {
        return Err(Error::new(
            "agent_scope",
            "Ask your owner for a temporary service key limited to read, run and artifacts.",
            403,
        ));
    }
    let deployment = client.get("deployment")?;
    let actual = &deployment["observed"];
    if deployment["mode"] != "open"
        || !matches!(
            deployment["status"].as_str(),
            Some("verified" | "rolled_back")
        )
        || actual["intact"] != true
        || actual["api"].as_str().is_none_or(str::is_empty)
        || actual["api"] != actual["console"]
        || actual["api"] != actual["catalog"]
    {
        return Err(Error::new(
            "deployment_unverified",
            "Open Deployment. Wait for a verified release with admissions open.",
            409,
        ));
    }
    let capacity = client.get("capacity")?;
    if capacity["by_provider"]["vm"].as_u64().unwrap_or_default() == 0
        && capacity["by_provider"]["vm"] != true
    {
        client.post("estimate", json!({"provider":"vm"}))?;
        return Err(Error::new(
            "capacity",
            "Check the team quota and free a Compute slot in Fleet.",
            429,
        ));
    }
    Ok(text(actual, "api")?.to_owned())
}

fn inspect(sid: &str, code: &str) -> Error {
    Error::new(
        "outcome_unknown",
        format!(
            "Inspect session {sid} in History before continuing ({code}). Do not repeat the command. Release the VM once its state is known."
        ),
        503,
    )
}

fn release(client: &Client, sid: &str) -> Result<()> {
    let receipt = client.destroy(sid).map_err(|e| inspect(sid, &e.code))?;
    if receipt["state"] != "destroyed" {
        return Err(inspect(sid, "release_unconfirmed"));
    }
    Ok(())
}

fn execute(client: &Client, sid: &str) -> Result<String> {
    let result = vm::Command::Exec {
        cwd: "/work".to_owned(),
        env: Vec::new(),
        timeout: 10,
        limit: 1024 * 1024,
        stdin: false,
        detach: false,
        argv: vec![
            "/bin/sh".into(),
            "-c".into(),
            "uname -m > /work/architecture.txt && cat /work/architecture.txt".into(),
        ],
    }
    .execute(client, sid)?;
    let architecture = result["stdout"]
        .as_str()
        .and_then(|s| s.strip_suffix('\n'))
        .filter(|s| {
            (1..=48).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        });
    if result["code"] != 0
        || result["timed_out"] != false
        || result["cancelled"] != false
        || architecture.is_none()
    {
        return Err(Error::new(
            "guest_error",
            "Check uname and /work in the approved VM image.",
            422,
        ));
    }
    let (_, bytes) = vm::download(client, &format!("sessions/{sid}/vm"), GUEST_PATH)?;
    let stdout = text(&result, "stdout")?;
    if bytes != stdout.as_bytes() {
        return Err(Error::new(
            "checksum_mismatch",
            "Check the extracted file in the library.",
            422,
        ));
    }
    Ok(stdout.to_owned())
}

fn retained(client: &Client, sid: &str, sha: &str) -> Result<Value> {
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let library = results::library(client, Some(sid), None, "", 200)?;
        let mut items = rows(&library, "artifacts")?
            .iter()
            .filter(|item| item["name"] == NAME && item["sid"] == sid);
        if let Some(item) = items.next() {
            if items.next().is_some() || item["sha256"] != sha {
                return Err(Error::new(
                    "checksum_mismatch",
                    format!("Inspect the conflicting library results for {sid}."),
                    409,
                ));
            }
            return Ok(item.clone());
        }
        if Instant::now() >= deadline {
            return Err(Error::new(
                "upload_pending",
                format!(
                    "VM {sid} returned. Check pending uploads in Fleet, then search Results for {sid}."
                ),
                409,
            ));
        }
        sleep(Duration::from_millis(500));
    }
}

fn service(client: &Client, who: &Value, destination: Option<&Path>) -> Result<Value> {
    let revision = ready(client, who)?;
    let mut uid = [0; 5];
    getrandom::fill(&mut uid)
        .map_err(|_| Error::bad("local_error", "Unable to generate a request ID."))?;
    let project = format!("Pilot-{}", hex(&uid));
    let spec =
        json!({"provider":"vm","snapshot":false,"wait_seconds":0,"priority":0,"project":project});
    let lease = client.create(&spec, false, Some(&project)).map_err(|e| {
        if e.status < 500 {
            e
        } else {
            Error::new(
                "outcome_unknown",
                format!("Inspect {project} in History. Do not retry creation."),
                503,
            )
        }
    })?;
    let sid = session_id(text(&lease, "id")?)?;
    let command = execute(client, sid);
    if let Err(e) = &command
        && (e.status >= 500 || e.code == "outcome_unknown")
    {
        return Err(inspect(sid, &e.code));
    }
    release(client, sid)?;
    let expected = command?;
    let sha = hex(&Sha256::digest(expected.as_bytes()));
    let item = retained(client, sid, &sha)?;
    let history = json_response(
        client
            .request(Method::GET, "history")
            .query(&[("limit", 250)]),
    )?;
    let session = rows(&history, "sessions")?
        .iter()
        .find(|r| r["id"] == sid)
        .filter(|r| r["state"] == "destroyed")
        .ok_or_else(|| {
            Error::new(
                "release_unconfirmed",
                format!("Check session {sid} in History before continuing."),
                409,
            )
        })?;
    let aid = item["id"].as_str().ok_or_else(malformed)?;
    let path = download::retrieve(client, aid, destination)?;
    if !matches_file(&path, expected.len() as u64, &sha)? {
        return Err(Error::new(
            "checksum_mismatch",
            format!("Discard this copy and inspect result {aid}."),
            502,
        ));
    }
    Ok(
        json!({"revision":revision,"project":project,"session":sid,"worker":session["worker"],"returned":true,"artifact":aid,"name":NAME,"architecture":expected.trim(),"bytes":expected.len(),"sha256":sha,"verified":true,"path":path}),
    )
}
