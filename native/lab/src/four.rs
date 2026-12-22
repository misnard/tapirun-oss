//! Four isolated MCP connections on one explicitly configured test host.
//! Start sequentially, then exercise the real scenario concurrently. No
//! simulator is deleted by this harness: only the provider owns those pairs.
use super::*;
use std::collections::BTreeSet;

#[derive(Args)]
pub struct Four {
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    binary: PathBuf,
}

fn empty(p: &Profile) -> Result<bool> {
    let s = p.call(&["local", "status"])?;
    let c = &s["capacity"];
    Ok(c["free_slots"] == 4 && c["sessions"] == json!([]) && c["queued"] == 0)
}

impl Four {
    pub fn run(&self) -> Result<()> {
        ensure!(self.out.is_absolute() && self.binary.is_absolute() && self.binary.is_file());
        private_dir(&self.out)?;
        let p = Profile {
            binary: self.binary.clone(),
            profile: self.out.join("owner"),
            out: self.out.clone(),
            provider: "ios".into(),
        };
        let setup = p.call(&[
            "setup",
            "--provider",
            "ios",
            "--slots",
            "4",
            "--prewarm",
            "1",
            "--project",
            "four",
        ])?;
        save(&self.out.join("setup.json"), &setup)?;
        let exercise = self.run_profile(&p);
        let cleanup = (|| -> Result<()> {
            until(100, || empty(&p).unwrap_or(false))?;
            let models = p.call(&["template", "list"])?;
            for item in models["templates"]
                .as_array()
                .context("missing model list")?
            {
                ensure!(
                    item["name"] == "four"
                        && item["project"] == "four"
                        && item["provider"] == "ios"
                );
                let tid = item["id"].as_str().context("model")?;
                let answer = p.call(&["template", "remove", tid])?;
                ensure!(answer["removed"] == true);
            }
            ensure!(p.call(&["template", "list"])?["templates"] == json!([]));
            let free = p.call(&["local", "status"])?;
            save(&self.out.join("returned.json"), &free)?;
            ensure!(p.call(&["local", "stop"])?["running"] == false);
            Ok(())
        })();
        if let Err(e) = &cleanup {
            eprintln!("Check this test profile before reuse: {e:#}");
        }
        let result = exercise?;
        cleanup?;
        save(&self.out.join("summary.json"), &result)?;
        println!("{result}");
        Ok(())
    }

    fn run_profile(&self, p: &Profile) -> Result<Value> {
        ensure!(empty(p)?);
        let before = p.call(&["local", "status"])?;
        save(&self.out.join("before.json"), &before)?;
        ensure!(before["capacity"]["capacity"] == 4 && before["capacity"]["prewarm_limit"] == 1);
        ensure!(
            before["capacity"]["disk_free_mib"].as_u64().unwrap_or(0) > 5200,
            "insufficient free disk for four sessions"
        );
        let model = p.call(&["template", "create", "--provider", "ios", "four"])?;
        save(&self.out.join("model.json"), &model)?;
        let tid = model["id"].as_str().context("template id")?;
        let mut agents = vec![];
        let mut devices = BTreeSet::new();
        for n in 1..=4 {
            let info = p.call(&["local", "status"])?;
            let free = info["capacity"]["disk_free_mib"]
                .as_u64()
                .context("free disk")?;
            eprintln!("opening {n}/4 · {free} MiB available");
            ensure!(free >= 3300, "insufficient free disk");
            let mut agent = Mcp::connect(&mut p.command(), true)?;
            let s = agent.tool(
                "create",
                json!({"provider":"ios","template":tid,"wait_seconds":60}),
            )?;
            let sid = s["id"].as_str().context("session")?.to_owned();
            let device = read(&p.profile.join("results").join(&sid).join("work/ios.json"))?;
            ensure!(s["prewarmed"] == true && s["bundle"] == "fr.sentiers.carnet");
            ensure!(device["sid"] == sid && device["name"] == format!("ios-replay-{sid}"));
            ensure!(devices.insert(device["udid"].as_str().context("UDID")?.to_owned()));
            save(
                &self.out.join(format!("device-{n}.json")),
                &json!({"session":s,"device":device,"before":info["capacity"]}),
            )?;
            ensure!(
                agent
                    .tool("inspect", json!({"session":sid}))?
                    .to_string()
                    .contains("Où partir ?")
            );
            agents.push((sid, agent));
        }
        let busy = p.call(&["local", "status"])?;
        save(&self.out.join("concurrent.json"), &busy)?;
        ensure!(
            busy["capacity"]["free_slots"] == 0
                && busy["capacity"]["sessions"]
                    .as_array()
                    .is_some_and(|s| s.len() == 4)
        );
        let mut fifth = Mcp::connect(&mut p.command(), true)?;
        let refused = fifth.call(
            "tools/call",
            json!({"name":"tapirun_create","arguments":{"provider":"ios","wait_seconds":0}}),
        )?;
        ensure!(
            refused["isError"] == true
                && refused["structuredContent"]["error"]["code"] == "capacity",
            "fifth session was not rejected by the cap"
        );
        fifth.close()?;
        let scenario: Value =
            serde_json::from_slice(include_bytes!("../../../examples/Sentiers/scenario.json"))?;
        let tests = scenario["steps"].as_array().context("scenario")?.len();
        ensure!(tests == 24);
        eprintln!("four agents ready, fifth refused · exercising all screens");
        let outcomes = thread::scope(|scope| {
            let mut handles = vec![];
            for (index, (sid, agent)) in agents.iter_mut().enumerate() {
                let plan = scenario.clone();
                handles.push(scope.spawn(move||->Result<Value>{
                    let start=now();
                    let run=agent.tool("scenario",json!({"session":sid,"scenario":plan}));
                    let end=now();
                    let receipt=agent.tool("follow",json!({"session":sid}))?;
                    save(&self.out.join(format!("receipt-{}.json",index+1)),&receipt)?;
                    let movie=run?;
                    ensure!(movie["steps"]==tests && movie["decoded"].as_u64().is_some_and(|n|n>0) && movie["frames"]==movie["decoded"],"invalid movie");
                    ensure!(receipt["passed"]==true && receipt["steps"].as_array().is_some_and(|s|s.len()==tests && s.iter().all(|v|v["ok"]==true)));
                    Ok(json!({"id":sid,"decoded":movie["decoded"],"sha256":movie["sha256"],"start":start,"end":end,"steps":tests}))
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("MCP thread"))
                .collect::<Vec<_>>()
        });
        let mut clean = Vec::new();
        for (sid, mut agent) in agents {
            let reply = agent.tool("destroy", json!({"session":sid}))?;
            ensure!(reply["state"] == "destroyed");
            agent.close()?;
            let receipt = read(&p.profile.join("results").join(&sid).join("receipt.json"))?;
            ensure!(receipt["phase"] == "returned" && receipt["clean"] == true);
            clean.push(sid);
        }
        let results = outcomes.into_iter().collect::<Result<Vec<_>>>()?;
        let latest = results
            .iter()
            .map(|r| r["start"].as_f64().unwrap())
            .fold(0., f64::max);
        let soonest = results
            .iter()
            .map(|r| r["end"].as_f64().unwrap())
            .fold(f64::INFINITY, f64::min);
        ensure!(latest < soonest);
        Ok(
            json!({"concurrent":4,"overlap_seconds":soonest-latest,"fifth_refused":true,"runs":results,"returned":clean}),
        )
    }
}
