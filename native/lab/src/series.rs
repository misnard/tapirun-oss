use super::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Args)]
pub struct Campaign {
    #[command(flatten)]
    e: Profile,
    #[arg(long)]
    template: String,
    #[arg(long,default_value_t=10,value_parser=clap::value_parser!(u32).range(1..=50))]
    count: u32,
    /// Resume at the next missing observation. A partial observation must be recovered first.
    #[arg(long)]
    resume: bool,
}
fn watch(stop: &AtomicBool, link: &Value, sid: &str) -> Result<Value> {
    let viewer = Viewer::login(link)?;
    let mut last = String::new();
    let mut frames = 0usize;
    let mut total = 0usize;
    let mut first = None;
    let mut previous = now() - 2.;
    let mut samples = vec![];
    let mut last_hash = None;
    let mut distinct = 0;
    while !stop.load(Ordering::Acquire) {
        let t = Instant::now();
        if let Some((id, data)) = viewer.frame(sid, &last)? {
            last = id;
            let hash = Sha256::digest(&data);
            if Some(hash) != last_hash {
                distinct += 1;
                last_hash = Some(hash);
            }
            total += data.len();
            frames += 1;
            first.get_or_insert(now());
        } else if t.elapsed() < Duration::from_millis(20) {
            thread::sleep(Duration::from_millis(75));
        }
        let at = now();
        if at - previous > 0.45 {
            let state = viewer.get("state")?.error_for_status()?.json::<Value>()?;
            let active = &state["runs"][0];
            ensure!(active["id"] == sid);
            samples.push(json!({"at":at,"mode":active["stream"]["mode"],"phase":active["phase"],"step":active["stream"]["step"],
                "sent":active["stream"]["frames"],"frames":frames,"bytes":total}));
            if active["clean"] == true {
                break;
            }
            previous = at;
        }
    }
    Ok(
        json!({"first_at":first,"received":frames,"distinct":distinct,"bytes":total,"samples":samples}),
    )
}
// Only aggregate the process tree of the listener from this profile.
// Simulator services managed by the platform are outside this metric.
fn sample(root: u32) -> Result<Value> {
    let ps = Command::new("ps")
        .args(["-ax", "-o", "pid=,ppid=,%cpu=,rss="])
        .output()?;
    ensure!(ps.status.success());
    let mut rows = BTreeMap::new();
    for row in String::from_utf8(ps.stdout)?.lines() {
        let mut fields = row.split_whitespace();
        let Some(pid) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Some(ppid) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Some(cpu) = fields.next().and_then(|s| s.parse::<f64>().ok()) else {
            continue;
        };
        let Some(kib) = fields.next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        rows.insert(pid, (ppid, cpu, kib));
    }
    let mut owned = BTreeSet::from([root]);
    loop {
        let prior = owned.len();
        for (&p, (ppid, _, _)) in &rows {
            if owned.contains(ppid) {
                owned.insert(p);
            }
        }
        if prior == owned.len() {
            break;
        }
    }
    let mut cpu = 0.;
    let mut rss = 0u64;
    for pid in &owned {
        if let Some(row) = rows.get(pid) {
            cpu += row.1;
            rss += row.2;
        }
    }
    ensure!(rss > 0);
    Ok(json!({"at":now(),"cpu":cpu,"rss_kib":rss,"count":owned.len()}))
}
fn time(run: &Value, phase: &str) -> Option<f64> {
    run["events"]
        .as_array()?
        .iter()
        .find(|r| r["phase"] == phase)?["at"]
        .as_f64()
}
fn timing(run: &Value) -> Option<f64> {
    Some((time(run, "collecting")? - time(run, "testing")?) * 1000.)
}
fn attempts(count: u32) -> Vec<(String, bool, bool, bool)> {
    let mut all = Vec::new();
    for n in 1..=count {
        all.push((format!("cold-{n:02}"), false, false, false));
        for live in [n % 2 == 0, n % 2 != 0] {
            let kind = if live { "view" } else { "copy" };
            all.push((format!("{kind}-{n:02}"), true, live, false));
        }
    }
    all.push(("regression".to_string(), true, true, true));
    all
}
impl Campaign {
    pub fn run(&self) -> Result<()> {
        let e = &self.e;
        ensure!(e.profile.is_absolute() && e.binary.is_absolute() && e.out.is_absolute());
        let hash = Sha256::digest(fs::read(&e.binary)?)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        if !self.resume {
            fs::create_dir(&e.out)?;
        }
        let meta = e.out.join("series.json");
        let data = json!({"sha256":hash,"template":self.template,"count":self.count,"provider":e.provider,"profile":e.profile});
        if self.resume {
            ensure!(read(&meta)? == data)
        } else {
            save(&meta, &data)?;
        }
        ensure!(
            e.call(&["template", "list"])?["templates"]
                .as_array()
                .context("templates")?
                .iter()
                .any(|t| t["id"] == self.template && t["provider"] == e.provider)
        );
        for (name, prepared, live, fault) in attempts(self.count) {
            let path = e.out.join(format!("{name}.json"));
            if self.resume && path.exists() {
                ensure!(read(&path)?["result"]["clean"] == true);
                continue;
            }
            // After a return the admission monitor needs three stable
            // samples. Wait before the first attempt, never retry a run.
            let deadline = Instant::now() + Duration::from_secs(30);
            let status = loop {
                let status = e.call(&["local", "status"])?;
                let capacity = &status["capacity"];
                ensure!(
                    capacity["reserved"] == 0 && capacity["queued"] == 0,
                    "Profile is not idle before {name}"
                );
                if capacity["pressure"] == "normal" {
                    break status;
                }
                ensure!(
                    Instant::now() < deadline,
                    "Memory pressure before {name}: {} ({} MiB available)",
                    capacity["pressure"],
                    capacity["memory_available_mib"]
                );
                thread::sleep(Duration::from_secs(1));
            };
            ensure!(
                status["capacity"]["disk_free_mib"]
                    .as_u64()
                    .unwrap_or_default()
                    > 4200,
                "Insufficient local space"
            );
            let pid = read(&e.profile.join("listener.json"))?["pid"]
                .as_u64()
                .context("missing listener PID")? as u32;
            let mut args = vec!["demo", "--provider", &e.provider, "--detach"];
            if prepared {
                args.extend(["--template", &self.template]);
            }
            if live {
                args.push("--live");
            }
            if fault {
                args.push("--regression");
            }
            let marker = e.out.join(format!("{name}.start"));
            save(&marker, &json!({"at":now(),"name":name}))?;
            let mission = e.call(&args)?;
            let id = mission["id"].as_str().context("mission id")?;
            let sid = mission["runs"][0]["session"]
                .as_str()
                .context("session id")?;
            save(
                &e.out.join(format!("{name}.mission")),
                &json!({"at":now(),"id":id,"session":sid}),
            )?;
            eprintln!("{} {name} {id} opened", e.provider);
            let stop = AtomicBool::new(false);
            let (out, stats, watcher) = thread::scope(|s| {
                let spectator = live.then(|| s.spawn(|| watch(&stop, &mission["live"], sid)));
                let cpu = s.spawn(|| {
                    let mut samples = Vec::new();
                    while !stop.load(Ordering::Acquire) {
                        if let Ok(v) = sample(pid) {
                            samples.push(v);
                        }
                        thread::sleep(Duration::from_millis(700));
                    }
                    samples
                });
                let out = e.command().args(["local", "follow", id]).output();
                stop.store(true, Ordering::Release);
                (
                    out,
                    cpu.join().unwrap(),
                    spectator.map(|r| {
                        r.join()
                            .unwrap()
                            .unwrap_or_else(|e| json!({"error":e.to_string()}))
                    }),
                )
            });
            let out = out?;
            fs::write(e.out.join(format!("{name}.progress")), &out.stderr)?;
            let result = parse(&out)?;
            let r = &result["runs"][0];
            let elapsed = timing(r);
            let summary = json!({"name":name,"id":id,"session":sid,"live":live,"prepared":prepared,"fault":fault,"exit":out.status.code(),
                "scenario_ms":elapsed,"passed":result["passed"],"clean":result["clean"],"complete":result["complete"],
                "ready_ms":r["ready_ms"],"decoded":r["movie"]["decoded"],"frames":watcher.as_ref().map(|w|&w["received"]),"error":r["error"]["code"]});
            save(
                &path,
                &json!({"summary":summary,"result":result,"observer":watcher,"resources":stats}),
            )?;
            eprintln!("{summary}");
            ensure!(result["clean"] == true, "Uncertain return for {id}");
        }
        self.check()
    }
    pub fn check(&self) -> Result<()> {
        let e = &self.e;
        let mut groups = BTreeMap::<String, usize>::new();
        let mut sessions = BTreeSet::new();
        let mut pairs = BTreeMap::new();
        let mut cold = Vec::new();
        let mut prepared = Vec::new();
        let mut usage = BTreeMap::<String, Vec<f64>>::new();
        let mut flags = Vec::new();
        let mut negative = false;
        for (name, from_model, live, fault) in attempts(self.count) {
            let entry = read(&e.out.join(format!("{name}.json")))?;
            let s = &entry["summary"];
            let id = s["id"].as_str().context("mission id")?;
            let out = e.command().args(["local", "review", id]).output()?;
            let result = parse(&out)?;
            let run = &result["runs"][0];
            ensure!(
                result == entry["result"],
                "Offline reread differs at {name}"
            );
            ensure!(sessions.insert(run["id"].as_str().context("session")?.to_owned()));
            ensure!(
                run["provider"] == e.provider
                    && run["id"] == s["session"]
                    && result["clean"] == true
            );
            ensure!(
                run["template"]
                    == if from_model {
                        json!(&self.template)
                    } else {
                        Value::Null
                    }
            );
            if !run["report"].is_object() {
                flags.push(format!("{name}: missing report"));
            }
            let pass = result["passed"] == true
                && result["complete"] == true
                && out.status.success()
                && s["exit"] == 0
                && run["movie"]["decoded"].as_u64().unwrap_or_default() > 0
                && run["movie"]["decoded"] == run["movie"]["frames"]
                && run["steps"].as_array().is_some_and(|steps| {
                    steps.len() == 24 && steps.iter().all(|a| a["ok"] == true)
                });
            if fault {
                negative = !out.status.success()
                    && s["exit"] == 1
                    && run["diagnostic"]["step"] == 23
                    && run["category"] == "application"
                    && run["diagnostic"]["expected"] == "Lac d’Anterne"
                    && result["complete"] == true
                    && run["diagnostic"]["observed"]
                        .as_array()
                        .is_some_and(|v| v.iter().any(|a| a == "Les Ocres de Rustrel"));
                continue;
            }
            if pass {
                let kind = name.split('-').next().unwrap();
                *groups.entry(kind.to_owned()).or_default() += 1;
                let start = time(run, "testing").context("testing")?;
                let end = time(run, "collecting").context("collecting")?;
                let ready = run["ready_ms"].as_f64().context("ready")?;
                if !from_model {
                    cold.push(ready);
                } else {
                    if !live {
                        prepared.push(ready);
                    }
                    pairs.insert(name.clone(), (end - start) * 1000.);
                    if let Some(samples) = entry["resources"].as_array() {
                        for a in samples
                            .iter()
                            .filter(|a| a["at"].as_f64().is_some_and(|v| v >= start && v <= end))
                        {
                            for key in ["cpu", "rss_kib"] {
                                usage
                                    .entry(format!("{kind}_{key}"))
                                    .or_default()
                                    .push(a[key].as_f64().context("sample")?);
                            }
                        }
                    }
                    if live {
                        let observer = &entry["observer"];
                        if observer["distinct"].as_u64().unwrap_or_default() == 0 {
                            flags.push(format!("{name}: no frames"));
                            continue;
                        }
                        let data = observer["samples"].as_array().context("samples")?;
                        let bytes = |a: &Value| a["bytes"].as_f64().unwrap_or_default();
                        let during = data
                            .iter()
                            .filter(|a| a["phase"] == "testing")
                            .collect::<Vec<_>>();
                        if let (Some(a), Some(b)) = (during.first(), during.last()) {
                            usage
                                .entry("viewer_bytes_s".into())
                                .or_default()
                                .push((bytes(b) - bytes(a)) / (end - start));
                            let diff = |a: &Value| {
                                a["sent"].as_f64().unwrap_or_default()
                                    - a["frames"].as_f64().unwrap_or_default()
                            };
                            usage
                                .entry("skipped_updates".into())
                                .or_default()
                                .push((diff(b) - diff(a)).max(0.));
                        }
                    }
                }
            } else {
                flags.push(format!("{name}: failed"));
            }
        }
        let ratios = (1..=self.count)
            .filter_map(|n| {
                Some(
                    (pairs.get(&format!("view-{n:02}"))? / pairs.get(&format!("copy-{n:02}"))?
                        - 1.)
                        * 100.,
                )
            })
            .collect::<Vec<_>>();
        let usage = usage
            .into_iter()
            .map(|(k, v)| {
                (
                    k,
                    json!({"p50":median(&v),"p95":percentile(&v,95),"n":v.len()}),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let summary = json!({"provider":e.provider,"completed":sessions.len(),"passed":groups,"cold_ready_ms":median(&cold),
            "copy_ready_ms":median(&prepared),"regression_detected":negative,"paired_cost_pct":ratios,"cost_pct":median(&ratios),"flags":flags,"resources":usage});
        println!("{summary}");
        ensure!(
            negative
                && ratios.len() == self.count as usize
                && groups.get("cold").copied().unwrap_or_default() * 10 >= 9 * self.count as usize
                && flags
                    .iter()
                    .all(|v| v.starts_with("cold-") && v.ends_with(": failed"))
                && median(&ratios).is_some_and(|v| v <= 10.),
            "Not all acceptance thresholds passed"
        );
        Ok(())
    }
}
