//! End-to-end mobile-to-browser motion test. The timer starts on submitting
//! the one-use viewer code. Chrome startup and manual typing are excluded.
use super::*;
use browser::{Browser, Sample};
use clock::Clock;
use std::io::Write;
mod build;
mod clock;
mod readout;
mod transport;
pub use transport::TransportStudy;
const APP: &str = "dev.tapirun.pattern";

#[derive(Args)]
pub struct Study {
    #[command(flatten)]
    e: Profile,
    #[arg(long,default_value_t=20,value_parser=clap::value_parser!(u32).range(1..=35))]
    openings: u32,
    #[arg(long,default_value_t=30,value_parser=clap::value_parser!(u32).range(1..=45))]
    seconds: u32,
}
struct Window {
    count: usize,
    openings: Vec<Vec<u64>>,
    frames: Vec<Vec<Sample>>,
    slow: usize,
}
impl Study {
    pub fn run(&self) -> Result<()> {
        let e = &self.e;
        ensure!(e.profile.is_absolute() && e.binary.is_absolute() && e.out.is_absolute());
        fs::create_dir(&e.out)?;
        let clock = Clock::bind()?;
        let app = build::package(&e.out, &e.provider, clock.port)?;
        let status = e.call(&["local", "status"])?;
        ensure!(
            status["capacity"]["free_slots"]
                .as_u64()
                .unwrap_or_default()
                > 0
        );
        let create = e.call(&["create", &e.provider])?;
        save(&e.out.join("create.json"), &create)?;
        let sid = create["id"].as_str().context("missing SID")?;
        eprintln!("{} {sid} ready in {} ms", e.provider, create["ready_ms"]);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            || -> Result<Vec<Window>> {
                let install = e.call(&[
                    "--session",
                    sid,
                    "install",
                    app.to_str().context("app path")?,
                ])?;
                ensure!(install["bundle"] == APP, "unexpected package");
                save(&e.out.join("install.json"), &install)?;
                let launched = e.call(&["--session", sid, "launch", APP])?;
                save(&e.out.join("launch.json"), &launched)?;
                let start = Instant::now();
                while clock.samples().len() < 5 && start.elapsed() < Duration::from_secs(8) {
                    thread::sleep(Duration::from_millis(100));
                }
                if clock.samples().len() < 5 {
                    let _ = e.call(&[
                        "--session",
                        sid,
                        "--output",
                        e.out.to_str().unwrap(),
                        "screenshot",
                    ]);
                    anyhow::bail!("no clock samples from calibration app")
                }
                let logs = e.call(&["--session", sid, "logs", "--lines", "5"])?;
                save(&e.out.join("app-logs.json"), &logs)?;
                let mut windows = Vec::new();
                for count in [1, 3] {
                    let mut browsers = (0..count)
                        .map(|_| Browser::new())
                        .collect::<Result<Vec<_>>>()?;
                    for b in &mut browsers {
                        b.resize(584, 1010)?;
                    }
                    let mut openings = Vec::new();
                    for n in 0..self.openings {
                        let tickets = (0..count)
                            .map(|_| e.call(&["--session", sid, "live"]))
                            .collect::<Result<Vec<_>>>()?;
                        let observed = thread::scope(|s| {
                            browsers
                                .iter_mut()
                                .zip(&tickets)
                                .map(|(b, t)| {
                                    s.spawn(move || {
                                        b.first(t, |img| readout::marker(img).is_some())
                                    })
                                })
                                .collect::<Vec<_>>()
                                .into_iter()
                                .map(|t| t.join().unwrap())
                                .collect::<Result<Vec<_>>>()
                        })?;
                        let mut group = Vec::new();
                        for (i, (elapsed, source, missed)) in observed.iter().enumerate() {
                            if *missed > 0 {
                                eprintln!(
                                    "Group {count}, attempt {n}, reader {i} · {missed} unverified paints before first complete frame"
                                );
                            }
                            let marker = readout::marker(source);
                            if n == 0 || marker.is_none() {
                                fs::write(
                                    e.out.join(format!("first-{count}-{n}-{i}.jpg")),
                                    source,
                                )?;
                            }
                            ensure!(
                                marker.is_some(),
                                "first browser image does not contain a complete numbered frame"
                            );
                            group.push(*elapsed);
                        }
                        eprintln!(
                            "{} {count} reader(s) open {}/{} · {group:?} ms",
                            e.provider,
                            n + 1,
                            self.openings
                        );
                        openings.push(group);
                        if n + 1 < self.openings {
                            e.call(&["--session", sid, "live", "--revoke"])?;
                            for browser in &mut browsers {
                                browser.wait_for("article[data-mode=denied]", 1, 2000)?;
                            }
                            thread::sleep(Duration::from_millis(1200));
                        }
                    }
                    save(
                        &e.out.join(format!("{count}-openings.json")),
                        &json!(openings),
                    )?;
                    let record = e.call(&["--session", sid, "record", "start"])?;
                    save(&e.out.join(format!("{count}-record.json")), &record)?;
                    let start = Instant::now() + Duration::from_millis(800);
                    let seconds = self.seconds;
                    let screens = thread::scope(|s| {
                        browsers
                            .iter_mut()
                            .map(|b| s.spawn(move || b.stream(start, seconds)))
                            .collect::<Vec<_>>()
                            .into_iter()
                            .map(|t| t.join().unwrap())
                            .collect::<Result<Vec<_>>>()
                    })?;
                    let mut slow = 0;
                    if count == 3 {
                        // A fourth HTTP consumer stalls after each frame; compare
                        // the visible fast reader before and during the stall.
                        let lag = Viewer::login(&e.call(&["--session", sid, "live"])?)?;
                        let start = Instant::now() + Duration::from_millis(200);
                        let fast = thread::scope(|s| {
                            let task = s.spawn(|| browsers[0].stream(start, 4));
                            let mut cursor = String::new();
                            for _ in 0..4 {
                                if let Some((id, _)) = lag.frame(sid, &cursor)? {
                                    cursor = id;
                                    slow += 1;
                                }
                                thread::sleep(Duration::from_millis(1000));
                            }
                            task.join().unwrap()
                        })?;
                        let fast = readout::summarize(
                            &e.out.join("slow-peer"),
                            &fast,
                            &clock.samples(),
                            4,
                        )?;
                        save(
                            &e.out.join("slow-peer.json"),
                            &json!({"fast":fast,"slow_frames":slow}),
                        )?;
                    }
                    let movie = e.call(&["--session", sid, "--no-download", "record", "stop"])?;
                    save(&e.out.join(format!("{count}-movie.json")), &movie)?;
                    // The autonomous pattern has no agent actions to replay.
                    // "replayable" describes the action script, not MP4 decoding.
                    ensure!(movie["steps"] == 0 && movie["replayable"] == false);
                    ensure!(
                        movie["decoded"].as_u64().unwrap_or_default() > 0
                            && movie["decoded"] == movie["frames"]
                            && movie["video"]["type"] == "video/mp4"
                            && movie["duration"].as_f64().unwrap_or_default()
                                >= f64::from(seconds) - 0.25
                    );
                    e.call(&["--session", sid, "live", "--revoke"])?;
                    for b in &mut browsers {
                        b.wait_for("article[data-mode=denied]:not([data-frame])", 1, 2000)?;
                    }
                    windows.push(Window {
                        count,
                        openings,
                        frames: screens,
                        slow,
                    });
                }
                Ok(windows)
            },
        ));
        let release = e.call(&["--session", sid, "destroy"]);
        save(&e.out.join("clock.json"), &json!(clock.samples()))?;
        let release = release?;
        save(&e.out.join("return.json"), &release)?;
        ensure!(release["state"] == "destroyed");
        let windows = result.map_err(|_| anyhow::anyhow!("measurement interrupted"))??;
        let mut valid = true;
        let mut groups = Vec::new();
        for window in windows {
            let mut readers = Vec::new();
            let samples = clock.samples();
            for (i, frames) in window.frames.iter().enumerate() {
                let name = format!("{}-reader-{i}", window.count);
                let summary =
                    readout::summarize(&e.out.join(&name), frames, &samples, self.seconds)?;
                eprintln!("{name} {summary}");
                valid &= summary["pass"] == true;
                readers.push(summary);
            }
            let first = window
                .openings
                .iter()
                .flatten()
                .map(|&v| v as f64)
                .collect::<Vec<_>>();
            let worst = window
                .openings
                .iter()
                .filter_map(|r| r.iter().max().map(|t| *t as f64))
                .collect::<Vec<_>>();
            let p95 = percentile(&worst, 95);
            valid &= p95.is_some_and(|t| t <= 2000.);
            groups.push(json!({"readers":readers,"count":window.count,"opens_per_group":self.openings,"first_p95_ms":percentile(&first,95),
                "last_reader_p95_ms":p95,"slow_frames":window.slow}));
        }
        let slow = read(&e.out.join("slow-peer.json"))?;
        valid &= slow["fast"]["pass"] == true && slow["slow_frames"] == 4;
        let result = json!({"provider":e.provider,"session":sid,"duration_s":self.seconds,"groups":groups,"slow":slow,
            "full":self.seconds>=30 && self.openings>=20,"pass":valid});
        save(&e.out.join("summary.json"), &result)?;
        writeln!(std::io::stdout(), "{result}")?;
        ensure!(valid, "One or more motion criteria failed");
        Ok(())
    }
}
