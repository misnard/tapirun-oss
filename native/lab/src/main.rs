//! Local acceptance tests. The harness only observes its own CLI profiles.
//! Single-use viewer codes are passed in memory and never copied to evidence.
use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use reqwest::{blocking::Client, redirect::Policy};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod browser;
mod continuity;
mod debian;
mod motion;
mod onboarding;
mod ramdisk;
mod series;
mod team;

#[derive(Parser)]
struct Lab {
    #[command(subcommand)]
    command: Test,
}
#[derive(Subcommand)]
enum Test {
    /// Exercise four concurrent iOS interactive sessions in a new private profile.
    FourIos(onboarding::Four),
    /// Fetch selected files for the offline KVM test, using a verified Debian package index.
    GuestFiles(debian::GuestFiles),
    /// Exercise an offline upgrade and rollback against disposable private controllers.
    Continuity(continuity::Continuity),
    /// Fetch and verify a local kit, set up a clean agent profile, and run a mission over stdio.
    FirstVisit(onboarding::FirstVisit),
    /// Check two independent clients and their actual device ownership.
    Agents(onboarding::Agents),
    /// Two platform workers on a Mac with a private Linux controller over vsock.
    Team(team::Team),
    /// Decode animated frame numbers out of the compositor's real images.
    Motion(motion::Study),
    /// Compare shared progressive H.264 and multipart JPEG on the same host clock.
    Transport(motion::TransportStudy),
    /// Create a RAM disk with a console and null device inside the archive only.
    Ramdisk {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Exercise a test server via the browser's native automation protocol.
    BrowserFixture {
        #[arg(long)]
        out: PathBuf,
    },
    /// Run paired observations and preserve the original order and all failures.
    Series(series::Campaign),
    /// Verify a series and re-open evidence without a running service.
    Check(series::Campaign),
}
fn main() -> Result<()> {
    match Lab::parse().command {
        Test::FourIos(study) => study.run(),
        Test::GuestFiles(study) => study.run(),
        Test::Continuity(study) => study.run(),
        Test::FirstVisit(study) => study.run(),
        Test::Agents(study) => study.run(),
        Test::Team(team) => team.run(),
        Test::Motion(study) => study.run(),
        Test::Transport(study) => study.run(),
        Test::Ramdisk { root, out } => ramdisk::create(&root, &out),
        Test::BrowserFixture { out } => browser::fixture(&out),
        Test::Series(c) => c.run(),
        Test::Check(c) => c.check(),
    }
}
#[derive(Args, Clone)]
pub struct Profile {
    #[arg(long)]
    binary: PathBuf,
    #[arg(long)]
    profile: PathBuf,
    #[arg(long)]
    out: PathBuf,
    #[arg(long,value_parser=["android","ios"])]
    provider: String,
}
impl Profile {
    fn command(&self) -> Command {
        let mut c = Command::new(&self.binary);
        c.args(["--json", "--local-profile"]).arg(&self.profile);
        c
    }
    fn call(&self, args: &[&str]) -> Result<Value> {
        let out = self.command().args(args).output()?;
        let data = parse(&out)?;
        ensure!(
            out.status.success(),
            "{} failed: {}",
            args[0],
            data["error"]
        );
        Ok(data)
    }
}
fn parse(out: &Output) -> Result<Value> {
    serde_json::from_slice(&out.stdout)
        .with_context(|| format!("CLI returned {} without one JSON value", out.status))
}
fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs_f64()
}
fn until(seconds: u64, mut check: impl FnMut() -> bool) -> Result<()> {
    let limit = Instant::now() + Duration::from_secs(seconds);
    while !check() {
        ensure!(
            Instant::now() < limit,
            "timed out waiting for the local test"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}
fn read(path: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

#[test]
fn timing_in_evidence_roundtrips_to_the_exact_cli_value() {
    let temp = tempfile::tempdir().unwrap();
    let trial = temp.path().join("trial.json");
    // Recorded by the device during a swipe. Reading this with an
    // approximate decimal parser shifts it by one representable value.
    let stamp = 22.262023265449706_f64;
    let input = json!({"steps":[{"index":19,"gesture_time":stamp}]});
    save(&trial, &input).unwrap();
    let value = read(&trial).unwrap();
    assert_eq!(
        value["steps"][0]["gesture_time"]
            .as_f64()
            .unwrap()
            .to_bits(),
        stamp.to_bits()
    );
    assert_eq!(value, input);
}
fn save(path: &Path, data: &Value) -> Result<()> {
    use std::io::Write;
    let mut file = fs::File::create_new(path)?;
    writeln!(file, "{}", serde_json::to_string(data)?)?;
    file.sync_all()?;
    Ok(())
}
fn median(values: &[f64]) -> Option<f64> {
    let mut v = values.to_vec();
    v.sort_by(f64::total_cmp);
    Some((*v.get(v.len() / 2)? + *v.get((v.len() - 1) / 2)?) * 0.5)
}
fn percentile(values: &[f64], p: usize) -> Option<f64> {
    let mut v = values.to_vec();
    v.sort_by(f64::total_cmp);
    v.get((p * v.len()).div_ceil(100).checked_sub(1)?).copied()
}
fn local_url(data: &Value) -> Result<&str> {
    let url = data["url"].as_str().context("missing local viewer URL")?;
    let parsed = reqwest::Url::parse(url)?;
    ensure!(
        parsed.scheme() == "http"
            && parsed.host_str() == Some("127.0.0.1")
            && parsed.path() == "/live"
            && parsed.port().is_some()
            && parsed.query().is_none()
            && parsed.fragment().is_none()
    );
    Ok(url)
}
struct Viewer {
    c: Client,
    url: String,
    cookie: String,
}
impl Viewer {
    fn login(link: &Value) -> Result<Self> {
        let url = local_url(link)?.to_owned();
        let c = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(5))
            .build()?;
        let login = c
            .post(format!("{url}/access"))
            .form(&[(
                "code",
                link["code"].as_str().context("missing one-use code")?,
            )])
            .send()?;
        ensure!(login.status() == 303, "viewer login failed");
        let cookie = login
            .headers()
            .get("set-cookie")
            .context("cookie")?
            .to_str()?
            .split(';')
            .next()
            .unwrap()
            .to_string();
        Ok(Self { c, url, cookie })
    }
    fn get(&self, route: &str) -> Result<reqwest::blocking::Response> {
        Ok(self
            .c
            .get(format!("{}/{}", self.url, route))
            .header("cookie", &self.cookie)
            .send()?)
    }
    fn frame(&self, sid: &str, after: &str) -> Result<Option<(String, Vec<u8>)>> {
        let cursor = if after.is_empty() {
            String::new()
        } else {
            format!("?after={after}")
        };
        let r = self
            .get(&format!("frames/{sid}{cursor}"))?
            .error_for_status()?;
        if r.status() == 204 {
            return Ok(None);
        }
        ensure!(r.status() == 200);
        let id = r
            .headers()
            .get("x-frame-id")
            .context("frame id")?
            .to_str()?
            .to_owned();
        ensure!(id != after && id.len() == 32 && id.bytes().all(|v| v.is_ascii_hexdigit()));
        let bytes = r.bytes()?;
        ensure!(
            bytes.len() <= 256 * 1024
                && bytes.starts_with(&[255, 216])
                && bytes.ends_with(&[255, 217])
        );
        Ok(Some((id, bytes.into())))
    }
}
