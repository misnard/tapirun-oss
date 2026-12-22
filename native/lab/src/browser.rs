//! A dedicated Chrome process, temporary user data directory, no extension,
//! no page scripts injected by the test. Navigation and input stay headless.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::io::{self, Write};
use std::net::TcpStream;
use std::process::{Child, Stdio};
use tungstenite::{Message, WebSocket, stream::MaybeTlsStream};

type Socket = WebSocket<MaybeTlsStream<TcpStream>>;
struct Chrome {
    process: Child,
    _data: tempfile::TempDir,
}
impl Drop for Chrome {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}
pub struct Browser {
    _chrome: Chrome,
    socket: Socket,
    sequence: u64,
    violations: Vec<String>,
    errors: Vec<String>,
    private_snapshots: usize,
}
fn executable() -> Result<PathBuf> {
    if let Some(exe) = std::env::var_os("TAPIRUN_TEST_CHROME") {
        return Ok(exe.into());
    }
    [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/usr/bin/chromium",
        "/usr/bin/google-chrome",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|p| p.is_file())
    .context("set TAPIRUN_TEST_CHROME to a Chrome or Chromium executable")
}
impl Browser {
    pub fn new() -> Result<Self> {
        // A failed launch must never replay a navigation or a measured action.
        // Only a blank, disposable browser can be started a second time.
        Self::blank().or_else(|first| {
            eprintln!("Headless browser unavailable before navigation ({first:#}), retrying with a fresh profile");
            thread::sleep(Duration::from_millis(250));
            Self::blank().context("second headless browser launch failed")
        })
    }

    fn blank() -> Result<Self> {
        let data = tempfile::tempdir()?;
        let process = Command::new(executable()?)
            .args([
                "--headless=new",
                "--no-first-run",
                "--no-default-browser-check",
                "--remote-debugging-port=0",
                "--disable-background-networking",
                "--disable-default-apps",
                "--disable-sync",
                "--disable-component-update",
                "--disable-extensions",
                "--disable-breakpad",
                "--use-mock-keychain",
                "--hide-scrollbars",
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                "--disable-features=Translate,MediaRouter,OptimizationHints",
            ])
            .arg(format!("--user-data-dir={}", data.path().display()))
            .arg("about:blank")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut chrome = Chrome {
            process,
            _data: data,
        };
        let started = Instant::now();
        let port = loop {
            if let Ok(data) = fs::read_to_string(chrome._data.path().join("DevToolsActivePort"))
                && let Some(n) = data.lines().next().and_then(|v| v.parse::<u16>().ok())
            {
                break n;
            }
            if let Some(status) = chrome.process.try_wait()? {
                anyhow::bail!("Chrome exited before the debugging port was ready ({status})");
            }
            ensure!(
                started.elapsed() < Duration::from_secs(10),
                "Chrome did not announce a debugging port within 10 seconds"
            );
            thread::sleep(Duration::from_millis(40));
        };
        let list = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(4))
            .build()?
            .get(format!("http://127.0.0.1:{port}/json/list"))
            .send()?
            .json::<Value>()?;
        let url = list
            .as_array()
            .context("no tabs")?
            .iter()
            .find(|t| t["type"] == "page" && t["url"] == "about:blank")
            .and_then(|t| t["webSocketDebuggerUrl"].as_str())
            .context("isolated tab unavailable")?;
        ensure!(url.starts_with(&format!("ws://127.0.0.1:{port}/")));
        let (socket, _) = tungstenite::connect(url)?;
        if let MaybeTlsStream::Plain(s) = socket.get_ref() {
            s.set_read_timeout(Some(Duration::from_secs(6)))?;
            s.set_write_timeout(Some(Duration::from_secs(6)))?;
        }
        let mut b = Self {
            _chrome: chrome,
            socket,
            sequence: 0,
            violations: vec![],
            errors: vec![],
            private_snapshots: 0,
        };
        for method in [
            "Page.enable",
            "Network.enable",
            "Runtime.enable",
            "Log.enable",
        ] {
            b.rpc(method, json!({}))?;
        }
        Ok(b)
    }
    fn send(&mut self, method: &str, params: Value) -> Result<u64> {
        self.sequence += 1;
        self.socket.send(Message::Text(
            json!({"id":self.sequence,"method":method,"params":params})
                .to_string()
                .into(),
        ))?;
        Ok(self.sequence)
    }
    fn receive(&mut self) -> Result<Value> {
        loop {
            let m = self.socket.read()?;
            if !m.is_text() {
                continue;
            }
            let e: Value = serde_json::from_str(m.to_text()?)?;
            let p = &e["params"];
            match e["method"].as_str() {
                Some("Network.requestWillBeSent") => {
                    let r = &p["request"];
                    let url = r["url"].as_str().unwrap_or_default();
                    let form = [
                        "/live/access",
                        "/console/access",
                        "/console/watch",
                        "/console/logout",
                    ]
                    .iter()
                    .any(|path| url.ends_with(path));
                    if url.contains("/v1/")
                        || (r["method"] != "GET" && !(r["method"] == "POST" && form))
                        || url.contains("code=")
                        || url.contains("token=")
                    {
                        self.violations
                            .push("unexpected browser request".to_owned());
                    }
                }
                Some("Network.responseReceived")
                    if p["response"]["url"] == "http://127.0.0.1:4291/console/api/snapshot"
                        && p["response"]["status"].as_f64() == Some(200.) =>
                {
                    self.private_snapshots += 1;
                }
                Some("Network.responseReceived")
                    if p["response"]["status"].as_f64().unwrap_or_default() >= 400. =>
                {
                    if let Some(path) = p["response"]["url"]
                        .as_str()
                        .and_then(|u| reqwest::Url::parse(u).ok())
                    {
                        self.errors
                            .push(format!("{} {}", path.path(), p["response"]["status"]));
                    }
                }
                Some("Runtime.exceptionThrown") => self.errors.push(
                    p["exceptionDetails"]["exception"]["description"]
                        .as_str()
                        .unwrap_or("runtime exception")
                        .chars()
                        .take(240)
                        .collect(),
                ),
                Some("Log.entryAdded") if p["entry"]["level"] == "error" => self.errors.push(
                    p["entry"]["text"]
                        .as_str()
                        .unwrap_or_default()
                        .chars()
                        .take(150)
                        .collect(),
                ),
                _ => (),
            }
            return Ok(e);
        }
    }
    pub fn rpc(&mut self, method: &str, params: Value) -> Result<Value> {
        let seq = self.send(method, params)?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let mut r = self.receive()?;
            ensure!(Instant::now() < deadline, "timeout on {method}");
            if r["id"] == seq {
                ensure!(r["error"].is_null(), "{method} failed: {}", r["error"]);
                return Ok(r["result"].take());
            }
        }
    }
    pub fn resize(&mut self, w: u32, h: u32) -> Result<()> {
        self.rpc(
            "Emulation.setDeviceMetricsOverride",
            json!({"width":w,"height":h,"deviceScaleFactor":1,"mobile":w<600}),
        )?;
        Ok(())
    }
    fn ids(&mut self, selector: &str) -> Result<Vec<u64>> {
        let doc = self.rpc("DOM.getDocument", json!({"depth":0}))?;
        let nodes = self.rpc(
            "DOM.querySelectorAll",
            json!({"nodeId":doc["root"]["nodeId"],"selector":selector}),
        )?;
        Ok(nodes["nodeIds"]
            .as_array()
            .context("no node IDs")?
            .iter()
            .filter_map(Value::as_u64)
            .collect())
    }
    pub fn wait_for(&mut self, selector: &str, count: usize, ms: u64) -> Result<u64> {
        let start = Instant::now();
        loop {
            if let Ok(ids) = self.ids(selector)
                && ids.len() == count
            {
                return Ok(start.elapsed().as_millis() as u64);
            }
            ensure!(
                start.elapsed() < Duration::from_millis(ms),
                "selector {selector}, wanted {count}, errors {:?}",
                self.errors.iter().take(4).collect::<Vec<_>>()
            );
            thread::sleep(Duration::from_millis(25));
        }
    }
    pub fn attribute(&mut self, selector: &str, name: &str) -> Result<String> {
        let id = self
            .ids(selector)?
            .into_iter()
            .next()
            .context("missing element")?;
        let data = self.rpc("DOM.getAttributes", json!({"nodeId":id}))?;
        let attrs = data["attributes"]
            .as_array()
            .context("missing attributes")?;
        attrs
            .chunks_exact(2)
            .find(|kv| kv[0] == name)
            .and_then(|kv| kv[1].as_str())
            .map(str::to_owned)
            .context("missing attribute")
    }
    pub fn read_only(&self) -> bool {
        self.violations.is_empty()
    }
    #[cfg(test)]
    fn check_timeline_theme(&mut self) -> Result<String> {
        self.rpc("DOM.enable", json!({}))?;
        self.rpc("CSS.enable", json!({}))?;
        let mut palette = |selector: &str| -> Result<Vec<String>> {
            let id = *self.ids(selector)?.first().context("missing panel")?;
            let result = self.rpc("CSS.getComputedStyleForNode", json!({"nodeId":id}))?;
            let styles = result["computedStyle"]
                .as_array()
                .context("missing styles")?;
            [
                "background-color",
                "color",
                "border-top-color",
                "color-scheme",
            ]
            .into_iter()
            .map(|name| {
                styles
                    .iter()
                    .find(|p| p["name"] == name)
                    .and_then(|p| p["value"].as_str())
                    .map(str::to_owned)
                    .context("missing theme property")
            })
            .collect()
        };
        let timeline = palette(".timeline")?;
        ensure!(
            timeline == palette(".stats")?,
            "timeline and metrics differ: {timeline:?}"
        );
        ensure!(
            palette(".tl-axis")?[..2] == palette(".table-head")?[..2],
            "axis and table header differ"
        );
        eprintln!("Matched panel palette {timeline:?}");
        Ok(timeline[0].clone())
    }
    pub fn bounds(&mut self, selector: &str) -> Result<[f64; 4]> {
        let node = *self.ids(selector)?.first().context("no element")?;
        let model = self.rpc("DOM.getBoxModel", json!({"nodeId":node}))?;
        let b = &model["model"]["content"];
        Ok([
            b[0].as_f64().context("left")?,
            b[1].as_f64().context("top")?,
            b[4].as_f64().context("right")?,
            b[5].as_f64().context("bottom")?,
        ])
    }
    pub fn click(&mut self, selector: &str) -> Result<()> {
        let [l, t, r, b] = self.bounds(selector)?;
        for event in ["mousePressed", "mouseReleased"] {
            self.rpc(
                "Input.dispatchMouseEvent",
                json!({"type":event,"button":"left","clickCount":1,"x":(l+r)/2.,"y":(t+b)/2.}),
            )?;
        }
        Ok(())
    }
    pub fn snapshot(&mut self, path: &Path) -> Result<()> {
        let shot = self.rpc(
            "Page.captureScreenshot",
            json!({"format":"png","captureBeyondViewport":false}),
        )?;
        fs::write(
            path,
            STANDARD.decode(shot["data"].as_str().context("image")?)?,
        )?;
        Ok(())
    }
    pub fn open(&mut self, link: &Value, login_shot: Option<&Path>) -> Result<Instant> {
        let url = local_url(link)?;
        self.rpc("Page.navigate", json!({"url":url}))?;
        self.wait_for("form #code", 1, 5000)?;
        if let Some(path) = login_shot {
            self.snapshot(path)?;
        }
        let input = self.ids("#code")?[0];
        self.rpc("DOM.focus", json!({"nodeId":input}))?;
        self.rpc("Input.insertText", json!({"text":link["code"]}))?;
        let started = Instant::now();
        self.click("form button")?;
        Ok(started)
    }
    fn offline(&mut self, on: bool) -> Result<()> {
        self.rpc(
            "Network.emulateNetworkConditions",
            json!({"offline":on,"latency":0,"downloadThroughput":-1,"uploadThroughput":-1}),
        )?;
        Ok(())
    }
}
fn signal(message: &str) -> Result<()> {
    println!("{message}");
    io::stdout().flush()?;
    let mut ack = String::new();
    io::stdin().read_line(&mut ack)?;
    ensure!(ack.trim() == "ok", "fixture stopped");
    Ok(())
}
pub fn fixture(out: &Path) -> Result<()> {
    fs::create_dir_all(out)?;
    let mut msg = String::new();
    io::stdin().read_line(&mut msg)?;
    let link: Value = serde_json::from_str(&msg)?;
    let mut b = Browser::new()?;
    b.resize(1440, 940)?;
    let started = b.open(&link, Some(&out.join("login.png")))?;
    let both = "article[data-frame][data-mode=live]";
    b.wait_for(both, 2, 5000)?;
    let first = started.elapsed().as_millis();
    b.wait_for("article mark:not([hidden])", 1, 1500)?;
    b.snapshot(&out.join("both.png"))?;
    let size = b.bounds("article img")?;
    b.click("article img")?;
    b.click("nav a:nth-child(2)")?;
    b.wait_for(both, 1, 4000)?;
    let zoom = b.bounds("article img")?;
    b.snapshot(&out.join("focus.png"))?;
    ensure!(
        (zoom[3] - zoom[1]) > (size[3] - size[1]) * 1.15,
        "panel did not enlarge: {size:?} {zoom:?}"
    );
    for (w, h) in [(1152, 890), (1024, 720), (1366, 768), (1440, 940)] {
        b.resize(w, h)?;
        thread::sleep(Duration::from_millis(100));
        for element in ["article img", "[data-action]", "nav", "footer"] {
            let [l, t, r, bottom] = b.bounds(element)?;
            ensure!(
                l >= 0. && t >= 0. && r <= w as f64 + 1. && bottom <= h as f64 + 1.,
                "Focused {element} clipped at {w}x{h}: {l} {t} {r} {bottom}"
            );
        }
    }
    b.click("nav a:first-child")?;
    b.wait_for(both, 2, 4000)?;
    for (w, h) in [(390, 844), (320, 688), (1440, 940)] {
        b.resize(w, h)?;
        thread::sleep(Duration::from_millis(150));
        b.snapshot(&out.join(format!("width-{w}.png")))?;
        let metrics = b.rpc("Page.getLayoutMetrics", json!({}))?;
        ensure!(
            metrics["cssContentSize"]["width"]
                .as_f64()
                .context("width")?
                <= w as f64 + 1.,
            "page overflow at {w}"
        );
    }
    let hidden = b.rpc(
        "Target.createTarget",
        json!({"url":"about:blank","background":false}),
    )?;
    b.wait_for("article[data-mode=hidden]:not([data-frame])", 2, 1900)?;
    b.rpc("Page.bringToFront", json!({}))?;
    b.rpc("Target.closeTarget", json!({"targetId":hidden["targetId"]}))?;
    b.wait_for(both, 2, 3000)?;
    signal("fixed")?;
    thread::sleep(Duration::from_millis(2300));
    b.wait_for(both, 2, 350)?;
    signal("silence")?;
    let silence = b.wait_for("article[data-mode=interrupted]:not([data-frame])", 2, 2050)?;
    signal("motion")?;
    b.wait_for(both, 2, 3000)?;
    b.offline(true)?;
    let lost = b.wait_for("article[data-mode=interrupted]:not([data-frame])", 2, 2000)?;
    b.snapshot(&out.join("offline.png"))?;
    thread::sleep(Duration::from_millis(2100));
    b.offline(false)?;
    let recovery = b.wait_for(both, 2, 5000)?;
    b.click("footer a")?;
    b.wait_for("article img[src^='data:image/jpeg']", 2, 3500)?;
    b.snapshot(&out.join("preview.png"))?;
    // Keep HTML and JPEG available, but make the WebAssembly module fail
    // to load. No browser-side test code or API command is injected.
    b.rpc("Network.setCacheDisabled", json!({"cacheDisabled":true}))?;
    b.rpc("Network.setBlockedURLs", json!({"urls":["*/live/*.wasm*"]}))?;
    b.click("footer a")?;
    b.wait_for("article:not([data-mode]) [data-compat]", 2, 3500)?;
    thread::sleep(Duration::from_millis(450));
    b.wait_for("article:not([data-mode]) img[hidden]", 2, 350)?;
    b.snapshot(&out.join("no-wasm.png"))?;
    b.click("[data-compat]")?;
    b.wait_for("article img[src^='data:image/jpeg']", 2, 3500)?;
    thread::sleep(Duration::from_millis(320));
    let [l, t, r, bottom] = b.bounds("article img")?;
    ensure!(
        r - l >= 100. && bottom - t >= 150.,
        "preview missing after blocked module"
    );
    b.snapshot(&out.join("no-wasm-preview.png"))?;
    b.rpc("Network.setBlockedURLs", json!({"urls":[]}))?;
    b.click("footer a")?;
    b.wait_for(both, 2, 5000)?;
    signal("revoke")?;
    let revoked = b.wait_for(
        "article[data-mode=denied]:not([data-frame]) img[hidden]:not([src])",
        2,
        2000,
    )?;
    b.snapshot(&out.join("revoked.png"))?;
    let url = local_url(&link)?.trim_end_matches("/live");
    b.rpc("Page.navigate", json!({"url":format!("{url}/console")}))?;
    b.wait_for("form #code", 1, 5000)?;
    let input = b.ids("#code")?[0];
    b.rpc("DOM.focus", json!({"nodeId":input}))?;
    b.rpc("Input.insertText", json!({"text":link["console"]["code"]}))?;
    b.click("form button")?;
    b.wait_for("label.row, #watch input[name=session]", 2, 5000)?;
    for (w, h) in [(390, 844), (1280, 920)] {
        b.resize(w, h)?;
        b.snapshot(&out.join(format!("console-{w}.png")))?;
        let metrics = b.rpc("Page.getLayoutMetrics", json!({}))?;
        ensure!(
            metrics["cssContentSize"]["width"]
                .as_f64()
                .context("width")?
                <= w as f64 + 1.
        );
    }
    b.click("label.row:first-child input, #watch .item:nth-child(2) input")?;
    b.click("label.row:nth-child(2) input, #watch .item:nth-child(3) input")?;
    b.wait_for("input:checked", 2, 1500)?;
    b.click(".fleet button, #watch-btn")?;
    b.wait_for(both, 2, 5000)?;
    b.snapshot(&out.join("console-live.png"))?;
    ensure!(b.violations.is_empty(), "unexpected browser authority");
    let result = json!({"first_both_ms":first,"both":size,"focus":zoom,"lost_ms":lost,"reconnected_ms":recovery,"denied_ms":revoked,"silent_ms":silence,"read_only":true,"console":true,"blocked_wasm_jpeg":true});
    fs::write(out.join("conditions.json"), serde_json::to_vec(&result)?)?;
    println!("done");
    Ok(())
}

pub struct Sample {
    pub received: u64,
    pub painted: Option<f64>,
    pub jpeg: Vec<u8>,
}
impl Browser {
    pub fn first(
        &mut self,
        link: &Value,
        valid: fn(&[u8]) -> bool,
    ) -> Result<(u64, Vec<u8>, usize)> {
        let opened = self.open(link, None)?;
        self.wait_for("article[data-frame]", 1, 5000)?;
        let mut missed = 0;
        loop {
            let shot = self.rpc(
                "Page.captureScreenshot",
                json!({"format":"jpeg","quality":85,"captureBeyondViewport":false}),
            )?;
            let elapsed = opened.elapsed().as_millis() as u64;
            let image = STANDARD.decode(shot["data"].as_str().context("image")?)?;
            if valid(&image) || elapsed > 5000 {
                return Ok((elapsed, image, missed));
            }
            missed += 1;
        }
    }
    pub fn stream(&mut self, start: Instant, seconds: u32) -> Result<Vec<Sample>> {
        let finish = start + Duration::from_secs(seconds.into());
        let mut frames = Vec::new();
        self.rpc(
            "Page.startScreencast",
            json!({"format":"jpeg","quality":81,"maxWidth":600,"maxHeight":1040,"everyNthFrame":1}),
        )?;
        while Instant::now() < finish {
            let m = self.receive()?;
            if m["method"] != "Page.screencastFrame" {
                continue;
            }
            let at = Instant::now();
            let received = tapirun_pattern::clock_us();
            let data = &m["params"];
            self.send(
                "Page.screencastFrameAck",
                json!({"sessionId":data["sessionId"]}),
            )?;
            if at >= start && at < finish {
                let jpeg = STANDARD.decode(data["data"].as_str().context("missing screenshot")?)?;
                ensure!(jpeg.len() < 400_000 && frames.len() < 4800);
                frames.push(Sample {
                    received,
                    painted: data["metadata"]["timestamp"].as_f64(),
                    jpeg,
                });
            }
        }
        self.rpc("Page.stopScreencast", json!({}))?;
        ensure!(self.violations.is_empty());
        Ok(frames)
    }
}

#[cfg(test)]
mod console_web {
    use super::*;
    fn click(b: &mut Browser, s: &str) -> Result<()> {
        b.wait_for(s, 1, 4000)?;
        let id = b.ids(s)?[0];
        b.rpc("DOM.scrollIntoViewIfNeeded", json!({"nodeId":id}))?;
        thread::sleep(Duration::from_millis(100));
        b.click(s)?;
        thread::sleep(Duration::from_millis(120));
        Ok(())
    }
    fn compare_signal(b: &mut Browser, moving: bool) -> Result<()> {
        // Let the first paint and font swap finish. Keep the text, controls
        // and translucent edges outside the canvas comparison.
        thread::sleep(Duration::from_millis(380));
        let [l, t, r, d] = b.bounds("#signal")?;
        let clip = json!({"format":"png","clip":{"x":l+(r-l)*0.14,"y":t+5.,"width":(r-l)*0.12,"height":d-t-10.,"scale":1}});
        let first = b.rpc("Page.captureScreenshot", clip.clone())?;
        thread::sleep(Duration::from_millis(330));
        let next = b.rpc("Page.captureScreenshot", clip)?;
        let decode = |shot: &Value| -> Result<image::RgbImage> {
            let bytes = STANDARD.decode(shot["data"].as_str().context("missing screenshot")?)?;
            Ok(image::load_from_memory(&bytes)?.to_rgb8())
        };
        let (a, b) = (decode(&first)?, decode(&next)?);
        ensure!(a.dimensions() == b.dimensions());
        // GPU compositing can round subpixel gradients differently at rest.
        // Compare decoded pixels and count only changes beyond that noise.
        let mut changed = 0usize;
        let mut peak = 0;
        for (x, y) in a.pixels().zip(b.pixels()) {
            let diff =
                x.0.into_iter()
                    .zip(y.0)
                    .map(|(x, y)| x.abs_diff(y))
                    .max()
                    .unwrap();
            peak = peak.max(diff);
            changed += usize::from(diff > 5);
        }
        let total = a.pixels().len();
        eprintln!(
            "signal moving={moving}, {changed}/{total} pixels changed by > 5, max channel delta {peak}"
        );
        ensure!(
            if moving {
                changed > total / 100
            } else {
                changed == 0
            },
            "unexpected canvas motion, expected moving = {moving}"
        );
        Ok(())
    }
    fn shot(b: &mut Browser, out: &Path, name: &str, w: u32, h: u32) -> Result<()> {
        b.resize(w, h)?;
        thread::sleep(Duration::from_millis(380));
        b.snapshot(&out.join(format!("{name}.png")))?;
        let m = b.rpc("Page.getLayoutMetrics", json!({}))?;
        ensure!(
            m["cssContentSize"]["width"].as_f64().unwrap() <= w as f64 + 1.,
            "overflow {name}"
        );
        ensure!(b.errors.is_empty(), "{name}: {:?}", b.errors);
        Ok(())
    }
    #[test]
    #[ignore = "requires the local Tapirun CLI built with --features console-web"]
    fn local_admin() -> Result<()> {
        let out = output();
        let executable = out.join("../cli-target/debug/tapirun").canonicalize()?;
        let tmp = tempfile::tempdir_in(out.canonicalize()?)?;
        let profile = tmp.path().join("test");
        let run = |args: &[&str]| -> Result<Value> {
            let response = Command::new(&executable)
                .arg("--local-profile")
                .arg(&profile)
                .arg("--json")
                .args(args)
                .output()?;
            ensure!(response.status.success(), "failure: {args:?}");
            Ok(serde_json::from_slice(&response.stdout)?)
        };
        run(&[
            "setup",
            "--provider",
            "controller",
            "--project",
            "acceptance",
        ])?;
        let test = (|| -> Result<()> {
            let mut b = Browser::new()?;
            b.resize(1280, 920)?;
            for admin in [false, true] {
                let link = if admin {
                    run(&["local", "console", "--admin"])?
                } else {
                    run(&["local", "console"])?
                };
                ensure!(link["read_only"] == !admin);
                b.rpc("Page.navigate", json!({"url":link["url"]}))?;
                b.wait_for("#code", 1, 5000)?;
                if !admin {
                    shot(&mut b, &out, "login", 1280, 920)?;
                }
                click(&mut b, "#code")?;
                b.rpc("Input.insertText", json!({"text":link["code"]}))?;
                click(&mut b, "form button")?;
                b.wait_for(".no-host", 1, 4000)?;
                b.wait_for(".heading [data-do=new]", usize::from(admin), 1000)?;
                if admin {
                    shot(&mut b, &out, "controller", 1280, 920)?;
                    click(&mut b, "a.prefs")?;
                    click(&mut b, "[data-do='confirm:off:project']")?;
                    click(&mut b, "[data-do='do:off:project']")?;
                    b.wait_for("[data-do='confirm:on:project']", 1, 3000)?;
                }
                click(&mut b, ".account")?;
                click(&mut b, "dialog [data-do=logout]")?;
                click(&mut b, "dialog form button")?;
                b.wait_for("#code", 1, 3000)?;
            }
            ensure!(b.errors.is_empty(), "{:?}", b.errors);
            Ok(())
        })();
        run(&["local", "stop"])?;
        test
    }
    fn output() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../out/console/checks")
    }
    #[test]
    #[ignore = "requires the isolated demo on 127.0.0.1:4290"]
    fn demo() -> Result<()> {
        let mut b = Browser::new()?;
        let out = output();
        b.resize(1440, 960)?;
        b.rpc("Page.navigate", json!({"url":"http://127.0.0.1:4290/"}))?;
        b.wait_for(".tl-row", 3, 5000)?;
        b.wait_for(".machine, [aria-label='Miniatures']", 0, 1000)?;
        b.wait_for(".timeline canvas", 0, 1000)?;
        thread::sleep(Duration::from_millis(450));
        shot(&mut b, &out, "overview", 1440, 960)?;
        let background = b.check_timeline_theme()?;
        for w in [1100, 820, 650, 540, 390, 320] {
            shot(&mut b, &out, &format!("overview-{w}"), w, 844)?;
        }
        b.resize(1440, 960)?;
        for n in [0, 1, 2, 5, 8, 12, 24, 3] {
            click(&mut b, "[data-do=resize]")?;
            click(&mut b, &format!("[data-do='size:{n}']"))?;
            b.wait_for(".tl-row", n, 2000)?;
            shot(&mut b, &out, &format!("hosts-{n}"), 1440, 960)?;
            if n == 8 || n == 3 {
                shot(&mut b, &out, &format!("timeline-{n}"), 1440, 960)?;
                shot(&mut b, &out, &format!("timeline-{n}-mobile"), 390, 844)?;
                shot(&mut b, &out, &format!("timeline-{n}-320"), 320, 740)?;
                b.resize(1440, 960)?;
                if n == 3 {
                    click(&mut b, ".job[href='#run/r-1839']")?;
                    b.wait_for(".heading .chip.bad", 1, 1500)?;
                    click(&mut b, "nav a[href='#overview']")?;
                }
            }
            if n == 8 || n == 1 {
                shot(&mut b, &out, &format!("hosts-{n}-mobile"), 390, 844)?;
                b.resize(1440, 960)?;
            }
        }
        let [l, t, r, d] = b.bounds(".tl-row:nth-child(2) .tracks")?;
        b.rpc(
            "Input.dispatchMouseEvent",
            json!({"type":"mouseMoved","x":l+0.58*(r-l),"y":(t+d)/2.}),
        )?;
        b.wait_for("#probe:not([hidden])", 1, 1500)?;
        thread::sleep(Duration::from_millis(240));
        b.snapshot(&out.join("scrub.png"))?;
        b.wait_for("#probe:not([hidden])", 1, 500)?;
        click(&mut b, ".legend button.bad")?;
        b.wait_for(".legend .bad[aria-pressed=true]", 1, 500)?;
        shot(&mut b, &out, "highlight", 1440, 960)?;
        click(&mut b, ".legend button.bad")?;
        b.wait_for(".legend [aria-pressed=true]", 0, 500)?;
        click(&mut b, "[data-do=pause]")?;
        b.wait_for("html.still [title='Activer les animations']", 1, 2000)?;
        click(&mut b, "[data-do=pause]")?;
        b.wait_for(
            "html:not(.still) [title='Suspendre les animations']",
            1,
            1000,
        )?;
        click(&mut b, "[data-do=expand]")?;
        b.wait_for("body.expanded", 1, 1000)?;
        shot(&mut b, &out, "expanded", 1440, 960)?;
        click(&mut b, "[data-do=expand]")?;
        click(&mut b, ".tl-host[href='#host/mini']")?;
        click(&mut b, "[data-do='confirm:drain:mini']")?;
        click(&mut b, "[data-do='do:drain:mini']")?;
        b.wait_for("[data-do='confirm:resume:mini']", 1, 1000)?;
        click(&mut b, "nav a[href='#runs']")?;
        click(&mut b, "#filter")?;
        b.rpc("Input.insertText", json!({"text":"#1842"}))?;
        b.wait_for("#rows a.row", 1, 3000)?;
        click(&mut b, "#rows a.row")?;
        click(&mut b, "[data-do=rerun]")?;
        click(&mut b, "#regression")?;
        click(&mut b, "#launch button")?;
        b.wait_for("a[href='#run/r-1843'] .bad.chip", 1, 2000)?;
        click(&mut b, "[data-do=search]")?;
        b.rpc("Input.insertText", json!({"text":"playground"}))?;
        click(&mut b, "#matches a")?;
        b.wait_for("#film", 1, 2500)?;
        shot(&mut b, &out, "playground", 1380, 940)?;
        compare_signal(&mut b, true)?;
        for n in [0, 2, 3, 1] {
            if n != 0 {
                click(&mut b, &format!("[data-do='track:{n}']"))?;
            }
            thread::sleep(Duration::from_millis(350));
            click(&mut b, "[data-do='step:22']:not(.step)")?;
            b.wait_for("#s22[aria-current]", 1, 1500)?;
            click(&mut b, "#assert button")?;
            let selector = if n >= 2 {
                "#verdict.bad"
            } else {
                "#verdict.good"
            };
            b.wait_for(selector, 1, 1500)?;
            let list = b.bounds("#steps")?;
            let active = b.bounds("#s22")?;
            ensure!(
                active[1] >= list[1] - 1. && active[3] <= list[3] + 1.,
                "track {n}, step 23 invisible: {active:?} in {list:?}"
            );
            shot(&mut b, &out, &format!("track-{n}"), 1380, 940)?;
            click(&mut b, "[data-do='step:2']:not(.step)")?;
            b.wait_for("#s2[aria-current]", 1, 1500)?;
        }
        shot(&mut b, &out, "playground-390", 390, 844)?;
        shot(&mut b, &out, "playground-320", 320, 740)?;
        click(&mut b, ".crumb [data-do=menu]")?;
        click(&mut b, "nav a[href='#overview']")?;
        click(&mut b, "[data-do=theme]")?;
        shot(&mut b, &out, "dark", 1440, 960)?;
        ensure!(background != b.check_timeline_theme()?);
        for page in [
            "fleet", "sessions", "activity", "results", "settings", "runs",
        ] {
            click(&mut b, &format!("#rail a[href='#{page}']"))?;
            shot(&mut b, &out, page, 1360, 900)?;
            shot(&mut b, &out, &format!("{page}-320"), 320, 740)?;
            b.resize(1360, 900)?;
        }
        ensure!(b.read_only());
        Ok(())
    }
    #[test]
    #[ignore = "requires the isolated demo on 127.0.0.1:4290"]
    fn reduced_motion() -> Result<()> {
        let mut b = Browser::new()?;
        b.resize(1360, 900)?;
        b.rpc(
            "Emulation.setEmulatedMedia",
            json!({"features":[{"name":"prefers-reduced-motion","value":"reduce"}]}),
        )?;
        b.rpc(
            "Page.navigate",
            json!({"url":"http://127.0.0.1:4290/?test=motion#overview/machines"}),
        )?;
        b.wait_for("html.still .tl-row", 3, 3500)?;
        b.wait_for(".machine,.timeline canvas", 0, 500)?;
        click(&mut b, "nav a[href='#playground']")?;
        b.wait_for("canvas#signal[width]", 1, 3000)?;
        compare_signal(&mut b, false)?;
        ensure!(b.read_only());
        Ok(())
    }
}

#[cfg(test)]
mod private_console_preview {

    use super::*;
    // The remote wall clock was sampled somewhere in the local request interval.
    // Intersect bounds instead of assuming an equal delay in both directions.
    fn clock_bounds(ns: &[i64]) -> Result<(f64, f64)> {
        ensure!(
            ns.len() >= 6 && ns.len().is_multiple_of(3),
            "incomplete clock probes"
        );
        let (mut lo, mut hi) = (i64::MIN, i64::MAX);
        for sample in ns.chunks_exact(3) {
            let [start, remote, end] = sample else {
                unreachable!()
            };
            ensure!(
                *start > 0 && *remote > 0 && end > start,
                "invalid clock probe"
            );
            lo = lo.max(remote - end);
            hi = hi.min(remote - start);
        }
        ensure!(lo <= hi, "inconsistent clock offsets");
        Ok((lo as f64 / 1e6, hi as f64 / 1e6))
    }

    #[test]
    fn remote_clock_must_have_a_consistent_offset() -> Result<()> {
        assert_eq!(
            clock_bounds(&[
                10_000_000, 18_000_000, 16_000_000, 20_000_000, 26_000_000, 25_000_000
            ])?,
            (2., 6.)
        );
        assert!(clock_bounds(&[10, 5, 11, 20, 25, 21]).is_err());
        assert!(clock_bounds(&[10, 15, 20, 25, 30]).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "offline iOS external_video log and local/remote/local clock samples"]
    fn ios_latency() -> Result<()> {
        verify_ios_latency(false)
    }

    #[test]
    #[ignore = "also enforce a maximum below 500 ms over the entire decoder sample"]
    fn ios_peak_latency() -> Result<()> {
        verify_ios_latency(true)
    }

    fn verify_ios_latency(check_peak: bool) -> Result<()> {
        let Some(dir) = std::env::var_os("TAPIRUN_IOS_TIMINGS").map(PathBuf::from) else {
            return Ok(());
        };
        let times = fs::read_to_string(dir.join("clock-valid.txt"))?
            .lines()
            .map(str::parse)
            .collect::<Result<Vec<i64>, _>>()?;
        let (lo, hi) = clock_bounds(&times)?;
        let log = fs::read_to_string(dir.join("live.log"))?;
        ensure!(log.contains("test result: ok.") && log.contains("phase replay"));
        let fields = |prefix: &str| -> Result<Vec<i32>> {
            let raw = log
                .lines()
                .find_map(|s| s.strip_prefix(prefix))
                .context("missing live metrics")?;
            let values = serde_json::from_str::<Vec<String>>(raw)?;
            values.iter().map(|s| Ok(s.parse::<i32>()?)).collect()
        };
        let metrics = fields("last decoder, raw clock differences [n, median, p95, max] ")?;
        let [frames, median, p95, max] = metrics[..] else {
            anyhow::bail!("incomplete latency metrics")
        };
        let source = fields(
            "last heartbeat [sent, paused ticks, source max us, raw ingress max ms, decode and draw max ms] ",
        )?;
        ensure!(
            frames > 20 && source.first() == Some(&frames),
            "check frame coverage"
        );
        ensure!(median <= p95 && p95 <= max);
        eprintln!(
            "{frames} frames, {} clock probes, offset [{lo:.2}, {hi:.2}] ms",
            times.len() / 3
        );
        for (name, value) in [("median", median), ("p95", p95), ("maximum", max)] {
            let raw = f64::from(value);
            eprintln!(
                "{name} {:.2} ms [{:.2}, {:.2}]",
                raw + (lo + hi) / 2.,
                raw + lo,
                raw + hi
            );
        }
        // Include margin for the millisecond browser clock and integer rounding.
        let below = |raw| f64::from(raw) + hi + 2. < 500.;
        eprintln!(
            "under 500 ms with rounding margin: p95={}, maximum={}",
            below(p95),
            below(max)
        );
        ensure!(below(p95), "cannot establish p95 below 500 ms");
        if check_peak {
            ensure!(below(max), "cannot establish peak below 500 ms");
        }
        Ok(())
    }

    fn click(b: &mut Browser, s: &str) -> Result<()> {
        b.wait_for(s, 1, 7000)?;
        let id = b.ids(s)?[0];
        b.rpc("DOM.scrollIntoViewIfNeeded", json!({"nodeId":id}))?;
        thread::sleep(Duration::from_millis(140));
        b.click(s)?;
        thread::sleep(Duration::from_millis(350));
        Ok(())
    }
    fn open() -> Result<(Browser, PathBuf)> {
        let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../out/console/private");
        let mut b = Browser::new()?;
        b.resize(1440, 940)?;
        b.rpc("Page.navigate", json!({"url":"http://127.0.0.1:4291/"}))?;
        b.wait_for("body[data-mode=connected] .private-badge", 1, 10000)?;
        b.wait_for(".timeline canvas", 0, 2000)?;
        thread::sleep(Duration::from_millis(550));
        Ok((b, out))
    }
    #[test]
    #[ignore = "invoked by the console's local three_viewers_recover fixture"]
    fn shared_still_display() -> Result<()> {
        let Ok(port) = std::env::var("TAPIRUN_FIXTURE_PORT") else {
            return Ok(());
        };
        let port = port.parse::<u16>()?;
        let url = format!("http://127.0.0.1:{port}/#live/11111111111111111111111111111111");
        let mut viewers = [Browser::new()?, Browser::new()?, Browser::new()?];
        for (i, b) in viewers.iter_mut().enumerate() {
            let start = Instant::now();
            b.rpc("Page.navigate", json!({"url":url}))?;
            b.wait_for("#screen[data-frames]:not([hidden])", 1, 5000)?;
            b.wait_for("#monitor[data-journal='1']", 1, 2000)?;
            ensure!(b.ids("#frame[src]")?.is_empty());
            eprintln!(
                "Viewer {} received H.264 and journal in {:?}",
                i + 1,
                start.elapsed()
            );
        }
        let start = Instant::now();
        for b in &mut viewers {
            b.wait_for("#screen[hidden]", 1, 3000)?;
            ensure!(b.ids("#screen[width='1']")?.len() == 1);
        }
        eprintln!("All screens cleared after {:?}", start.elapsed());
        ensure!(start.elapsed() < Duration::from_secs(2));
        for b in &mut viewers {
            b.wait_for("#screen:not([hidden])", 1, 6000)?;
            ensure!(b.attribute("#screen", "width")? == "240");
            ensure!(b.read_only() && b.errors.is_empty(), "{:?}", b.errors);
        }
        eprintln!("All screens resumed after {:?}", start.elapsed());
        ensure!(start.elapsed() < Duration::from_secs(5));
        Ok(())
    }

    #[test]
    #[ignore = "read-only second and third viewers for an active TAPIRUN_MONITOR_ID"]
    fn late_viewers() -> Result<()> {
        let Ok(id) = std::env::var("TAPIRUN_MONITOR_ID") else {
            return Ok(());
        };
        ensure!(id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()));
        let mut viewers = [Browser::new()?, Browser::new()?];
        let url = format!("http://127.0.0.1:4291/#live/{id}");
        for i in [0, 1, 0] {
            let b = &mut viewers[i];
            let start = Instant::now();
            b.rpc("Page.navigate", json!({"url":url}))?;
            b.wait_for("#screen[data-frames]:not([hidden])", 1, 12000)?;
            ensure!(b.ids("#frame[src]")?.is_empty());
            eprintln!(
                "Viewer {} opened after {:?}, codec {}",
                i + 2,
                start.elapsed(),
                b.attribute("#screen", "data-codec")?
            );
            if i == 1 {
                viewers[0].rpc("Page.navigate", json!({"url":"about:blank"}))?;
                viewers[0].wait_for("#screen", 0, 2500)?;
                thread::sleep(Duration::from_millis(850));
            }
        }
        for b in &mut viewers {
            ensure!(
                b.ids("#screen:not([hidden])")?.len() == 1 && b.read_only() && b.errors.is_empty(),
                "{:?}",
                b.errors
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "read-only observation of TAPIRUN_MONITOR_ID started with the external CLI"]
    fn external_video() -> Result<()> {
        let Ok(id) = std::env::var("TAPIRUN_MONITOR_ID") else {
            return Ok(());
        };
        ensure!(id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()));
        let (mut b, out) = open()?;
        let out = out.join(format!("live-{id}"));
        fs::create_dir_all(&out)?;
        click(&mut b, "nav a[href='#sessions']")?;
        let link = format!("#watch a[href='#live/{id}']");
        b.wait_for(&link, 1, 10000)?;
        b.snapshot(&out.join("external-sessions.png"))?;
        let start = Instant::now();
        click(&mut b, &link)?;
        let mut last = 0;
        let mut observed = 0;
        let mut burst = 0;
        let mut base = 0;
        let mut bytes = 0;
        let mut keys = 0;
        let mut phase = String::new();
        let mut lags = Vec::new();
        let mut first = None;
        let mut snapshots = std::collections::BTreeSet::new();
        let mut last_seen = Instant::now();
        let mut last_log = start;
        while start.elapsed() < Duration::from_secs(300) {
            thread::sleep(Duration::from_millis(120));
            let current = b.attribute("#monitor", "data-phase").unwrap_or_default();
            if phase != current {
                phase = current;
                eprintln!("phase {phase}");
            }
            if phase == "replay" {
                break;
            }
            ensure!(
                b.ids("#frame[src]")?.is_empty(),
                "JPEG preview in video mode"
            );
            if b.ids("#screen:not([hidden])")?.is_empty() {
                if last_log.elapsed() > Duration::from_secs(5) {
                    eprintln!(
                        "waiting {:.1}s, errors {:?}",
                        start.elapsed().as_secs_f32(),
                        b.errors
                    );
                    b.snapshot(&out.join("external-waiting.png"))?;
                    last_log = Instant::now();
                }
                continue;
            }
            let count = b.attribute("#screen", "data-frames")?.parse::<u64>()?;
            // Android can stop emitting frames while the screen is static.
            // The journal still advances during waits and assertions.
            let done = b
                .attribute("#monitor", "data-journal")
                .unwrap_or_default()
                .parse::<usize>()
                .unwrap_or_default();
            if last == count && done == observed {
                continue;
            }
            let at = start.elapsed().as_secs_f64();
            if first.is_none() {
                first = Some(at);
                let codec = b.attribute("#screen", "data-codec")?;
                ensure!(codec.starts_with("avc1."));
                eprintln!("first decoded at {at:.3}s, codec {codec}");
            }
            keys = b.attribute("#screen", "data-keys")?.parse::<u64>()?;
            bytes = b.attribute("#screen", "data-bytes")?.parse::<u64>()?;
            let lag = b.attribute("#screen", "data-lag-ms")?.parse::<i64>()?;
            if last != count {
                last_seen = Instant::now();
                lags.push(lag);
            }
            if done != observed || last == 0 || last_log.elapsed() > Duration::from_secs(3) {
                let metrics = ["data-samples", "data-median-ms", "data-p95-ms"]
                    .map(|k| b.attribute("#screen", k).unwrap_or_default());
                eprintln!(
                    "at {at:.2}s, {count} decoded, {keys} keys, {done} steps, {lag}ms, all frames [n, median, p95] {metrics:?}"
                );
                last_log = Instant::now();
            }
            if done > 0 && done == observed {
                burst = burst.max(count.saturating_sub(base))
            }
            if done != observed || last == 0 {
                if done > 0 {
                    ensure!(b.ids("#live-steps [data-state=passed]")?.len() >= done)
                }
                let file = out.join(format!("external-step-{done:02}.png"));
                b.snapshot(&file)?;
                let image = image::load_from_memory(&fs::read(file)?)?;
                let [left, top, right, bottom] = b.bounds("#screen")?;
                let pixels = image.crop_imm(
                    left as u32,
                    top as u32,
                    (right - left) as u32,
                    (bottom - top) as u32,
                );
                snapshots.insert(Sha256::digest(pixels.as_bytes()));
                base = count;
                observed = done;
            }
            last = count;
        }
        ensure!(phase == "replay" && !lags.is_empty());
        let metrics = [
            "data-samples",
            "data-median-ms",
            "data-p95-ms",
            "data-max-ms",
        ]
        .map(|k| b.attribute("#screen", k).unwrap_or_default());
        eprintln!("last decoder, raw clock differences [n, median, p95, max] {metrics:?}");
        let stages = [
            "data-sent",
            "data-waiting",
            "data-source-max-us",
            "data-ingress-max-ms",
            "data-decode-max-ms",
        ]
        .map(|k| b.attribute("#screen", k).unwrap_or_default());
        eprintln!(
            "last heartbeat [sent, paused ticks, source max us, raw ingress max ms, decode and draw max ms] {stages:?}"
        );
        if let Ok(stats) = b.attribute("#screen", "data-capture") {
            eprintln!("capture [read max us, encode max us, busy ticks] {stats}");
        }
        lags.sort_unstable();
        eprintln!(
            "display samples {} median {} ms p95 {} ms, {bytes} bytes, {last} decoded, {keys} keyframes, {} distinct views, {burst} frames within a step, {observed} live steps, last image at {:.2}s",
            lags.len(),
            lags[lags.len() / 2],
            lags[95 * lags.len() / 100],
            snapshots.len(),
            last_seen.duration_since(start).as_secs_f64()
        );
        ensure!(
            last > 20
                && keys > 0
                && keys < last
                && snapshots.len() >= 2
                && burst >= 3
                && observed > 1
        );
        b.wait_for("#recorded[src^='blob:']:not([hidden])", 1, 10000)?;
        ensure!(b.ids("#live-steps button")?.len() == observed);
        click(&mut b, "[data-do='seek-live:3']")?;
        b.snapshot(&out.join("external-replay.png"))?;
        ensure!(b.read_only() && b.errors.is_empty(), "{:?}", b.errors);
        Ok(())
    }

    #[test]
    #[ignore = "read-only check of an already running session, set TAPIRUN_MONITOR_ID"]
    fn attached_run() -> Result<()> {
        let Ok(id) = std::env::var("TAPIRUN_MONITOR_ID") else {
            return Ok(());
        };
        ensure!(id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()));
        let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../out/console/private");
        let mut b = Browser::new()?;
        b.resize(1440, 940)?;
        b.rpc(
            "Page.navigate",
            json!({"url":format!("http://127.0.0.1:4291/#live/{id}")}),
        )?;
        let start = Instant::now();
        let mut previous = 0;
        let mut images = std::collections::BTreeSet::new();
        let mut seq = 0;
        let mut phase = String::new();
        while start.elapsed() < Duration::from_secs(650) {
            thread::sleep(Duration::from_millis(330));
            if b.ids("#monitor")?.is_empty() {
                continue;
            }
            let current = b.attribute("#monitor", "data-phase").unwrap_or_default();
            if phase != current && !current.is_empty() {
                phase = current;
                eprintln!("phase {phase}");
            }
            if phase == "replay" {
                break;
            }
            if !b.ids("#stream-badge.bad")?.is_empty() {
                anyhow::bail!("run issue")
            }
            if !b.ids("#frame[src]:not([hidden])")?.is_empty() {
                let n = b.attribute("#frame", "data-seq")?.parse::<u64>()?;
                if n > seq {
                    seq = n;
                    let passed = b.ids("#live-steps [data-state=passed]")?.len();
                    ensure!(passed >= previous);
                    previous = passed;
                    let src = b.attribute("#frame", "src")?;
                    let jpeg = STANDARD.decode(
                        src.strip_prefix("data:image/jpeg;base64,")
                            .context("missing jpeg")?,
                    )?;
                    let img = image::load_from_memory(&jpeg)?;
                    ensure!(img.height() > 100 && img.width() > 100);
                    images.insert(jpeg);
                    eprintln!(
                        "frame {seq}, {} distinct images, {passed} confirmed steps",
                        images.len()
                    );
                    b.snapshot(&out.join(format!("observer-{seq}.png")))?;
                }
            }
        }
        ensure!(phase == "replay" && images.len() >= 2 && previous > 1);
        b.wait_for("#recorded[src^='blob:']:not([hidden])", 1, 10000)?;
        click(&mut b, "[data-do='seek-live:3']")?;
        b.wait_for("#event-3[aria-current]", 1, 5000)?;
        b.snapshot(&out.join("observer-replay.png"))?;
        ensure!(b.read_only() && b.errors.is_empty(), "{:?}", b.errors);
        Ok(())
    }

    #[test]
    #[ignore = "read-only check of a partial recording, set TAPIRUN_PARTIAL_ID"]
    fn partial_recording() -> Result<()> {
        let Ok(id) = std::env::var("TAPIRUN_PARTIAL_ID") else {
            return Ok(());
        };
        ensure!(id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()));
        let (mut b, out) = open()?;
        b.rpc(
            "Page.navigate",
            json!({"url":format!("http://127.0.0.1:4291/#live/{id}")}),
        )?;
        b.wait_for("#recorded[src^='blob:']:not([hidden])", 1, 20000)?;
        b.wait_for("#stream-badge.bad", 1, 2000)?;
        ensure!(b.ids("#live-steps [data-state=passed]")?.is_empty());
        let count = b.ids("#live-steps [data-state=recorded]")?.len();
        ensure!(count > 0);
        eprintln!("{count} recorded actions in a failed run");
        click(&mut b, &format!("#event-{}", count - 1))?;
        b.wait_for(&format!("#event-{}[aria-current]", count - 1), 1, 2000)?;
        b.snapshot(&out.join("partial.png"))?;
        ensure!(b.read_only() && b.errors.is_empty(), "{:?}", b.errors);
        Ok(())
    }

    #[test]
    #[ignore = "read-only check of an existing run with video and timestamps"]
    fn replay_steps() -> Result<()> {
        let (mut b, mut out) = open()?;
        if let Ok(id) = std::env::var("TAPIRUN_REPLAY_ID") {
            ensure!(id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()));
            out = out.join(format!("live-{id}"));
            fs::create_dir_all(&out)?;
            b.rpc(
                "Page.navigate",
                json!({"url":format!("http://127.0.0.1:4291/#live/{id}")}),
            )?;
            b.wait_for(&format!("#run-link[href='#run/{id}']"), 1, 10000)?;
        } else {
            click(&mut b, ".list a.row:first-of-type")?;
            b.wait_for("a.primary[href^='#live/']", 1, 3000)?;
            click(&mut b, "a.primary[href^='#live/']")?;
        }
        b.wait_for("#recorded[src^='blob:']:not([hidden])", 1, 20000)?;
        b.wait_for("#event-0[aria-current]", 1, 5000)?;
        thread::sleep(Duration::from_millis(620));
        click(&mut b, "[data-do='seek-live:3']")?;
        b.wait_for("#event-3[aria-current]", 1, 3000)?;
        b.snapshot(&out.join("steps.png"))?;
        for w in [390, 320] {
            b.resize(w, 844)?;
            thread::sleep(Duration::from_millis(450));
            let layout = b.rpc("Page.getLayoutMetrics", json!({}))?;
            ensure!(layout["cssContentSize"]["width"].as_f64().unwrap() <= w as f64 + 1.);
            let [_, top, _, bottom] = b.bounds("#live-steps")?;
            let [_, y, _, end] = b.bounds("#event-3[aria-current]")?;
            ensure!(
                top <= y && end <= bottom,
                "step hidden after resizing to {w}"
            );
            b.snapshot(&out.join(format!("steps-{w}.png")))?;
        }
        b.resize(1440, 940)?;
        let rows = b.ids("#live-steps button")?.len();
        click(&mut b, "#follow-live")?;
        b.wait_for("#follow-live[aria-pressed=false]", 1, 2000)?;
        click(&mut b, "header [data-do=theme]")?;
        for i in 0..rows {
            click(&mut b, &format!("[data-do='seek-live:{i}']"))?;
            b.wait_for(&format!("#event-{i}[aria-current]"), 1, 2000)?;
        }
        eprintln!("{rows} individual steps selected");
        click(&mut b, "#follow-live")?;
        b.wait_for("#follow-live[aria-pressed=true]", 1, 2000)?;
        b.snapshot(&out.join("steps-dark.png"))?;
        click(&mut b, "#run-link")?;
        b.wait_for("#proof", 1, 3000)?;
        click(&mut b, "nav a[href='#sessions']")?;
        b.wait_for("#replays a.row:first-of-type", 1, 3000)?;
        b.snapshot(&out.join("sessions-dark.png"))?;
        click(&mut b, "header [data-do=theme]")?;
        b.resize(390, 844)?;
        thread::sleep(Duration::from_millis(380));
        b.snapshot(&out.join("sessions-390.png"))?;
        click(&mut b, "#replays a.row:first-of-type")?;
        b.wait_for("#recorded[src^='blob:']:not([hidden])", 1, 20000)?;
        b.wait_for("#event-0[aria-current]", 1, 5000)?;
        ensure!(b.read_only() && b.errors.is_empty(), "{:?}", b.errors);
        Ok(())
    }

    #[test]
    #[ignore = "read-only theme check of the attached fleet"]
    fn themes() -> Result<()> {
        let (mut b, out) = open()?;
        if !b.ids("html.dark")?.is_empty() {
            click(&mut b, "header [data-do=theme]")?;
        }
        let light = b.check_timeline_theme()?;
        b.snapshot(&out.join("home.png"))?;
        b.resize(390, 844)?;
        thread::sleep(Duration::from_millis(380));
        b.snapshot(&out.join("home-mobile.png"))?;
        b.resize(1440, 940)?;
        click(&mut b, "header [data-do=theme]")?;
        ensure!(light != b.check_timeline_theme()?);
        b.snapshot(&out.join("home-dark.png"))?;
        click(&mut b, "nav a[href='#fleet']")?;
        b.wait_for("html.dark .timeline", 1, 1500)?;
        b.snapshot(&out.join("fleet-dark.png"))?;
        click(&mut b, "header [data-do=theme]")?;
        b.wait_for("html:not(.dark) .timeline", 1, 1500)?;
        b.snapshot(&out.join("fleet-light.png"))?;
        ensure!(b.read_only() && b.errors.is_empty(), "{:?}", b.errors);
        Ok(())
    }

    #[test]
    #[ignore = "read-only check of background refresh on the private fleet"]
    fn polling() -> Result<()> {
        let (mut b, _) = open()?;
        let start = Instant::now();
        while b.private_snapshots < 26 && start.elapsed() < Duration::from_secs(145) {
            thread::sleep(Duration::from_secs(1));
            ensure!(!b.ids(".tl-row")?.is_empty());
            ensure!(b.read_only() && b.errors.is_empty(), "{:?}", b.errors);
            ensure!(b.ids("#warning .bad")?.is_empty());
        }
        eprintln!(
            "{} successful snapshots in {:.1}s",
            b.private_snapshots,
            start.elapsed().as_secs_f32()
        );
        ensure!(b.private_snapshots >= 26);
        Ok(())
    }

    #[test]
    #[ignore = "read-only check of an attached mobile fleet with approved plans"]
    fn inspect() -> Result<()> {
        let (mut b, out) = open()?;
        ensure!(!b.ids(".tl-row")?.is_empty());
        b.snapshot(&out.join("home.png"))?;
        let first = b.attribute(".list a.row", "href")?;
        click(&mut b, ".heading [data-do=new]")?;
        b.wait_for("#launch input[value=ios]", 1, 500)?;
        b.wait_for("#launch input[value=android]", 1, 500)?;
        b.snapshot(&out.join("launch.png"))?;
        click(&mut b, "#launch input[value=android]:enabled")?;
        b.wait_for("#launch input[value=android]:checked", 1, 500)?;
        click(&mut b, "dialog [data-do=close]")?;
        click(&mut b, &format!(".list a.row[href='{first}']"))?;
        b.wait_for("#proof button[title='Lire la vidéo']", 1, 5000)?;
        b.snapshot(&out.join("detail.png"))?;
        if !b.ids("[data-do=rerun]")?.is_empty() {
            click(&mut b, "[data-do=rerun]")?;
            b.wait_for("#launch input[name=plan]", 1, 1000)?;
            click(&mut b, "dialog [data-do=close]")?;
        }
        click(&mut b, "#proof button[title='Lire la vidéo']")?;
        b.wait_for("video.preview[src^='blob:']", 1, 18000)?;
        thread::sleep(Duration::from_millis(600));
        b.snapshot(&out.join("replay.png"))?;
        click(&mut b, "dialog [data-do=close]")?;
        click(&mut b, "nav a[href='#runs']")?;
        eprintln!(
            "{} runs from private controller",
            b.ids("#rows a.row")?.len()
        );
        b.resize(390, 844)?;
        thread::sleep(Duration::from_millis(400));
        b.snapshot(&out.join("runs-mobile.png"))?;
        ensure!(b.read_only() && b.errors.is_empty(), "{:?}", b.errors);
        Ok(())
    }
}
