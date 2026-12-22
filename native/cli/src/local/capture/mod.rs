//! Recording belongs to the lease. A live subscription never controls its
//! encoder, file or lifetime. No desktop source is accepted by either path.
mod edit;
mod stream;
mod tools;
use super::{
    admission::Lease,
    device::{clean, run, spawn, stop_child, wait_child},
    *,
};
use axum::body::Bytes;
use image::{DynamicImage, ImageFormat, codecs::jpeg::JpegEncoder};
use rustix::process::{Pid, Signal, kill_process};
use std::fs;
use std::io::Cursor;
use std::process::{Child, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};
pub(super) use stream::Pump;
#[cfg(target_os = "macos")]
pub(super) use stream::display;
pub(super) use tools::preflight;

#[derive(Clone)]
pub(super) enum Screen {
    Ios(device::ios::Owned),
    Android(device::android::Endpoint),
    #[cfg(test)]
    Pattern,
    /// One picture, then only signs of life, after a realistic startup.
    #[cfg(test)]
    Still {
        broken: bool,
    },
}
fn capture_error() -> Error {
    Error::new(
        "capture_failed",
        "The device did not produce a readable recording.",
        502,
    )
}
fn lost(why: &str) -> Error {
    Error::new("capture_failed", why, 502)
}
fn encode_jpeg(img: &DynamicImage, quality: u8) -> Result<Vec<u8>> {
    let mut buffer = Vec::new();
    JpegEncoder::new_with_quality(&mut buffer, quality)
        .encode_image(&img.to_rgb8())
        .map_err(|_| capture_error())?;
    Ok(buffer)
}
impl Screen {
    fn grab(&self) -> Result<DynamicImage> {
        let bytes = match self {
            Self::Ios(d) => d.screenshot()?,
            Self::Android(d) => d.screenshot()?,
            #[cfg(test)]
            Self::Pattern => {
                return Ok(DynamicImage::ImageRgb8(image::RgbImage::from_fn(
                    160,
                    320,
                    |x, y| image::Rgb([x as u8, y as u8, 108]),
                )));
            }
            #[cfg(test)]
            Self::Still { .. } => return Err(lost("The test screen is unreadable.")),
        };
        let mut reader = image::ImageReader::new(Cursor::new(&bytes)).with_guessed_format()?;
        let mut limits = image::Limits::default();
        limits.max_image_width = Some(8192);
        limits.max_image_height = Some(8192);
        limits.max_alloc = Some(128 << 20);
        reader.limits(limits);
        reader.decode().map_err(|_| capture_error())
    }
    pub fn snapshot(&self, lease: &Lease, spec: &Value) -> Result<Value> {
        let mut image = self.grab()?;
        let width = spec["width"].as_u64().unwrap_or(4096) as u32;
        if image.width() > width {
            image = image.resize(width, u32::MAX, image::imageops::FilterType::Triangle);
        }
        let (extension, data) = if spec["format"] == "jpeg" {
            ("jpg", encode_jpeg(&image, 90)?)
        } else {
            let mut out = Cursor::new(Vec::new());
            image
                .write_to(&mut out, ImageFormat::Png)
                .map_err(|_| capture_error())?;
            ("png", out.into_inner())
        };
        let name = format!("screen-{}.{}", &id()?[..12], extension);
        let item = proof::save(lease, &name, &data)?;
        proof::manifest(lease)?;
        Ok(json!({"artifact":item,"width":image.width(),"height":image.height()}))
    }
}
enum Source {
    Ios(Child),
    Android(device::android::Endpoint),
    #[cfg(test)]
    Pattern,
}
pub(super) struct Recorder {
    source: Option<Source>,
    raw: PathBuf,
    tag: String,
    options: Value,
    started: Instant,
    bundle: Option<String>,
    events: Vec<Value>,
    steps: Vec<Value>,
}
impl Drop for Recorder {
    fn drop(&mut self) {
        if let Some(source) = self.source.take() {
            match source {
                Source::Ios(mut c) => {
                    let _ = stop_child(&mut c);
                }
                Source::Android(endpoint) => {
                    let _ = endpoint.stop_record();
                }
                #[cfg(test)]
                Source::Pattern => (),
            }
        }
        let _ = fs::remove_file(&self.raw);
    }
}
impl Recorder {
    pub fn start(
        screen: &Screen,
        work: &Path,
        tag: String,
        data: &Value,
        bundle: Option<String>,
    ) -> Result<Self> {
        let canvas = data
            .get("canvas")
            .map_or(Some("native"), Value::as_str)
            .filter(|c| matches!(*c, "native" | "square" | "wide" | "story"))
            .ok_or_else(invalid)?;
        for k in ["touches", "trim_idle"] {
            if data.get(k).is_some_and(|s| !s.is_boolean()) {
                return Err(invalid());
            }
        }
        let options = json!({"recording":tag,"canvas":canvas,"touches":data["touches"]==true,"trim_idle":data["trim_idle"]==true});
        let extension = if matches!(screen, Screen::Android(_)) {
            "webm"
        } else {
            "mov"
        };
        let raw = work.join(format!("source-{tag}.{extension}"));
        let mut rec = Self {
            raw,
            tag,
            options,
            bundle,
            started: Instant::now(),
            source: None,
            events: vec![],
            steps: vec![],
        };
        match screen {
            Screen::Ios(d) => {
                d.require()?;
                let log = rec.raw.with_extension("log");
                let child = spawn(
                    clean("xcrun")
                        .args([
                            "simctl",
                            "io",
                            &d.udid,
                            "recordVideo",
                            "--codec=h264",
                            "--mask=ignored",
                        ])
                        .arg(&rec.raw)
                        .stderr(fs::File::create_new(&log)?),
                )?;
                rec.source = Some(Source::Ios(child));
                let Some(Source::Ios(child)) = rec.source.as_mut() else {
                    unreachable!()
                };
                loop {
                    if child.try_wait()?.is_some()
                        || rec.started.elapsed() > Duration::from_secs(25)
                    {
                        return Err(capture_error());
                    }
                    if fs::read(&log)?
                        .windows(17)
                        .any(|s| s == b"Recording started")
                    {
                        break;
                    }
                    sleep(Duration::from_millis(40));
                }
            }
            Screen::Android(d) => {
                d.start_record(&rec.raw)?;
                rec.source = Some(Source::Android(d.clone()));
            }
            #[cfg(test)]
            Screen::Pattern | Screen::Still { .. } => {
                rec.source = Some(Source::Pattern);
            }
        }
        rec.started = Instant::now();
        Ok(rec)
    }
    pub fn info(&self) -> Value {
        self.options.clone()
    }
    pub fn elapsed(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }
    pub fn event(&mut self, step: &Value, event: &Value) {
        let mut mark = event.clone();
        let mut action = step.clone();
        let end = self.events.last().map_or(0., |m| {
            edit::number(&m["time"]) + edit::number(&m["duration"])
        });
        action["pause_ms"] =
            json!(((edit::number(&mark["time"]) - end).max(0.) * 1000.).round() as u64);
        if action["sensitive"] == true {
            action.as_object_mut().unwrap().remove("text");
        }
        mark.as_object_mut().unwrap().remove("expected");
        self.events.push(mark);
        self.steps.push(action);
    }
    pub fn finish(mut self, lease: &Lease) -> Result<Value> {
        let seconds = self.elapsed();
        match self.source.as_mut().ok_or_else(capture_error)? {
            Source::Ios(c) => {
                if c.try_wait()?.is_some() {
                    return Err(capture_error());
                }
                kill_process(Pid::from_child(c), Signal::INT).map_err(|_| capture_error())?;
                if !wait_child(c, Duration::from_secs(45))?.success() {
                    return Err(capture_error());
                }
            }
            Source::Android(d) => {
                d.stop_record()?;
            }
            #[cfg(test)]
            Source::Pattern => {
                run(
                    clean("ffmpeg")
                        .args([
                            "-nostdin",
                            "-v",
                            "error",
                            "-f",
                            "lavfi",
                            "-i",
                            "testsrc2=s=160x320:r=30",
                            "-t",
                            &format!("{:.3}", seconds.max(0.5)),
                            "-threads",
                            "1",
                            "-c:v",
                            "libx264",
                            "-preset",
                            "ultrafast",
                        ])
                        .arg(&self.raw),
                    20,
                )?;
            }
        }
        self.source.take();
        if self.raw.metadata()?.len() == 0 {
            return Err(capture_error());
        }
        let result = edit::publish(&mut self, lease, seconds)?;
        lease.change(json!({"video":result["video"],"movie":result,"recording":null}))?;
        proof::manifest(lease)?;
        Ok(result)
    }
}
