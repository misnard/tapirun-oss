//! One live pipeline per lease. Backpressure ends at the newest JPEG.
//! A stalled encoder is replaced by a device-only screenshot source.
use super::super::live::{Feed, MAX_BYTES};
use super::*;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::io::Read;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::JoinHandle;

pub(in crate::local) struct Pump {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}
impl Pump {
    pub fn new(screen: Screen, feed: Arc<Feed>, work: PathBuf) -> Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let thread = std::thread::Builder::new()
            .name("live".into())
            .spawn(move || {
                // The service log keeps each new cause once, not once a second.
                let mut known = String::new();
                let mut report = |source: &str, e: &Error| {
                    let line = format!("{source} · {} · {}", e.code, e.message);
                    if line != known {
                        let session = work.parent().and_then(Path::file_name);
                        let session = session.unwrap_or_default().to_string_lossy();
                        eprintln!("Live {session} · {line}");
                        known = line;
                    }
                };
                while !done.load(Ordering::Acquire) {
                    if !feed.wanted() {
                        sleep(Duration::from_millis(35));
                        continue;
                    }
                    if let Err(e) = stream(&screen, &feed, &done, &work)
                        && !done.load(Ordering::Acquire)
                    {
                        report("stream, falling back to screenshots", &e);
                        while feed.wanted() && !done.load(Ordering::Acquire) {
                            let now = Instant::now();
                            let shot = screen
                                .grab()
                                .and_then(|img| encode_jpeg(&img.thumbnail(432, 960), 70))
                                .and_then(|jpeg| feed.publish(jpeg.into(), "preview"));
                            if let Err(e) = shot
                                && !done.load(Ordering::Acquire)
                            {
                                report("screenshot", &e);
                                feed.fail(&e.message);
                            }
                            sleep(Duration::from_millis(600).saturating_sub(now.elapsed()));
                        }
                    }
                }
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}
impl Drop for Pump {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = stop_child(&mut self.0);
    }
}

// Rust drops fields in declaration order. Close the H.264 producer first:
// with a still screen FFmpeg can block on stdin even after receiving SIGTERM.
struct LivePipeline {
    source: Option<OwnedChild>,
    decoder: OwnedChild,
}
impl LivePipeline {
    fn start(mut source: Option<OwnedChild>) -> Result<Self> {
        let mut ffmpeg = clean("ffmpeg");
        ffmpeg
            .args(["-nostdin", "-v", "error", "-threads", "1"])
            .args(["-fflags", "+discardcorrupt", "-flags", "low_delay"])
            .args(["-probesize", "2048", "-analyzeduration", "0"]);
        match &mut source {
            Some(child) => ffmpeg
                .stdin(child.0.stdout.take().ok_or_else(capture_error)?)
                .args(["-f", "h264", "-i", "pipe:0"]),
            #[cfg(test)]
            None => ffmpeg.args(["-re", "-f", "lavfi", "-i", "testsrc2=s=160x320:r=24"]),
            #[cfg(not(test))]
            None => return Err(capture_error()),
        };
        let decoder = OwnedChild(spawn(
            ffmpeg.args(["-filter_threads", "1", "-vf", "scale='min(iw,432)':'min(ih,960)':force_original_aspect_ratio=decrease:force_divisible_by=2:flags=fast_bilinear"])
                .args(["-fps_mode", "passthrough", "-an", "-threads", "1"])
                .args(["-c:v", "mjpeg", "-q:v", "5", "-flush_packets", "1"])
                .args(["-f", "image2pipe", "pipe:1"])
                .stdout(Stdio::piped()),
        )?);
        Ok(Self { source, decoder })
    }
}

fn stream(screen: &Screen, feed: &Feed, stop: &AtomicBool, work: &Path) -> Result<()> {
    let active = || !stop.load(Ordering::Acquire) && feed.wanted();
    let source = match screen {
        Screen::Ios(d) => {
            d.require()?;
            return ios_stream(work, feed, active);
        }
        Screen::Android(d) => Some(OwnedChild(spawn(
            d.command()?
                .args(["exec-out", "screenrecord", "--output-format=h264"])
                .args(["--size", "432x960", "--bit-rate", "1800000", "-"])
                .stdout(Stdio::piped()),
        )?)),
        #[cfg(test)]
        Screen::Pattern => None,
        #[cfg(test)]
        Screen::Still { broken } => {
            let start = Instant::now();
            while active() && start.elapsed() < Duration::from_millis(900) {
                sleep(Duration::from_millis(20));
            }
            if *broken {
                return Err(lost("The test stream never started."));
            }
            let still = encode_jpeg(&DynamicImage::new_rgb8(90, 180), 70)?.into();
            while active() {
                unchanged(feed, &still)?;
                sleep(Duration::from_millis(330));
            }
            return Ok(());
        }
    };
    let mut pipeline = LivePipeline::start(source)?;
    let mut pipe = pipeline.decoder.0.stdout.take().ok_or_else(capture_error)?;
    let mut buf = [0u8; 32 * 1024];
    let mut jpeg = Vec::new();
    let mut last = Instant::now();
    let mut checked = last;
    while active() {
        if pipeline
            .source
            .as_mut()
            .is_some_and(|p| !matches!(p.0.try_wait(), Ok(None)))
        {
            return Err(lost("The device stopped sending its screen."));
        }
        // Android's screenrecord stops delivering NAL units on static screens.
        // Confirm liveness with an independent, low-rate device snapshot. Keep
        // the decoder attached so the next motion restores the fast path. The
        // snapshot itself takes time on a busy host, and a viewer stops trusting
        // a picture after 1.8 s, so do not wait longer the first time.
        if last.max(checked).elapsed() > Duration::from_millis(700) {
            let image = screen.grab()?.thumbnail(432, 960);
            feed.publish(encode_jpeg(&image, 70)?.into(), "preview")?;
            checked = Instant::now();
        }
        match poll(
            &mut [PollFd::new(&pipe, PollFlags::IN)],
            Some(&Timespec {
                tv_sec: 0,
                tv_nsec: 35_000_000,
            }),
        ) {
            Ok(0) | Err(rustix::io::Errno::INTR) => continue,
            Err(_) => return Err(capture_error()),
            _ => (),
        }
        let count = pipe.read(&mut buf)?;
        if count == 0 {
            return Err(lost("The video decoder stopped."));
        }
        for &b in &buf[..count] {
            jpeg.push(b);
            if jpeg.len() > MAX_BYTES {
                return Err(capture_error());
            }
            if b == 217 && jpeg.ends_with(&[255, 217]) {
                if !active() {
                    return Ok(());
                }
                feed.publish(Bytes::from(std::mem::take(&mut jpeg)), "live")?;
                last = Instant::now();
            }
        }
    }
    Ok(())
}

// The screen has not changed. If the feed dropped its picture meanwhile, for
// instance on a revocation, the next viewer still needs the current one.
#[cfg(any(target_os = "macos", test))]
fn unchanged(feed: &Feed, picture: &Bytes) -> Result<()> {
    if !feed.beat() && !picture.is_empty() {
        feed.publish(picture.clone(), "live")?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(in crate::local) fn display() -> Result<()> {
    use std::io::Write;
    let work = std::env::current_dir()?;
    let dir = work.parent().ok_or_else(missing)?;
    if !work.ends_with("work") || !dir.parent().is_some_and(|p| p.ends_with("results")) {
        return Err(missing());
    }
    private_dir(&work)?;
    private_dir(dir)?;
    let sid = dir
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(missing)?;
    let receipt = read_json(&dir.join("receipt.json"))?;
    if receipt["provider"] != "ios" || receipt["clean"] != false || receipt["binding"]["sid"] != sid
    {
        return Err(missing());
    }
    let owned = device::ios::Owned::checked(sid, &read_json(&work.join("ios.json"))?)?;
    owned.require()?;
    let display = owned.internal_port()?;
    let developer = device::text(clean("xcode-select").arg("-p"), 5)?;
    let mut surface = tapirun_sim_display::Display::attach(
        &developer,
        &format!("ios-replay-{sid}"),
        &owned.udid,
        &display,
    )
    .ok_or_else(|| lost("This Xcode version does not expose the simulator display."))?;
    let mut out = std::io::stdout().lock();
    let mut heartbeat = Instant::now();
    loop {
        let start = Instant::now();
        if let Some(frame) = surface
            .read()
            .ok_or_else(|| lost("The simulator display is no longer readable."))?
        {
            let mut jpeg = Vec::new();
            JpegEncoder::new_with_quality(&mut jpeg, 78)
                .encode(
                    &frame.rgb,
                    frame.width,
                    frame.height,
                    image::ExtendedColorType::Rgb8,
                )
                .map_err(|_| capture_error())?;
            if jpeg.len() > MAX_BYTES {
                return Err(capture_error());
            }
            out.write_all(&(jpeg.len() as u32).to_be_bytes())?;
            out.write_all(&jpeg)?;
            out.flush()?;
            heartbeat = Instant::now();
        } else if heartbeat.elapsed() >= Duration::from_millis(330) {
            out.write_all(&0u32.to_be_bytes())?;
            out.flush()?;
            heartbeat = Instant::now();
        }
        sleep(Duration::from_millis(33).saturating_sub(start.elapsed()));
    }
}

#[cfg(not(target_os = "macos"))]
fn ios_stream(_: &Path, _: &Feed, _: impl Fn() -> bool) -> Result<()> {
    Err(capture_error())
}
#[cfg(target_os = "macos")]
fn ios_stream(work: &Path, feed: &Feed, active: impl Fn() -> bool) -> Result<()> {
    let log = work.join("display.log");
    let mut child = OwnedChild(spawn(
        clean(std::env::current_exe()?)
            .current_dir(work)
            .arg("local-display")
            .stdout(Stdio::piped())
            .stderr(fs::File::create(&log)?),
    )?);
    let mut pipe = child.0.stdout.take().ok_or_else(capture_error)?;
    let mut buf = [0; 32 * 1024];
    let mut bytes = Vec::new();
    let mut picture = Bytes::new();
    let mut last = Instant::now();
    // The helper first queries simctl, which takes seconds on a busy host.
    // Once attached, it gives a sign of life three times a second.
    let mut patience = Duration::from_secs(8);
    while active() {
        if last.elapsed() > patience {
            return Err(lost("The simulator display helper stopped responding."));
        }
        match poll(
            &mut [PollFd::new(&pipe, PollFlags::IN)],
            Some(&Timespec {
                tv_sec: 0,
                tv_nsec: 35_000_000,
            }),
        ) {
            Ok(0) | Err(rustix::io::Errno::INTR) => continue,
            Err(_) => return Err(capture_error()),
            _ => (),
        }
        let n = pipe.read(&mut buf)?;
        if n == 0 {
            let said = fs::read(&log).unwrap_or_default();
            let said = serde_json::from_slice::<Value>(&said).unwrap_or_default();
            return Err(lost(
                said["error"]["message"]
                    .as_str()
                    .unwrap_or("The simulator display helper stopped."),
            ));
        }
        bytes.extend_from_slice(&buf[..n]);
        while bytes.len() >= 4 {
            let count = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
            if count > MAX_BYTES {
                return Err(capture_error());
            }
            if bytes.len() < 4 + count {
                break;
            }
            if count == 0 {
                unchanged(feed, &picture)?;
            } else {
                picture = Bytes::copy_from_slice(&bytes[4..count + 4]);
                feed.publish(picture.clone(), "live")?;
            }
            bytes.drain(..count + 4);
            last = Instant::now();
            patience = Duration::from_millis(1450);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "uses the system ffmpeg, libx264 and cat binaries"]
    fn idle_android_input_does_not_hold_the_lease_for_the_kill_timeout() {
        use std::io::Write;
        // Feed a real access unit sequence, then keep the producer connected
        // without sending any more bytes, as screenrecord does on a still UI.
        let fixture = clean("ffmpeg")
            .args([
                "-nostdin",
                "-v",
                "error",
                "-f",
                "lavfi",
                "-i",
                "testsrc2=s=96x64:r=30",
                "-frames:v",
                "20",
                "-c:v",
                "libx264",
                "-threads",
                "1",
                "-tune",
                "zerolatency",
                "-f",
                "h264",
                "pipe:1",
            ])
            .stdout(Stdio::piped())
            .output()
            .unwrap();
        assert!(fixture.status.success() && fixture.stdout.len() > 2048);
        let mut source =
            OwnedChild(spawn(clean("cat").stdin(Stdio::piped()).stdout(Stdio::piped())).unwrap());
        let mut input = source.0.stdin.take().unwrap();
        let mut pipeline = LivePipeline::start(Some(source)).unwrap();
        let mut output = pipeline.decoder.0.stdout.take().unwrap();
        input.write_all(&fixture.stdout).unwrap();
        let mut received = 0;
        let mut buffer = [0; 16384];
        loop {
            let timeout = if received == 0 { 5000 } else { 200 };
            if poll(
                &mut [PollFd::new(&output, PollFlags::IN)],
                Some(&Timespec {
                    tv_sec: timeout / 1000,
                    tv_nsec: (timeout % 1000) * 1_000_000,
                }),
            )
            .unwrap()
                == 0
            {
                break;
            }
            let bytes = output.read(&mut buffer).unwrap();
            assert_ne!(bytes, 0);
            if received == 0 {
                assert!(buffer[..bytes].starts_with(&[255, 216]));
            }
            received += bytes;
        }
        assert!(received > 0);
        drop(output);
        let start = Instant::now();
        drop(pipeline);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "idle close took {:?}",
            start.elapsed()
        );
        drop(input);
    }
}
