//! RC14 recording timeline with typed inputs, independent of the Python host.
use super::*;
type Cuts = Vec<(f64, f64)>;
pub(super) fn number(v: &Value) -> f64 {
    v.as_f64().unwrap_or_default()
}
fn cuts(events: &[Value], duration: f64) -> Cuts {
    let mut last: f64 = 0.35;
    let mut cuts = Vec::new();
    for event in events {
        if event["op"] == "wait" {
            continue;
        }
        let start = number(&event["time"]);
        let end = start + number(&event["duration"]);
        let at = end.min(event["gesture_time"].as_f64().unwrap_or(start));
        if at - last > 1.8 {
            cuts.push((last + 0.9, at - 0.25));
        }
        last = last.max(if event["op"] == "screenshot" { at } else { end });
    }
    if duration - last > 2.2 {
        cuts.push((last + 1., duration - 0.4));
    }
    cuts
}
fn round(n: f64) -> f64 {
    format!("{n:.3}").parse().unwrap_or(n)
}
fn edited(t: f64, cuts: &Cuts) -> f64 {
    let (mut sum, mut correction) = (0., 0.);
    for &(a, b) in cuts {
        let d = (t.min(b) - a).max(0.);
        let next = sum + d;
        correction += if sum >= d {
            (sum - next) + d
        } else {
            (d - next) + sum
        };
        sum = next;
    }
    round(t - (sum + correction))
}
fn expression(clock: &str, values: &[(f64, String)]) -> String {
    if values.len() == 1 {
        return values[0].1.clone();
    }
    let mid = values.len() / 2;
    let a = expression(clock, &values[..mid]);
    let b = expression(clock, &values[mid..]);
    format!("if(lt({clock},{:.4}),{a},{b})", values[mid].0)
}
fn overlay(events: &[Value]) -> String {
    let mut gates = Vec::new();
    let mut axes = [vec![], vec![]];
    for event in events {
        let touch = &event["touch"];
        if !touch.is_object() {
            continue;
        }
        let start = number(&event["gesture_time"]) + 0.08;
        let dt = touch["duration"].as_f64().unwrap_or(0.28).max(0.10);
        let end = start + dt + 0.13;
        gates.push((start, format!("between(t,{start:.4},{end:.4})")));
        for (i, key) in ["x", "y"].iter().enumerate() {
            let size = number(&touch["size"][i]).max(1.);
            let value = number(&touch[*key]) / size;
            let mut pos = format!("{value:.6}");
            if let Some(second) = touch[format!("{key}2")].as_f64() {
                let delta = second / size - value;
                pos.push_str(&format!("+({delta:.6})*clip((t-{start:.4})/{dt:.4},0,1)"));
            }
            axes[i].push((start, pos));
        }
    }
    if gates.is_empty() {
        return String::new();
    }
    let [x, y] = axes.map(|v| expression("t", &v));
    let gate = expression("t", &gates);
    format!(
        "overlay=x='W*({x})-w/2':y='H*({y})-h/2':enable='{gate}':eof_action=repeat:format=yuv420"
    )
}
fn graph(duration: f64, cuts: &Cuts, events: &[Value], canvas: &str) -> Result<(String, bool)> {
    let length = edited(duration, cuts).max(0.5);
    let mut graph = String::from("[0:v]setpts=PTS-STARTPTS");
    if !cuts.is_empty() {
        let mut cumulative = 0.;
        let mut shifts = vec![(0., "0".to_owned())];
        let mut remove = vec![];
        for &(a, b) in cuts {
            remove.push((a, format!("between(t,{a:.4},{b:.4})")));
            cumulative += b - a;
            shifts.push((b, format!("{cumulative:.4}")));
        }
        graph.push_str(&format!(
            ",select='not({})',setpts='PTS-({})/TB'",
            expression("t", &remove),
            expression("T", &shifts)
        ));
    }
    // On FFmpeg 7, select can leave tpad without a frame rate. Set the
    // time base first and keep even a single short frame at end of input.
    graph.push_str(&format!(",scale='min(iw,1080)':-2:flags=lanczos,fps=30:eof_action=pass,tpad=stop_mode=clone:stop_duration={length:.4},trim=duration={length:.4},setsar=1"));
    let marker = overlay(events);
    if !marker.is_empty() {
        graph.push_str("[base];[base][1:v]");
        graph.push_str(&marker);
    }
    if canvas != "native" {
        let size = match canvas {
            "story" => "1080:1920",
            "wide" => "1920:1080",
            "square" => "1080:1080",
            _ => return Err(invalid()),
        };
        graph.push_str(&format!(",scale={size}:force_original_aspect_ratio=decrease:force_divisible_by=2,pad={size}:(ow-iw)/2:(oh-ih)/2:color=0x10251f,setsar=1"));
    }
    graph.push_str(",format=yuv420p[out]");
    Ok((graph, !marker.is_empty()))
}
fn marker(path: &Path) -> Result<()> {
    let img = image::RgbaImage::from_fn(72, 72, |x, y| {
        let r = (x as f32 - 35.5).hypot(y as f32 - 35.5);
        image::Rgba(if r < 24. {
            [30, 115, 254, 144]
        } else if r < 28. {
            [255, 255, 255, 235]
        } else if r < 30. {
            [16, 40, 70, 120]
        } else {
            [0, 0, 0, 0]
        })
    });
    img.save(path).map_err(|_| capture_error())
}
fn analyze(movie: &Path, want: f64) -> Result<Value> {
    let out=run(clean("ffprobe").args(["-v","error","-select_streams","v:0","-count_frames","-show_entries","stream=codec_name,pix_fmt,width,height,duration,avg_frame_rate,nb_frames,nb_read_frames","-of","json"]).arg(movie),180)?;
    let probe: Value = serde_json::from_slice(&out).map_err(|_| capture_error())?;
    let v = &probe["streams"][0];
    let seconds = v["duration"]
        .as_str()
        .and_then(|s| s.parse::<f64>().ok())
        .ok_or_else(capture_error)?;
    let n = v["nb_frames"]
        .as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(capture_error)?;
    if v["codec_name"] != "h264"
        || v["pix_fmt"] != "yuv420p"
        || v["avg_frame_rate"] != "30/1"
        || n == 0
        || v["nb_read_frames"] != v["nb_frames"]
        || !seconds.is_finite()
        || (seconds - want).abs() > 0.09
    {
        return Err(capture_error());
    }
    Ok(
        json!({"codec":"h264","pixel_format":"yuv420p","width":v["width"],"height":v["height"],"duration":round(seconds),"fps":30.0,"frames":n,"decoded":n}),
    )
}
pub(super) fn publish(rec: &mut Recorder, lease: &Lease, duration: f64) -> Result<Value> {
    let cuts = if rec.options["trim_idle"] == true {
        cuts(&rec.events, duration)
    } else {
        Vec::new()
    };
    for mark in &mut rec.events {
        mark["video_time"] = json!(edited(number(&mark["time"]), &cuts));
        if let Some(t) = mark["gesture_time"].as_f64() {
            mark["gesture_time"] = json!(edited(t, &cuts));
        }
    }
    let events = if rec.options["touches"] == true {
        rec.events.as_slice()
    } else {
        &[]
    };
    let (graph, overlay) = graph(
        duration,
        &cuts,
        events,
        rec.options["canvas"].as_str().ok_or_else(invalid)?,
    )?;
    let mut encode = clean("ffmpeg");
    encode
        .args(["-nostdin", "-v", "error", "-threads", "2", "-i"])
        .arg(&rec.raw);
    if overlay {
        let path = rec.raw.with_extension("png");
        marker(&path)?;
        encode.arg("-i").arg(path);
    }
    let movie = rec.raw.with_extension("mp4");
    run(
        encode
            .args([
                "-filter_complex_threads",
                "3",
                "-filter_complex",
                &graph,
                "-map",
                "[out]",
                "-an",
                "-c:v",
                "libx264",
                "-preset",
                "veryfast",
                "-crf",
                "18",
                "-threads",
                "3",
                "-pix_fmt",
                "yuv420p",
                "-movflags",
                "+faststart",
            ])
            .arg(&movie),
        (duration as u64 * 3).max(120),
    )?;
    let mut summary = analyze(&movie, edited(duration, &cuts).max(0.5))?;
    let poster = run(
        clean("ffmpeg")
            .args(["-nostdin", "-v", "error", "-threads", "1", "-i"])
            .arg(&movie)
            .args([
                "-frames:v",
                "1",
                "-vf",
                "scale='min(600,iw)':'min(1000,ih)':force_original_aspect_ratio=decrease",
                "-c:v",
                "mjpeg",
                "-q:v",
                "3",
                "-f",
                "image2pipe",
                "pipe:1",
            ]),
        30,
    )?;
    if image::load_from_memory(&poster).is_err() {
        return Err(capture_error());
    }
    let tag = &rec.tag;
    let dest = proof::path(lease, &format!("video-{tag}.mp4"))?;
    fs::hard_link(&movie, &dest)?;
    fs::remove_file(movie)?;
    let video = proof::descriptor(&dest)?;
    let actions = json!({"version":1,"bundle":rec.bundle,"steps":rec.steps});
    let replayable = rec.bundle.is_some()
        && !rec.steps.is_empty()
        && rec.steps.iter().all(|s| s["sensitive"] != true)
        && rec.events.iter().all(|e| e["ok"] == true);
    let extra = json!({"recording":tag,"source_seconds":round(duration),"trimmed_seconds":round(cuts.iter().map(|(a,b)|b-a).sum()),
        "touches":rec.options["touches"],"canvas":rec.options["canvas"],"steps":rec.steps.len(),"replayable":replayable,
        "video":video,"sha256":video["sha256"],"thumbnail":proof::save(lease,&format!("poster-{tag}.jpg"),&poster)?,
        "actions":proof::save(lease,&format!("actions-{tag}.json"),actions.to_string().as_bytes())?});
    summary
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let mut meta = summary.clone();
    meta["events"] = json!(rec.events);
    meta["cuts"] = json!(cuts);
    summary["metadata"] = proof::save(
        lease,
        &format!("video-{tag}.json"),
        meta.to_string().as_bytes(),
    )?;
    Ok(summary)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "uses the system ffmpeg, libx264 and ffprobe binaries"]
    fn trimmed_recording_keeps_its_duration_when_the_device_stops_early() {
        // The device produced 1.5 s of video during a 1.8 s recording.
        // Removing 0.4 s of idle time must leave a 1.4 s, 42-frame movie.
        for (input, elapsed, cuts, expected, frames) in [
            (
                "testsrc2=s=160x320:r=30:duration=1.5",
                1.8,
                vec![(0.25, 0.65)],
                1.4,
                42,
            ),
            (
                "testsrc2=s=160x320:r=120:duration=0.008",
                0.5,
                vec![],
                0.5,
                15,
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let movie = dir.path().join("trimmed.mp4");
            let (filters, overlay) = graph(elapsed, &cuts, &[], "native").unwrap();
            assert!(!overlay);
            run(
                clean("ffmpeg")
                    .args([
                        "-nostdin",
                        "-v",
                        "error",
                        "-f",
                        "lavfi",
                        "-i",
                        input,
                        "-filter_complex",
                        &filters,
                        "-map",
                        "[out]",
                        "-an",
                        "-threads",
                        "1",
                        "-c:v",
                        "libx264",
                    ])
                    .arg(&movie),
                20,
            )
            .unwrap();
            let proof = analyze(&movie, expected).unwrap();
            assert_eq!(proof["decoded"], frames);
        }
    }

    #[test]
    fn rc14_sparse_capture_and_graph() {
        let events = json!([{"op":"wait","time":0.0,"duration":2.4},{"op":"screenshot","time":2.7,"duration":2.0},{"op":"tap","time":4.8,"gesture_time":5.2,"duration":0.6,"touch":{"x":200,"y":400,"size":[400,800]}}]);
        let cuts = cuts(events.as_array().unwrap(), 8.);
        assert_eq!(cuts.len(), 3);
        assert_eq!(edited(5.2, &cuts), 2.65);
        let (g, has) = graph(8., &cuts, events.as_array().unwrap(), "wide").unwrap();
        assert!(has && g.contains("W*(0.500000)") && g.contains("pad=1920:1080"));
    }
}
