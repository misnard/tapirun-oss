//! Project one private video-NNN.json into the public replay contract.
//! Build a fresh object at each level. Never forward arbitrary worker fields.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use serde_json::{Value, json};
pub(crate) mod media;

const MAX_METADATA: usize = 256 * 1024;
const MAX_EVENTS: usize = 200;

fn number(value: &Value, high: f64) -> Option<f64> {
    value.as_f64().filter(|n| (0.0..=high).contains(n))
}

// Recorder.publish and the edited timeline use millisecond precision.
fn seconds(value: &Value, high: f64) -> Option<f64> {
    Some((number(value, high)? * 1000.).round_ties_even() / 1000.)
}

fn coordinate(value: f64) -> f64 {
    (value.clamp(0.0, 1.0) * 1_000_000.0).round_ties_even() / 1_000_000.0
}

fn point(touch: &Value, canvas: &str, width: u64, height: u64) -> Option<(f64, f64)> {
    let size = touch.get("size")?.as_array().filter(|s| s.len() == 2)?;
    let w = number(&size[0], 65536.)?;
    let h = number(&size[1], 65536.)?;
    if w < 1. || h < 1. {
        return None;
    }
    let x = number(touch.get("x")?, w)?;
    let y = number(touch.get("y")?, h)?;
    if canvas == "native" {
        return Some((coordinate(x / w), coordinate(y / h)));
    }
    // The encoder fits the whole viewport inside the centered output canvas.
    let (width, height) = (width as f64, height as f64);
    let scale = (width / w).min(height / h);
    Some((
        coordinate(0.5 + (x - w * 0.5) * scale / width),
        coordinate(0.5 + (y - h * 0.5) * scale / height),
    ))
}

fn project(raw: &[u8], sha256: &str) -> Option<Value> {
    if raw.len() > MAX_METADATA
        || sha256.len() != 64
        || !sha256
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return None;
    }
    let input: Value = serde_json::from_slice(raw).ok()?;
    if input.get("sha256")?.as_str()? != sha256 {
        return None;
    }
    let duration = seconds(input.get("duration")?, 3600.)?;
    let width = input
        .get("width")?
        .as_u64()
        .filter(|v| (1..=16384).contains(v))?;
    let height = input
        .get("height")?
        .as_u64()
        .filter(|v| (1..=16384).contains(v))?;
    let touches = input.get("touches")?.as_bool()?;
    let canvas = match input.get("canvas") {
        None => "native",
        Some(value) => value.as_str()?,
    };
    if duration <= 0. || !matches!(canvas, "native" | "story" | "square" | "wide") {
        return None;
    }
    let source = input
        .get("events")?
        .as_array()
        .filter(|e| e.len() <= MAX_EVENTS)?;
    let mut events = Vec::with_capacity(source.len());
    for event in source {
        let op = event.get("op")?.as_str()?;
        let gesture = match op {
            "tap" | "long_press" | "swipe" | "scroll" => true,
            "type" | "key" | "wait" | "screenshot" | "appearance" | "rotate" | "location"
            | "permission" => false,
            _ => continue,
        };
        // gesture_time and video_time already include all idle cuts. Raw
        // time and input_delay_ms describe a different timebase.
        let timestamp = if gesture {
            event
                .get("gesture_time")
                .or_else(|| event.get("video_time"))?
        } else {
            event.get("video_time")?
        };
        // A 30 fps encoder can round the final frame down.
        let time = seconds(timestamp, duration + 1. / 30.)?.min(duration);
        let mut visible = json!({"op":op,"time":time});
        if gesture
            && !touches
            && let Some(touch) = event.get("touch")
        {
            let (x, y) = point(touch, canvas, width, height)?;
            visible["x"] = Value::from(x);
            visible["y"] = Value::from(y);
        }
        events.push(visible);
    }
    events.sort_by(|a, b| {
        a["time"]
            .as_f64()
            .partial_cmp(&b["time"].as_f64())
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    Some(
        json!({"duration":duration,"width":width,"height":height,"touches":touches,"events":events}),
    )
}

#[pyfunction]
fn replay_events(py: Python<'_>, raw: &[u8], sha256: &str) -> PyResult<String> {
    py.detach(|| project(raw, sha256).map(|result| result.to_string()))
        .ok_or_else(|| PyValueError::new_err("Invalid replay metadata"))
}

pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<media::ReplayVideo>()?;
    module.add_function(wrap_pyfunction!(replay_events, module)?)
}
