//! Shared mobile edit timeline and bounded-depth FFmpeg filter graphs.
use pyo3::exceptions::{PyKeyError, PyZeroDivisionError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};

type Cuts = Vec<(f64, f64)>;
type Segments = Vec<(f64, String)>;

fn number(item: &Bound<'_, PyAny>, key: &str) -> PyResult<f64> {
    item.get_item(key)?.extract()
}

#[pyfunction]
fn video_idle_cuts(steps: &Bound<'_, PyAny>, duration: f64) -> PyResult<Cuts> {
    let mut last = 0.35;
    let mut cuts = Vec::new();
    for step in steps.try_iter()? {
        let step = step?;
        let op = step.get_item("op")?;
        if op.eq("wait")? {
            continue;
        }
        let start = number(&step, "time")?;
        let end = start + number(&step, "duration")?;
        let at = end.min(
            step.call_method1("get", ("gesture_time", start))?
                .extract()?,
        );
        if at - last > 1.8 {
            cuts.push((last + 0.9, at - 0.25));
        }
        // Keep capture time, not the wait for PNG encoding.
        last = last.max(if op.eq("screenshot")? { at } else { end });
    }
    if duration - last > 2.2 {
        cuts.push((last + 1., duration - 0.4));
    }
    Ok(cuts)
}

fn edited(t: f64, cuts: &[(f64, f64)]) -> f64 {
    // Match Python's compensated sum and decimal rounding, including half frames.
    let mut total: f64 = 0.;
    let mut correction = 0.;
    for &(start, end) in cuts {
        let delta = (t.min(end) - start).max(0.);
        let next = total + delta;
        correction += if total >= delta {
            (total - next) + delta
        } else {
            (delta - next) + total
        };
        total = next;
    }
    let time = t - (total + correction);
    format!("{time:.3}").parse().unwrap_or(time)
}

#[pyfunction]
fn video_edited_time(t: f64, cuts: Cuts) -> f64 {
    edited(t, &cuts)
}

type Timeline<'py> = (Bound<'py, PyList>, Bound<'py, PyList>, Cuts);

#[pyfunction]
fn video_timeline<'py>(
    events: &Bound<'py, PyAny>,
    start_ms: i64,
    duration: f64,
    trim: bool,
) -> PyResult<Timeline<'py>> {
    let py = events.py();
    let actions = PyList::empty(py);
    let marks = PyList::empty(py);
    let mut previous = 0;
    for event in events.try_iter()? {
        let event = event?;
        if !event.contains("step")? {
            continue;
        }
        let offset = event
            .get_item("at_ms")?
            .extract::<i64>()?
            .saturating_sub(start_ms)
            .max(0);
        let length = event.get_item("duration_ms")?.extract::<i64>()?;
        let step = event.get_item("step")?.cast::<PyDict>()?.copy()?;
        step.set_item(
            "pause_ms",
            offset.saturating_sub(previous).clamp(0, 3_600_000),
        )?;
        actions.append(step)?;
        previous = offset.saturating_add(length);
        let mark = PyDict::new(py);
        mark.set_item("op", event.get_item("op")?)?;
        mark.set_item("time", offset as f64 / 1000.)?;
        mark.set_item("duration", length as f64 / 1000.)?;
        if event.contains("touch")? {
            mark.set_item("touch", event.get_item("touch")?)?;
            let delay: i64 = event
                .call_method1("get", ("input_delay_ms", 0))?
                .extract()?;
            mark.set_item("gesture_time", offset.saturating_add(delay) as f64 / 1000.)?;
        }
        if event.contains("file")? {
            mark.set_item("file", event.get_item("file")?)?;
        }
        marks.append(mark)?;
    }
    let cuts = if trim {
        video_idle_cuts(marks.as_any(), duration)?
    } else {
        Vec::new()
    };
    for mark in marks.iter() {
        mark.set_item("video_time", edited(number(&mark, "time")?, &cuts))?;
        if mark.contains("touch")? {
            mark.set_item(
                "gesture_time",
                edited(number(&mark, "gesture_time")?, &cuts),
            )?;
        }
    }
    Ok((actions, marks, cuts))
}

// Balanced conditionals avoid exhausting FFmpeg's expression recursion limit.
fn expression(clock: &str, values: &[(f64, String)]) -> String {
    if values.len() == 1 {
        return values[0].1.clone();
    }
    let mid = values.len() / 2;
    let before = expression(clock, &values[..mid]);
    let after = expression(clock, &values[mid..]);
    format!("if(lt({clock},{:.4}),{before},{after})", values[mid].0)
}

#[pyfunction]
fn video_marker_filter(marks: &Bound<'_, PyAny>) -> PyResult<String> {
    let mut gates = Segments::new();
    let mut axes = [Segments::new(), Segments::new()];
    for mark in marks.try_iter()? {
        let mark = mark?;
        let touch = mark.call_method1("get", ("touch",))?;
        if !touch.is_truthy()? {
            continue;
        }
        let start = number(&mark, "gesture_time")? + 0.08;
        let dt = 0.10f64.max(touch.call_method1("get", ("duration", 0.28))?.extract()?);
        let end = start + dt + 0.13;
        gates.push((start, format!("between(t,{start:.4},{end:.4})")));
        for (index, key) in ["x", "y"].iter().enumerate() {
            let size: f64 = touch.get_item("size")?.get_item(index)?.extract()?;
            if size == 0. {
                return Err(PyZeroDivisionError::new_err("division by zero"));
            }
            let value = number(&touch, key)? / size;
            let mut pos = format!("{value:.6}");
            let second = format!("{key}2");
            if touch.contains(&second)? {
                let delta = number(&touch, &second)? / size - value;
                pos.push_str(&format!("+({delta:.6})*clip((t-{start:.4})/{dt:.4},0,1)"));
            }
            axes[index].push((start, pos));
        }
    }
    if gates.is_empty() {
        return Ok(String::new());
    }
    let x = expression("t", &axes[0]);
    let y = expression("t", &axes[1]);
    let gate = expression("t", &gates);
    Ok(format!(
        "overlay=x='W*({x})-w/2':y='H*({y})-h/2':enable='{gate}':eof_action=repeat:format=yuv420"
    ))
}

#[pyfunction]
fn video_filter_graph(
    duration: f64,
    cuts: Cuts,
    marks: &Bound<'_, PyAny>,
    canvas: &str,
    rotation: i32,
) -> PyResult<(String, bool)> {
    let length = edited(duration, &cuts).max(0.5);
    let mut graph = String::from("[0:v]setpts=PTS-STARTPTS");
    graph.push_str(match rotation {
        0 => "",
        1 => ",transpose=cclock",
        2 => ",hflip,vflip",
        3 => ",transpose=clock",
        _ => return Err(PyKeyError::new_err(rotation)),
    });
    if !cuts.is_empty() {
        let mut cumulative = 0.;
        let mut shifts = vec![(0., "0".to_owned())];
        let mut remove = Segments::new();
        for (a, b) in cuts {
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
    // Resize changed frames before duplicating them at 30 fps. Keep overlays after fps.
    graph.push_str(&format!(",scale='min(iw,1080)':-2:flags=lanczos,tpad=stop_mode=clone:stop_duration={length:.4},fps=30,trim=duration={length:.4},setsar=1"));
    let marker = video_marker_filter(marks)?;
    if !marker.is_empty() {
        graph.push_str("[base];[base][1:v]");
        graph.push_str(&marker);
    }
    if canvas != "native" {
        let size = match canvas {
            "story" => "1080:1920",
            "wide" => "1920:1080",
            "square" => "1080:1080",
            _ => return Err(PyKeyError::new_err(canvas.to_owned())),
        };
        graph.push_str(&format!(",scale={size}:force_original_aspect_ratio=decrease:force_divisible_by=2,pad={size}:(ow-iw)/2:(oh-ih)/2:color=0x10251f,setsar=1"));
    }
    graph.push_str(",format=yuv420p[out]");
    Ok((graph, !marker.is_empty()))
}

#[pyfunction]
fn video_replayable(
    bundle: &Bound<'_, PyAny>,
    events: &Bound<'_, PyAny>,
    steps: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    if !bundle.is_truthy()? || !steps.is_truthy()? {
        return Ok(false);
    }
    for step in steps.try_iter()? {
        if step?.call_method1("get", ("sensitive",))?.is_truthy()? {
            return Ok(false);
        }
    }
    for event in events.try_iter()? {
        let op: String = event?.get_item("op")?.extract()?;
        if matches!(
            op.as_str(),
            "stop"
                | "launch"
                | "reset"
                | "install"
                | "uninstall"
                | "exit"
                | "replay_failed"
                | "error"
        ) {
            return Ok(false);
        }
    }
    Ok(true)
}

pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(video_idle_cuts, module)?)?;
    module.add_function(wrap_pyfunction!(video_edited_time, module)?)?;
    module.add_function(wrap_pyfunction!(video_timeline, module)?)?;
    module.add_function(wrap_pyfunction!(video_marker_filter, module)?)?;
    module.add_function(wrap_pyfunction!(video_filter_graph, module)?)?;
    module.add_function(wrap_pyfunction!(video_replayable, module)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cut_endpoints_and_past_frames_share_a_timestamp() {
        let cuts = [(1.25, 7.75), (11.75, 19.6)];
        assert_eq!(edited(1.25, &cuts), edited(7.75, &cuts));
        assert_eq!(edited(7.0, &cuts), 1.25);
        assert_eq!(edited(20., &cuts), 5.65);
    }

    #[test]
    fn segment_boundary_uses_the_later_value() {
        let values = [(0., "0".into()), (1.25, "1".into())];
        assert_eq!(expression("T", &values), "if(lt(T,1.2500),0,1)");
    }
}
