//! Mission decisions and order guards. The caller retains the broker's write
//! transaction and rechecks the principal, project and approved builds live.
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use serde_json::Value;
mod engine;
mod evidence;
mod plan;

pyo3::import_exception!(ios_replay.common, ReplayError);

fn denied() -> PyErr {
    ReplayError::new_err((
        "mission_order",
        "This lease belongs to a managed mission.",
        409,
    ))
}

fn field(row: &Bound<'_, PyAny>, key: &str) -> PyResult<String> {
    row.get_item(key)?.extract()
}

fn valid_return(row: &Bound<'_, PyAny>, method: &str, path: &str) -> PyResult<bool> {
    Ok(method == "DELETE"
        && row
            .get_item("sid")?
            .extract::<Option<String>>()?
            .is_some_and(|sid| !sid.is_empty() && path == format!("sessions/{sid}")))
}

/// Validate both the current phase and the principal before any lease binding.
#[pyfunction]
fn mission_bind(
    row: &Bound<'_, PyAny>,
    who: &Bound<'_, PyAny>,
    step: i64,
    jid: &str,
    rid: &str,
    request: (&str, &str, &str),
) -> PyResult<()> {
    let (method, path, provider) = request;
    if row.is_none()
        || !row.get_item("org")?.eq(who.getattr("org")?)?
        || !row.get_item("credential")?.eq(who.getattr("id")?)?
        || !row.get_item("provider")?.eq(provider)?
    {
        return Err(denied());
    }
    let lease = row.get_item("lease")?;
    let allowed = if step == -1 {
        !lease.is_truthy()?
            && rid == jid
            && method == "POST"
            && path == "sessions"
            && row.get_item("phase")?.eq("placing")?
    } else if !lease.eq(rid)? {
        false
    } else if step == -2 {
        valid_return(row, method, path)?
    } else {
        step >= 0 && row.get_item("step")?.eq(step)? && row.get_item("phase")?.eq("running")?
    };
    if allowed { Ok(()) } else { Err(denied()) }
}

/// Return true only for the exact cleanup operation allowed after revocation.
#[pyfunction]
fn mission_cleanup(row: &Bound<'_, PyAny>, job: &Bound<'_, PyAny>) -> PyResult<bool> {
    for key in ["credential", "org", "lease"] {
        if !row.get_item(key)?.eq(job.get_item(key)?)? {
            return Err(denied());
        }
    }
    if !row.get_item("step")?.eq(-2)? {
        return Ok(false);
    }
    if !valid_return(row, &field(job, "method")?, &field(job, "path")?)? {
        return Err(denied());
    }
    Ok(true)
}

fn minutes(ready: f64, returned: f64) -> i64 {
    if ready == 0. {
        0
    } else {
        ((returned - ready) / 60.).ceil().max(1.) as i64
    }
}

fn timestamp(row: &Bound<'_, PyAny>, key: &str) -> PyResult<Option<f64>> {
    row.get_item(key)?.extract()
}

#[pyfunction]
fn mission_spent(rows: &Bound<'_, PyAny>, now: f64) -> PyResult<i64> {
    let mut total = 0i64;
    for row in rows.try_iter()? {
        let row = row?;
        if let Some(ready) = timestamp(&row, "ready")? {
            let returned = timestamp(&row, "returned")?
                .filter(|t| *t != 0.)
                .unwrap_or(now);
            total = total.saturating_add(minutes(ready, returned));
        }
    }
    Ok(total)
}

#[pyfunction]
fn mission_deadline(
    peers: &Bound<'_, PyAny>,
    budget: i64,
    deadline: f64,
    now: f64,
    ordinary: f64,
) -> PyResult<f64> {
    let mut remaining = budget;
    let mut waiting = 0i64;
    for peer in peers.try_iter()? {
        let peer = peer?;
        let ended = timestamp(&peer, "ended")?;
        if let Some(ready) = timestamp(&peer, "ready")? {
            let end = ended
                .filter(|t| *t != 0.)
                .or(timestamp(&peer, "deadline")?)
                .filter(|t| *t != 0.)
                .unwrap_or(now);
            remaining = remaining.saturating_sub(minutes(ready, end));
        } else if ended.is_none() && peer.get_item("closed")?.is_none() {
            waiting += 1;
        }
    }
    // Reserve whole minutes for each still-unbilled sibling.
    let available = remaining.max(0) / waiting.max(1);
    Ok((now + 60. * available as f64)
        .min(ordinary)
        .min(deadline)
        .max(now))
}

#[pyfunction]
fn mission_wait(ctx: &Bound<'_, PyDict>, reason: &str, bounded: bool, now: f64) -> PyResult<bool> {
    let since = ctx.get_item("since")?;
    let changed = if bounded && since.as_ref().is_none_or(|v| v.is_none()) {
        ctx.set_item("since", now)?;
        true
    } else if !bounded && since.is_some() {
        ctx.del_item("since")?;
        true
    } else {
        false
    };
    if changed
        || !ctx
            .get_item("waiting")?
            .is_some_and(|v| v.eq(reason).unwrap_or(false))
    {
        ctx.set_item("waiting", reason)?;
        return Ok(true);
    }
    Ok(false)
}

#[pyfunction]
fn mission_receipt(job: &Bound<'_, PyAny>) -> PyResult<()> {
    let state = job.get_item("state")?;
    let output = job.get_item("output")?;
    if state.eq("unknown")? || output.is_none() {
        return Err(ReplayError::new_err((
            "outcome_unknown",
            "The effect cannot be confirmed.",
            409,
        )));
    }
    if state.eq("done")? && (200..300).contains(&job.get_item("status")?.extract::<i64>()?) {
        return Ok(());
    }
    let parsed = if let Ok(bytes) = output.cast::<PyBytes>() {
        serde_json::from_slice::<Value>(bytes.as_bytes()).ok()
    } else {
        output
            .extract::<String>()
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
    };
    let code = parsed
        .as_ref()
        .and_then(|data| data["error"]["code"].as_str())
        .filter(|s| {
            (1..=48).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        })
        .unwrap_or("operation_failed");
    Err(ReplayError::new_err((
        code.to_owned(),
        "Inspect the operation receipt.",
        409,
    )))
}

#[pyfunction]
fn mission_conclude(
    rows: &Bound<'_, PyAny>,
    repair: bool,
    used: i64,
    number: i64,
    attempts: i64,
    budget: i64,
) -> PyResult<(&'static str, Option<&'static str>)> {
    let mut passed = true;
    let mut tested_failed = true;
    let mut build_failed = false;
    for row in rows.try_iter()? {
        let row = row?;
        let state = row.get_item("state")?;
        passed &= state.eq("passed")?;
        tested_failed &= state.eq("tested_failed")?;
        let context = serde_json::from_str::<Value>(&field(&row, "context")?)
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("Invalid run context."))?;
        build_failed |= context["error"] == "build_failed";
    }
    Ok(if used > budget {
        ("expired", Some("minutes_budget"))
    } else if repair && number == 1 && !tested_failed {
        ("failed", Some("initial_failure_missing"))
    } else if passed {
        ("succeeded", None)
    } else if !repair {
        ("failed", Some("test_failed"))
    } else if number >= attempts {
        ("expired", Some("attempts_budget"))
    } else if used.saturating_add(rows.len()? as i64) > budget {
        ("expired", Some("minutes_budget"))
    } else {
        (
            "needs_repair",
            Some(if build_failed {
                "build_failed"
            } else {
                "test_failed"
            }),
        )
    })
}

pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    engine::register(module)?;
    evidence::register(module)?;
    plan::register(module)?;
    module.add_function(wrap_pyfunction!(mission_bind, module)?)?;
    module.add_function(wrap_pyfunction!(mission_cleanup, module)?)?;
    module.add_function(wrap_pyfunction!(mission_spent, module)?)?;
    module.add_function(wrap_pyfunction!(mission_deadline, module)?)?;
    module.add_function(wrap_pyfunction!(mission_wait, module)?)?;
    module.add_function(wrap_pyfunction!(mission_receipt, module)?)?;
    module.add_function(wrap_pyfunction!(mission_conclude, module)?)?;
    Ok(())
}
