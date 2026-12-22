//! FIFO mobile admission. The provider holds its Condition while calling us.
//! Waiting releases the condition. Never block on a session lock while holding it.
use pyo3::prelude::*;
pyo3::import_exception!(ios_replay.common, ReplayError);

fn available<'py>(
    provider: &Bound<'py, PyAny>,
    profile: &Bound<'py, PyAny>,
    android: bool,
    snapshot: bool,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    if profile.is_none() {
        return Ok(None);
    }
    let sessions = provider.getattr("sessions")?;
    let image = profile.get_item(0)?;
    let model = profile.get_item(1)?;
    let mut newest = None;
    let mut latest = f64::NEG_INFINITY;
    for sid in provider.getattr("reserved")?.try_iter()? {
        let session = sessions.get_item(sid?)?;
        let meta = session.getattr("meta")?;
        let created = session.getattr("created")?.extract::<f64>()?;
        if created > latest
            && session.getattr("provider_name")?.eq("android")? == android
            && meta.call_method1("get", ("snapshot",))?.is_truthy()? == snapshot
            && meta
                .call_method1("get", (if android { "image" } else { "ios" },))?
                .eq(&image)?
            && meta.call_method1("get", ("model",))?.eq(&model)?
            && provider
                .call_method1("_warm_ready", (&session,))?
                .is_truthy()?
        {
            newest = Some(session);
            latest = created;
        }
    }
    Ok(newest)
}

#[pyfunction]
fn mobile_wait<'py>(
    provider: &Bound<'py, PyAny>,
    ticket: &Bound<'py, PyAny>,
    timing: (f64, f64),
    profile: &Bound<'py, PyAny>,
    android: bool,
    snapshot: bool,
    monotonic: &Bound<'py, PyAny>,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    let (wait, deadline) = timing;
    let changed = provider.getattr("changed")?;
    let queue = provider.getattr("queue")?;
    let limits = provider.getattr("limits")?;
    let capacity = limits.getattr("capacity")?.extract::<usize>()?;
    let sessions = provider.getattr("sessions")?;
    let stopping = provider.getattr("stopping")?;
    let candidate = || available(provider, profile, android, snapshot);
    let queued = queue.len()?;
    let full = queued > 0 || (sessions.len()? >= capacity && candidate()?.is_none());
    if full && (wait == 0. || queued >= limits.getattr("queue")?.extract::<usize>()?) {
        return Err(ReplayError::new_err((
            "capacity",
            "No free session. Retry with wait_seconds or release a device.",
            429,
        )));
    }
    queue.call_method1("append", (ticket,))?;
    let admission = (|| loop {
        if stopping.call_method0("is_set")?.is_truthy()? {
            return Err(ReplayError::new_err((
                "stopping",
                "The daemon is shutting down.",
                503,
            )));
        }
        if queue.get_item(0)?.is(ticket) {
            if let Some(item) = candidate()? {
                let lock = item.getattr("lock")?;
                if lock.call_method1("acquire", (false,))?.is_truthy()? {
                    let claim = (|| -> PyResult<bool> {
                        // The inventory can change between the first check and the lock.
                        if !provider
                            .call_method1("_warm_ready", (&item,))?
                            .is_truthy()?
                        {
                            return Ok(false);
                        }
                        item.setattr("last_use", monotonic.call0()?)?;
                        provider
                            .getattr("reserved")?
                            .call_method1("remove", (item.getattr("id")?,))?;
                        Ok(true)
                    })();
                    if matches!(claim, Ok(true)) {
                        return Ok(Some(item));
                    }
                    lock.call_method0("release")?;
                    claim?;
                }
            }
            if sessions.len()? < capacity {
                return Ok(None);
            }
        }
        let left = deadline - monotonic.call0()?.extract::<f64>()?;
        if left <= 0. {
            return Err(ReplayError::new_err((
                "queue_timeout",
                "No slot before the requested deadline.",
                429,
            )));
        }
        changed.call_method1("wait", (left,))?;
    })();
    queue.call_method1("remove", (ticket,))?;
    changed.call_method0("notify_all")?;
    admission
}

#[pyfunction]
fn mobile_maintain(
    provider: &Bound<'_, PyAny>,
    session: &Bound<'_, PyAny>,
    now: f64,
    wall: f64,
) -> PyResult<()> {
    let state = session.getattr("state")?;
    if state.eq("destroyed")? {
        return Ok(());
    }
    let limits = provider.getattr("limits")?;
    let expired = now - session.getattr("last_use")?.extract::<f64>()?
        >= limits.getattr("idle")?.extract::<f64>()?
        || wall - session.getattr("created")?.extract::<f64>()?
            >= limits.getattr("lifetime")?.extract::<f64>()?;
    if state.eq("closing")? || expired || session.call_method0("over_quota")?.is_truthy()? {
        let kwargs = pyo3::types::PyDict::new(session.py());
        kwargs.set_item("reason", if expired { "expired" } else { "quota_or_retry" })?;
        session
            .getattr("journal")?
            .call_method("record", ("cleanup",), Some(&kwargs))?;
        provider.call_method1("_release", (session,))?;
    } else {
        let recorder = session.getattr("recorder")?;
        if recorder.is_truthy()?
            && recorder
                .getattr("elapsed")?
                .ge(limits.getattr("recording")?)?
        {
            session.call_method0("stop_recording")?;
        } else if session.getattr("active")?.is_truthy()? {
            session.call_method0("diagnostics")?;
        }
    }
    Ok(())
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(mobile_wait, module)?)?;
    module.add_function(wrap_pyfunction!(mobile_maintain, module)?)?;
    Ok(())
}
