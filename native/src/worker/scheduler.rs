//! One independent Tokio task per worker activity. A lane never has more than
//! one invocation in flight. Its next delay starts after the operation settles.
use pyo3::prelude::*;
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio::sync::{oneshot, watch};
use tokio::task::AbortHandle;
use tokio::time::sleep;

#[derive(Clone, Copy, PartialEq)]
enum Lane {
    Heartbeat,
    Poll,
    Publish,
    Catalog,
    Live,
}

impl Lane {
    fn name(self) -> &'static str {
        match self {
            Self::Heartbeat => "heartbeat",
            Self::Poll => "poll",
            Self::Publish => "publish",
            Self::Catalog => "catalog",
            Self::Live => "live",
        }
    }
}

#[pyclass(module = "_tapirun_native")]
pub(super) struct WorkerTick(Option<oneshot::Sender<i32>>);

#[pymethods]
impl WorkerTick {
    fn finish(&mut self, status: i32) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(status);
        }
    }
}

#[derive(Clone)]
struct Wake {
    refresh: watch::Sender<()>,
    online: watch::Sender<()>,
}

#[pyclass(module = "_tapirun_native")]
pub(super) struct WorkerScheduler {
    lanes: Vec<AbortHandle>,
    wake: Wake,
}

impl WorkerScheduler {
    pub(super) fn start(
        runtime: &Runtime,
        dispatch: Py<PyAny>,
        heartbeat: f64,
        catalog: f64,
    ) -> PyResult<Self> {
        let duration = |s| {
            Duration::try_from_secs_f64(s)
                .map_err(|_| pyo3::exceptions::PyValueError::new_err("Invalid worker period."))
        };
        let heartbeat = duration(heartbeat)?;
        let catalog = duration(catalog)?;
        let wake = Wake {
            refresh: watch::channel(()).0,
            online: watch::channel(()).0,
        };
        let dispatch = Arc::new(dispatch);
        let mut lanes = Vec::new();
        for (lane, period) in [
            (Lane::Heartbeat, heartbeat),
            (Lane::Poll, Duration::ZERO),
            (Lane::Publish, heartbeat),
            (Lane::Catalog, catalog),
            (Lane::Live, Duration::from_millis(50)),
        ] {
            let task = runtime.spawn(repeat(lane, period, Arc::clone(&dispatch), wake.clone()));
            lanes.push(task.abort_handle());
        }
        Ok(Self { lanes, wake })
    }
}

impl Drop for WorkerScheduler {
    fn drop(&mut self) {
        self.close();
    }
}

#[pymethods]
impl WorkerScheduler {
    fn refresh(&self) {
        self.wake.refresh.send_replace(());
    }

    fn online(&self) {
        self.wake.online.send_replace(());
    }

    fn close(&mut self) {
        for task in self.lanes.drain(..) {
            task.abort();
        }
    }
}

#[derive(Default)]
struct Retry(u32);

impl Retry {
    fn seconds(&self) -> f64 {
        (0.25 * (1u32 << self.0.min(6)) as f64).min(10.)
    }
    fn delay(&mut self, jitter: f64) -> Duration {
        let seconds = self.seconds();
        self.0 = self.0.saturating_add(1);
        Duration::from_secs_f64(seconds * jitter)
    }
}

async fn repeat(lane: Lane, period: Duration, dispatch: Arc<Py<PyAny>>, wake: Wake) {
    let mut retry = Retry::default();
    let mut signal = match lane {
        Lane::Heartbeat => Some(wake.refresh.subscribe()),
        Lane::Poll => Some(wake.online.subscribe()),
        _ => None,
    };
    if lane == Lane::Catalog {
        sleep(period).await;
    }
    loop {
        if let Some(rx) = signal.as_mut() {
            rx.borrow_and_update();
        }
        let (ack, result) = oneshot::channel();
        let posted = Python::try_attach(|py| {
            dispatch
                .call1(py, (lane.name(), retry.seconds(), WorkerTick(Some(ack))))
                .is_ok()
        });
        if posted != Some(true) {
            break;
        }
        let Ok(status) = result.await else {
            break;
        };
        let delay = match (lane, status) {
            (_, 0) => {
                retry = Retry::default();
                period
            }
            // Inactive live feeds and disconnected viewers are optional.
            (Lane::Live, -1) => Duration::from_millis(500),
            (Lane::Live, _) => Duration::from_secs(1),
            _ => {
                if lane == Lane::Poll && status == 409 {
                    // A restarted controller requires our inventory before it
                    // accepts more work. A successful heartbeat wakes the poll.
                    wake.refresh.send_replace(());
                }
                let jitter = getrandom::u32()
                    .map_or(1., |n| 0.75 + 0.5 * f64::from(n) / f64::from(u32::MAX));
                retry.delay(jitter)
            }
        };
        if delay.is_zero() {
            continue;
        }
        if let Some(rx) = signal.as_mut() {
            tokio::select! {
                _ = sleep(delay) => {},
                _ = rx.changed() => {},
            }
        } else {
            sleep(delay).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn backoff_is_capped_before_jitter() {
        let mut retry = Retry::default();
        for expected in [0.25, 0.5, 1., 2., 4., 8., 10., 10.] {
            assert_eq!(retry.seconds(), expected);
            assert_eq!(retry.delay(1.25).as_secs_f64(), expected * 1.25);
        }
    }
}
