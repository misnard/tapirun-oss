//! Single-use worker execution. Rust selects every transition; the Python
//! event loop awaits the selected operation on the provider's original thread.
//! In particular there is no transition from a lost receipt back to Begin.
use pyo3::prelude::*;
use pyo3::types::PyDict;

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Claim,
    Begin,
    Perform,
    Announce,
    Committed,
    Failed,
    Publishing,
    Delivering,
    Done,
}

#[pyclass(module = "_tapirun_native")]
pub(super) struct WorkerJob {
    worker: Py<PyAny>,
    job: Py<PyAny>,
    id: String,
    phase: Phase,
    response: Option<Py<PyAny>>,
    publish: bool,
}

impl WorkerJob {
    fn deliver<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        self.phase = Phase::Delivering;
        self.worker.bind(py).call_method1("send", (&self.id,))
    }

    fn publish<'py>(&mut self, py: Python<'py>, status: u16) -> PyResult<Bound<'py, PyAny>> {
        let worker = self.worker.bind(py);
        worker.call_method1("_receipt", (self.job.bind(py), status))?;
        if !self.publish {
            return self.deliver(py);
        }
        // The journal and staged files are both durable. Hide the receipt
        // from concurrent scans until this first flush returns or is cancelled.
        worker
            .getattr("publishing")?
            .call_method1("add", (&self.id,))?;
        self.phase = Phase::Publishing;
        worker.getattr("publisher")?.call_method0("flush")
    }

    fn commit<'py>(
        &mut self,
        py: Python<'py>,
        response: &Bound<'py, PyAny>,
        now: f64,
    ) -> PyResult<Bound<'py, PyAny>> {
        let worker = self.worker.bind(py);
        let job = self.job.bind(py);
        let status = response.getattr("status_code")?.extract::<u16>()?;
        self.publish = worker
            .call_method1("_collect", (job, response))?
            .is_truthy()?;
        let (prewarmed, released): (bool, Option<String>) = worker
            .getattr("journal")?
            .call_method1("complete", (job, response, now))?
            .extract()?;
        self.phase = Phase::Committed;
        if prewarmed {
            worker.getattr("refresh")?.call_method0("set")?;
        }
        if let Some(sid) = released {
            worker.call_method1("_release_capacity", (sid,))?;
        }
        self.publish(py, status)
    }
}

#[pymethods]
impl WorkerJob {
    #[new]
    fn new(worker: Py<PyAny>, job: &Bound<'_, PyAny>) -> PyResult<Self> {
        Ok(Self {
            id: job.getattr("id")?.extract()?,
            job: job.clone().unbind(),
            worker,
            phase: Phase::Claim,
            response: None,
            publish: false,
        })
    }

    /// Return the next awaitable. Nothing here holds a database transaction
    /// open across a context switch.
    fn advance<'py>(
        &mut self,
        py: Python<'py>,
        value: &Bound<'py, PyAny>,
        now: f64,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        let worker = self.worker.bind(py);
        let job = self.job.bind(py);
        let effect = match self.phase {
            Phase::Claim => {
                let journal = worker.getattr("journal")?;
                if !journal
                    .call_method1("claim", (&self.id, now))?
                    .is_truthy()?
                {
                    self.phase = Phase::Done;
                    return worker.call_method1("send", (&self.id,)).map(Some);
                }
                self.phase = Phase::Begin;
                journal.call_method1("authorize", (job,))?;
                let params = PyDict::new(py);
                params.set_item("boot", worker.getattr("boot")?)?;
                let kwargs = PyDict::new(py);
                kwargs.set_item("params", params)?;
                worker.call_method(
                    "call",
                    ("POST", format!("jobs/{}/begin", self.id)),
                    Some(&kwargs),
                )?
            }
            Phase::Begin => {
                self.phase = Phase::Perform;
                worker.call_method1("perform", (job, value.getattr("content")?))?
            }
            Phase::Perform => {
                if job.getattr("path")?.eq("prewarm")?
                    && value.getattr("is_success")?.is_truthy()?
                {
                    // A prewarm cannot succeed before the new inventory is visible.
                    self.phase = Phase::Announce;
                    self.response = Some(value.clone().unbind());
                    worker.call_method0("heartbeat")?
                } else {
                    self.commit(py, value, now)?
                }
            }
            Phase::Announce => {
                let response = self.response.take().ok_or_else(|| {
                    pyo3::exceptions::PyRuntimeError::new_err("Missing prewarm result.")
                })?;
                self.commit(py, response.bind(py), now)?
            }
            Phase::Failed => self.publish(py, 503)?,
            Phase::Publishing => {
                self.close(py)?;
                self.deliver(py)?
            }
            Phase::Done | Phase::Delivering | Phase::Committed => {
                self.phase = Phase::Done;
                return Ok(None);
            }
        };
        Ok(Some(effect))
    }

    fn interrupted(
        &mut self,
        py: Python<'_>,
        error: &Bound<'_, PyAny>,
        network: bool,
    ) -> PyResult<bool> {
        match self.phase {
            Phase::Begin | Phase::Perform | Phase::Announce => {
                self.phase = Phase::Failed;
                self.worker
                    .bind(py)
                    .call_method1("_interrupted", (self.job.bind(py), error))?;
                Ok(true)
            }
            Phase::Delivering if network => {
                self.phase = Phase::Done;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn close(&mut self, py: Python<'_>) -> PyResult<()> {
        if self.phase == Phase::Publishing {
            self.phase = Phase::Done;
            let worker = self.worker.bind(py);
            worker
                .getattr("publishing")?
                .call_method1("discard", (&self.id,))?;
            worker.getattr("refresh")?.call_method0("set")?;
        }
        Ok(())
    }
}
