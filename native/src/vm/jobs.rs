//! Command history for one lease. The node's condition lock serializes changes
//! with lease ownership checks, interrupt requests and long-poll wakeups.
use super::runtime::VmOutput;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyDict;
use std::collections::VecDeque;

pyo3::import_exception!(ios_replay.common, ReplayError);

enum State {
    Running(Py<PyAny>),
    Exited {
        code: i64,
        timed_out: bool,
        cancelled: bool,
        truncated: bool,
    },
    Failed(String),
    Unknown,
}

struct Job {
    id: String,
    argv: Vec<String>,
    cwd: String,
    started: f64,
    state: State,
    output: VmOutput,
}

fn unavailable() -> PyErr {
    ReplayError::new_err(("unknown_command", "Command unavailable.", 404))
}

fn invalid_cursor() -> PyErr {
    ReplayError::new_err(("invalid_cursor", "Invalid output cursor.", 422))
}

fn cursor(value: &Bound<'_, PyAny>) -> PyResult<usize> {
    value.extract().map_err(|_| invalid_cursor())
}

impl Job {
    fn info<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let data = PyDict::new(py);
        data.set_item("id", &self.id)?;
        data.set_item("argv", &self.argv)?;
        data.set_item("cwd", &self.cwd)?;
        data.set_item("started", self.started)?;
        let status = match &self.state {
            State::Running(_) => "running",
            State::Exited {
                code,
                timed_out,
                cancelled,
                truncated,
            } => {
                data.set_item("code", code)?;
                data.set_item("timed_out", timed_out)?;
                data.set_item("cancelled", cancelled)?;
                data.set_item("truncated", truncated)?;
                "exited"
            }
            State::Failed(reason) => {
                data.set_item("error", reason)?;
                "failed"
            }
            State::Unknown => {
                data.set_item("error", "outcome_unknown")?;
                "unknown"
            }
        };
        data.set_item("status", status)?;
        Ok(data)
    }

    fn cancel(&self, py: Python<'_>) -> PyResult<()> {
        if let State::Running(event) = &self.state {
            event.call_method0(py, "set")?;
        }
        Ok(())
    }
}

#[pyclass(module = "_tapirun_native")]
#[derive(Default)]
struct VmJobs {
    // At most two output windows, together bounded by 32 MiB.
    history: VecDeque<Job>,
    // Keep the evicted window until the worker reports its first output or
    // completion. The new job has no buffered bytes before that point.
    displaced: Option<Job>,
}

impl VmJobs {
    fn get(&self, id: &str) -> PyResult<&Job> {
        self.history
            .iter()
            .find(|job| job.id == id)
            .ok_or_else(unavailable)
    }

    fn started(&mut self, id: &str) -> PyResult<&mut Job> {
        let job = self
            .history
            .back_mut()
            .filter(|job| job.id == id && matches!(job.state, State::Running(_)))
            .ok_or_else(unavailable)?;
        self.displaced = None;
        Ok(job)
    }
}

#[pymethods]
impl VmJobs {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    fn start(
        &mut self,
        id: String,
        command: &Bound<'_, PyAny>,
        started: f64,
        cancel: Py<PyAny>,
    ) -> PyResult<()> {
        if self
            .history
            .iter()
            .any(|job| job.id == id || matches!(job.state, State::Running(_)))
        {
            return Err(PyValueError::new_err("Conflicting VM command"));
        }
        // Never retain stdin or the environment in the reconnectable history.
        let job = Job {
            id,
            argv: command.getattr("argv")?.extract()?,
            cwd: command.getattr("cwd")?.extract()?,
            started,
            state: State::Running(cancel),
            output: VmOutput::new(command.getattr("output_limit")?.extract()?)?,
        };
        if self.history.len() == 2 {
            self.displaced = self.history.pop_front();
        }
        self.history.push_back(job);
        Ok(())
    }

    fn abort(&mut self, id: &str) -> PyResult<()> {
        if !matches!(self.get(id)?.state, State::Running(_)) {
            return Err(unavailable());
        }
        self.history.pop_back();
        if let Some(previous) = self.displaced.take() {
            self.history.push_front(previous);
        }
        Ok(())
    }

    fn append(&mut self, id: &str, stream: &str, data: &[u8]) -> PyResult<()> {
        self.started(id)?.output.append(stream, data)
    }

    #[pyo3(signature = (id, result, error))]
    fn finish(
        &mut self,
        id: &str,
        result: &Bound<'_, PyAny>,
        error: Option<String>,
    ) -> PyResult<()> {
        let job = self.started(id)?;
        // An exception, including an invalid receipt, must never imply success.
        job.state = State::Unknown;
        if !result.is_none() {
            job.state = State::Exited {
                code: result.getattr("code")?.extract()?,
                timed_out: result.getattr("timed_out")?.extract()?,
                cancelled: result.getattr("cancelled")?.extract()?,
                truncated: result.getattr("truncated")?.extract()?,
            };
        } else if let Some(reason) = error.filter(|s| !s.is_empty() && s != "outcome_unknown") {
            job.state = State::Failed(reason);
        }
        Ok(())
    }

    fn latest<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyDict>>> {
        self.history.back().map(|job| job.info(py)).transpose()
    }

    fn info<'py>(&self, py: Python<'py>, id: &str) -> PyResult<Bound<'py, PyDict>> {
        self.get(id)?.info(py)
    }

    fn interrupt<'py>(&self, py: Python<'py>, id: &str) -> PyResult<Bound<'py, PyDict>> {
        let job = self.get(id)?;
        job.cancel(py)?;
        job.info(py)
    }

    fn cancel_latest(&self, py: Python<'_>) -> PyResult<()> {
        if let Some(job) = self.history.back() {
            job.cancel(py)?;
        }
        Ok(())
    }

    fn poll_timeout(
        &self,
        id: &str,
        out: &Bound<'_, PyAny>,
        err: &Bound<'_, PyAny>,
        wait: f64,
        remaining: f64,
    ) -> PyResult<f64> {
        let job = self.get(id)?;
        if matches!(job.state, State::Running(_)) && job.output.at_end(cursor(out)?, cursor(err)?) {
            return Ok(wait.min(remaining).max(0.));
        }
        Ok(0.)
    }

    fn page<'py>(
        &self,
        py: Python<'py>,
        id: &str,
        out: &Bound<'_, PyAny>,
        err: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let job = self.get(id)?;
        let (stdout, stderr, out_next, err_next, drained) = job
            .output
            .page(cursor(out)?, cursor(err)?)
            .ok_or_else(invalid_cursor)?;
        let page = PyDict::new(py);
        page.set_item("command", job.info(py)?)?;
        page.set_item("stdout_b64", stdout)?;
        page.set_item("stderr_b64", stderr)?;
        page.set_item("stdout_next", out_next)?;
        page.set_item("stderr_next", err_next)?;
        page.set_item("done", drained && !matches!(job.state, State::Running(_)))?;
        Ok(page)
    }
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<VmJobs>()
}
