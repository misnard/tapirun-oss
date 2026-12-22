//! Evidence is scoped to the returned lease. Resolve each object on the
//! database owner thread immediately before hashing it on the disk executor.
use super::{ReplayError, field};
use pyo3::prelude::*;
use pyo3::types::PyDict;
use std::io::ErrorKind;
use std::path::PathBuf;
use tapirun_artifact::matches_file;

fn invalid(code: &'static str) -> PyErr {
    ReplayError::new_err((
        code,
        "Inspect the recorded operation before continuing.",
        409,
    ))
}

#[pyfunction]
fn mission_required<'py>(
    lease: &Bound<'py, PyAny>,
    ctx: &Bound<'py, PyDict>,
) -> PyResult<Bound<'py, PyAny>> {
    if !lease.get_item("state")?.eq("destroyed")? {
        return Err(invalid("return_unconfirmed"));
    }
    if !ctx
        .get_item("assertions")?
        .map(|v| v.is_truthy())
        .transpose()?
        .unwrap_or(false)
    {
        return Err(invalid("assertions_missing"));
    }
    let required = ctx
        .get_item("required")?
        .ok_or_else(|| invalid("missing_artifact"))?;
    if !required.is_truthy()? {
        return Err(invalid("missing_artifact"));
    }
    Ok(required)
}

#[pyclass(module = "_tapirun_native", frozen)]
struct MissionArtifact {
    path: PathBuf,
    id: String,
    name: String,
    kind: String,
    sha: String,
    bytes: u64,
}

#[pymethods]
impl MissionArtifact {
    #[new]
    fn new(
        library: &Bound<'_, PyAny>,
        lease: &Bound<'_, PyAny>,
        name: &str,
        now: f64,
        sha: Option<&str>,
    ) -> PyResult<Self> {
        let row = library.getattr("db")?.call_method1(
            "one",
            (
                "SELECT * FROM objects WHERE org=? AND sid=? AND name=? AND completed IS NOT NULL
             AND expires>? AND (? IS NULL OR sha256=?) ORDER BY completed DESC LIMIT 1",
                lease.get_item("org")?,
                lease.get_item("sid")?,
                name,
                now,
                sha,
                sha,
            ),
        )?;
        if row.is_none() {
            return Err(invalid("missing_artifact"));
        }
        let bytes = row.get_item("bytes")?.extract::<i64>()?;
        if bytes <= 0 || !row.get_item("offset")?.eq(bytes)? {
            return Err(invalid("missing_artifact"));
        }
        Ok(Self {
            path: library.call_method1("path", (&row,))?.extract()?,
            id: field(&row, "id")?,
            name: field(&row, "name")?,
            kind: field(&row, "kind")?,
            sha: field(&row, "sha256")?,
            bytes: bytes as u64,
        })
    }

    fn verify<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        match py.detach(|| matches_file(&self.path, self.bytes, &self.sha)) {
            Ok(true) => {}
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
            _ => return Err(invalid("checksum_mismatch")),
        }
        let item = PyDict::new(py);
        item.set_item("id", &self.id)?;
        item.set_item("name", &self.name)?;
        item.set_item("kind", &self.kind)?;
        item.set_item("sha256", &self.sha)?;
        item.set_item("bytes", self.bytes)?;
        Ok(item)
    }
}

/// Only the approved projection enters assertions.json. In particular, do
/// not include local paths, command output, raw worker data or a seal time.
#[pyfunction]
fn mission_report<'py>(
    mission: &Bound<'py, PyAny>,
    project: &Bound<'py, PyAny>,
    attempt: &Bound<'py, PyAny>,
    run: &Bound<'py, PyAny>,
    lease: &Bound<'py, PyAny>,
    ctx: &Bound<'py, PyDict>,
    files: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyDict>> {
    let report = PyDict::new(mission.py());
    let provider = run.get_item("provider")?;
    let target = project.getattr("targets")?.get_item(&provider)?;
    report.set_item("mission", mission.get_item("id")?)?;
    report.set_item("project", mission.get_item("project")?)?;
    report.set_item("project_sha256", project.call_method0("identity")?)?;
    report.set_item("provider", provider)?;
    report.set_item("attempt", attempt.get_item("number")?)?;
    report.set_item("revision", attempt.get_item("revision")?)?;
    report.set_item("test_sha256", target.call_method0("tests")?)?;
    report.set_item("build_sha256", run.get_item("build_sha")?)?;
    report.set_item("lease", lease.get_item("id")?)?;
    report.set_item("session", lease.get_item("sid")?)?;
    report.set_item("worker", lease.get_item("worker")?)?;
    report.set_item("returned", lease.get_item("ended")?)?;
    report.set_item("files", files)?;
    for key in [
        "assertions",
        "command",
        "exit",
        "video",
        "counts",
        "model",
        "system",
    ] {
        if let Some(value) = ctx.get_item(key)? {
            report.set_item(key, value)?;
        }
    }
    Ok(report)
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<MissionArtifact>()?;
    module.add_function(wrap_pyfunction!(mission_required, module)?)?;
    module.add_function(wrap_pyfunction!(mission_report, module)?)
}
