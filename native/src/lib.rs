//! Native Tapirun operations exposed to the portable Python services.
#![forbid(unsafe_code)]

mod autopilot;
mod control;
mod database;
mod diff;
mod hints;
mod oauth;
mod replay;
mod transfer;
mod video;
mod vm;
mod worker;

use pyo3::prelude::*;

#[pyfunction]
fn unified_diff(py: Python<'_>, path: &str, old: &str, new: &str) -> String {
    py.detach(|| diff::unified(path, old, new))
}

#[pyfunction]
fn normalized_start(py: Python<'_>, text: &str, fragment: &str, spacing: bool) -> Option<usize> {
    py.detach(|| hints::normalized_start(text, fragment, spacing))
}

#[pymodule]
fn _tapirun_native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("API_VERSION", 8)?;
    autopilot::register(module)?;
    control::register(module)?;
    oauth::register(module)?;
    replay::register(module)?;
    database::register(module)?;
    transfer::register(module)?;
    video::register(module)?;
    vm::register(module)?;
    worker::register(module)?;
    module.add_function(wrap_pyfunction!(unified_diff, module)?)?;
    module.add_function(wrap_pyfunction!(normalized_start, module)?)?;
    Ok(())
}

use sha2::{Digest, Sha256};
use std::fmt::Write;
pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(s, "{b:02x}").expect("write string");
    }
    s
}
pub(crate) fn hash(raw: &str) -> String {
    hex(&Sha256::digest(raw.as_bytes()))
}
