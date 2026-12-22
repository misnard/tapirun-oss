//! Private Compute HTTP policy and bounded client responses. FastAPI and
//! HTTPX own sockets, async tasks, and cancellation of those requests.

use super::MAX_FILE;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pyo3::import_exception!(ios_replay.common, ReplayError);

fn error(code: &'static str, message: &'static str, status: u16) -> PyErr {
    ReplayError::new_err((code, message, status))
}

fn length(text: &str, digits: usize) -> Option<usize> {
    if text.is_empty() || text.len() > digits || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

#[pyfunction]
fn vm_http_guard(
    auth: &[u8],
    expected: &[u8],
    method: &str,
    path: &str,
    declared: &str,
    transfer: bool,
) -> PyResult<Option<usize>> {
    if !bool::from(auth.ct_eq(expected)) {
        return Err(error("unauthorized", "Invalid node credential.", 401));
    }
    if !matches!(method, "POST" | "PUT" | "PATCH") {
        return Ok(None);
    }
    let bytes = length(declared, 10)
        .filter(|_| !transfer)
        .ok_or_else(|| error("length_required", "Set Content-Length.", 411))?;
    let limit = if path.ends_with("/files") {
        MAX_FILE
    } else if path.ends_with("/commands") {
        3 * 1024 * 1024
    } else {
        8192
    };
    if bytes > limit {
        return Err(error("body_too_large", "Request too large.", 413));
    }
    Ok(Some(bytes))
}

#[pyfunction]
fn vm_tenant(name: &str) -> bool {
    name == "direct"
        || name.strip_prefix("org-").is_some_and(|id| {
            id.len() == 48
                && id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
}

fn invalid_page() -> PyErr {
    error("invalid_response", "Invalid command stream.", 502)
}

fn decode(
    page: &Bound<'_, PyAny>,
    stream: &str,
    cursor: usize,
    budget: usize,
) -> PyResult<Vec<u8>> {
    let encoded = page.get_item(format!("{stream}_b64"))?;
    let encoded = encoded.extract::<&str>().map_err(|_| invalid_page())?;
    if encoded.len() > budget.div_ceil(3) * 4 {
        return Err(invalid_page());
    }
    let data = STANDARD.decode(encoded).map_err(|_| invalid_page())?;
    let offset = page.get_item(format!("{stream}_next"))?;
    if offset.is_instance_of::<PyBool>()
        || offset.extract::<usize>().ok() != Some(cursor + data.len())
        || data.len() > budget
    {
        return Err(invalid_page());
    }
    Ok(data)
}

type Complete<'py> = (Bound<'py, PyAny>, Bound<'py, PyBytes>, Bound<'py, PyBytes>);

#[pyfunction]
fn vm_wait<'py>(
    py: Python<'py>,
    command: &str,
    poll: &Bound<'py, PyAny>,
    output: &Bound<'py, PyAny>,
) -> PyResult<Complete<'py>> {
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    loop {
        // Already-started commands are only polled. Never resubmit after an error.
        let page = poll.call1((stdout.len(), stderr.len()))?;
        let info = page.get_item("command")?;
        if info.get_item("id")?.extract::<&str>().ok() != Some(command) {
            return Err(error(
                "invalid_response",
                "Unexpected command identifier.",
                502,
            ));
        }
        let remaining = MAX_FILE - stdout.len() - stderr.len();
        let out = decode(&page, "stdout", stdout.len(), remaining)?;
        let err = decode(&page, "stderr", stderr.len(), remaining - out.len())?;
        let done = page
            .get_item("done")?
            .extract::<bool>()
            .map_err(|_| invalid_page())?;
        for (name, target, data) in [("stdout", &mut stdout, out), ("stderr", &mut stderr, err)] {
            if !data.is_empty() {
                target.extend_from_slice(&data);
                if !output.is_none() {
                    output.call1((name, PyBytes::new(py, &data)))?;
                }
            }
        }
        if done {
            return Ok((info, PyBytes::new(py, &stdout), PyBytes::new(py, &stderr)));
        }
    }
}

#[pyfunction]
fn vm_checksum(py: Python<'_>, data: &[u8]) -> String {
    py.detach(|| tapirun_artifact::hex(&Sha256::digest(data)))
}

#[pyfunction]
fn vm_download<'py>(
    py: Python<'py>,
    declared: &str,
    digest: &str,
    chunks: &Bound<'_, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    let size = length(declared, 9)
        .filter(|n| *n <= MAX_FILE)
        .ok_or_else(|| error("invalid_length", "Invalid download size.", 502))?;
    let mut buffer = Vec::with_capacity(size);
    let mut hash = Sha256::new();
    for next in chunks.try_iter()? {
        let block = next?.cast_into::<PyBytes>()?;
        let data = block.as_bytes();
        if data.len() > size - buffer.len() {
            return Err(error("invalid_length", "Unexpected download size.", 502));
        }
        py.detach(|| {
            hash.update(data);
            buffer.extend_from_slice(data);
        });
    }
    if buffer.len() != size || tapirun_artifact::hex(&hash.finalize()) != digest {
        return Err(error(
            "checksum_mismatch",
            "Guest download integrity failure.",
            502,
        ));
    }
    Ok(PyBytes::new(py, &buffer))
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(vm_http_guard, module)?)?;
    module.add_function(wrap_pyfunction!(vm_tenant, module)?)?;
    module.add_function(wrap_pyfunction!(vm_wait, module)?)?;
    module.add_function(wrap_pyfunction!(vm_checksum, module)?)?;
    module.add_function(wrap_pyfunction!(vm_download, module)?)
}
