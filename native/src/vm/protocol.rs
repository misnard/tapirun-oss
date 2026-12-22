//! Request framing and typed guest acknowledgements. A rejected request may
//! return a documented user error. Malformed frames invalidate the channel.
use super::{MAX_FILE, VmTransport, send_all};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use serde_json::Value;
use std::time::Instant;

pyo3::import_exception!(ios_replay.common, ReplayError);

pub(super) fn malformed() -> PyErr {
    PyValueError::new_err("Invalid guest acknowledgement")
}

fn guest_error(frame: &Value) -> PyErr {
    let Some(code) = frame["code"].as_str() else {
        return malformed();
    };
    let message = match code {
        "checksum_mismatch" => "File SHA-256 mismatch. No file published.",
        "guest_access_denied" => "Guest path unavailable or access denied.",
        "exec_failed" => "Cannot start this program inside the guest.",
        "file_too_large" => "File exceeds the 16 MiB transfer limit.",
        _ => return malformed(),
    };
    ReplayError::new_err((code.to_owned(), message, 422))
}

/// Accept only the guest exit fields. Stream bytes always come from the
/// bounded binary frames, never from a field injected into the receipt.
pub(super) fn exit<'py>(
    py: Python<'py>,
    frame: &Value,
    stdout: &[u8],
    stderr: &[u8],
) -> PyResult<Bound<'py, PyDict>> {
    if frame["type"] == "error" {
        return Err(guest_error(frame));
    }
    let fields = frame.as_object().ok_or_else(malformed)?;
    let receipt = PyDict::new(py);
    receipt.set_item("code", frame["code"].as_i64().ok_or_else(malformed)?)?;
    for (key, value) in fields {
        match key.as_str() {
            "type" | "code" => (),
            "timed_out" | "cancelled" | "truncated" => {
                receipt.set_item(key, value.as_bool().ok_or_else(malformed)?)?;
            }
            _ => return Err(malformed()),
        }
    }
    receipt.set_item("stdout", PyBytes::new(py, stdout))?;
    receipt.set_item("stderr", PyBytes::new(py, stderr))?;
    Ok(receipt)
}

pub(super) fn size(frame: &Value) -> PyResult<usize> {
    frame["size"]
        .as_u64()
        .filter(|n| *n <= MAX_FILE as u64)
        .map(|n| n as usize)
        .ok_or_else(malformed)
}

pub(super) fn confirm(frame: &Value, bytes: usize, digest: &str, download: bool) -> PyResult<()> {
    if size(frame).ok() == Some(bytes) && frame["sha256"] == digest {
        return Ok(());
    }
    if download {
        return Err(ReplayError::new_err((
            "checksum_mismatch",
            "Invalid guest file digest.",
            502,
        )));
    }
    Err(malformed())
}

impl VmTransport {
    pub(super) fn request(
        &mut self,
        py: Python<'_>,
        request: &Value,
        body: &[u8],
        until: Instant,
    ) -> PyResult<()> {
        let mut line = serde_json::to_vec(request).map_err(|_| malformed())?;
        line.push(b'\n');
        if line.len() > 4 * 1024 * 1024 {
            return Err(malformed());
        }
        py.detach(|| {
            send_all(&mut self.writer, &line, until)?;
            send_all(&mut self.writer, body, until)
        })
    }

    pub(super) fn expect(&mut self, py: Python<'_>, kind: &str, until: Instant) -> PyResult<Value> {
        let line = self.line(py, until, &mut None)?;
        let frame: Value = serde_json::from_slice(&line).map_err(|_| malformed())?;
        match frame["type"].as_str() {
            Some("error") => Err(guest_error(&frame)),
            Some(value) if value == kind => Ok(frame),
            _ => Err(malformed()),
        }
    }
}
