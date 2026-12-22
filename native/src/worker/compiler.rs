//! Supervise only the Popen object created by the approved recipe. The Python
//! owner retains exclusive control of its private session and reaps it on errors.

use filedescriptor::FileDescriptor;
use pyo3::exceptions::{PyOSError, PyTimeoutError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use rustix::event::{PollFd, PollFlags, poll};
use std::collections::VecDeque;
use std::io::{self, Read};
use std::time::{Duration, Instant, SystemTime};

const TAIL: usize = 1024 * 1024;
const CHUNK: usize = 65536;
const CHECK: Duration = Duration::from_millis(100);

fn append(tail: &mut VecDeque<u8>, bytes: &[u8]) {
    let overflow = (tail.len() + bytes.len()).saturating_sub(TAIL);
    tail.drain(..overflow);
    tail.extend(bytes);
}

enum Readiness {
    Data,
    Idle,
    Eof,
}

fn receive(
    reader: &mut FileDescriptor,
    left: Duration,
    tail: &mut VecDeque<u8>,
) -> io::Result<Readiness> {
    let timeout = left.min(CHECK).try_into().expect("bounded poll interval");
    match poll(&mut [PollFd::new(reader, PollFlags::IN)], Some(&timeout)) {
        Ok(0) => return Ok(Readiness::Idle),
        Ok(_) => {}
        Err(rustix::io::Errno::INTR) => return Ok(Readiness::Idle),
        Err(e) => return Err(e.into()),
    }
    let mut buffer = [0; CHUNK];
    match reader.read(&mut buffer) {
        Ok(0) => Ok(Readiness::Eof),
        Ok(n) => {
            append(tail, &buffer[..n]);
            Ok(Readiness::Data)
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(Readiness::Idle)
        }
        Err(e) => Err(e),
    }
}

#[pyfunction]
pub(super) fn supervise_build<'py>(
    py: Python<'py>,
    process: &Bound<'py, PyAny>,
    deadline: f64,
) -> PyResult<(i32, Option<Bound<'py, PyBytes>>)> {
    // Wall time accounts for sleep on macOS, monotonic time limits clock rollback.
    let until = Duration::try_from_secs_f64(deadline)
        .ok()
        .and_then(|d| SystemTime::UNIX_EPOCH.checked_add(d))
        .ok_or_else(|| PyTimeoutError::new_err(()))?;
    let started = Instant::now();
    let budget = until.duration_since(SystemTime::now()).unwrap_or_default();
    let mut tail = VecDeque::new();
    let stdout = process.getattr("stdout")?;
    let mut pipe = if stdout.is_none() {
        None
    } else {
        let fd: i32 = stdout.call_method0("fileno")?.extract()?;
        let mut reader = FileDescriptor::dup(&fd).map_err(|e| PyOSError::new_err(e.to_string()))?;
        reader
            .set_non_blocking(true)
            .map_err(|e| PyOSError::new_err(e.to_string()))?;
        Some(reader)
    };
    loop {
        py.check_signals()?;
        let left = budget
            .saturating_sub(started.elapsed())
            .min(until.duration_since(SystemTime::now()).unwrap_or_default());
        if left.is_zero() {
            return Err(PyTimeoutError::new_err(()));
        }
        if let Some(reader) = &mut pipe {
            match py.detach(|| receive(reader, left, &mut tail))? {
                Readiness::Data => continue, // Drain through EOF even after the compiler exits.
                Readiness::Idle => {}
                Readiness::Eof => pipe = None,
            }
        }
        // Popen owns waitpid and the PID lifetime. Never reap an unrelated worker.
        if let Some(status) = process.call_method0("poll")?.extract::<Option<i32>>()? {
            let output =
                (status != 0 && !tail.is_empty()).then(|| PyBytes::new(py, tail.make_contiguous()));
            return Ok((status, output));
        }
        if pipe.is_none() {
            py.detach(|| std::thread::sleep(left.min(Duration::from_millis(10))));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_keep_the_latest_mebibyte_across_wraps() {
        let mut tail = VecDeque::new();
        let data = [1u8; CHUNK];
        for _ in 0..50 {
            append(&mut tail, &data);
        }
        append(&mut tail, b"end");
        assert_eq!(tail.len(), TAIL);
        assert!(tail.make_contiguous().ends_with(b"\x01end"));
    }
}
