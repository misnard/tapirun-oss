//! One private, non-blocking byte stream for a single attested VM boot.
//! The caller closes the transport on any uncertain outcome, never retrying a request.

mod boot;
mod checkpoint;
mod files;
mod http;
mod jobs;
mod protocol;
mod runtime;
#[cfg(any(test, target_os = "linux"))]
mod watch;

use std::io::{self, BufRead, BufReader, Write};
use std::time::{Duration, Instant};

use filedescriptor::FileDescriptor;
use pyo3::exceptions::{PyBrokenPipeError, PyEOFError, PyOSError, PyTimeoutError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use rustix::event::{PollFd, PollFlags, poll};
use serde_json::Value;
use sha2::{Digest, Sha256};

const CHUNK: usize = 65536;
const MAX_FILE: usize = 16 * 1024 * 1024;
const CANCEL_INTERVAL: Duration = Duration::from_millis(100);

fn deadline(seconds: f64) -> PyResult<Instant> {
    Duration::try_from_secs_f64(seconds)
        .ok()
        .and_then(|d| Instant::now().checked_add(d))
        .ok_or_else(|| PyTimeoutError::new_err(()))
}

fn left(until: Instant) -> PyResult<Duration> {
    until
        .checked_duration_since(Instant::now())
        .ok_or_else(|| PyTimeoutError::new_err(()))
}

fn wait(fd: &FileDescriptor, events: PollFlags, timeout: Duration) -> PyResult<()> {
    let timeout = timeout
        .try_into()
        .map_err(|_| PyTimeoutError::new_err(()))?;
    match poll(&mut [PollFd::new(fd, events)], Some(&timeout)) {
        // Recheck the deadline and attempt I/O again, including on HUP with buffered bytes.
        Ok(_) | Err(rustix::io::Errno::INTR) => Ok(()),
        Err(error) => Err(io::Error::from(error).into()),
    }
}

fn send_all(fd: &mut FileDescriptor, mut data: &[u8], until: Instant) -> PyResult<()> {
    while !data.is_empty() {
        let timeout = left(until)?;
        match fd.write(&data[..data.len().min(CHUNK)]) {
            Ok(0) => return Err(PyBrokenPipeError::new_err(())),
            Ok(written) => data = &data[written..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => wait(fd, PollFlags::OUT, timeout)?,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

#[pyclass(module = "_tapirun_native")]
struct VmTransport {
    reader: BufReader<FileDescriptor>,
    writer: FileDescriptor,
}

impl VmTransport {
    /// Stream output immediately while retaining one bounded result for the caller.
    /// Share the request's original deadline across all frames.
    fn collect<'py>(
        &mut self,
        py: Python<'py>,
        mut remaining: usize,
        until: Instant,
        cancelled: &Bound<'_, PyAny>,
        output: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let mut cancel = Some(cancelled);
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        loop {
            self.interrupt(py, until, &mut cancel)?;
            let line = self.line(py, until, &mut cancel)?;
            let frame: Value = serde_json::from_slice(&line)
                .map_err(|_| PyValueError::new_err("Invalid guest header"))?;
            let (kind, dest) = match frame["type"].as_str() {
                Some("stdout") => ("stdout", &mut stdout),
                Some("stderr") => ("stderr", &mut stderr),
                Some("exit" | "error") => {
                    return protocol::exit(py, &frame, &stdout, &stderr);
                }
                _ => return Err(PyValueError::new_err("Unexpected guest header")),
            };
            let size = frame["size"]
                .as_u64()
                .filter(|&n| n > 0 && n <= remaining.min(CHUNK) as u64)
                .ok_or_else(|| PyValueError::new_err("Invalid guest output size"))?
                as usize;
            let data = self.body(py, size, until, &mut cancel)?;
            output.call1((kind, &data))?;
            dest.extend_from_slice(data.as_bytes());
            remaining -= size;
        }
    }

    fn interrupt(
        &mut self,
        py: Python<'_>,
        until: Instant,
        cancel: &mut Option<&Bound<'_, PyAny>>,
    ) -> PyResult<()> {
        if let Some(check) = cancel
            && check.call0()?.is_truthy()?
        {
            py.detach(|| send_all(&mut self.writer, b"\x03", until))?;
            *cancel = None;
        }
        Ok(())
    }

    fn fill(
        &mut self,
        py: Python<'_>,
        until: Instant,
        cancel: &mut Option<&Bound<'_, PyAny>>,
    ) -> PyResult<()> {
        loop {
            let timeout = left(until)?;
            match self.reader.fill_buf() {
                Ok([]) => return Err(PyEOFError::new_err(())),
                Ok(_) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let delay = if cancel.is_some() {
                        timeout.min(CANCEL_INTERVAL)
                    } else {
                        timeout
                    };
                    py.detach(|| wait(self.reader.get_ref(), PollFlags::IN, delay))?;
                    self.interrupt(py, until, cancel)?;
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Keep bytes after LF for the binary body or the next header, even on a short read.
    fn line(
        &mut self,
        py: Python<'_>,
        until: Instant,
        cancel: &mut Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Vec<u8>> {
        let mut line = Vec::new();
        loop {
            self.fill(py, until, cancel)?;
            let chunk = self.reader.buffer();
            let end = chunk.iter().position(|&b| b == b'\n');
            let n = end.unwrap_or(chunk.len());
            if n + line.len() > CHUNK {
                return Err(PyValueError::new_err("Oversized guest header"));
            }
            line.extend_from_slice(&chunk[..n]);
            self.reader.consume(n + usize::from(end.is_some()));
            if end.is_some() {
                return Ok(line);
            }
        }
    }

    fn body<'py>(
        &mut self,
        py: Python<'py>,
        size: usize,
        until: Instant,
        cancel: &mut Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        if size > CHUNK {
            return Err(PyValueError::new_err("Oversized guest frame"));
        }
        PyBytes::new_with(py, size, |data| {
            let mut cursor = 0;
            while cursor < size {
                self.fill(py, until, cancel)?;
                let chunk = self.reader.buffer();
                let n = chunk.len().min(size - cursor);
                data[cursor..cursor + n].copy_from_slice(&chunk[..n]);
                self.reader.consume(n);
                cursor += n;
            }
            Ok(())
        })
    }
}

#[pymethods]
impl VmTransport {
    #[new]
    fn new(reader: i32, writer: i32) -> PyResult<Self> {
        // Own close-on-exec duplicates, never the Popen handles. Nonblocking mode
        // belongs to the underlying open file description, shared with the caller.
        let duplicate = |fd| -> PyResult<FileDescriptor> {
            let mut file =
                FileDescriptor::dup(&fd).map_err(|e| PyOSError::new_err(e.to_string()))?;
            file.set_non_blocking(true)
                .map_err(|e| PyOSError::new_err(e.to_string()))?;
            Ok(file)
        };
        Ok(Self {
            reader: BufReader::with_capacity(CHUNK, duplicate(reader)?),
            writer: duplicate(writer)?,
        })
    }

    fn send(&mut self, py: Python<'_>, data: &[u8], timeout: f64) -> PyResult<()> {
        let until = deadline(timeout)?;
        py.detach(|| send_all(&mut self.writer, data, until))
    }

    fn read<'py>(
        &mut self,
        py: Python<'py>,
        size: usize,
        timeout: f64,
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.body(py, size, deadline(timeout)?, &mut None)
    }

    fn header<'py>(&mut self, py: Python<'py>, timeout: f64) -> PyResult<Bound<'py, PyBytes>> {
        let line = self.line(py, deadline(timeout)?, &mut None)?;
        Ok(PyBytes::new(py, &line))
    }

    fn execute<'py>(
        &mut self,
        py: Python<'py>,
        spec: &[u8],
        stdin: &[u8],
        timeout: f64,
        cancelled: &Bound<'_, PyAny>,
        output: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let until = deadline(timeout)?;
        let mut request: Value = serde_json::from_slice(spec).map_err(|_| protocol::malformed())?;
        let limit = request["output_limit"]
            .as_u64()
            .filter(|n| (1..=MAX_FILE as u64).contains(n))
            .ok_or_else(protocol::malformed)? as usize;
        if stdin.len() > 1024 * 1024 || !request.is_object() {
            return Err(protocol::malformed());
        }
        request["op"] = Value::from("exec");
        request["stdin_size"] = Value::from(stdin.len());
        self.request(py, &request, stdin, until)?;
        self.expect(py, "started", until)?;
        self.collect(py, limit, until, cancelled, output)
    }

    fn put(
        &mut self,
        py: Python<'_>,
        path: &str,
        size: usize,
        digest: &str,
        source: &Bound<'_, PyAny>,
        timeout: f64,
    ) -> PyResult<()> {
        let until = deadline(timeout)?;
        if size > MAX_FILE {
            return Err(protocol::malformed());
        }
        let request = serde_json::json!({"op":"put","path":path,"size":size,"sha256":digest});
        self.request(py, &request, &[], until)?;
        self.expect(py, "accept", until)?;
        self.upload(py, source, size, left(until)?.as_secs_f64())?;
        protocol::confirm(&self.expect(py, "ok", until)?, size, digest, false)
    }

    fn get(
        &mut self,
        py: Python<'_>,
        path: &str,
        target: &Bound<'_, PyAny>,
        timeout: f64,
    ) -> PyResult<(usize, String)> {
        let until = deadline(timeout)?;
        self.request(py, &serde_json::json!({"op":"get","path":path}), &[], until)?;
        let size = protocol::size(&self.expect(py, "file", until)?)?;
        let digest = self.download(py, target, size, left(until)?.as_secs_f64())?;
        protocol::confirm(&self.expect(py, "ok", until)?, size, &digest, true)?;
        Ok((size, digest))
    }

    fn upload(
        &mut self,
        py: Python<'_>,
        source: &Bound<'_, PyAny>,
        mut size: usize,
        timeout: f64,
    ) -> PyResult<()> {
        let until = deadline(timeout)?;
        if size > MAX_FILE {
            return Err(PyValueError::new_err("Oversized guest file"));
        }
        while size > 0 {
            let requested = size.min(CHUNK);
            let block = source.call_method1("read", (requested,))?;
            let data = block.cast::<PyBytes>()?.as_bytes();
            if data.is_empty() || data.len() > requested {
                return Err(PyEOFError::new_err(()));
            }
            py.detach(|| send_all(&mut self.writer, data, until))?;
            size -= data.len();
        }
        Ok(())
    }

    fn download(
        &mut self,
        py: Python<'_>,
        target: &Bound<'_, PyAny>,
        mut size: usize,
        timeout: f64,
    ) -> PyResult<String> {
        let until = deadline(timeout)?;
        if size > MAX_FILE {
            return Err(PyValueError::new_err("Oversized guest file"));
        }
        let mut hash = Sha256::new();
        while size > 0 {
            let n = size.min(CHUNK);
            let block = self.body(py, n, until, &mut None)?;
            let data = block.as_bytes();
            py.detach(|| hash.update(data));
            let written = target.call_method1("write", (block,))?;
            if written.extract::<usize>().ok() != Some(n) {
                return Err(PyOSError::new_err("Incomplete download"));
            }
            size -= n;
        }
        Ok(tapirun_artifact::hex(&hash.finalize()))
    }
}

pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    #[cfg(target_os = "linux")]
    watch::register(module)?;
    boot::register(module)?;
    checkpoint::register(module)?;
    files::register(module)?;
    http::register(module)?;
    jobs::register(module)?;
    runtime::register(module)?;
    module.add_class::<VmTransport>()
}
