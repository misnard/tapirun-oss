//! Artifact I/O. Python owns authentication, asynchronous HTTP and SQLite commits.
//! No transfer state is committed until the server has acknowledged the exact offset.
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use rustix::fs::{Mode, OFlags, open, openat};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use tapirun_artifact::{Error, Partial, checksum, hex, read_file};

pyo3::import_exception!(ios_replay.common, ReplayError);

fn transfer_error(error: Error) -> PyErr {
    match error {
        Error::Io(e) => e.into(),
        Error::Protocol(code, message, status) => ReplayError::new_err((code, message, status)),
    }
}

fn storage(message: &'static str) -> Error {
    Error::Protocol("storage_unavailable", message, 507)
}

#[pyfunction]
fn artifact_checksum(py: Python<'_>, path: PathBuf) -> io::Result<String> {
    py.detach(|| checksum(&mut read_file(&path)?))
}

fn store(
    path: &Path,
    offset: u64,
    data: &[u8],
    final_block: bool,
) -> Result<Option<String>, Error> {
    let invalid = || storage("Invalid object path.");
    let dir = open(
        path.parent().ok_or_else(invalid)?,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| invalid())?;
    let name = path.file_name().ok_or_else(invalid)?;
    let flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = openat(&dir, name, flags | OFlags::CREATE, Mode::RUSR | Mode::WUSR).map_err(|e| {
        if e == rustix::io::Errno::LOOP {
            invalid()
        } else {
            e.into()
        }
    })?;
    let mut file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != rustix::process::getuid().as_raw() {
        return Err(invalid());
    }
    if meta.len() < offset {
        return Err(storage("Storage behind committed offset."));
    }
    // Discard a possible uncommitted tail left by a crash.
    file.set_len(offset)?;
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(data)?;
    file.sync_all()?;
    if final_block {
        return Ok(Some(checksum(&mut file)?));
    }
    Ok(None)
}

#[pyfunction]
fn artifact_write(
    py: Python<'_>,
    path: PathBuf,
    offset: u64,
    data: &[u8],
    sha: &str,
    final_block: bool,
) -> PyResult<Option<String>> {
    py.detach(|| {
        if hex(&Sha256::digest(data)) != sha {
            return Err(Error::Protocol(
                "checksum_mismatch",
                "Block SHA-256 mismatch.",
                422,
            ));
        }
        store(&path, offset, data, final_block)
    })
    .map_err(transfer_error)
}

#[pyclass(module = "_tapirun_native")]
struct PartialDownload(Option<Partial>);

impl PartialDownload {
    fn active(&self) -> PyResult<&Partial> {
        self.0
            .as_ref()
            .ok_or_else(|| PyValueError::new_err("Closed download."))
    }
}

#[pymethods]
impl PartialDownload {
    #[new]
    fn new(py: Python<'_>, dest: PathBuf, id: &str, size: u64) -> PyResult<Self> {
        let partial = py
            .detach(|| Partial::open(&dest, id, size))
            .map_err(transfer_error)?;
        Ok(Self(Some(partial)))
    }

    fn tell(&self) -> PyResult<u64> {
        Ok(self.active()?.offset())
    }

    fn check_range(&self, status: u16, range: Option<&str>) -> PyResult<()> {
        self.active()?
            .check_range(status, range)
            .map_err(transfer_error)
    }

    fn write(&mut self, py: Python<'_>, data: &[u8]) -> PyResult<()> {
        let file = self
            .0
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("Closed download."))?;
        py.detach(|| file.append(data)).map_err(transfer_error)
    }

    fn publish(&mut self, py: Python<'_>, sha: &str) -> PyResult<()> {
        let partial = self
            .0
            .take()
            .ok_or_else(|| PyValueError::new_err("Closed download."))?;
        py.detach(|| partial.publish(sha)).map_err(transfer_error)
    }

    fn close(&mut self) {
        self.0 = None;
    }
}

#[pyclass(module = "_tapirun_native")]
pub(crate) struct UploadBlocks {
    file: Option<File>,
    offset: u64,
    remaining: u64,
    #[pyo3(get)]
    pub(crate) block_bytes: usize,
    pending: Option<usize>,
}

const FIRST: usize = 64 * 1024;
const MIN: usize = 16 * 1024;
const MAX: usize = 1024 * 1024;

impl UploadBlocks {
    /// Shared by the Tokio uploader and the portable transport bridge.
    pub(crate) fn read_chunk(&mut self) -> PyResult<(u64, Vec<u8>, String)> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("Closed upload."))?;
        if self.pending.is_some() {
            return Err(PyValueError::new_err("Missing receipt."));
        }
        let count = self.remaining.min(self.block_bytes as u64) as usize;
        let mut chunk = vec![0; count];
        file.read_exact(&mut chunk)?;
        let sha = hex(&Sha256::digest(&chunk));
        self.pending = Some(count);
        Ok((self.offset, chunk, sha))
    }
}

#[pymethods]
impl UploadBlocks {
    #[new]
    pub(crate) fn new(
        path: PathBuf,
        size: u64,
        offset: u64,
        block_bytes: usize,
        attempts: u64,
    ) -> PyResult<Self> {
        let mut file = read_file(&path)?;
        if file.metadata()?.len() != size {
            return Err(ReplayError::new_err((
                "artifact_unavailable",
                "Missing queued object.",
                409,
            )));
        }
        if offset > size || !(MIN..=MAX).contains(&block_bytes) {
            return Err(ReplayError::new_err((
                "offset_conflict",
                "Inconsistent block receipt.",
                409,
            )));
        }
        file.seek(SeekFrom::Start(offset))?;
        let limit = if attempts > 0 {
            FIRST >> attempts.min(2)
        } else {
            MAX
        };
        Ok(Self {
            file: Some(file),
            offset,
            remaining: size - offset,
            block_bytes: block_bytes.min(limit),
            pending: None,
        })
    }

    fn next_block<'py>(&mut self, py: Python<'py>) -> PyResult<(u64, Bound<'py, PyBytes>, String)> {
        let (offset, bytes, hash) = py.detach(|| self.read_chunk())?;
        Ok((offset, PyBytes::new(py, &bytes), hash))
    }

    pub(crate) fn acknowledge(
        &mut self,
        offset: u64,
        completed: bool,
        elapsed: f64,
    ) -> PyResult<()> {
        let count = self
            .pending
            .ok_or_else(|| PyValueError::new_err("No pending block."))?;
        if offset != self.offset + count as u64 || completed != (self.remaining == count as u64) {
            return Err(ReplayError::new_err((
                "offset_conflict",
                "Inconsistent block receipt.",
                409,
            )));
        }
        self.pending = None;
        self.offset = offset;
        self.remaining -= count as u64;
        if elapsed > 1.0 {
            self.block_bytes = MIN.max(self.block_bytes / 2);
        } else if elapsed < 0.25 && count == self.block_bytes {
            self.block_bytes = MAX.min(self.block_bytes * 2);
        }
        Ok(())
    }

    fn close(&mut self) {
        self.file = None;
    }
}

pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<PartialDownload>()?;
    module.add_class::<UploadBlocks>()?;
    module.add_function(wrap_pyfunction!(artifact_checksum, module)?)?;
    module.add_function(wrap_pyfunction!(artifact_write, module)?)?;
    Ok(())
}
