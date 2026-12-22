//! Sparse Tapirun v1 checkpoints. Rust handles bounded disk I/O, extent
//! framing and validation. The existing streaming AES-GCM provider owns the
//! key, nonce, tag calculation and authentication.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use rustix::fs::{SeekFrom, seek};
use rustix::io::Errno;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const MIB: usize = 1024 * 1024;
const HEADER: usize = 12;
const NONCE: usize = 12;
const TAG: usize = 16;

fn invalid() -> PyErr {
    PyValueError::new_err("Invalid checkpoint")
}

fn source(path: &Path) -> io::Result<File> {
    let source = tapirun_artifact::read_file(path)?;
    let st = source.metadata()?;
    if st.nlink() != 1 || st.uid() != rustix::process::getuid().as_raw() {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    Ok(source)
}

// The driver atomically installs a completed file only after authentication.
// A failure must not leave the unauthenticated plaintext on disk.
struct Pending {
    path: PathBuf,
    file: File,
    committed: bool,
}

impl Pending {
    fn create(path: PathBuf) -> io::Result<Self> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        Ok(Self {
            path,
            file,
            committed: false,
        })
    }

    fn finish(mut self) -> io::Result<()> {
        self.file.sync_all()?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        if let (Ok(opened), Ok(current)) = (self.file.metadata(), fs::symlink_metadata(&self.path))
            && opened.dev() == current.dev()
            && opened.ino() == current.ino()
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn extent(file: &File, pos: u64, size: u64) -> io::Result<Option<(u64, u64)>> {
    let pair = seek(file, SeekFrom::Data(pos))
        .and_then(|start| seek(file, SeekFrom::Hole(start)).map(|end| (start, end.min(size))));
    let (start, end) = match pair {
        Ok(pair) => pair,
        Err(Errno::NXIO) => return Ok(None),
        // Some filesystems lack sparse file queries. Read the remaining data.
        Err(Errno::INVAL | Errno::NOTSUP) => (pos, size),
        Err(error) => return Err(error.into()),
    };
    if pos > start || start >= end {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid disk extent",
        ));
    }
    seek(file, SeekFrom::Start(start))?;
    Ok(Some((start, end)))
}

fn authenticate(cipher: &Bound<'_, PyAny>, snapshot: &[u8], size: u64) -> PyResult<()> {
    let aad = [b"stackbrd-v1\0".as_slice(), snapshot, &size.to_be_bytes()].concat();
    cipher.call_method1(
        "authenticate_additional_data",
        (PyBytes::new(cipher.py(), &aad),),
    )?;
    Ok(())
}

fn update<'py>(cipher: &Bound<'py, PyAny>, body: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let data = cipher
        .call_method1("update", (PyBytes::new(cipher.py(), body),))?
        .cast_into::<PyBytes>()?;
    if data.as_bytes().len() != body.len() {
        return Err(invalid());
    }
    Ok(data)
}

#[pyfunction]
fn vm_seal(
    py: Python<'_>,
    disk: PathBuf,
    target: PathBuf,
    snapshot: &[u8],
    nonce: &[u8],
    cipher: &Bound<'_, PyAny>,
) -> PyResult<()> {
    if nonce.len() != NONCE {
        return Err(invalid());
    }
    let mut disk = source(&disk)?;
    let size = disk.metadata()?.len();
    authenticate(cipher, snapshot, size)?;
    let mut target = Pending::create(target)?;
    target.file.write_all(nonce)?;
    let mut frame = vec![0u8; HEADER + MIB];
    let mut pos = 0;
    while pos < size {
        let Some((start, end)) = py.detach(|| extent(&disk, pos, size))? else {
            break;
        };
        pos = start;
        while pos < end {
            let count = (end - pos).min(MIB as u64) as usize;
            frame[..8].copy_from_slice(&pos.to_be_bytes());
            frame[8..HEADER].copy_from_slice(&(count as u32).to_be_bytes());
            py.detach(|| disk.read_exact(&mut frame[HEADER..HEADER + count]))?;
            let encrypted = update(cipher, &frame[..HEADER + count])?;
            let data = encrypted.as_bytes();
            py.detach(|| target.file.write_all(data))?;
            pos += count as u64;
        }
    }
    let tail = cipher.call_method0("finalize")?.cast_into::<PyBytes>()?;
    let tag = cipher.getattr("tag")?.cast_into::<PyBytes>()?;
    if !tail.as_bytes().is_empty() || tag.as_bytes().len() != TAG {
        return Err(invalid());
    }
    target.file.write_all(tag.as_bytes())?;
    Ok(py.detach(move || target.finish())?)
}

fn frame_bounds(header: &[u8], last: u64, size: u64, remaining: u64) -> Option<(u64, usize)> {
    let offset = u64::from_be_bytes(header.get(..8)?.try_into().ok()?);
    let count = u32::from_be_bytes(header.get(8..)?.try_into().ok()?) as u64;
    (offset >= last
        && (1..=MIB as u64).contains(&count)
        && count <= remaining
        && offset.checked_add(count)? <= size)
        .then_some((offset, count as usize))
}

#[pyfunction]
fn vm_unseal(
    py: Python<'_>,
    checkpoint: PathBuf,
    target: PathBuf,
    snapshot: &[u8],
    size: u64,
    decryptor: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let mut input = source(&checkpoint)?;
    let mut remaining = input
        .metadata()?
        .len()
        .checked_sub((NONCE + TAG) as u64)
        .ok_or_else(invalid)?;
    if remaining > size.saturating_add(size / 32) {
        return Err(invalid());
    }
    let mut nonce = [0u8; NONCE];
    let mut tag = [0u8; TAG];
    input.read_exact(&mut nonce)?;
    seek(&input, SeekFrom::End(-(TAG as i64))).map_err(io::Error::from)?;
    input.read_exact(&mut tag)?;
    seek(&input, SeekFrom::Start(NONCE as u64)).map_err(io::Error::from)?;
    let cipher = decryptor.call1((PyBytes::new(py, &nonce), PyBytes::new(py, &tag)))?;
    authenticate(&cipher, snapshot, size)?;
    let mut target = Pending::create(target)?;
    target.file.set_len(size)?;
    let mut last = 0;
    let mut buffer = vec![0; MIB];
    while remaining > 0 {
        remaining = remaining.checked_sub(HEADER as u64).ok_or_else(invalid)?;
        input.read_exact(&mut buffer[..HEADER])?;
        let header = update(&cipher, &buffer[..HEADER])?;
        let (offset, count) =
            frame_bounds(header.as_bytes(), last, size, remaining).ok_or_else(invalid)?;
        py.detach(|| input.read_exact(&mut buffer[..count]))?;
        let chunk = update(&cipher, &buffer[..count])?;
        let data = chunk.as_bytes();
        py.detach(|| -> io::Result<()> {
            seek(&target.file, SeekFrom::Start(offset))?;
            target.file.write_all(data)
        })?;
        remaining -= count as u64;
        last = offset + count as u64;
    }
    let tail = cipher.call_method0("finalize")?.cast_into::<PyBytes>()?;
    if !tail.as_bytes().is_empty() {
        return Err(invalid());
    }
    Ok(py.detach(move || target.finish())?)
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(vm_seal, module)?)?;
    module.add_function(wrap_pyfunction!(vm_unseal, module)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_overlaps_overflow_and_partial_frames() {
        let frame = |offset: u64, count: u32| {
            [offset.to_be_bytes().as_slice(), &count.to_be_bytes()].concat()
        };
        assert_eq!(frame_bounds(&frame(20, 7), 20, 27, 7), Some((20, 7)));
        assert_eq!(frame_bounds(&frame(20, 7), 21, 27, 7), None);
        assert_eq!(frame_bounds(&frame(20, 7), 20, 26, 7), None);
        assert_eq!(frame_bounds(&frame(20, 7), 20, 27, 6), None);
        assert_eq!(frame_bounds(&frame(u64::MAX, 1), 20, u64::MAX, 7), None);
        assert_eq!(frame_bounds(&frame(0, 0), 0, 100, 100), None);
        assert_eq!(
            frame_bounds(&frame(0, MIB as u32 + 1), 0, u64::MAX, u64::MAX),
            None
        );
    }
}
