//! Pin the authenticated file for the lifetime of one response. Neither a
//! later rename nor a path-based ASGI fast path can substitute another file.
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use rustix::fs::{Mode, OFlags, open, openat};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;

pub(crate) struct Object {
    pub id: String,
    pub name: String,
    pub sha: String,
    pub size: u64,
}

impl Object {
    pub fn file(&self, folder: &Path) -> io::Result<File> {
        if self.id.len() != 32
            || !self.id.bytes().all(|c| matches!(c,b'0'..=b'9'|b'a'..=b'f'))
            || self.name.is_empty()
            || self.name.contains('/')
            || matches!(self.name.as_str(), "." | "..")
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let root = open(folder, flags | OFlags::DIRECTORY, Mode::empty())?;
        let dir = openat(
            root,
            self.id.as_str(),
            flags | OFlags::DIRECTORY,
            Mode::empty(),
        )?;
        let file = File::from(openat(dir, self.name.as_str(), flags, Mode::empty())?);
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() != self.size {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(file)
    }

    pub fn track(&self, folder: &Path, movie_sha: &str) -> Option<serde_json::Value> {
        if self.size > super::MAX_METADATA as u64 {
            return None;
        }
        let mut bytes = Vec::with_capacity(self.size as usize);
        self.file(folder)
            .ok()?
            .take(self.size + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() as u64 != self.size || crate::hex(&Sha256::digest(&bytes)) != self.sha {
            return None;
        }
        super::project(&bytes, movie_sha)
    }
}

#[pyclass(module = "_tapirun_native")]
pub(crate) struct ReplayVideo {
    object: Object,
    org: String,
    sid: String,
    file: File,
    offset: u64,
    end: u64,
}

impl ReplayVideo {
    pub(crate) fn new(object: Object, org: String, sid: String, file: File) -> Self {
        Self {
            object,
            org,
            sid,
            file,
            offset: 0,
            end: 0,
        }
    }
}

enum Invalid {
    Malformed(&'static str),
    Outside,
}

// Match the existing single contiguous byte range contract, including
// open-ended ranges, suffixes, and a clipped end for the final media chunk.
fn interval(value: &str, size: u64) -> Result<(u64, u64), Invalid> {
    use Invalid::{Malformed, Outside};
    let (unit, spec) = value
        .split_once('=')
        .ok_or(Malformed("Malformed range header."))?;
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return Err(Malformed("Only support bytes range"));
    }
    const MISSING: &str = "Range header: range must be requested";
    let (left, right) = spec.trim().split_once('-').ok_or(Malformed(MISSING))?;
    let (left, right) = (left.trim(), right.trim());
    let parse = |s: &str| {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Malformed(MISSING));
        }
        // Values larger than 64 bits have the same ordering as u64::MAX
        // against the bounded object size.
        Ok(s.parse::<u64>().unwrap_or(u64::MAX))
    };
    let (start, end) = if left.is_empty() {
        (size.saturating_sub(parse(right)?), size)
    } else {
        let start = parse(left)?;
        let end = if right.is_empty() {
            size
        } else {
            parse(right)?.saturating_add(1).min(size)
        };
        (start, end)
    };
    if start >= size {
        return Err(Outside);
    }
    if start >= end {
        return Err(Malformed("Range header: start must be less than end"));
    }
    Ok((start, end))
}

#[pymethods]
impl ReplayVideo {
    fn fileno(&self) -> i32 {
        self.file.as_raw_fd()
    }

    // Only the existing accounting and response fields leave Rust.
    fn record<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let item = PyDict::new(py);
        item.set_item("org", &self.org)?;
        item.set_item("sid", &self.sid)?;
        item.set_item("id", &self.object.id)?;
        item.set_item("bytes", self.object.size)?;
        item.set_item("sha256", &self.object.sha)?;
        item.set_item("name", &self.object.name)?;
        Ok(item)
    }

    fn select(
        &mut self,
        ranges: Vec<String>,
        if_range: Option<&str>,
        etag: &str,
        modified: &str,
    ) -> (u16, u64, Option<String>, &'static str) {
        self.offset = 0;
        self.end = 0;
        let size = self.object.size;
        let outside = || (416, 0, Some(format!("bytes */{size}")), "");
        if ranges.len() > 1 || ranges.first().is_some_and(|s| s.contains(',')) {
            return outside();
        }
        if ranges.is_empty() || if_range.is_some_and(|tag| tag != etag && tag != modified) {
            self.end = size;
            return (200, size, None, "");
        }
        match interval(&ranges[0], size) {
            Ok((start, end)) => {
                self.offset = start;
                self.end = end;
                (
                    206,
                    end - start,
                    Some(format!("bytes {start}-{}/{size}", end - 1)),
                    "",
                )
            }
            Err(Invalid::Malformed(reason)) => (400, 0, None, reason),
            Err(Invalid::Outside) => outside(),
        }
    }

    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__<'py>(&mut self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyBytes>>> {
        if self.offset >= self.end {
            return Ok(None);
        }
        let len = (self.end - self.offset).min(64 * 1024) as usize;
        let bytes = PyBytes::new_with(py, len, |out| {
            py.detach(|| self.file.read_exact_at(out, self.offset))?;
            Ok(())
        })?;
        self.offset += len as u64;
        Ok(Some(bytes))
    }
}
