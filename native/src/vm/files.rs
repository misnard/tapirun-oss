//! Pin the authenticated lease directory across metadata reads, updates and
//! cleanup. Every operation below it uses a single-component, no-follow path.

use std::fs::{File, Metadata, symlink_metadata};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, IntoRawFd};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use pyo3::prelude::*;
use pyo3::types::PyBytes;
use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, openat, renameat, statat, unlinkat};
use rustix::process::getuid;

const RECORD: &str = "instance.json";
const MAX_RECORD: u64 = 65536;
const WORK_FILES: [&str; 5] = ["work.raw", "checkpoint", "restoring", "saving", "boot.log"];

fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "Unverified VM file")
}

fn verify(condition: bool) -> io::Result<()> {
    condition.then_some(()).ok_or_else(refused)
}

fn owned(info: &Metadata) -> bool {
    info.uid() == getuid().as_raw()
}

fn directory(parent: impl AsFd, path: impl rustix::path::Arg) -> io::Result<File> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let folder = File::from(openat(parent, path, flags, Mode::empty())?);
    let st = folder.metadata()?;
    verify(st.is_dir() && owned(&st) && st.mode() & 0o077 == 0)?;
    Ok(folder)
}

fn lowercase_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

#[pyclass(module = "_tapirun_native", frozen)]
struct VmDirectory {
    active: File,
    folder: File,
    session: String,
    #[pyo3(get)]
    device: u64,
    #[pyo3(get)]
    inode: u64,
}

impl VmDirectory {
    fn check(&self) -> io::Result<()> {
        let st = directory(&self.active, self.session.as_str())?.metadata()?;
        verify(st.dev() == self.device && st.ino() == self.inode)
    }

    fn file(&self, name: &str, flags: OFlags) -> io::Result<File> {
        let flags = flags | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let file = File::from(openat(&self.folder, name, flags, Mode::RUSR | Mode::WUSR)?);
        let st = file.metadata()?;
        verify(st.is_file() && owned(&st) && st.nlink() == 1)?;
        Ok(file)
    }

    fn read_record(&self) -> io::Result<Vec<u8>> {
        let mut data = Vec::new();
        self.file(RECORD, OFlags::RDONLY)?
            .take(MAX_RECORD + 1)
            .read_to_end(&mut data)?;
        verify(data.len() as u64 <= MAX_RECORD)?;
        Ok(data)
    }

    fn entry_inode(&self, name: &str) -> io::Result<u64> {
        let st = statat(&self.folder, name, AtFlags::SYMLINK_NOFOLLOW)?;
        verify(
            FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
                && st.st_uid == getuid().as_raw()
                && st.st_nlink == 1,
        )?;
        Ok(st.st_ino)
    }
}

#[pymethods]
impl VmDirectory {
    #[new]
    fn new(active: PathBuf, session: String) -> io::Result<Self> {
        verify(lowercase_hex(&session, 32))?;
        let active = directory(CWD, &active)?;
        let folder = directory(&active, session.as_str())?;
        let st = folder.metadata()?;
        Ok(Self {
            active,
            folder,
            session,
            device: st.dev(),
            inode: st.ino(),
        })
    }

    fn record<'py>(&self, py: Python<'py>) -> io::Result<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, &self.read_record()?))
    }

    fn save(&self, data: &[u8], nonce: &str) -> io::Result<()> {
        verify(lowercase_hex(nonce, 12) && data.len() as u64 <= MAX_RECORD)?;
        self.check()?;
        let name = format!(".{RECORD}.{nonce}");
        let mut file = self.file(&name, OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY)?;
        let result = file.write_all(data).and_then(|_| {
            self.check()?;
            Ok(renameat(&self.folder, name.as_str(), &self.folder, RECORD)?)
        });
        if result.is_err() {
            let _ = unlinkat(&self.folder, name.as_str(), AtFlags::empty());
        }
        result
    }

    fn create_disk(&self, size: u64) -> io::Result<()> {
        self.check()?;
        self.file("work.raw", OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY)?
            .set_len(size)
    }

    /// The caller immediately takes ownership via os.fdopen.
    fn open_log(&self) -> io::Result<i32> {
        self.check()?;
        let log = self.file("boot.log", OFlags::CREATE | OFlags::WRONLY | OFlags::APPEND)?;
        Ok(log.into_raw_fd())
    }

    fn remove(&self, signed_record: &[u8]) -> io::Result<()> {
        self.check()?;
        let mut entries = Vec::new();
        let mut record_inode = None;
        for entry in Dir::read_from(&self.folder)? {
            let entry = entry?;
            let name = entry.file_name().to_str().map_err(|_| refused())?;
            match name {
                "." | ".." => continue,
                RECORD => record_inode = Some(self.entry_inode(name)?),
                _ => {
                    verify(WORK_FILES.contains(&name) || name.starts_with(".instance.json."))?;
                    entries.push((name.to_owned(), self.entry_inode(name)?));
                }
            }
        }
        // Reject the whole operation before removing anything when a single
        // entry is unexpected, shared, or replaced during process recovery.
        let record_inode = record_inode.ok_or_else(refused)?;
        verify(self.read_record()? == signed_record)?;
        self.check()?;
        for (name, inode) in entries {
            verify(self.entry_inode(&name)? == inode)?;
            unlinkat(&self.folder, name, AtFlags::empty())?;
        }
        self.check()?;
        verify(self.entry_inode(RECORD)? == record_inode && self.read_record()? == signed_record)?;
        unlinkat(&self.folder, RECORD, AtFlags::empty())?;
        unlinkat(&self.active, self.session.as_str(), AtFlags::REMOVEDIR)?;
        Ok(())
    }
}

type Stamp = (u64, u64, u64, i128, i128);

#[pyfunction]
fn vm_image_stamp(path: PathBuf) -> io::Result<Option<Stamp>> {
    let st = symlink_metadata(path)?;
    if !st.is_file() || !owned(&st) || st.mode() & 0o022 != 0 || st.nlink() != 1 {
        return Ok(None);
    }
    let ns = |s: i64, n: i64| i128::from(s) * 1_000_000_000 + i128::from(n);
    Ok(Some((
        st.dev(),
        st.ino(),
        st.size(),
        ns(st.mtime(), st.mtime_nsec()),
        ns(st.ctime(), st.ctime_nsec()),
    )))
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<VmDirectory>()?;
    module.add_function(wrap_pyfunction!(vm_image_stamp, module)?)
}
