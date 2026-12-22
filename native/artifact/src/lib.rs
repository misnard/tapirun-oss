//! Resumable local artifact storage shared by the CLI and the Python extension.
#![forbid(unsafe_code)]

use rustix::fs::{AtFlags, FlockOperation, Mode, OFlags, flock};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Shared bounds for signed-off mobile missions. Direct installs and source
/// builds have separate admission policies.
pub const MOBILE_UPLOAD_MIB: u64 = 256;
pub const MOBILE_EXPANDED_MIB: u64 = 1024;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Protocol(&'static str, &'static str, u16),
}
use Error::Protocol;
type Result<T> = std::result::Result<T, Error>;

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<Errno> for Error {
    fn from(err: Errno) -> Self {
        Self::Io(err.into())
    }
}

pub fn checksum(file: &mut File) -> io::Result<String> {
    let mut sha = Sha256::new();
    let mut block = vec![0; 256 * 1024];
    file.rewind()?;
    loop {
        match file.read(&mut block) {
            Ok(0) => break,
            Ok(n) => sha.update(&block[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(hex(&sha.finalize()))
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut text, "{byte:02x}").unwrap();
    }
    text
}

pub fn read_file(path: &Path) -> io::Result<File> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = File::from(rustix::fs::open(path, flags, Mode::empty())?);
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a regular file.",
        ));
    }
    Ok(file)
}

pub fn matches_file(path: &Path, size: u64, sha: &str) -> io::Result<bool> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() != size {
        return Ok(false);
    }
    Ok(checksum(&mut read_file(path)?)? == sha)
}

/// Only the disk offset is persistent. Recheck the whole file before publishing,
/// including any prefix written by a different version of the client.
pub struct Partial {
    dir: File,
    temp: String,
    dest: OsString,
    file: File,
    size: u64,
    offset: u64,
}

impl Partial {
    pub fn open(dest: &Path, id: &str, size: u64) -> Result<Self> {
        if id.len() != 32
            || !id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(Protocol("invalid_path", "Invalid artifact ID.", 400));
        }
        let name =
            dest.file_name()
                .ok_or(Protocol("invalid_path", "Expected an output file.", 400))?;
        let temp = format!(".tapirun-{id}.part");
        if name
            .as_encoded_bytes()
            .eq_ignore_ascii_case(temp.as_bytes())
        {
            return Err(Protocol("invalid_path", "Reserved download name.", 400));
        }
        let dir = File::open(
            dest.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?;
        let flags =
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let mut file = File::from(rustix::fs::openat(
            &dir,
            &temp,
            flags,
            Mode::RUSR | Mode::WUSR,
        )?);
        if let Err(e) = flock(&file, FlockOperation::NonBlockingLockExclusive) {
            if e == Errno::AGAIN {
                return Err(Protocol(
                    "busy",
                    "A download for this object is already running.",
                    409,
                ));
            }
            return Err(e.into());
        }
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.uid() != rustix::process::getuid().as_raw()
            || meta.nlink() != 1
            || meta.mode() & 0o077 != 0
        {
            return Err(Protocol(
                "private_file",
                "Check partial download ownership and permissions.",
                409,
            ));
        }
        let offset = file.seek(io::SeekFrom::End(0))?;
        if offset > size {
            return Err(Protocol(
                "invalid_partial",
                "Check the partial download size.",
                409,
            ));
        }
        Ok(Self {
            dir,
            temp,
            dest: name.into(),
            file,
            size,
            offset,
        })
    }

    pub fn offset(&self) -> u64 {
        self.offset
    }

    pub fn check_range(&self, status: u16, range: Option<&str>) -> Result<()> {
        if self.offset > 0 && self.offset < self.size {
            let expected = format!("bytes {}-{}/{}", self.offset, self.size - 1, self.size);
            if status != 206 || range != Some(&expected) {
                return Err(Protocol(
                    "bad_range",
                    "The server returned a different byte range.",
                    502,
                ));
            }
        }
        Ok(())
    }

    pub fn append(&mut self, data: &[u8]) -> Result<()> {
        if data.len() as u64 > self.size - self.offset {
            return Err(Protocol(
                "bad_length",
                "Object exceeded its advertised length.",
                502,
            ));
        }
        self.file.write_all(data)?;
        self.offset += data.len() as u64;
        Ok(())
    }

    pub fn publish(mut self, sha: &str) -> Result<()> {
        if self.offset != self.size {
            return Err(Protocol(
                "incomplete_download",
                "Repeat this download to continue.",
                502,
            ));
        }
        self.file.sync_all()?;
        let actual = checksum(&mut self.file)?;
        let meta = self.file.metadata()?;
        let current = rustix::fs::statat(&self.dir, &self.temp, AtFlags::SYMLINK_NOFOLLOW)?;
        if meta.dev() != current.st_dev as u64
            || meta.ino() != current.st_ino as u64
            || meta.nlink() != 1
            || meta.len() != self.size
        {
            return Err(Protocol("file_changed", "Partial download changed.", 409));
        }
        if actual != sha {
            rustix::fs::unlinkat(&self.dir, &self.temp, AtFlags::empty())?;
            return Err(Protocol(
                "hash_mismatch",
                "Object failed verification. Download again.",
                502,
            ));
        }
        // Never replace a destination that appeared while the download was running.
        rustix::fs::linkat(
            &self.dir,
            &self.temp,
            &self.dir,
            &self.dest,
            AtFlags::empty(),
        )?;
        rustix::fs::unlinkat(&self.dir, &self.temp, AtFlags::empty())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn only_a_verified_prefix_can_be_published() {
        let root = tempfile::tempdir().unwrap();
        let dest = root.path().join("proof");
        let mut first = Partial::open(&dest, ID, 5).unwrap();
        first.append(b"ba").unwrap();
        assert!(matches!(
            first.publish(""),
            Err(Protocol("incomplete_download", _, _))
        ));
        let mut next = Partial::open(&dest, ID, 5).unwrap();
        assert_eq!(next.offset(), 2);
        next.check_range(206, Some("bytes 2-4/5")).unwrap();
        next.append(b"llo").unwrap();
        let sha = hex(&Sha256::digest(b"hello"));
        assert!(matches!(
            next.publish(&sha),
            Err(Protocol("hash_mismatch", _, _))
        ));
        assert!(!dest.exists());
        let mut fresh = Partial::open(&dest, ID, 5).unwrap();
        assert_eq!(fresh.offset(), 0);
        fresh.append(b"hello").unwrap();
        fresh.publish(&sha).unwrap();
        assert!(matches_file(&dest, 5, &sha).unwrap());
    }

    #[test]
    fn a_replaced_directory_cannot_redirect_publication() {
        let root = tempfile::tempdir().unwrap();
        let original = root.path().join("original");
        let path = root.path().join("out");
        fs::create_dir(&path).unwrap();
        let mut file = Partial::open(&path.join("proof"), ID, 3).unwrap();
        fs::rename(&path, &original).unwrap();
        fs::create_dir(&path).unwrap();
        file.append(b"abc").unwrap();
        file.publish(&hex(&Sha256::digest(b"abc"))).unwrap();
        assert_eq!(fs::read(original.join("proof")).unwrap(), b"abc");
        assert_eq!(fs::read_dir(path).unwrap().count(), 0);
    }
}
