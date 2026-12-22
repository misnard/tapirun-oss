//! Package exactly one iOS simulator app before starting a remote session.
//! Directory descriptors anchor the traversal. Never follow links within a build.
use crate::{Error, Result, interrupted};
use plist::Value;
use rustix::fs::{Dir, Mode, OFlags, open, openat};
use std::fs::File;
use std::io::{self, Cursor, Read, Seek, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

const MIB: u64 = 1024 * 1024;
pub const MAX_ARCHIVE: u64 = 512 * MIB;
const FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);

fn invalid() -> Error {
    Error::new(
        "invalid_app",
        "Expected a simulator .app with Info.plist, identifier and executable.",
        422,
    )
}

pub fn bundle_id(name: &str) -> bool {
    name.len() <= 255
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}

fn inspect(bytes: &[u8]) -> Result<String> {
    let plist = Value::from_reader(Cursor::new(bytes)).map_err(|_| invalid())?;
    let fields = plist.as_dictionary().ok_or_else(invalid)?;
    let executable = fields
        .get("CFBundleExecutable")
        .and_then(Value::as_string)
        .filter(|s| !matches!(*s, "" | "." | "..") && !s.contains('/'))
        .ok_or_else(invalid)?;
    if fields
        .get("CFBundlePackageType")
        .is_some_and(|v| v.as_string() != Some("APPL"))
    {
        return Err(invalid());
    }
    if fields.get("CFBundleSupportedPlatforms").is_some_and(|v| {
        !v.as_array().is_some_and(|items| {
            items
                .iter()
                .any(|s| s.as_string() == Some("iPhoneSimulator"))
        })
    }) {
        return Err(Error::new(
            "wrong_platform",
            "Build the .app for iOS Simulator.",
            422,
        ));
    }
    let id = fields
        .get("CFBundleIdentifier")
        .and_then(Value::as_string)
        .ok_or_else(invalid)?;
    if !bundle_id(id) || id.eq_ignore_ascii_case("dev.iosreplay.Driver.xctrunner") {
        return Err(Error::bad(
            "invalid_bundle",
            "Invalid or reserved application identifier.",
        ));
    }
    Ok(executable.to_owned())
}

struct Archive {
    zip: ZipWriter<File>,
    entries: usize,
    bytes: u64,
    executable: Option<String>,
    root_files: Vec<String>,
}

impl Archive {
    fn add(&mut self, dir: &File, prefix: &str, root: bool) -> Result<()> {
        for entry in Dir::read_from(dir).map_err(|_| invalid())? {
            interrupted()?;
            let entry = entry.map_err(|_| invalid())?;
            let name = entry.file_name().to_str().map_err(|_| invalid())?;
            if matches!(name, "." | "..") {
                continue;
            }
            let path = format!("{prefix}/{name}");
            if path.chars().count() > 1024 || path.contains(['\\', ':']) {
                return Err(invalid());
            }
            let file = File::from(openat(dir, name, FLAGS, Mode::empty()).map_err(|_| invalid())?);
            let meta = file.metadata()?;
            self.entries += 1;
            if meta.is_file() {
                self.bytes = self.bytes.saturating_add(meta.len());
            }
            if self.entries > 40_000 || self.bytes > 1024 * MIB {
                return Err(Error::new(
                    "product_too_large",
                    "App exceeds 1 GiB or 40,000 entries.",
                    413,
                ));
            }
            let opts =
                SimpleFileOptions::default().unix_permissions(meta.permissions().mode() & 0o777);
            if meta.is_dir() {
                self.zip
                    .add_directory(&path, opts)
                    .map_err(io::Error::from)?;
                self.add(&file, &path, false)?;
            } else if meta.is_file() {
                self.zip
                    .start_file(
                        &path,
                        opts.compression_method(CompressionMethod::Deflated)
                            .compression_level(Some(2)),
                    )
                    .map_err(io::Error::from)?;
                let mut reader = file.take(meta.len() + 1);
                if root && name == "Info.plist" {
                    if meta.len() > 4 * MIB {
                        return Err(invalid());
                    }
                    let mut data = Vec::new();
                    reader.read_to_end(&mut data)?;
                    if data.len() as u64 != meta.len() {
                        return Err(invalid());
                    }
                    self.executable = Some(inspect(&data)?);
                    self.zip.write_all(&data)?;
                } else if io::copy(&mut reader, &mut self.zip)? != meta.len() {
                    return Err(invalid());
                }
                if root {
                    self.root_files.push(name.to_owned());
                }
            } else {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

pub fn archive(path: &Path) -> Result<File> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(invalid)?;
    let dir =
        File::from(open(path, FLAGS | OFlags::DIRECTORY, Mode::empty()).map_err(|_| invalid())?);
    let mut app = Archive {
        zip: ZipWriter::new(tempfile::tempfile()?),
        entries: 0,
        bytes: 0,
        executable: None,
        root_files: Vec::new(),
    };
    app.add(&dir, name, true)?;
    if !app
        .root_files
        .contains(&app.executable.ok_or_else(invalid)?)
    {
        return Err(invalid());
    }
    let mut file = app.zip.finish().map_err(io::Error::from)?;
    file.rewind()?;
    Ok(file)
}
