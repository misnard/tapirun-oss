//! Shared iOS and Android accounting and execution. All device effects go through
//! the existing session drivers, which enforce ownership on every operation.
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, open, openat, statat};
use rustix::io::Errno;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pyo3::import_exception!(ios_replay.common, ReplayError);

#[derive(Default)]
struct Usage {
    bytes: u64,
    pinned: HashSet<(u64, u64)>,
}

impl Usage {
    fn regular(&mut self, device: u64, inode: u64, links: u64, bytes: u64) {
        if links <= 1 || self.pinned.insert((device, inode)) {
            self.bytes = self.bytes.saturating_add(bytes);
        }
    }

    /// Keep a descriptor for each ancestor, never traverse links, and tolerate
    /// XCTest removing transient result bundles between listing and stat.
    // Stat integer widths differ between Darwin, x86 Linux and arm64 Linux.
    #[allow(clippy::unnecessary_cast)]
    fn walk(
        &mut self,
        folder: &Path,
        dir: Dir,
        excluded: Option<&Path>,
        allocated: bool,
    ) -> io::Result<()> {
        let mut stack = vec![(folder.to_owned(), dir)];
        while let Some((folder, dir)) = stack.last_mut() {
            let Some(entry) = dir.read() else {
                stack.pop();
                continue;
            };
            let item = match entry {
                Ok(item) => item,
                Err(Errno::NOENT) => continue,
                Err(e) => return Err(e.into()),
            };
            let name = item.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            let fd = dir.fd()?;
            let metadata = match statat(fd, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(info) => info,
                Err(Errno::NOENT) => continue,
                Err(e) => return Err(e.into()),
            };
            match FileType::from_raw_mode(metadata.st_mode) {
                FileType::Directory => {
                    let child = folder.join(OsStr::from_bytes(name.to_bytes()));
                    if Some(child.as_path()) == excluded {
                        continue;
                    }
                    match openat(fd, name, DIRECTORY, Mode::empty()) {
                        Ok(child_fd) => stack.push((child, Dir::new(child_fd)?)),
                        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => continue,
                        Err(e) => return Err(e.into()),
                    }
                }
                FileType::RegularFile if allocated => {
                    // Android disk images are sparse. POSIX st_blocks is in 512-byte units.
                    self.bytes = self
                        .bytes
                        .saturating_add((metadata.st_blocks as u64).saturating_mul(512));
                }
                FileType::RegularFile => self.regular(
                    metadata.st_dev as u64,
                    metadata.st_ino,
                    metadata.st_nlink as u64,
                    metadata.st_size as u64,
                ),
                _ => {}
            }
        }
        Ok(())
    }
}

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

#[pyfunction]
fn session_usage(
    py: Python<'_>,
    folder: PathBuf,
    streams: Vec<PathBuf>,
    excluded: Option<PathBuf>,
    allocated: bool,
) -> io::Result<u64> {
    py.detach(move || {
        let mut usage = Usage::default();
        match open(&folder, DIRECTORY, Mode::empty()) {
            Ok(fd) => usage.walk(&folder, Dir::new(fd)?, excluded.as_deref(), allocated)?,
            Err(Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        for path in streams {
            if excluded.as_ref().is_some_and(|home| path.starts_with(home)) {
                continue;
            }
            match path.symlink_metadata() {
                Ok(info) if info.is_file() => {
                    usage.regular(info.dev(), info.ino(), info.nlink(), info.len())
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(usage.bytes)
    })
}

#[pyfunction]
fn mobile_action<'py>(
    session: &Bound<'py, PyAny>,
    step: &Bound<'py, PyAny>,
    start: f64,
    wall: f64,
) -> PyResult<Bound<'py, PyAny>> {
    let recorder = session.getattr("recorder")?;
    if recorder.is_truthy()? {
        if recorder
            .getattr("elapsed")?
            .ge(session.getattr("record_limit")?)?
        {
            return Err(ReplayError::new_err((
                "recording_limit",
                "Stop the recording before continuing.",
                409,
            )));
        }
        let index = recorder.getattr("event_index")?.extract::<usize>()?;
        let events = session.getattr("journal")?.getattr("events")?;
        let end = events.len()?;
        if end.saturating_sub(index) >= 200 {
            let mut steps = 0;
            for i in index..end {
                if events.get_item(i)?.contains("step")? {
                    steps += 1;
                    if steps >= 200 {
                        return Err(ReplayError::new_err((
                            "step_limit",
                            "Stop this recording after 200 actions.",
                            409,
                        )));
                    }
                }
            }
        }
    }
    session.call_method0("require_ready")?;
    let data = session.call_method1("perform", (step,))?;
    session.call_method1("record_action", (step, data, start, wall))
}

#[pyfunction]
fn mobile_replay<'py>(
    session: &Bound<'py, PyAny>,
    plan: &Bound<'py, PyAny>,
    options: &Bound<'py, PyAny>,
    sleep: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let app = session.call_method0("current")?.getattr("bundle")?;
    let scenario = plan.getattr("scenario")?;
    let expected = scenario.getattr("bundle")?;
    if expected.is_truthy()? && !expected.eq(app)? {
        return Err(ReplayError::new_err((
            "wrong_application",
            "Launch the scenario's app first.",
            409,
        )));
    }
    let preserve = plan.getattr("preserve_delays")?.is_truthy()?;
    let pace = plan.getattr("pace_ms")?.extract::<u32>()?;
    let mut index = 0;
    session.call_method1("start_recording", (options,))?;
    let mut replay = || -> PyResult<()> {
        for step in scenario.getattr("steps")?.try_iter()? {
            index += 1;
            let step = step?;
            let milliseconds = if preserve {
                step.getattr("pause_ms")?.extract::<u32>()?.min(30_000)
            } else if step.getattr("op")?.eq("wait")? {
                0
            } else {
                pace
            };
            let delay = f64::from(milliseconds) / 1000.;
            let elapsed = session
                .getattr("recorder")?
                .getattr("elapsed")?
                .extract::<f64>()?;
            if elapsed + delay >= session.getattr("record_limit")?.extract::<f64>()? {
                return Err(ReplayError::new_err((
                    "recording_limit",
                    "Scenario exceeds recording limit.",
                    409,
                )));
            }
            sleep.call1((delay,))?;
            session.call_method0("check_space")?;
            session.call_method1("action", (step,))?;
        }
        sleep.call1((0.9,))?;
        Ok(())
    };
    if let Err(error) = replay() {
        let py = session.py();
        if error.is_instance_of::<PyException>(py) {
            session.call_method1("_replay_failed", (index, error.value(py)))?;
        }
        return Err(error);
    }
    session.call_method0("stop_recording")
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(session_usage, module)?)?;
    module.add_function(wrap_pyfunction!(mobile_action, module)?)?;
    module.add_function(wrap_pyfunction!(mobile_replay, module)?)?;
    Ok(())
}
