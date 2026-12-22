//! The launch, not an HTTP argument, identifies the process to diagnose.
//! Raw host crash reports and logs from unrelated processes are never returned.
use super::*;
use std::fs;
use std::io::{BufRead, BufReader, SeekFrom};
use tapirun_artifact::read_file;

// Keep only the tail of startup diagnostics on the owning host. The
// controller can expose a category and a session identifier, never host
// paths, ADB keys or raw process output. The proof uploader only sees files/.
fn disk_requirements(text: &str) -> Option<(u64, u64)> {
    let number = |s: &str| {
        s.split_ascii_whitespace()
            .next()?
            .parse::<f64>()
            .ok()
            .filter(|n| n.is_finite() && *n > 0. && *n < 1e10)
    };
    for line in text.lines() {
        if let Some((_, info)) = line.split_once("available:")
            && let Some((before, after)) = info.rsplit_once(", need ")
            && let (Some(free), Some(required)) = (number(before), number(after))
            && before.contains(" mb")
            && after.contains(" mb")
            && free < required
        {
            return Some((free.floor() as u64, required.ceil() as u64));
        }
    }
    None
}

fn startup_tail(dir: &Path, name: &str) -> Result<Vec<u8>> {
    use std::os::unix::fs::MetadataExt;
    const LIMIT: u64 = 64 << 10;
    let work = dir.join("work");
    if work.is_symlink() {
        return Err(mismatch());
    }
    let mut input = read_file(&work.join(name))?;
    let info = input.metadata()?;
    if info.nlink() != 1 || info.uid() != rustix::process::getuid().as_raw() {
        return Err(mismatch());
    }
    input.seek(SeekFrom::Start(info.len().saturating_sub(LIMIT)))?;
    let mut tail = Vec::new();
    input.take(LIMIT).read_to_end(&mut tail)?;
    if !tail.is_empty() {
        let dest = dir.join("startup");
        private_dir(&dest)?;
        let mut file = tempfile::NamedTempFile::new_in(&dest)?;
        std::io::Write::write_all(&mut file, &tail)?;
        file.as_file().sync_all()?;
        file.persist_noclobber(dest.join(name))
            .map_err(|e| e.error)?;
    }
    Ok(tail)
}

pub(super) fn startup(dir: &Path, provider: &str, mut error: Error) -> Error {
    let logs: &[&str] = match provider {
        "android" => &["emulator.log", "adb.log"],
        "ios" => &["xctest-0.log", "xctest-1.log"],
        _ => return error,
    };
    let mut available = false;
    for name in logs {
        let Ok(bytes) = startup_tail(dir, name) else {
            continue;
        };
        if bytes.is_empty() {
            continue;
        }
        available = true;
        if *name == "emulator.log" && error.code == "emulator_start" {
            let text = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
            if [
                "not enough space",
                "not enough disk",
                "insufficient disk",
                "no space left on device",
            ]
            .iter()
            .any(|m| text.contains(m))
            {
                error = Error::new(
                    "disk_full",
                    "Not enough disk space on the Android host to create the private emulator.",
                    507,
                );
                if let Some((free, required)) = disk_requirements(&text) {
                    error.message.push_str(&format!(
                        " Emulator reports {free} MB available and {required} MB required."
                    ));
                }
            }
        }
    }
    if available
        && let Some(sid) = dir
            .file_name()
            .and_then(|v| v.to_str())
            .filter(|v| crate::session_id(v).is_ok())
    {
        error
            .message
            .push_str(&format!(" See results/{sid}/startup/ on the device host."));
    }
    error
}

pub(super) fn lines(text: &str, limit: usize) -> Value {
    let mut at = text.len().saturating_sub(128 * 1024);
    while !text.is_char_boundary(at) {
        at += 1
    }
    let mut items = text[at..]
        .trim()
        .lines()
        .rev()
        .take(limit)
        .collect::<Vec<_>>();
    items.reverse();
    json!(items)
}
fn tail(path: &Path) -> String {
    let read = || -> std::io::Result<String> {
        let mut f = read_file(path)?;
        let start = f.metadata()?.len().saturating_sub(64 * 1024);
        f.seek(SeekFrom::Start(start))?;
        let mut buf = Vec::new();
        f.take(64 * 1024).read_to_end(&mut buf)?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    };
    read().unwrap_or_default()
}
fn report(file: &Path, udid: &str, bundle: &str, pid: u32, since: f64) -> Option<Value> {
    let file = read_file(file).ok()?;
    let meta = file.metadata().ok()?;
    if meta.len() > (16 << 20)
        || meta
            .modified()
            .ok()?
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_secs_f64()
            < since - 1.
    {
        return None;
    }
    let mut reader = BufReader::new(file);
    let mut header = String::new();
    (&mut reader).take(16 << 10).read_line(&mut header).ok()?;
    if !header.contains(bundle) {
        return None;
    }
    let data: Value = serde_json::from_reader(reader.take(16 << 20)).ok()?;
    if data["pid"] != pid
        || data["coalitionName"] != format!("com.apple.CoreSimulator.SimDevice.{udid}")
        || data["bundleInfo"]["CFBundleIdentifier"] != bundle
    {
        return None;
    }
    let compact = |v: &Value| v.as_str().map(|s| s.chars().take(420).collect::<String>());
    Some(
        json!({"source":"ips","type":compact(&data["exception"]["type"]),"signal":compact(&data["exception"]["signal"]),
        "reason":compact(&data["termination"]["indicator"]),"time":compact(&data["captureTime"])}),
    )
}
pub(super) struct Launch {
    pub stdout: PathBuf,
    pub stderr: PathBuf,
    pub started: f64,
}
impl Launch {
    pub fn new(work: &Path) -> Result<Self> {
        let dir = work.join(id()?);
        private_dir(&dir)?;
        Ok(Self {
            stdout: dir.join("stdout"),
            stderr: dir.join("stderr"),
            started: now(),
        })
    }
    #[allow(clippy::too_many_arguments)]
    pub fn logs(
        &self,
        udid: &str,
        bundle: &str,
        pid: u32,
        running: bool,
        reports: Option<&Path>,
        limit: usize,
        extra: Option<&str>,
    ) -> Value {
        let stderr = tail(&self.stderr);
        let mut crash = None;
        if !running {
            if let Some(dir) = reports.filter(|d| !d.is_symlink())
                && let Ok(entries) = fs::read_dir(dir)
            {
                crash = entries
                    .flatten()
                    .filter(|e| {
                        e.path().extension().is_some_and(|s| s == "ips")
                            && e.file_type().is_ok_and(|t| t.is_file())
                    })
                    .find_map(|e| report(&e.path(), udid, bundle, pid, self.started));
            }
            if crash.is_none() {
                let lower = stderr.to_ascii_lowercase();
                if [
                    "fatal error:",
                    "assertion failed:",
                    "terminating app due to uncaught exception",
                    "exc_bad_access",
                    "sigabrt",
                ]
                .iter()
                .any(|s| lower.contains(s))
                {
                    crash = Some(
                        json!({"source":"stderr","reason":"Fatal diagnostic followed by process exit"}),
                    );
                }
            }
        }
        let state = if running {
            "running"
        } else if crash.is_some() {
            "crashed"
        } else {
            "unexpected_exit"
        };
        let text = format!(
            "{}\n{stderr}\n{}",
            tail(&self.stdout),
            extra.unwrap_or_default()
        );
        json!({"pid":pid,"bundle":bundle,"state":state,"crash":crash,"lines":lines(&text,limit)})
    }
}
pub(super) fn android_state(events: &str, bundle: &str, pid: u32, running: bool) -> Value {
    let regex =
        regex::Regex::new(r"\b(am_crash|am_anr|am_kill)\s*:\s*\[(\d+),(\d+),([^,]+),-?\d+,(.*)\]")
            .unwrap();
    let mut revoked = false;
    for row in events.lines().rev() {
        let Some(v) = regex.captures(row) else {
            continue;
        };
        if &v[4] != bundle
            || v[if &v[1] == "am_crash" { 2 } else { 3 }]
                .parse::<u32>()
                .ok()
                != Some(pid)
        {
            continue;
        }
        if &v[1] == "am_kill" {
            revoked |= v[5].split(',').next() == Some("permissions revoked");
            continue;
        }
        let anr = &v[1] == "am_anr";
        return json!({"bundle":bundle,"pid":pid,"state":if anr{"anr"}else{"crashed"},
            "crash":{"source":"logcat","type":if anr{"ANR"}else{"Android crash"},"reason":v[5].chars().take(420).collect::<String>()}});
    }
    if revoked {
        return json!({"bundle":bundle,"pid":pid,"state":"stopped","stop_reason":"permission_revoked","crash":null});
    }
    json!({"bundle":bundle,"pid":pid,"state":if running{"running"}else{"unexpected_exit"},"crash":null})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_boot_retains_a_bounded_private_tail_without_uploading_it() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("a".repeat(32));
        let work = dir.join("work");
        fs::create_dir_all(&work).unwrap();
        let mut bytes = vec![b'x'; 89 << 10];
        bytes.extend_from_slice(b"ERROR Not enough space to create userdata partition. Available: 6472.69 MB at Local details, need 7372.80 MB.");
        fs::write(work.join("emulator.log"), &bytes).unwrap();
        let secret = tmp.path().join("unrelated");
        fs::write(&secret, b"private").unwrap();
        symlink(&secret, work.join("adb.log")).unwrap();
        let error = startup(
            &dir,
            "android",
            Error::new("emulator_start", "Early exit.", 502),
        );
        assert_eq!(error.code, "disk_full");
        assert!(!error.message.contains("Local details"));
        assert!(
            error
                .message
                .contains("6472 MB available and 7373 MB required")
        );
        assert_eq!(disk_requirements("available: NaN mb, need 65 mb"), None);
        assert!(error.message.contains("/startup/"));
        fs::remove_dir_all(&work).unwrap();
        let path = dir.join("startup/emulator.log");
        assert_eq!(fs::read(&path).unwrap(), bytes[bytes.len() - (64 << 10)..]);
        assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o077, 0);
        assert!(!dir.join("startup/adb.log").exists());
        assert!(!dir.join("files").exists());
        assert_eq!(fs::read(secret).unwrap(), b"private");
    }
    #[test]
    fn android_termination_matches_rc14() {
        for (events, state) in [
            (
                "am_kill : [0,42,demo.app,0,permissions revoked,12]",
                "stopped",
            ),
            (
                "am_kill : [0,12,demo.app,0,permissions revoked,12]",
                "unexpected_exit",
            ),
            (
                "am_kill : [0,42,demo2app,0,permissions revoked,12]",
                "unexpected_exit",
            ),
            (
                "am_kill : [0,42,demo.app,0,low memory,12]",
                "unexpected_exit",
            ),
            (
                "am_crash: [42,0,demo.app,0,IllegalStateException]\nam_kill : [0,42,demo.app,0,permissions revoked,12]",
                "crashed",
            ),
            (
                "am_anr : [0,42,demo.app,0,Input dispatching timed out]",
                "anr",
            ),
            (
                "am_anr : [42,0,demo.app,0,Input dispatching timed out]",
                "unexpected_exit",
            ),
        ] {
            let v = android_state(events, "demo.app", 42, false);
            assert_eq!(v["state"], state);
            assert_eq!(v["stop_reason"] == "permission_revoked", state == "stopped");
        }
    }
    #[test]
    fn ips_filters_rc14_and_fatal_requires_exit() {
        let temp = tempfile::tempdir().unwrap();
        let launch = Launch::new(temp.path()).unwrap();
        let app = "demo.app";
        assert_eq!(
            launch.logs("abc", app, 321, false, None, 100, None)["state"],
            "unexpected_exit"
        );
        fs::write(&launch.stderr, "Sample\nFatal error: deliberate test\n").unwrap();
        let data = launch.logs("abc", app, 321, false, None, 1, None);
        assert_eq!(data["state"], "crashed");
        assert_eq!(data["lines"], json!(["Fatal error: deliberate test"]));
        assert_eq!(
            launch.logs("abc", app, 321, true, None, 1, None)["state"],
            "running"
        );
        let body = json!({"pid":321,"coalitionName":"com.apple.CoreSimulator.SimDevice.abc","bundleInfo":{"CFBundleIdentifier":app},
            "exception":{"signal":"SIGTRAP"},"other":"secret"});
        let file = temp.path().join("test.ips");
        fs::write(&file, format!("{app}\n{body}")).unwrap();
        let hit = report(&file, "abc", app, 321, 0.).unwrap();
        assert_eq!(hit["signal"], "SIGTRAP");
        assert!(!hit.to_string().contains("secret"));
        assert!(report(&file, "def", app, 321, 0.).is_none());
        assert!(report(&file, "abc", app, 123, 0.).is_none());
        assert!(report(&file, "abc", "other", 321, 0.).is_none());
        assert!(report(&file, "abc", app, 321, now() + 3.).is_none());
    }
}
