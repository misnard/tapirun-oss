//! Run trusted local tools with no Tapirun credentials, bounded lifetime,
//! disconnected stdin and a process group owned by this invocation.
use crate::{Error, Result, interrupted};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Pid, Signal, kill_process_group};
use std::env;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{ChildStdout, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

pub fn run(command: &mut Command, seconds: u64) -> Result<ExitStatus> {
    execute(command.stdin(Stdio::null()), seconds, None)
}

/// Stream stdout to a private file, limiting the bytes written even if the
/// remote build fails to terminate or produces an oversized archive.
pub fn capture(
    command: &mut Command,
    seconds: u64,
    output: &File,
    max_bytes: u64,
) -> Result<ExitStatus> {
    exchange(command, seconds, Stdio::null(), output, max_bytes)
}

pub fn exchange(
    command: &mut Command,
    seconds: u64,
    input: Stdio,
    output: &File,
    max_bytes: u64,
) -> Result<ExitStatus> {
    execute(
        command.stdin(input).stdout(Stdio::piped()),
        seconds,
        Some((output, max_bytes)),
    )
}

fn check_deadline(deadline: Instant) -> Result<()> {
    interrupted()?;
    if Instant::now() >= deadline {
        return Err(Error::bad("tool_timeout", "Tool timed out."));
    }
    Ok(())
}

fn stream(
    mut pipe: ChildStdout,
    mut out: &File,
    mut remaining: u64,
    deadline: Instant,
) -> Result<()> {
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 50_000_000,
    };
    let mut buffer = vec![0; 128 * 1024];
    loop {
        check_deadline(deadline)?;
        match poll(&mut [PollFd::new(&pipe, PollFlags::IN)], Some(&timeout)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => continue,
            Err(err) => return Err(io::Error::from(err).into()),
            Ok(_) => {}
        }
        let count = match pipe.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        remaining = remaining.checked_sub(count as u64).ok_or_else(|| {
            Error::bad(
                "archive_too_large",
                "Remote build exceeds the upload limit.",
            )
        })?;
        out.write_all(&buffer[..count])?;
    }
}

fn execute(
    command: &mut Command,
    seconds: u64,
    capture: Option<(&File, u64)>,
) -> Result<ExitStatus> {
    for (name, _) in env::vars_os() {
        if name.as_encoded_bytes().starts_with(b"IOS_REPLAY_")
            || name.as_encoded_bytes().starts_with(b"TAPIRUN_")
        {
            command.env_remove(name);
        }
    }
    interrupted()?;
    let mut child = command.process_group(0).spawn()?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let status = (|| {
        if let Some((output, limit)) = capture {
            let pipe = child.stdout.take().expect("piped build command");
            stream(pipe, output, limit, deadline)?;
        }
        loop {
            check_deadline(deadline)?;
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    })();
    if status.is_err() {
        // The unreaped child leads a private group, including build scripts.
        let _ = kill_process_group(Pid::from_child(&child), Signal::KILL);
        let _ = child.kill();
        let _ = child.wait();
    }
    interrupted()?;
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_stream_rejects_excess_and_stops_the_process() {
        let out = tempfile::tempfile().unwrap();
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "printf '123456789'; exec /bin/sleep 120"]);
        let error = capture(&mut command, 5, &out, 8).unwrap_err();
        assert_eq!(error.code, "archive_too_large");
        assert!(out.metadata().unwrap().len() <= 8);
    }
}
