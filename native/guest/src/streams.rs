//! PID 1 owns waitpid and cgroup cleanup. A pidfd signals the leader's exit
//! even when descendants keep the stdout or stderr pipe open.
use super::{CHUNK, send};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::{Errno, read, retry_on_intr};
use serde_json::json;
use std::io::{self, Write};
use std::os::fd::BorrowedFd;
use std::time::{Duration, Instant};

pub(super) const TIMED_OUT: u8 = 1;
pub(super) const CANCELLED: u8 = 2;
pub(super) const TRUNCATED: u8 = 4;
const INTERVAL: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 30_000_000,
};

pub(super) fn monitor(
    fds: [BorrowedFd<'_>; 4],
    timeout: Duration,
    mut remaining: usize,
    out: &mut impl Write,
    mut kill: impl FnMut() -> io::Result<()>,
) -> io::Result<u8> {
    send(out, json!({"type":"started"}))?;
    let mut buffer = vec![0; CHUNK];
    let deadline = Instant::now() + timeout;
    let mut active = [true; 4];
    let mut status = 0;
    while active[1..].contains(&true) {
        if active[1] && Instant::now() >= deadline {
            status |= TIMED_OUT;
            kill()?;
            active[1] = false;
        }
        let mut events = Vec::with_capacity(4);
        for (i, fd) in fds.iter().enumerate() {
            if active[i] {
                events.push(PollFd::new(fd, PollFlags::IN));
            }
        }
        match poll(&mut events, Some(&INTERVAL)) {
            Ok(0) | Err(Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
            Ok(_) => (),
        }
        let mut ready = events.iter();
        for (i, enabled) in active.into_iter().enumerate() {
            if !enabled
                || ready
                    .next()
                    .expect("active poll target")
                    .revents()
                    .is_empty()
            {
                continue;
            }
            if i == 0 {
                let mut byte = [0];
                if retry_on_intr(|| read(fds[i], &mut byte))? != 1 || byte[0] != 3 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                status |= CANCELLED;
            }
            if i < 2 {
                if active[1] {
                    kill()?;
                    active[1] = false;
                }
                continue;
            }
            let n = retry_on_intr(|| read(fds[i], &mut buffer[..]))?;
            if n == 0 {
                active[i] = false;
                continue;
            }
            let count = n.min(remaining);
            if count != n {
                status |= TRUNCATED;
            }
            if count > 0 {
                let kind = if i == 2 { "stdout" } else { "stderr" };
                send(out, json!({"type":kind,"size":count}))?;
                out.write_all(&buffer[..count])?;
                out.flush()?;
                remaining -= count;
            }
        }
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    fn simulate(control: &[u8], exited: bool, timeout: Duration) -> io::Result<(u8, Vec<u8>)> {
        let (control_fd, mut interrupt) = UnixStream::pair()?;
        let (leader, mut notification) = UnixStream::pair()?;
        let (stdout, mut out) = UnixStream::pair()?;
        let (stderr, mut err) = UnixStream::pair()?;
        interrupt.write_all(control)?;
        if exited {
            notification.write_all(b"x")?;
        }
        out.write_all(b"o\0")?;
        err.write_all(b"err")?;
        drop((out, err));
        let mut output = vec![];
        let mut kills = 0;
        let status = monitor(
            [
                control_fd.as_fd(),
                leader.as_fd(),
                stdout.as_fd(),
                stderr.as_fd(),
            ],
            timeout,
            4,
            &mut output,
            || {
                kills += 1;
                Ok(())
            },
        )?;
        assert_eq!(kills, 1);
        Ok((status, output))
    }

    #[test]
    fn preserves_binary_and_truncates_shared_output() {
        let (status, data) = simulate(b"", true, Duration::from_secs(3)).unwrap();
        assert_eq!(status, TRUNCATED);
        assert!(data.starts_with(b"{\"type\":\"started\"}\n"));
        assert!(data.windows(2).any(|s| s == b"o\0"));
        assert!(data.ends_with(b"er"));
    }

    #[test]
    fn cancellation_and_deadline_kill_once_and_drain() {
        assert_eq!(
            simulate(b"\x03", false, Duration::from_secs(1)).unwrap().0,
            CANCELLED | TRUNCATED
        );
        assert_eq!(
            simulate(b"", false, Duration::ZERO).unwrap().0,
            TIMED_OUT | TRUNCATED
        );
        assert!(simulate(b"x", false, Duration::from_secs(1)).is_err());
    }
}
