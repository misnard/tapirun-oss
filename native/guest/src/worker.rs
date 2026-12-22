//! PID 1 starts only its own trusted binary with an empty environment. The
//! worker installs confinement before any user-selected executable or loader.
use super::{
    WORKER,
    init::BINARY,
    invalid, send, streams,
    wire::{Execution, MAX_HEADER},
};
use rustix::fs::{Mode, OFlags, open, openat};
use rustix::io::{Errno, retry_on_intr};
use rustix::process::{
    Gid, Pid, PidfdFlags, Resource, Rlimit, Uid, WaitOptions, fchdir, pidfd_open, setrlimit,
    setsid, wait,
};
use rustix::thread::{set_no_new_privs, set_thread_gid, set_thread_groups, set_thread_uid};
use serde_json::json;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn change_directory(cwd: &str) -> io::Result<()> {
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let mut folder = open("/work", flags, Mode::empty())?;
    if cwd != "/work" {
        for part in cwd.strip_prefix("/work/").ok_or_else(invalid)?.split('/') {
            if matches!(part, "" | "." | "..") {
                return Err(invalid());
            }
            folder = openat(&folder, part, flags, Mode::empty())?;
        }
    }
    Ok(fchdir(folder)?)
}

fn prepare(control: &mut UnixStream) -> io::Result<()> {
    let mut reader = BufReader::new(&*control);
    let mut header = Vec::new();
    (&mut reader)
        .take(MAX_HEADER)
        .read_until(b'\n', &mut header)?;
    let spec: Execution = serde_json::from_slice(&header)?;
    if !spec.valid() {
        return Err(invalid());
    }
    let mut input = tempfile::tempfile_in("/run")?;
    let size = io::copy(&mut reader.take(spec.stdin_size as u64), &mut input)?;
    if size != spec.stdin_size as u64 {
        return Err(invalid());
    }
    use std::os::fd::AsRawFd;
    let readonly = File::open(format!("/proc/self/fd/{}", input.as_raw_fd()))?;
    drop(input);
    setsid()?;
    fs::write("/sys/fs/cgroup/job/cgroup.procs", "0")?;
    for (resource, n) in [(Resource::Core, 0), (Resource::Nofile, 256)] {
        setrlimit(
            resource,
            Rlimit {
                current: Some(n),
                maximum: Some(n),
            },
        )?;
    }
    set_no_new_privs(true)?;
    set_thread_groups(&[])?;
    set_thread_gid(Gid::from_raw(WORKER))?;
    set_thread_uid(Uid::from_raw(WORKER))?;
    change_directory(&spec.cwd)?;
    let mut command = Command::new(&spec.argv[0]);
    command
        .args(&spec.argv[1..])
        .stdin(readonly)
        .env_clear()
        .env("HOME", "/work")
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C.UTF-8")
        .env("USER", "worker")
        .envs(&spec.env);
    // This duplicate is CLOEXEC. EOF after the ready byte means success.
    control.write_all(b"R")?;
    Err(command.exec())
}

pub fn launch() -> io::Result<()> {
    let mut control = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    if let Err(e) = prepare(&mut control) {
        control.write_all(b"E")?;
        return Err(e);
    }
    Ok(())
}

fn kill() -> io::Result<()> {
    fs::write("/sys/fs/cgroup/job/cgroup.kill", "1")
}

fn reap(child: &mut Child) -> io::Result<ExitStatus> {
    kill()?;
    let until = Instant::now() + Duration::from_secs(2);
    let mut status = None;
    while Instant::now() < until {
        if status.is_none() {
            status = child.try_wait()?;
        }
        if let Some(result) = status {
            // Descendants may have called setsid. Reap *all* adopted children,
            // including those in a different process group from PID 1.
            match retry_on_intr(|| wait(WaitOptions::NOHANG)) {
                Err(Errno::CHILD)
                    if fs::read_to_string("/sys/fs/cgroup/job/cgroup.events")?
                        .lines()
                        .any(|s| s == "populated 0") =>
                {
                    return Ok(result);
                }
                Err(Errno::CHILD) | Ok(None) => (),
                Ok(Some(_)) => continue,
                Err(err) => return Err(err.into()),
            }
        }
        thread::sleep(Duration::from_millis(5));
    }
    Err(io::Error::other("Cannot confirm descendant termination"))
}

fn handshake(mut control: UnixStream, spec: &Execution, data: &[u8]) -> io::Result<bool> {
    let timeout = Some(Duration::from_secs(3));
    control.set_read_timeout(timeout)?;
    control.set_write_timeout(timeout)?;
    serde_json::to_writer(&mut control, spec)?;
    control.write_all(b"\n")?;
    control.write_all(data)?;
    control.shutdown(Shutdown::Write)?;
    let mut reply = Vec::new();
    control.take(3).read_to_end(&mut reply)?;
    match reply.as_slice() {
        b"R" => Ok(true),
        b"E" | b"RE" => Ok(false),
        _ => Err(invalid()),
    }
}

pub fn execute(channel: &mut File, spec: &Execution, data: &[u8]) -> io::Result<()> {
    let (parent, worker) = UnixStream::pair()?;
    let mut child = match Command::new(BINARY)
        .arg("--worker")
        .env_clear()
        .stdin(OwnedFd::from(worker))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => return send(channel, json!({"type":"error","code":"exec_failed"})),
    };
    let result = (|| -> io::Result<Option<u8>> {
        if !handshake(parent, spec, data)? {
            return Ok(None);
        }
        let leader = pidfd_open(Pid::from_child(&child), PidfdFlags::empty())?;
        let input = channel.try_clone()?;
        let flags = streams::monitor(
            [
                input.as_fd(),
                leader.as_fd(),
                child.stdout.as_ref().ok_or_else(invalid)?.as_fd(),
                child.stderr.as_ref().ok_or_else(invalid)?.as_fd(),
            ],
            Duration::from_secs(spec.timeout_seconds),
            spec.output_limit,
            channel,
            kill,
        )?;
        Ok(Some(flags))
    })();
    let status = reap(&mut child)?;
    let Some(flags) = result? else {
        return send(channel, json!({"type":"error","code":"exec_failed"}));
    };
    let code = status
        .code()
        .unwrap_or_else(|| -status.signal().unwrap_or(1));
    send(
        channel,
        json!({
            "type":"exit","code":code,
            "timed_out": flags&streams::TIMED_OUT!=0,
            "cancelled": flags&streams::CANCELLED!=0,
            "truncated": flags&streams::TRUNCATED!=0,
        }),
    )
}
