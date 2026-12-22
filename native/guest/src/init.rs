//! PID 1 accepts a single host connection for the entire life of this boot.
use super::{
    WORKER, invalid, send,
    wire::{self, Request},
    worker,
};
use nix::sys::socket::{
    AddressFamily, Backlog, SockFlag, SockType, VsockAddr, accept4, bind, getpeername, listen,
    socket,
};
use rustix::fs::{Mode, OFlags};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt, chown};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

pub const BINARY: &str = "/run/tapirun-guest";
const GROUP: &str = "/sys/fs/cgroup/job";

fn system(program: &str, args: &[&str]) -> io::Result<()> {
    let status = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!("{program}: {status}")));
    }
    Ok(())
}

fn text(path: &str) -> io::Result<String> {
    Ok(fs::read_to_string(path)?.trim().to_owned())
}

fn number(path: &str) -> io::Result<u64> {
    text(path)?.parse().map_err(|_| invalid())
}

fn memory() -> io::Result<u64> {
    text("/proc/meminfo")?
        .split_whitespace()
        .nth(1)
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())
}

fn initialize(cmdline: &str) -> io::Result<()> {
    let mut modes = cmdline
        .split_whitespace()
        .filter_map(|s| s.strip_prefix("stackbrd="));
    let mode = modes.next().ok_or_else(invalid)?;
    if !matches!(mode, "new" | "restore")
        || modes.next().is_some()
        || !text("/proc/mounts")?
            .lines()
            .any(|line| line.starts_with("/dev/vda / ext4 ro,"))
        || !fs::metadata("/dev/vdb")?.file_type().is_block_device()
    {
        return Err(invalid());
    }
    rustix::process::umask(Mode::from_raw_mode(0o077));
    rustix::thread::set_thread_groups(&[])?;
    system(
        "/usr/bin/mount",
        &["-o", "remount,hidepid=2,nosuid,noexec,nodev", "/proc"],
    )?;
    system(
        "/usr/bin/mount",
        &[
            "-t",
            "tmpfs",
            "-o",
            "mode=1777,nosuid,nodev,size=96m",
            "tmpfs",
            "/tmp",
        ],
    )?;
    system(
        "/usr/bin/mount",
        &["-t", "cgroup2", "none", "/sys/fs/cgroup"],
    )?;
    fs::write("/sys/fs/cgroup/cgroup.subtree_control", "+memory +pids")?;
    fs::create_dir(GROUP)?;
    fs::write("/sys/fs/cgroup/job/pids.max", "128")?;
    fs::write(
        "/sys/fs/cgroup/job/memory.max",
        (memory()? * 768).to_string(),
    )?;
    fs::write("/sys/fs/cgroup/job/memory.oom.group", "1")?;
    if mode == "new" {
        system("/usr/sbin/mkfs.ext4", &["-Fq", "-m", "0", "/dev/vdb"])?;
    }
    system(
        "/usr/bin/mount",
        &["-t", "ext4", "-o", "nosuid,nodev", "/dev/vdb", "/work"],
    )?;
    chown("/work", Some(WORKER), Some(WORKER))?;
    fs::set_permissions("/work", fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn report() -> io::Result<Value> {
    let passwd = text("/etc/passwd")?;
    let account = passwd
        .lines()
        .find(|line| line.starts_with("worker:"))
        .ok_or_else(invalid)?;
    let uid: u32 = account
        .split(':')
        .nth(2)
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    let mounts = text("/proc/mounts")?;
    let mounts: Vec<_> = mounts
        .lines()
        .map(|row| row.split_whitespace().take(4).collect::<Vec<_>>())
        .collect();
    let mut links = Vec::new();
    for entry in fs::read_dir("/sys/class/net")? {
        links.push(entry?.file_name().into_string().map_err(|_| invalid())?);
    }
    links.sort();
    let cpus = text("/proc/cpuinfo")?
        .lines()
        .filter(|s| s.starts_with("processor"))
        .count();
    Ok(json!({
        "type":"hello","protocol":1,"boot_id":text("/proc/sys/kernel/random/boot_id")?,
        "kernel":text("/proc/sys/kernel/osrelease")?,"arch":std::env::consts::ARCH,
        "worker":uid,"pids":number("/sys/fs/cgroup/job/pids.max")?,
        "cgroup_kill":Path::new("/sys/fs/cgroup/job/cgroup.kill").is_file(),
        "memory_kib":memory()?,"cpus":cpus,"disk_bytes":number("/sys/class/block/vdb/size")?*512,
        "mounts":mounts,"links":links,
    }))
}

fn serial() -> io::Result<File> {
    for _ in 0..250 {
        if let Ok(ports) = fs::read_dir("/sys/class/virtio-ports") {
            for entry in ports {
                let port = entry?;
                if !port.file_name().as_encoded_bytes().starts_with(b"vport")
                    || fs::read_to_string(port.path().join("name"))
                        .ok()
                        .is_none_or(|s| s.trim() != "stackbrd.guest")
                {
                    continue;
                }
                let path = Path::new("/dev").join(port.file_name());
                if !path.exists() {
                    continue;
                }
                let file = File::from(rustix::fs::open(
                    path,
                    OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                    Mode::empty(),
                )?);
                if !file.metadata()?.file_type().is_char_device() {
                    return Err(invalid());
                }
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
                return Ok(file);
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    Err(io::ErrorKind::TimedOut.into())
}

fn connect(cmdline: &str) -> io::Result<File> {
    if cmdline
        .split_whitespace()
        .any(|s| s == "stackbrd-channel=virtio")
    {
        return serial();
    }
    let listener = socket(
        AddressFamily::Vsock,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC,
        None,
    )?;
    bind(
        listener.as_raw_fd(),
        &VsockAddr::new(nix::libc::VMADDR_CID_ANY, 4050),
    )?;
    listen(&listener, Backlog::new(1)?)?;
    let fd = accept4(&listener, SockFlag::SOCK_CLOEXEC)?;
    if getpeername::<VsockAddr>(fd.as_raw_fd())?.cid() != nix::libc::VMADDR_CID_HOST {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(File::from(fd))
}

fn transfer(reader: &BufReader<File>, channel: &File, args: &[&str]) -> io::Result<()> {
    // The host waits for acceptance before sending the file. A pipelined
    // body cannot be safely handed to a separate unprivileged process.
    if !reader.buffer().is_empty() {
        return Err(invalid());
    }
    let status = Command::new(BINARY)
        .args(args)
        .env_clear()
        .uid(WORKER)
        .gid(WORKER)
        .stdin(channel.try_clone()?)
        .stdout(channel.try_clone()?)
        .status()?;
    if !status.success() {
        return Err(io::Error::other("Incomplete file frame"));
    }
    Ok(())
}

pub fn supervise() -> io::Result<()> {
    let cmdline = text("/proc/cmdline")?;
    initialize(&cmdline)?;
    let mut channel = connect(&cmdline)?;
    let mut reader = BufReader::new(channel.try_clone()?);
    send(&mut channel, report()?)?;
    while let Some(request) = wire::request(&mut reader)? {
        match request {
            Request::Exec(spec) => {
                let mut data = vec![0; spec.stdin_size];
                reader.read_exact(&mut data)?;
                worker::execute(&mut channel, &spec, &data)?;
            }
            Request::Put { path, size, sha256 } => transfer(
                &reader,
                &channel,
                &["put", &path, &size.to_string(), &sha256],
            )?,
            Request::Get { path } => transfer(&reader, &channel, &["get", &path])?,
            Request::Stop => {
                system("/usr/bin/umount", &["/work"])?;
                send(&mut channel, json!({"type":"stopped"}))?;
                break;
            }
        }
    }
    // The host monitor owns shutdown. Never panic the kernel by exiting PID 1.
    loop {
        thread::park();
    }
}
