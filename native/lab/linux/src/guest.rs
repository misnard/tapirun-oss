use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::ffi::CString;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
#[path = "visit.rs"]
mod visit;

fn check(i: i32) -> io::Result<i32> {
    if i < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(i)
    }
}
fn mount(name: &str, dest: &str) -> Result<()> {
    fs::create_dir_all(dest)?;
    let path = CString::new(dest)?;
    let driver = CString::new(name)?;
    // SAFETY: NUL-terminated strings are retained for the call. Each pseudo
    // filesystem uses its default options and lives only in the ramdisk.
    check(unsafe {
        libc::mount(
            driver.as_ptr(),
            path.as_ptr(),
            driver.as_ptr(),
            0,
            std::ptr::null(),
        )
    })?;
    Ok(())
}
fn loopback() -> Result<()> {
    // SAFETY: this is a fresh, owned fd and a zeroed Linux ifreq. Copy the
    // complete interface name with trailing NUL before the two ioctls.
    let socket =
        unsafe { OwnedFd::from_raw_fd(check(libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0))?) };
    let mut device: libc::ifreq = unsafe { std::mem::zeroed() };
    device.ifr_name[0] = b'l' as _;
    device.ifr_name[1] = b'o' as _;
    unsafe {
        check(libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCGIFFLAGS,
            &mut device,
        ))?;
        device.ifr_ifru.ifru_flags |= libc::IFF_UP as i16;
        check(libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFFLAGS, &device))?;
    }
    Ok(())
}
struct Bin {
    arch: &'static str,
    emulated: bool,
}
impl Bin {
    fn cmd(&self) -> Command {
        let exe = format!("/opt/{}/tapirun", self.arch);
        let mut command = if self.emulated {
            let mut c = Command::new("/usr/bin/qemu-x86_64-static");
            c.arg(exe);
            c
        } else {
            Command::new(exe)
        };
        command
            .env_clear()
            .env("PATH", "/empty")
            .env("HOME", "/home")
            .env("TMPDIR", "/tmp");
        command
    }
    fn cli(&self) -> Command {
        let mut c = self.cmd();
        c.args(["--json", "--local-profile", &format!("/home/{}", self.arch)]);
        c
    }
    fn call(&self, args: &[&str], ok: bool) -> Result<Value> {
        let r = self.cli().args(args).output()?;
        ensure!(
            r.status.success() == ok,
            "{} {args:?} {:?} {} {}",
            self.arch,
            r.status,
            String::from_utf8_lossy(&r.stdout),
            String::from_utf8_lossy(&r.stderr)
        );
        Ok(serde_json::from_slice(&r.stdout)?)
    }
    fn test(&self) -> Result<()> {
        let v = self.cmd().arg("--version").output()?;
        ensure!(v.status.success(), "{}", String::from_utf8_lossy(&v.stderr));
        println!(
            "{} {}",
            self.arch,
            String::from_utf8_lossy(&v.stdout).trim()
        );
        let agent = format!("/home/agent-{}", self.arch);
        fs::create_dir(&agent)?;
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o700))?;
        let preview = self.call(
            &[
                "setup",
                "--provider",
                "controller",
                "--preview",
                "--agent",
                "claude",
                "--agent-dir",
                &agent,
            ],
            true,
        )?;
        ensure!(
            preview["engine"] == "rust"
                && preview["agent"]["applied"] == false
                && preview["telemetry"] == false
        );
        let start = || {
            self.call(
                &[
                    "setup",
                    "--provider",
                    "controller",
                    "--agent",
                    "claude",
                    "--agent-dir",
                    &agent,
                    "--apply",
                ],
                true,
            )
        };
        let first = start()?;
        ensure!(first["agent"]["applied"] == true && first["url"] == start()?["url"]);
        let list = self.call(&["local", "status"], true)?;
        ensure!(list["running"] == true && list["capacity"]["sessions"] == json!([]));
        let mut child = self
            .cli()
            .args(["mcp", "--mobile"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut input = child.stdin.take().context("MCP stdin")?;
        for msg in [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"offline","version":"1"}}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        ] {
            writeln!(input, "{msg}")?;
        }
        drop(input);
        let result = child.wait_with_output()?;
        let text = String::from_utf8(result.stdout)?;
        let tools: Value = serde_json::from_str(text.lines().last().context("no tools")?)?;
        ensure!(
            result.status.success()
                && tools["result"]["tools"]
                    .as_array()
                    .is_some_and(|t| t.len() == 8),
            "MCP enumeration failed"
        );
        let diagnosis = self.call(&["doctor", "--local", "--provider", "android"], false)?;
        ensure!(diagnosis["error"]["code"].is_string());
        println!(
            "{} negative Android check {}",
            self.arch, diagnosis["error"]["code"]
        );
        ensure!(self.call(&["local", "uninstall"], true)?["removed"] == true);
        println!(
            "{} PASS fresh controller, idempotent install, Claude, 8 tools, status and uninstall",
            self.arch
        );
        Ok(())
    }
}
fn execute() -> Result<()> {
    loopback()?;
    println!("kernel {}", fs::read_to_string("/proc/version")?.trim());
    println!("KVM {}", Path::new("/dev/kvm").exists());
    let mut vm = None;
    if Path::new("/dev/kvm").exists() {
        let kvm = kvm_ioctls::Kvm::new()?;
        ensure!(kvm.get_api_version() == 12);
        vm = Some(kvm.create_vm()?);
        println!("KVM API 12, empty VM created");
    }
    for name in ["/tmp", "/home", "/empty"] {
        fs::create_dir_all(name)?;
    }
    let arm = Bin {
        arch: "arm64",
        emulated: false,
    };
    drop(vm);
    let mut compute = if Path::new("/vm/Image").exists() {
        Some(crate::nested::Compute::verify()?)
    } else {
        None
    };
    if Path::new("/identity.json").is_file() {
        team(&arm, compute.as_mut())?;
        if let Some(q) = compute {
            q.finish()?;
        }
        return Ok(());
    }
    if let Some(q) = compute {
        q.finish()?;
    }
    arm.test()?;
    enable_x86()?;
    Bin {
        arch: "amd64",
        emulated: true,
    }
    .test()?;
    Ok(())
}
fn enable_x86() -> Result<()> {
    let misc = "/proc/sys/fs/binfmt_misc";
    let ok=mount("binfmt_misc",misc).and_then(|_|{
        fs::write(format!("{misc}/register"),br":lab-x86:M::\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00\x3e\x00:\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff:/usr/bin/qemu-x86_64-static:")?;
        Ok(())
    });
    println!("binfmt {ok:?}");
    ok
}
fn forward(mut client: vsock::VsockStream, port: u16) -> Result<()> {
    use std::{net::TcpStream, time::Duration};
    let timeout = Some(Duration::from_secs(12));
    client.set_write_timeout(timeout)?;
    loop {
        let mut prefix = [0; 4];
        client.read_exact(&mut prefix)?;
        let count = u32::from_be_bytes(prefix) as usize;
        ensure!(count > 0 && count <= 4 << 20);
        let mut request = vec![0; count];
        client.read_exact(&mut request)?;
        let reply = if request.starts_with(b"\0LAB") {
            request
        } else {
            let mut local = TcpStream::connect(("127.0.0.1", port))?;
            local.set_read_timeout(timeout)?;
            local.set_write_timeout(timeout)?;
            local.write_all(&request)?;
            let mut data = Vec::new();
            local.take(32 << 20).read_to_end(&mut data)?;
            ensure!(data.len() < 32 << 20);
            data
        };
        client.write_all(&(reply.len() as u32).to_be_bytes())?;
        client.write_all(&reply)?;
    }
}
fn team(bin: &Bin, mut compute: Option<&mut crate::nested::Compute>) -> Result<()> {
    use std::{
        thread,
        time::{Duration, Instant},
    };
    let profile = Path::new("/home/arm64");
    let config: Value = serde_json::from_slice(&fs::read("/identity.json")?)?;
    fs::create_dir(profile)?;
    fs::set_permissions(profile, fs::Permissions::from_mode(0o700))?;
    for (name, data) in [
        ("local.json", config["profile"].to_string()),
        (
            "token",
            config["token"]
                .as_str()
                .context("missing token")?
                .to_owned(),
        ),
    ] {
        let path = profile.join(name);
        fs::write(&path, data)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    let setup = bin.call(&["setup"], true)?;
    let port = setup["url"]
        .as_str()
        .and_then(|s| s.strip_prefix("http://127.0.0.1:"))
        .context("loopback")?
        .parse::<u16>()?;
    let visit = if let Some(pin) = config["linux_key"].as_str() {
        enable_x86()?;
        let client = visit::Visit::install(pin)?;
        client.enroll(bin)?;
        if config["inventory_only"] == true {
            None
        } else {
            Some(client)
        }
    } else {
        None
    };
    let listener = vsock::VsockListener::bind_with_cid_port(vsock::VMADDR_CID_ANY, 48213)?;
    println!("TEAM READY");
    let mut visit = visit.map(|v| thread::spawn(move || v.exercise()));
    let mut verified = true;
    thread::spawn(move || {
        while let Ok((client, _)) = listener.accept() {
            thread::spawn(move || {
                if let Err(e) = forward(client, port) {
                    println!("Transport: {e}");
                }
            });
        }
    });
    let deadline = Instant::now() + Duration::from_secs(2400);
    let mut probe = Instant::now();
    while profile.join("listener.json").exists() {
        ensure!(Instant::now() < deadline, "controller timed out");
        if visit.as_ref().is_some_and(thread::JoinHandle::is_finished) {
            let result = visit
                .take()
                .unwrap()
                .join()
                .map_err(|_| anyhow::anyhow!("Linux test thread crashed"))?;
            match result {
                Ok(metrics) => println!("LINUX VISIT OK {metrics}"),
                Err(e) => {
                    println!("LINUX VISIT ERROR {e:#}");
                    verified = false
                }
            }
        }
        if let Some(q) = compute.as_deref_mut()
            && Instant::now() >= probe
        {
            q.probe(profile)?;
            probe = Instant::now() + Duration::from_millis(750);
        }
        thread::sleep(Duration::from_millis(250));
    }
    println!("TEAM OFFLINE");
    for file in fs::read_dir(profile.join("missions"))? {
        let path = file?.path();
        let Some(id) = path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| s.len() == 32)
        else {
            continue;
        };
        let review = bin.call(&["local", "review", id], true)?;
        ensure!(review["passed"] == true && review["clean"] == true && review["complete"] == true);
        println!(
            "OFFLINE REVIEW {id} {} verified artifacts",
            review["verified"]
        );
    }
    ensure!(verified && visit.is_none(), "first visit incomplete");
    Ok(())
}
pub fn load_module(name: &str) -> Result<()> {
    let file = fs::File::open(format!("/modules/{name}.ko"))?;
    // SAFETY: fd is borrowed during the call, options is an empty
    // NUL-terminated string. No module verification flags are changed.
    let rc = unsafe { libc::syscall(libc::SYS_finit_module, file.as_raw_fd(), c"".as_ptr(), 0) };
    if rc < 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("module {name}"));
    }
    Ok(())
}
pub fn boot() {
    mount("devtmpfs", "/dev").unwrap();
    mount("proc", "/proc").unwrap();
    mount("sysfs", "/sys").unwrap();
    let cmdline = fs::read_to_string("/proc/cmdline").unwrap();
    if Path::new("/tapirun-inner").exists() {
        crate::nested::inner(&cmdline).expect("temporary KVM initramfs");
        unreachable!();
    }
    assert!(
        cmdline
            .split_whitespace()
            .any(|k| k == "tapirun.disposable=1")
    );
    // On the Debian test kernel the console driver and binfmt support are
    // modules. The matching packages are verified before creating the image.
    if fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap()
        .contains("-cloud-arm64")
    {
        for name in [
            "virtio",
            "virtio_ring",
            "virtio_pci_modern_dev",
            "virtio_pci_legacy_dev",
            "virtio_pci",
            "virtio_console",
            "virtio-rng",
            "binfmt_misc",
            "vsock",
            "vmw_vsock_virtio_transport_common",
            "vmw_vsock_virtio_transport",
        ] {
            if let Err(e) = load_module(name) {
                eprintln!("{e:#}");
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if let Ok(tty) = fs::OpenOptions::new().write(true).open("/dev/hvc0") {
        // SAFETY: keep the original handle alive while replacing stdout and stderr.
        unsafe {
            libc::dup2(tty.as_raw_fd(), 1);
            libc::dup2(tty.as_raw_fd(), 2);
        }
    }
    let status = std::panic::catch_unwind(execute);
    println!("TAPIRUN-LAB {status:?}");
    let _ = io::stdout().flush();
    std::thread::sleep(std::time::Duration::from_millis(250));
    // SAFETY: the PID, sentinel file and kernel argument all identify this
    // standalone RAM-only test guest. No machine outside it receives a signal.
    unsafe {
        libc::reboot(libc::RB_POWER_OFF);
    }
}
