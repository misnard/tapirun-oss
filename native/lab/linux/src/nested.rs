//! Exercise the real PID 1, QEMU arguments and attestation of the VM driver.
//! Both images and both block devices are in RAM in the disposable Linux VM.
#[path = "../../../src/vm/boot/policy.rs"]
mod policy;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::{fs::PermissionsExt, process::CommandExt};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, sync_channel};
use std::{
    fs, thread,
    time::{Duration, Instant},
};

/// Early userspace for the test image, before handing PID 1 to tapirun-guest.
pub fn inner(cmdline: &str) -> Result<()> {
    ensure!(fs::read_to_string("/tapirun-inner")? == "disposable\n");
    ensure!(
        cmdline
            .split_whitespace()
            .any(|k| k == "stackbrd-channel=virtio")
    );
    ensure!(
        cmdline
            .split_whitespace()
            .any(|k| matches!(k, "stackbrd=new" | "stackbrd=restore"))
    );
    for module in [
        "virtio",
        "virtio_ring",
        "virtio_pci_modern_dev",
        "virtio_pci_legacy_dev",
        "virtio_pci",
        "virtio_console",
        "virtio-rng",
        "virtio_blk",
    ] {
        crate::guest::load_module(module)?;
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while !Path::new("/dev/vda").exists() || !Path::new("/dev/vdb").exists() {
        ensure!(Instant::now() < deadline, "no test disks");
        thread::sleep(Duration::from_millis(20));
    }
    let mount = |args: &[&str]| -> Result<()> {
        ensure!(
            Command::new("/bin/busybox")
                .env_clear()
                .arg("mount")
                .args(args)
                .status()?
                .success(),
            "mount {args:?}"
        );
        Ok(())
    };
    mount(&[
        "-t",
        "ext4",
        "-o",
        "ro,nosuid,nodev",
        "/dev/vda",
        "/newroot",
    ])?;
    mount(&[
        "-t",
        "tmpfs",
        "-o",
        "mode=755,nosuid,nodev,size=8m",
        "tmpfs",
        "/newroot/run",
    ])?;
    for dir in ["/proc", "/sys", "/dev"] {
        mount(&["--move", dir, &format!("/newroot{dir}")])?;
    }
    let pid1 = "/newroot/run/tapirun-guest";
    fs::copy("/tapirun-guest", pid1)?;
    fs::set_permissions(pid1, fs::Permissions::from_mode(0o555))?;
    Err(Command::new("/bin/busybox")
        .env_clear()
        .args([
            "switch_root",
            "/newroot",
            "/run/tapirun-guest",
            "--stackbrd-init-v1",
        ])
        .exec()
        .into())
}

type Frame = (Value, Vec<u8>);
fn frame(input: &mut impl BufRead) -> Result<Frame> {
    let mut line = String::new();
    input.take(65536).read_line(&mut line)?;
    ensure!(
        line.ends_with('\n'),
        "guest channel closed or header too long"
    );
    let header: Value = serde_json::from_str(&line)?;
    let mut data = Vec::new();
    if matches!(header["type"].as_str(), Some("stdout" | "stderr" | "file")) {
        let n = header["size"]
            .as_u64()
            .filter(|n| *n <= 65536)
            .context("oversized guest frame")?;
        data.resize(n as usize, 0);
        input.read_exact(&mut data)?;
    }
    Ok((header, data))
}

pub struct Compute {
    child: Child,
    tx: ChildStdin,
    rx: Receiver<Result<Frame>>,
    boot_id: String,
    samples: u32,
    during_android: u32,
}
impl Drop for Compute {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const SHA: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
impl Compute {
    fn start(mode: &str) -> Result<Self> {
        let args = policy::vm_kvm_args("/vm".into(), "aarch64", 1, 1024, 1800, mode)
            .context("invalid topology")?;
        let mut child = Command::new("/usr/bin/qemu-system-aarch64")
            .args(args)
            .current_dir("/vm")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("QEMU")?;
        let tx = child.stdin.take().context("QEMU stdin")?;
        let mut input = BufReader::new(child.stdout.take().context("QEMU stdout")?);
        let (sender, rx) = sync_channel(2);
        thread::spawn(move || {
            loop {
                let next = frame(&mut input);
                let stop = next.is_err();
                if sender.send(next).is_err() || stop {
                    break;
                }
            }
        });
        let mut q = Self {
            child,
            tx,
            rx,
            boot_id: String::new(),
            samples: 0,
            during_android: 0,
        };
        let hello = q
            .expect("hello")
            .with_context(|| format!("KVM boot {mode}"))?
            .0;
        ensure!(
            policy::vm_attest(&serde_json::to_vec(&hello)?, "aarch64", (1, 1024, 1)),
            "invalid attestation {hello}"
        );
        q.boot_id = hello["boot_id"]
            .as_str()
            .filter(|s| s.len() == 36)
            .context("boot id")?
            .to_owned();
        println!("KVM {mode} attested {hello}");
        q.check_id()?;
        Ok(q)
    }
    fn expect(&self, kind: &str) -> Result<Frame> {
        let frame = self
            .rx
            .recv_timeout(Duration::from_secs(20))
            .with_context(|| format!("no {kind}"))??;
        ensure!(frame.0["type"] == kind, "wanted {kind}, got {}", frame.0);
        Ok(frame)
    }
    fn check_id(&mut self) -> Result<()> {
        let request = json!({"op":"exec","argv":["/bin/busybox","id","-u"],"cwd":"/work","env":{},"stdin_size":0,"timeout_seconds":5,"output_limit":4096});
        writeln!(self.tx, "{request}")?;
        self.expect("started")?;
        let mut stdout = Vec::new();
        while stdout.len() < 5 {
            stdout.extend(self.expect("stdout")?.1);
        }
        ensure!(stdout == b"1000\n", "unexpected guest identity");
        let (exit, _) = self.expect("exit")?;
        ensure!(
            exit["code"] == 0
                && exit["timed_out"] == false
                && exit["cancelled"] == false
                && exit["truncated"] == false,
            "{exit}"
        );
        Ok(())
    }
    pub fn verify() -> Result<Self> {
        ensure!(kvm_ioctls::Kvm::new()?.get_api_version() == 12);
        fs::File::create_new("/vm/root.raw")?.set_len(64 << 20)?;
        fs::File::create_new("/vm/work.raw")?.set_len(1 << 30)?;
        ensure!(
            Command::new("/usr/sbin/mkfs.ext4")
                .args(["-Fq", "-m", "0", "-d", "/guest-root", "/vm/root.raw"])
                .status()?
                .success(),
            "test root"
        );
        let mut q = Self::start("new")?;
        let id = q.boot_id.clone();
        let put = json!({"op":"put","path":"/work/fixture","size":3,"sha256":SHA});
        writeln!(q.tx, "{put}")?;
        q.expect("accept")?;
        q.tx.write_all(b"abc")?;
        q.verified()?;
        q.finish()?;
        let mut q = Self::start("restore")?;
        ensure!(q.boot_id != id, "stale boot");
        let get = json!({"op":"get","path":"/work/fixture"});
        writeln!(q.tx, "{get}")?;
        ensure!(q.expect("file")?.1 == b"abc", "incorrect persisted file");
        q.verified()?;
        println!("KVM PASS fresh boot, uid 1000, file digest, restore");
        Ok(q)
    }
    fn verified(&self) -> Result<()> {
        let (v, _) = self.expect("ok")?;
        ensure!(v["size"] == 3 && v["sha256"] == SHA, "file integrity");
        Ok(())
    }
    pub fn probe(&mut self, profile: &Path) -> Result<()> {
        let mut testing = false;
        for file in fs::read_dir(profile.join("results"))? {
            let path = file?.path().join("receipt.json");
            if !path.is_file() {
                continue;
            }
            let r: Value = serde_json::from_slice(&fs::read(path)?)?;
            testing |= r["provider"] == "android" && r["phase"] == "testing";
        }
        self.check_id()?;
        self.samples += 1;
        if testing {
            self.during_android += 1;
        }
        Ok(())
    }
    pub fn finish(mut self) -> Result<()> {
        writeln!(self.tx, "{}", json!({"op":"stop"}))?;
        self.expect("stopped")?;
        println!(
            "KVM stopped. {} successful probes, {} during Android testing",
            self.samples, self.during_android
        );
        if self.during_android > 0 {
            println!("KVM ANDROID OVERLAP PASS");
        }
        Ok(())
    }
}
