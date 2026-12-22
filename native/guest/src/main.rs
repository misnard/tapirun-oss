//! Linux PID 1 and its single-use, unprivileged children.
#![forbid(unsafe_code)]

#[cfg(any(target_os = "linux", test))]
mod files;
#[cfg(target_os = "linux")]
mod init;
#[cfg(any(target_os = "linux", test))]
mod streams;
#[cfg(any(target_os = "linux", test))]
mod wire;
#[cfg(target_os = "linux")]
mod worker;

#[cfg(any(target_os = "linux", test))]
use std::io::{self, Write};
use std::process::ExitCode;

#[cfg(target_os = "linux")]
const WORKER: u32 = 1000;
#[cfg(any(target_os = "linux", test))]
const CHUNK: usize = 65536;
#[cfg(any(target_os = "linux", test))]
const LIMIT: usize = 16 * 1024 * 1024;

#[cfg(any(target_os = "linux", test))]
fn invalid() -> io::Error {
    io::Error::from(io::ErrorKind::InvalidInput)
}

#[cfg(any(target_os = "linux", test))]
fn send(output: &mut impl Write, data: serde_json::Value) -> io::Result<()> {
    serde_json::to_writer(&mut *output, &data)?;
    output.write_all(b"\n")?;
    output.flush()
}

#[cfg(target_os = "linux")]
fn run() -> io::Result<()> {
    use rustix::process::{Pid, getegid, geteuid, getpid, getppid};
    let args: Vec<_> = std::env::args().skip(1).collect();
    if getpid() == Pid::INIT && geteuid().is_root() && args == ["--stackbrd-init-v1"] {
        return init::supervise();
    }
    if getppid() != Some(Pid::INIT) {
        return Err(invalid());
    }
    if args == ["--worker"] && geteuid().is_root() {
        return worker::launch();
    }
    if geteuid().as_raw() != WORKER || getegid().as_raw() != WORKER {
        return Err(invalid());
    }
    files::run(
        std::path::Path::new("/work"),
        WORKER,
        &args,
        &mut io::stdin().lock(),
        &mut io::stdout().lock(),
    )
}

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    match run() {
        Ok(()) => return ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Guest: {error}");
            if rustix::process::getpid() == rustix::process::Pid::INIT {
                // A failed boot must not trigger a restart loop. Closing
                // the stream tells the host to dispose of the guest.
                loop {
                    std::thread::park();
                }
            }
        }
    }
    ExitCode::from(70)
}
