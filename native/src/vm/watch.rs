//! KVM launch monitor. The only child PID comes directly from fork in the
//! single-threaded, isolated launcher. Never pass a recovered PID here.

#[cfg(target_os = "linux")]
use pyo3::prelude::*;
use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::{Errno, retry_on_intr};
use rustix::process::{Pid, Signal, WaitOptions, getppid, waitpid};
use std::io;
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

fn monitor(parent: Pid, child: Pid, input: &impl AsFd) -> io::Result<i32> {
    // When supported, keep a kernel reference to the exact process too.
    #[cfg(target_os = "linux")]
    let handle = {
        use rustix::process::{PidfdFlags, pidfd_open};
        match pidfd_open(child, PidfdFlags::empty()) {
            Ok(fd) => Some(fd),
            Err(Errno::NOSYS | Errno::PERM | Errno::SRCH) => None,
            Err(e) => return Err(e.into()),
        }
    };
    let signal = |sig| {
        #[cfg(target_os = "linux")]
        if let Some(fd) = &handle {
            return rustix::process::pidfd_send_signal(fd, sig);
        }
        // The launcher alone can reap this direct child. Its PID stays
        // reserved until waitpid succeeds, including if it just exited.
        rustix::process::kill_process(child, sig)
    };
    let mut stop_after = None;
    let interval = rustix::event::Timespec {
        tv_sec: 0,
        tv_nsec: 100_000_000,
    };
    loop {
        // Also checks parentage before sending *any* signal. ECHILD refuses
        // supervision even when the parent or input pipe is already gone.
        if let Some((_, status)) = retry_on_intr(|| waitpid(Some(child), WaitOptions::NOHANG))? {
            return Ok(i32::from(
                stop_after.is_none() && status.exit_status() != Some(0),
            ));
        }
        if let Some(until) = stop_after {
            if Instant::now() >= until {
                signal(Signal::KILL)?;
                retry_on_intr(|| waitpid(Some(child), WaitOptions::empty()))?;
                return Ok(0);
            }
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        // Poll HUP and ERR only. QEMU must receive every input byte.
        let mut fds = [PollFd::new(input, PollFlags::HUP | PollFlags::ERR)];
        if getppid() == Some(parent) {
            match poll(&mut fds, Some(&interval)) {
                Ok(0) | Err(Errno::INTR) => continue,
                Ok(_) => (),
                Err(error) => return Err(error.into()),
            }
        }
        signal(Signal::TERM)?;
        stop_after = Some(Instant::now() + Duration::from_millis(750));
    }
}

#[cfg(target_os = "linux")]
#[pyfunction]
fn vm_kvm_supervisor(parent: i32) -> bool {
    parent > 1
        && !rustix::process::geteuid().is_root()
        && getppid() == Pid::from_raw(parent)
        && rustix::thread::set_name(c"tapirun-kvm").is_ok()
}

#[cfg(target_os = "linux")]
#[pyfunction]
fn vm_kvm_bind(supervisor: i32) -> bool {
    supervisor > 1
        && rustix::process::set_parent_process_death_signal(Some(Signal::KILL)).is_ok()
        && getppid() == Pid::from_raw(supervisor)
}

#[cfg(target_os = "linux")]
#[pyfunction]
fn vm_kvm_watch(py: Python<'_>, parent: i32, child: i32) -> PyResult<i32> {
    if parent <= 1 || child <= 1 {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "Invalid launch PID",
        ));
    }
    let parent = Pid::from_raw(parent).expect("positive parent PID");
    let child = Pid::from_raw(child).expect("positive child PID");
    Ok(py.detach(|| monitor(parent, child, &io::stdin()))?)
}

#[cfg(target_os = "linux")]
pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(vm_kvm_supervisor, module)?)?;
    module.add_function(wrap_pyfunction!(vm_kvm_bind, module)?)?;
    module.add_function(wrap_pyfunction!(vm_kvm_watch, module)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::process::{Command, Stdio};

    #[test]
    fn child_status_without_consuming_input() {
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        writer.write_all(b"guest").unwrap();
        for (program, expected) in [("/usr/bin/true", 0), ("/usr/bin/false", 1)] {
            let mut child = Command::new(program).spawn().unwrap();
            let pid = Pid::from_child(&child);
            assert_eq!(monitor(getppid().unwrap(), pid, &reader).unwrap(), expected);
            assert_eq!(
                child.wait().unwrap_err().raw_os_error(),
                Some(Errno::CHILD.raw_os_error())
            );
            assert!(monitor(getppid().unwrap(), pid, &reader).is_err());
        }
        let mut data = [0; 5];
        reader.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"guest");
    }

    #[test]
    fn worker_pipe_loss_reaps_only_live_child() {
        let mut producer = Command::new("/usr/bin/true")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let pipe = producer.stdout.take().unwrap();
        producer.wait().unwrap();
        let mut child = Command::new("/bin/sleep").arg("3").spawn().unwrap();
        let pid = Pid::from_child(&child);
        let start = Instant::now();
        assert_eq!(monitor(getppid().unwrap(), pid, &pipe).unwrap(), 0);
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(
            child.wait().unwrap_err().raw_os_error(),
            Some(Errno::CHILD.raw_os_error())
        );
    }
}
