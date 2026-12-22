//! PID 1 of a disposable, offline Linux initramfs. Never run on the host.
//! No external disk, shares or network interface. Only the guest loopback.
#[cfg(target_os = "linux")]
mod guest;
#[cfg(target_os = "linux")]
mod nested;
#[cfg(target_os = "linux")]
fn main() {
    assert_eq!(std::process::id(), 1);
    assert_eq!(
        std::fs::read_to_string("/tapirun-lab").as_deref().ok(),
        Some("disposable\n")
    );
    guest::boot()
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("This binary is the init process of the isolated Linux acceptance image.")
}
