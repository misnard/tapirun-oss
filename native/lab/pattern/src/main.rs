#[cfg(target_os = "ios")]
mod ios;
#[cfg(target_os = "ios")]
fn main() {
    ios::start()
}
#[cfg(not(target_os = "ios"))]
fn main() {
    eprintln!("Use the native activity on Android or the iOS simulator app.");
}
