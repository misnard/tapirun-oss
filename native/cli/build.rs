//! The historical signed wheel builder archives native/ and src/ only.
//! Complete checkouts and standalone source kits already include the assets.
use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rustc-check-cfg=cfg(tapirun_embedded_kit)");
    println!("cargo:rerun-if-env-changed=TAPIRUN_RELEASE_ASSETS");
    println!("cargo:rerun-if-env-changed=TAPIRUN_EMBEDDED_SENTIERS");
    println!("cargo:rerun-if-changed=build.rs");
    let root = env::var_os("TAPIRUN_RELEASE_ASSETS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."));
    let root = root.canonicalize().expect("missing source assets");
    println!("cargo:rustc-env=TAPIRUN_SOURCE_ROOT={}", root.display());
    if env::var_os("TAPIRUN_EMBEDDED_SENTIERS").is_some() {
        for key in [
            "TAPIRUN_SENTIERS_IOS_SHA256",
            "TAPIRUN_SENTIERS_ANDROID_SHA256",
        ] {
            println!("cargo:rerun-if-env-changed={key}");
            let pin = env::var(key).expect("pin both demos in the signed kit");
            assert!(
                pin.len() == 64 && pin.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid {key}"
            );
        }
        println!("cargo:rustc-cfg=tapirun_embedded_kit");
    }
}
