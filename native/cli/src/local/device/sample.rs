//! Build the unmodified examples from embedded sources or load the separately
//! packaged demo whose digest was pinned when the binary was built.
use super::*;
use std::fs;
use tapirun_artifact::{checksum, read_file};
pub(in crate::local) const BUNDLE: &str = "fr.sentiers.carnet";

macro_rules! example {
    ($file:literal) => {
        (
            $file,
            include_bytes!(concat!(env!("TAPIRUN_SOURCE_ROOT"), "/examples/", $file)).as_slice(),
        )
    };
}
const IOS: &[(&str, &[u8])] = &[
    example!("Sentiers/Landscape.swift"),
    example!("Sentiers/Sentiers.swift"),
];
const ANDROID: &[(&str, &[u8])] = &[
    example!("SentiersAndroid/settings.gradle"),
    example!("SentiersAndroid/gradle.properties"),
    example!("SentiersAndroid/app/build.gradle"),
    example!("SentiersAndroid/app/src/main/AndroidManifest.xml"),
    example!("SentiersAndroid/app/src/main/java/fr/sentiers/carnet/Landscape.kt"),
    example!("SentiersAndroid/app/src/main/java/fr/sentiers/carnet/MainActivity.kt"),
];
fn name(p: &str) -> &'static str {
    if p == "ios" {
        "Sentiers.zip"
    } else {
        "Sentiers.apk"
    }
}
fn expected(p: &str) -> Option<&'static str> {
    if p == "ios" {
        option_env!("TAPIRUN_SENTIERS_IOS_SHA256")
    } else {
        option_env!("TAPIRUN_SENTIERS_ANDROID_SHA256")
    }
}
fn source_id(p: &str) -> String {
    let files = if p == "ios" { IOS } else { ANDROID };
    let mut recipe = String::new();
    if p == "ios" {
        // Keep older simulator builds in their original cache. Those builds
        // only carried the linker's signature on the Mach-O executable.
        recipe.push_str("ios-simulator-adhoc-v1/");
    }
    for (name, data) in files {
        recipe.push_str(&format!("{name}/{}", digest(data)));
    }
    digest(recipe)
}
// The private wheel installer only installs executables. Extract approved
// samples once per profile into a content-addressed, owner-only directory.
#[cfg(tapirun_embedded_kit)]
fn embedded(root: &Path, p: &str, hash: &str) -> Result<(PathBuf, String)> {
    use std::io::Write;
    let bytes: &[u8] = match p {
        "ios" => include_bytes!(concat!(env!("TAPIRUN_EMBEDDED_SENTIERS"), "/Sentiers.zip")),
        "android" => include_bytes!(concat!(env!("TAPIRUN_EMBEDDED_SENTIERS"), "/Sentiers.apk")),
        _ => return Err(missing()),
    };
    let folder = root.join("cache").join(hash);
    private_dir(&folder)?;
    let path = folder.join(name(p));
    if !path.try_exists()? {
        let mut file = tempfile::NamedTempFile::new_in(&folder)?;
        file.write_all(bytes)?;
        if let Err(e) = file.persist_noclobber(&path)
            && e.error.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(e.error.into());
        }
    }
    if checksum(&mut read_file(&path)?)? != hash {
        return Err(conflict(
            "build_mismatch",
            "The installed demo failed verification.",
        ));
    }
    Ok((path, hash.into()))
}

#[cfg(all(test, tapirun_embedded_kit))]
#[test]
fn installed_demos_are_pinned_and_rechecked() {
    let temp = tempfile::tempdir().unwrap();
    for p in ["ios", "android"] {
        let hash = expected(p).unwrap();
        let (file, _) = embedded(temp.path(), p, hash).unwrap();
        assert_eq!(embedded(temp.path(), p, hash).unwrap().0, file);
        fs::write(file, b"tampered").unwrap();
        assert_eq!(
            embedded(temp.path(), p, hash).unwrap_err().code,
            "build_mismatch"
        );
    }
}

pub(in crate::local) fn resolve(root: &Path, p: &str) -> Result<(PathBuf, String)> {
    if let Some(hash) = expected(p) {
        let dir = std::env::current_exe()?
            .parent()
            .ok_or_else(missing)?
            .to_path_buf();
        for path in [
            dir.join("demo").join(name(p)),
            dir.join("../share/tapirun").join(name(p)),
        ] {
            if path.exists() {
                if checksum(&mut read_file(&path)?)? != hash {
                    return Err(conflict(
                        "build_mismatch",
                        "The bundled sample does not match the binary.",
                    ));
                }
                return Ok((path, hash.into()));
            }
        }
        #[cfg(tapirun_embedded_kit)]
        return embedded(root, p, hash);
    }
    let folder = root.join("cache").join(source_id(p));
    if !folder.join("build.json").is_file() {
        if p == "android" {
            return Err(Error::new(
                "demo_missing",
                if root.join("worker.json").is_file() {
                    "Stop the idle worker, run tapirun worker build-demo on its profile, then restart worker listen."
                } else {
                    "Run tapirun local build-demo --provider android on this profile."
                },
                503,
            ));
        }
        build(root, p, false)?;
    }
    let data = read_json(&folder.join("build.json"))?;
    let path = folder.join(name(p));
    let hash = checksum(&mut read_file(&path)?)?;
    if data["source"] != source_id(p) || data["sha256"] != hash {
        return Err(conflict("build_mismatch", "Unverified local sample."));
    }
    Ok((path, hash))
}
fn android_build_hint(log: &Path) -> &'static str {
    let mut bytes = Vec::new();
    if read_file(log)
        .and_then(|f| f.take(128 * 1024).read_to_end(&mut bytes))
        .is_err()
    {
        return "";
    }
    let text = String::from_utf8_lossy(&bytes);
    if text.contains("Inconsistent JVM-target compatibility") {
        "Java and Kotlin target different JVMs. Set JAVA_HOME to JDK 17 and retry the Sentiers build. "
    } else if text.contains("build-tools;35.0.0") && text.contains("SDK directory is not writable")
    {
        "Install Android SDK Build Tools 35.0.0 before building Sentiers with a read-only SDK. "
    } else if text.contains("/.android: Read-only file system") {
        "Set ANDROID_USER_HOME to a private writable directory and retry the Sentiers build. "
    } else {
        ""
    }
}

pub(in crate::local) fn build(root: &Path, p: &str, downloads: bool) -> Result<Value> {
    use std::io::Write;
    // Both the local service and paired workers have already validated their
    // own configuration. Only the local service has a local.json.
    private_dir(root)?;
    let source = source_id(p);
    let folder = root.join("cache").join(&source);
    private_dir(&folder)?;
    let stage = tempfile::tempdir_in(&folder)?;
    let work = stage.path();
    let files = if p == "ios" { IOS } else { ANDROID };
    for (name, data) in files {
        let path = work.join(name);
        private_dir(path.parent().unwrap())?;
        fs::write(&path, data)?;
    }
    let mut pkg = tempfile::NamedTempFile::new_in(&folder)?;
    let logfile = folder.join("build.log");
    let log = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&logfile)?;
    let fail = || {
        let hint = if p == "android" {
            android_build_hint(&logfile)
        } else {
            ""
        };
        Error::new(
            "build_failed",
            format!("{hint}Check the local build log at {}.", logfile.display()),
            503,
        )
    };
    if p == "ios" {
        let app = work.join("Sentiers.app");
        private_dir(&app)?;
        let info = json!({"CFBundleIdentifier":BUNDLE,"CFBundleExecutable":"Sentiers","CFBundleName":"Sentiers","CFBundleVersion":"1",
            "CFBundleShortVersionString":"1.0","CFBundlePackageType":"APPL","CFBundleDevelopmentRegion":"fr",
            "CFBundleSupportedPlatforms":["iPhoneSimulator"],"MinimumOSVersion":"17.0","UILaunchScreen":{}});
        plist::to_file_xml(app.join("Info.plist"), &info).map_err(|_| fail())?;
        let arch = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "x86_64"
        };
        let mut cmd = clean("xcrun");
        cmd.current_dir(work)
            .args([
                "--sdk",
                "iphonesimulator",
                "swiftc",
                "-target",
                &format!("{arch}-apple-ios17.0-simulator"),
                "-parse-as-library",
                "Sentiers/Landscape.swift",
                "Sentiers/Sentiers.swift",
                "-o",
                "Sentiers.app/Sentiers",
            ])
            .stderr(log.try_clone()?);
        if !crate::tool::run(&mut cmd, 240)?.success() {
            return Err(fail());
        }
        // Seal only our newly compiled simulator example, without selecting
        // a signing identity or contacting a timestamp service.
        for args in [
            ["--force", "--sign", "-", "--timestamp=none"].as_slice(),
            &["--verify", "--strict"],
        ] {
            let mut signer = clean("/usr/bin/codesign");
            signer.args(args).arg(&app).stderr(log.try_clone()?);
            if !crate::tool::run(&mut signer, 30)?.success() {
                return Err(fail());
            }
        }
        let mut zip = crate::app::archive(&app)?;
        std::io::copy(&mut zip, &mut pkg)?;
    } else {
        let mut cmd = clean("gradle");
        for name in [
            "ANDROID_HOME",
            "ANDROID_SDK_ROOT",
            "ANDROID_USER_HOME",
            "JAVA_HOME",
            "GRADLE_USER_HOME",
        ] {
            if let Some(val) = std::env::var_os(name) {
                cmd.env(name, val);
            }
        }
        cmd.current_dir(work.join("SentiersAndroid")).args([
            "--no-daemon",
            "--max-workers=2",
            "--console=plain",
        ]);
        if !downloads {
            cmd.arg("--offline");
        }
        cmd.arg(":app:assembleDebug")
            .stdout(log.try_clone()?)
            .stderr(log);
        if !crate::tool::run(&mut cmd, 600)?.success() {
            return Err(fail());
        }
        std::io::copy(
            &mut read_file(
                &work.join("SentiersAndroid/app/build/outputs/apk/debug/app-debug.apk"),
            )?,
            &mut pkg,
        )?;
    }
    pkg.flush()?;
    if crate::mcp::verified_bundle(pkg.as_file_mut(), p == "android")? != BUNDLE {
        return Err(fail());
    }
    let sha = checksum(pkg.as_file_mut())?;
    let dest = folder.join(name(p));
    pkg.persist(&dest).map_err(|e| e.error)?;
    let data = json!({"source":source,"sha256":sha,"path":dest,"bundle":BUNDLE,"provider":p,"bytes":dest.metadata()?.len()});
    store(&folder.join("build.json"), &data)?;
    Ok(data)
}

#[test]
fn sentiers_build_hints_do_not_echo_gradle_output() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("build.log");
    assert_eq!(android_build_hint(&log), "");
    for (diagnostic, expected) in [
        (
            "Inconsistent JVM-target compatibility detected for tasks",
            "JDK 17",
        ),
        (
            "build-tools;35.0.0\nThe SDK directory is not writable",
            "Build Tools 35.0.0",
        ),
        (
            "/home/example/.android: Read-only file system",
            "ANDROID_USER_HOME",
        ),
        ("/somewhere/else: Read-only file system", ""),
        ("build-tools;35.0.0", ""),
        ("Unrelated failure", ""),
    ] {
        fs::write(&log, format!("private-path\n{diagnostic}")).unwrap();
        let hint = android_build_hint(&log);
        assert_eq!(hint.is_empty(), expected.is_empty());
        assert!(hint.contains(expected));
        assert!(!hint.contains("private-path"));
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    #[ignore = "uses the iOS Simulator SDK and the ad hoc code signer"]
    fn worker_resolves_the_ios_demo_without_a_controller_profile() {
        let sandbox = tempfile::tempdir().unwrap();
        let root = sandbox.path().join("worker");
        private_dir(&root).unwrap();
        private_dir(&root.join("cache")).unwrap();
        let first = resolve(&root, "ios").unwrap();
        assert!(first.0.starts_with(root.join("cache")));
        assert_eq!(resolve(&root, "ios").unwrap(), first);
        assert!(!root.join("local.json").exists());
    }

    #[test]
    #[ignore = "uses the iOS Simulator SDK and the ad hoc code signer"]
    fn archived_simulator_demo_binds_its_info_plist() {
        let sandbox = tempfile::tempdir().unwrap();
        let root = &sandbox.path().join("profile");
        private_dir(root).unwrap();
        store(
            &root.join("local.json"),
            &json!(crate::local::fixture::config()),
        )
        .unwrap();
        let build = build(root, "ios", false).unwrap();
        let file = fs::File::open(build["path"].as_str().unwrap()).unwrap();
        let mut archive = zip::ZipArchive::new(file).unwrap();
        archive.extract(root).unwrap();
        let app = root.join("Sentiers.app");
        let verify = || {
            crate::tool::run(
                clean("/usr/bin/codesign")
                    .args(["--verify", "--strict"])
                    .arg(&app),
                15,
            )
            .unwrap()
            .success()
        };
        assert!(
            verify(),
            "the extracted app should pass strict verification"
        );
        let info = app.join("Info.plist");
        let mut data = plist::Value::from_file(&info).unwrap();
        data.as_dictionary_mut()
            .unwrap()
            .insert("CFBundleName".into(), "Changed".into());
        data.to_file_xml(&info).unwrap();
        assert!(
            !verify(),
            "a modified Info.plist must invalidate the signature"
        );
    }
}
