//! Build a trusted local or SSH project before reserving a device.
//! No build tool receives the Tapirun client token.
mod ssh;
use crate::{Error, Result, client::expand, mobile};
pub use ssh::validate_host;
use std::env;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn build(
    path: &Path,
    host: Option<&str>,
    android: bool,
    target: Option<&str>,
    log: &Path,
) -> Result<mobile::Install> {
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(log)?;
    let target = target.unwrap_or_default();
    let result = if let Some(host) = host {
        ssh::build(host, path, android, target, &output)
    } else if android {
        gradle(path, target, &output)
    } else {
        xcode(path, target, &output)
    };
    result.map_err(|error| {
        if error.code == "interrupted" {
            return error;
        }
        let _ = writeln!(output, "\n{}", error.message);
        Error::bad(
            "build_failed",
            format!("Check build or SSH diagnostics in {}.", log.display()),
        )
    })
}

fn execute(mut command: Command, log: &File) -> Result<()> {
    command.stdout(log.try_clone()?).stderr(log.try_clone()?);
    let status = crate::tool::run(&mut command, 900)?;
    if !status.success() {
        return Err(Error::bad(
            "build_failed",
            format!("Build command failed ({status})."),
        ));
    }
    Ok(())
}

fn unique(dir: &Path, extension: &str, directory: bool) -> Result<Option<PathBuf>> {
    let mut found = None;
    for entry in dir.read_dir()? {
        let path = entry?.path();
        if path.extension().is_none_or(|suffix| suffix != extension)
            || (directory && !path.is_dir())
        {
            continue;
        }
        if found.replace(path).is_some() {
            return Err(Error::bad(
                "ambiguous",
                format!("Multiple .{extension} entries. Specify an exact path."),
            ));
        }
    }
    Ok(found)
}

fn gradle_module(module: &str) -> Result<&str> {
    let module = if module.is_empty() { "app" } else { module };
    if module.starts_with('-')
        || !module
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
    {
        return Err(Error::bad(
            "invalid_module",
            "Use a single Gradle module name.",
        ));
    }
    Ok(module)
}

fn gradle(path: &Path, module: &str, log: &File) -> Result<mobile::Install> {
    let root = expand(path).canonicalize()?;
    let module = gradle_module(module)?;
    if !["settings.gradle", "settings.gradle.kts"]
        .iter()
        .any(|name| root.join(name).is_file())
    {
        return Err(Error::bad(
            "invalid_project",
            "Pass the trusted directory containing settings.gradle[.kts].",
        ));
    }
    let wrapper = root.join("gradlew");
    let mut command = match wrapper.symlink_metadata() {
        Ok(meta) if !meta.is_file() => {
            return Err(Error::bad("invalid_wrapper", "Invalid Gradle wrapper."));
        }
        Ok(meta) if meta.permissions().mode() & 0o111 != 0 => Command::new(wrapper),
        Ok(_) => {
            let mut command = Command::new("/bin/sh");
            command.arg(wrapper);
            command
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Command::new("gradle"),
        Err(e) => return Err(e.into()),
    };
    command
        .current_dir(&root)
        .args(["--no-daemon", "--console=plain"])
        .arg(format!(":{module}:assembleDebug"));
    execute(command, log)?;
    let dir = root.join(module).join("build/outputs/apk/debug");
    let apk = unique(&dir, "apk", false)?
        .filter(|path| {
            !path.is_symlink() && path.canonicalize().is_ok_and(|p| p.starts_with(&root))
        })
        .ok_or_else(|| {
            Error::bad(
                "invalid_apk",
                "Expected one standalone debug APK. For flavors, use --app with the built APK.",
            )
        })?;
    mobile::prepare_install(Some(&apk), None)
}

fn select(path: &Path) -> Result<PathBuf> {
    let path = expand(path).canonicalize()?;
    if path.is_dir()
        && matches!(
            path.extension().and_then(|s| s.to_str()),
            Some("xcworkspace" | "xcodeproj")
        )
    {
        return Ok(path);
    }
    for extension in ["xcworkspace", "xcodeproj"] {
        if let Some(found) = unique(&path, extension, true)? {
            return Ok(found);
        }
    }
    Err(Error::bad(
        "invalid_project",
        "Expected an Xcode project or workspace on the Mac.",
    ))
}

fn xcode(path: &Path, scheme: &str, log: &File) -> Result<mobile::Install> {
    let project = select(path)?;
    let derived = tempfile::Builder::new()
        .prefix("ios-replay-build-")
        .tempdir()?;
    let mut command = Command::new("xcrun");
    if env::var_os("DEVELOPER_DIR").is_none() {
        command.env(
            "DEVELOPER_DIR",
            "/Applications/Xcode.app/Contents/Developer",
        );
    }
    let flag = if project.extension().is_some_and(|s| s == "xcworkspace") {
        "-workspace"
    } else {
        "-project"
    };
    let scheme = if scheme.is_empty() {
        project.file_stem().unwrap_or_default()
    } else {
        scheme.as_ref()
    };
    command
        .current_dir(project.parent().unwrap())
        .args(["xcodebuild", flag])
        .arg(&project)
        .arg("-scheme")
        .arg(scheme)
        .args([
            "-configuration",
            "Debug",
            "-destination",
            "generic/platform=iOS Simulator",
            "-derivedDataPath",
        ])
        .arg(derived.path())
        .args(["CODE_SIGNING_ALLOWED=NO", "build"]);
    execute(command, log)?;
    let root = derived.path().canonicalize()?;
    let dir = root.join("Build/Products/Debug-iphonesimulator");
    let app = unique(&dir, "app", true)?
        .filter(|path| {
            !path.is_symlink() && path.canonicalize().is_ok_and(|p| p.starts_with(&root))
        })
        .ok_or_else(|| {
            Error::bad(
                "invalid_app",
                "Expected exactly one simulator app in Debug products.",
            )
        })?;
    mobile::prepare_install(Some(&app), None)
}
