//! Read-only host inventory. Never enumerate or start the user's devices.
use crate::{
    client::{expand, setting},
    tool,
};
use rustix::fs::{Access, access};
use serde_json::{Value, json};
use std::cmp::Reverse;
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Seek};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAC: bool = cfg!(target_os = "macos");
const APPLE_ARM: bool = cfg!(all(target_os = "macos", target_arch = "aarch64"));
const SDK_SETUP: &str =
    "Set ANDROID_HOME and JAVA_HOME. Install a JDK, Android platform 34+ and build-tools.";
const CANNOT_START: &str = "Cannot start emulator or Java compiler.";

#[cfg(target_os = "linux")]
fn kvm_available() -> bool {
    use std::os::unix::fs::FileTypeExt;
    let path = Path::new("/dev/kvm");
    path.symlink_metadata()
        .is_ok_and(|m| m.file_type().is_char_device())
        && kvm_ioctls::Kvm::new().is_ok_and(|k| k.get_api_version() == 12)
}

pub fn check(provider: Option<&str>) -> crate::Result<Value> {
    let arch = if APPLE_ARM {
        "arm64"
    } else {
        env::consts::ARCH
    };
    if let Some(name) = provider {
        let unavailable = |reason: &str| {
            crate::Error::new("provider_unavailable", format!("{name}: {reason}"), 503)
        };
        let mut info = match name {
            "android" => android().map_err(|reason| unavailable(&reason))?,
            "ios" if !MAC => {
                return Err(unavailable(
                    "Use a Mac with Xcode and an iOS Simulator runtime.",
                ));
            }
            "ios" => ios().ok_or_else(|| {
                unavailable("Check Xcode, simctl, FFmpeg and any TAPIRUN_IOS_SIMSLIM setting.")
            })?,
            _ => return Err(crate::Error::invalid("Expected ios or android.")),
        };
        if info["ok"] != true {
            return Err(unavailable(
                "Install an available iOS 17+ Simulator runtime (18.5+ with SimSlim).",
            ));
        }
        info["provider"] = json!(name);
        info["arch"] = json!(arch);
        return Ok(info);
    }

    let android = android().unwrap_or_else(|reason| json!({"ok":false,"reason":reason}));
    let mut info = if MAC {
        ios().unwrap_or_else(|| json!({}))
    } else {
        json!({})
    };
    info["arch"] = json!(arch);
    info["ok"] = json!(info["ok"] == true || android["ok"] == true);
    info["android"] = android;
    Ok(info)
}

fn entries(path: &Path) -> impl Iterator<Item = PathBuf> + use<> {
    fs::read_dir(path)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
}

fn executable(path: &Path) -> bool {
    path.is_file() && access(path, Access::EXEC_OK).is_ok()
}

enum Platform {
    Android,
    Ios,
}

fn probe(tool: impl AsRef<OsStr>, args: &[&str], platform: Platform) -> Option<(bool, String)> {
    let mut out = tempfile::tempfile().ok()?;
    let mut command = Command::new(tool);
    command
        .args(args)
        .stdout(out.try_clone().ok()?)
        .stderr(Stdio::null());
    if matches!(platform, Platform::Ios) {
        command.env_clear();
        for key in [
            "HOME",
            "USER",
            "LOGNAME",
            "PATH",
            "TMPDIR",
            "LANG",
            "DEVELOPER_DIR",
            "__CF_USER_TEXT_ENCODING",
        ] {
            if let Some(value) = env::var_os(key) {
                command.env(key, value);
            }
        }
        let developer = Path::new("/Applications/Xcode.app/Contents/Developer");
        if env::var_os("DEVELOPER_DIR").is_none() && developer.is_dir() {
            command.env("DEVELOPER_DIR", developer);
        }
    }
    let seconds = match platform {
        Platform::Ios => 30,
        Platform::Android => 8,
    };
    let status = tool::run(&mut command, seconds).ok()?;
    out.rewind().ok()?;
    let mut output = String::new();
    out.take(8 * 1024 * 1024).read_to_string(&mut output).ok()?;
    Some((status.success(), output.trim_end().to_owned()))
}

fn version(name: &str) -> Vec<u32> {
    name.split(|c: char| !c.is_ascii_digit())
        .filter_map(|s| s.parse().ok())
        .collect()
}

fn filename(path: &Path) -> &str {
    path.file_name().and_then(OsStr::to_str).unwrap_or_default()
}

fn revision(dir: &Path) -> String {
    fs::read_to_string(dir.join("source.properties"))
        .unwrap_or_default()
        .lines()
        .find_map(|s| s.strip_prefix("Pkg.Revision="))
        .unwrap_or_default()
        .trim()
        .to_owned()
}

fn android() -> Result<Value, String> {
    let ram = env::var("TAPIRUN_ANDROID_RAM_MIB").ok();
    let size = ram.as_deref().unwrap_or("2048");
    if !matches!(size, "1024" | "1280" | "1536" | "2048") {
        return Err("Use 1024, 1280, 1536 or 2048 for TAPIRUN_ANDROID_RAM_MIB.".into());
    }
    let vulkan = env::var("TAPIRUN_ANDROID_VULKAN").unwrap_or_else(|_| "auto".into());
    if !matches!(vulkan.as_str(), "auto" | "off") {
        return Err("Use auto or off for TAPIRUN_ANDROID_VULKAN.".into());
    }
    let gpu = env::var("TAPIRUN_ANDROID_GPU")
        .unwrap_or_else(|_| if APPLE_ARM { "host" } else { "swiftshader" }.into());
    if !matches!(gpu.as_str(), "host" | "swiftshader") {
        return Err("Use swiftshader or host for TAPIRUN_ANDROID_GPU.".into());
    }
    let sdk = setting("ANDROID_HOME")
        .or_else(|| setting("ANDROID_SDK_ROOT"))
        .unwrap_or_else(|| {
            if MAC {
                "~/Library/Android/sdk"
            } else {
                "~/Android/Sdk"
            }
            .into()
        });
    let root = expand(Path::new(&sdk));
    let java = setting("JAVA_HOME")
        .map(|s| expand(Path::new(&s)))
        .or_else(|| {
            let path = env::var_os("PATH")?;
            let compiler = env::split_paths(&path)
                .map(|p| p.join("javac"))
                .find(|p| executable(p))?
                .canonicalize()
                .ok()?;
            Some(compiler.parent()?.parent()?.to_path_buf())
        })
        .ok_or(SDK_SETUP)?
        .join("bin");
    if !entries(&root.join("platforms")).any(|path| {
        filename(&path).starts_with("android-")
            && version(filename(&path)).first() >= Some(&34)
            && path.join("android.jar").is_file()
    }) {
        return Err(SDK_SETUP.into());
    }
    let build = entries(&root.join("build-tools"))
        .filter(|path| {
            version(filename(path)).first() >= Some(&33)
                && ["aapt2", "d8", "zipalign", "apksigner"]
                    .iter()
                    .all(|tool| executable(&path.join(tool)))
        })
        .max_by_key(|path| version(filename(path)))
        .ok_or(SDK_SETUP)?;
    let emulator = root.join("emulator/emulator");
    for path in [
        root.join("platform-tools/adb"),
        emulator.clone(),
        java.join("java"),
        java.join("javac"),
        java.join("keytool"),
    ] {
        if !executable(&path) {
            return Err(format!("Missing Android host tool: {}.", filename(&path)));
        }
    }
    #[cfg(target_os = "linux")]
    if !kvm_available() {
        return Err("Android requires working KVM on Linux.".into());
    }
    let (ok, accel) = probe(emulator, &["-accel-check"], Platform::Android).ok_or(CANNOT_START)?;
    let (valid, jdk) =
        probe(java.join("javac"), &["-version"], Platform::Android).ok_or(CANNOT_START)?;
    if !valid
        || jdk
            .split_once("javac ")
            .and_then(|(_, v)| {
                v.split(|c: char| !c.is_ascii_digit())
                    .next()?
                    .parse::<u32>()
                    .ok()
            })
            .is_none_or(|v| v < 17)
    {
        return Err("Select JDK 17+ with JAVA_HOME.".into());
    }
    if !ok || !accel.lines().any(|line| line.trim_end() == "0") {
        return Err("Android requires a usable KVM or Hypervisor.framework.".into());
    }
    let acceleration = accel
        .lines()
        .find(|line| {
            let text = line.to_ascii_lowercase();
            text.contains("hypervisor") || text.contains("kvm")
        })
        .unwrap_or("available");
    let images = images(&root);
    if images.is_empty() {
        return Err("Install a native Android phone image (API 30+).".into());
    }
    Ok(
        json!({"ok":true,"acceleration":acceleration,"gpu":gpu,"lowram":ram.is_some(),"ram_mib":size.parse::<u32>().unwrap(),"vulkan":vulkan,
        "images":images,"adb":revision(&root.join("platform-tools")),"emulator":revision(&root.join("emulator")),"build_tools":filename(&build)}),
    )
}

pub(crate) fn images(root: &Path) -> Vec<String> {
    let abi = match env::consts::ARCH {
        "aarch64" => "arm64-v8a",
        "x86_64" => "x86_64",
        _ => return Vec::new(),
    };
    let mut releases = entries(&root.join("system-images"))
        .filter_map(|p| {
            let api = filename(&p).strip_prefix("android-")?.parse::<u32>().ok()?;
            (api >= 30).then_some((Reverse(api), p))
        })
        .collect::<Vec<_>>();
    releases.sort();
    let mut images = Vec::new();
    for (_, release) in releases {
        for tag in [
            "default",
            "google_apis",
            "google_apis_playstore",
            "aosp_atd",
            "google_atd",
        ] {
            let path = release.join(tag).join(abi);
            if ["system.img", "ramdisk.img", "kernel-ranchu"]
                .iter()
                .all(|name| path.join(name).is_file())
            {
                images.push(format!("system-images;{};{tag};{abi}", filename(&release)));
            }
        }
    }
    images
}

pub(crate) fn ffmpeg() -> PathBuf {
    if let Some(path) = setting("IMAGEIO_FFMPEG_EXE") {
        return path.into();
    }
    if let Some(python) = crate::python() {
        let bin = python.parent().unwrap();
        let lib = bin.parent().unwrap().join("lib");
        let prefix = format!("ffmpeg-macos-{}-v", env::consts::ARCH);
        let bundled = entries(&lib)
            .filter(|path| filename(path).starts_with("python3."))
            .flat_map(|path| entries(&path.join("site-packages/imageio_ffmpeg/binaries")))
            .find(|path| filename(path).starts_with(&prefix) && executable(path));
        if let Some(path) = bundled {
            return path;
        }
        if executable(&bin.join("ffmpeg")) {
            return bin.join("ffmpeg");
        }
    }
    "ffmpeg".into()
}

fn ios() -> Option<Value> {
    let run = |cmd: &OsStr, args: &[&str]| {
        let (ok, text) = probe(cmd, args, Platform::Ios)?;
        ok.then_some(text)
    };
    let mac = run("sw_vers".as_ref(), &["-productVersion"])?;
    let xcode = run("xcodebuild".as_ref(), &["-version"])?.replace('\n', " ");
    let simctl = run("xcrun".as_ref(), &["--find", "simctl"])?;
    let slim = setting("TAPIRUN_IOS_SIMSLIM");
    if slim
        .as_ref()
        .is_some_and(|s| !Path::new(s).is_absolute() || !executable(Path::new(s)))
    {
        return None;
    }
    let catalog = run("xcrun".as_ref(), &["simctl", "list", "runtimes", "--json"])?;
    let catalog = serde_json::from_str::<Value>(&catalog).ok()?;
    let mut runtimes = Vec::new();
    for item in catalog["runtimes"].as_array()? {
        if item["isAvailable"] != true || !item["identifier"].as_str()?.contains(".iOS-") {
            continue;
        }
        let text = item["version"].as_str()?;
        let parts = text
            .split('.')
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        if parts.first() < Some(&17)
            || (slim.is_some() && (parts.len() < 2 || parts.as_slice() < &[18, 5]))
        {
            continue;
        }
        if item["supportedDeviceTypes"]
            .as_array()?
            .iter()
            .any(|d| matches!(d["productFamily"].as_str(), Some("iPhone" | "iPad")))
        {
            runtimes.push(text);
        }
    }
    runtimes.sort_by_key(|text| Reverse(version(text)));
    let ffmpeg = run(&ffmpeg().into_os_string(), &["-version"])?;
    Some(
        json!({"macOS":mac,"xcode":xcode,"simctl":simctl,"runtimes":runtimes,"ffmpeg":ffmpeg.lines().next()?,"ok":!runtimes.is_empty()}),
    )
}
