use super::*;
use std::io::Write;
use zip::{ZipWriter, write::SimpleFileOptions};
pub(super) const PROFILES: &[(&str, &str, u32, u32, u32)] = &[
    ("Pixel 8", "pixel_8", 1080, 2400, 420),
    ("Pixel 6a", "pixel_6a", 1080, 2400, 420),
    ("Pixel 5", "pixel_5", 1080, 2340, 440),
    ("Pixel 4a", "pixel_4a", 1080, 2340, 440),
    ("Pixel Tablet", "pixel_tablet", 2560, 1600, 320),
];
const BRIDGE: &[u8] = include_bytes!("../../../../../../src/ios_replay/android/Bridge.java");
const MANIFEST: &[u8] =
    include_bytes!("../../../../../../src/ios_replay/android/AndroidManifest.xml");
#[derive(Clone)]
pub(super) struct Sdk {
    pub root: PathBuf,
    pub java: PathBuf,
    pub tools: PathBuf,
    pub jar: PathBuf,
    pub home: PathBuf,
}
fn sdk_root() -> Result<PathBuf> {
    let s = transport::setting("ANDROID_HOME")
        .or_else(|| transport::setting("ANDROID_SDK_ROOT"))
        .unwrap_or_else(|| {
            if cfg!(target_os = "macos") {
                "~/Library/Android/sdk"
            } else {
                "~/Android/Sdk"
            }
            .into()
        });
    Ok(transport::expand(Path::new(&s)).canonicalize()?)
}
pub(in crate::local::device) fn runtimes() -> Result<Vec<Value>> {
    let sdk = sdk_root()?;
    let mut list = Vec::new();
    for name in crate::doctor::images(&sdk) {
        let parts = name.split(';').collect::<Vec<_>>();
        let api = parts[1]
            .trim_start_matches("android-")
            .parse::<u32>()
            .map_err(|_| invalid())?;
        let props = fs::read_to_string(sdk.join(name.replace(';', "/")).join("build.prop"))
            .unwrap_or_default();
        let version = props
            .lines()
            .find_map(|s| s.strip_prefix("ro.build.version.release="))
            .map(str::to_string)
            .unwrap_or_else(|| format!("API {api}"));
        let models = PROFILES
            .iter()
            .map(|(name, id, ..)| json!({"name":name,"id":id}))
            .collect::<Vec<_>>();
        list.push(json!({"id":name,"version":version,"api":api,"tag":parts[2],"abi":parts[3],"models":models}));
    }
    Ok(list)
}
fn missing_sdk() -> Error {
    Error::new(
        "android_sdk",
        "Check ANDROID_HOME, JAVA_HOME, platform 34+ and build-tools.",
        503,
    )
}
fn digits(p: &Path) -> Vec<u32> {
    p.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|s| s.parse().ok())
        .collect()
}
impl Sdk {
    pub fn new(home: PathBuf) -> Result<Self> {
        let root = sdk_root()?;
        let java = std::env::var_os("JAVA_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::split_paths(&std::env::var_os("PATH")?).find_map(|d| {
                    Some(
                        d.join("javac")
                            .canonicalize()
                            .ok()?
                            .parent()?
                            .parent()?
                            .to_path_buf(),
                    )
                })
            })
            .ok_or_else(missing_sdk)?;
        let tools = fs::read_dir(root.join("build-tools"))?
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                digits(p).first() >= Some(&33)
                    && ["aapt2", "apksigner", "d8", "zipalign"]
                        .iter()
                        .all(|n| p.join(n).is_file())
            })
            .max_by_key(|p| digits(p))
            .ok_or_else(missing_sdk)?;
        let jar = fs::read_dir(root.join("platforms"))?
            .flatten()
            .map(|e| e.path())
            .filter(|p| digits(p).first() >= Some(&34) && p.join("android.jar").is_file())
            .max_by_key(|p| digits(p))
            .ok_or_else(missing_sdk)?
            .join("android.jar");
        private_dir(&home)?;
        Ok(Self {
            root,
            java,
            tools,
            jar,
            home,
        })
    }
    pub fn command(&self, tool: impl AsRef<std::ffi::OsStr>) -> Command {
        let mut c = clean(tool);
        let prefs = self.home.join(".android");
        c.env_clear()
            .env(
                "PATH",
                std::env::join_paths([
                    self.java.join("bin"),
                    self.root.join("platform-tools"),
                    "/usr/bin".into(),
                    "/bin".into(),
                ])
                .unwrap_or_default(),
            )
            .env("HOME", &self.home)
            .env("LANG", "en_US.UTF-8")
            .env("JAVA_HOME", &self.java)
            .env("ANDROID_HOME", &self.root)
            .env("ANDROID_SDK_ROOT", &self.root)
            .env("ANDROID_USER_HOME", &prefs)
            .env("ANDROID_EMULATOR_HOME", &prefs)
            .env("ANDROID_AVD_HOME", prefs.join("avd"))
            .env("ANDROID_SDK_HOME", &self.home)
            .env("ADB_MDNS_AUTO_CONNECT", "0")
            .env("ADB_LOCAL_TRANSPORT_MAX_PORT", "1")
            .current_dir(&self.home);
        c
    }
    pub fn driver(&self, cache: &Path) -> Result<PathBuf> {
        static BUILD: Mutex<()> = Mutex::new(());
        let hash = digest(format!(
            "{}-{}-{}-{}",
            digest(BRIDGE),
            digest(MANIFEST),
            self.tools.display(),
            self.jar.display()
        ));
        let dest = cache.join(format!("bridge-{}.apk", &hash[..20]));
        let _lock = guard(&BUILD);
        if dest.is_file() && !dest.is_symlink() {
            return Ok(dest);
        }
        let stage = tempfile::tempdir_in(cache)?;
        let dir = stage.path();
        fs::write(dir.join("Bridge.java"), BRIDGE)?;
        fs::write(dir.join("AndroidManifest.xml"), MANIFEST)?;
        let log = fs::File::create(cache.join("android-build.log"))?;
        let exec = |c: &mut Command| -> Result<()> {
            c.current_dir(dir)
                .stdout(log.try_clone()?)
                .stderr(log.try_clone()?);
            if !crate::tool::run(c, 90)?.success() {
                return Err(Error::new(
                    "build_failed",
                    "Android driver build failed. See cache/android-build.log.",
                    503,
                ));
            }
            Ok(())
        };
        let cp = std::env::join_paths([&self.jar, &self.tools.join("core-lambda-stubs.jar")])
            .map_err(|_| missing_sdk())?;
        exec(
            self.command(self.java.join("bin/javac"))
                .args([
                    "-encoding",
                    "UTF-8",
                    "-source",
                    "8",
                    "-target",
                    "8",
                    "-bootclasspath",
                ])
                .arg(cp)
                .args(["-d", ".", "Bridge.java"]),
        )?;
        let classes = fs::read_dir(dir.join("dev/tapirun/driver"))?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|s| s == "class"));
        exec(
            self.command(self.tools.join("d8"))
                .args(["--min-api", "30", "--lib"])
                .arg(&self.jar)
                .args(["--output", "."])
                .args(classes),
        )?;
        exec(
            self.command(self.tools.join("aapt2"))
                .args(["link", "-I"])
                .arg(&self.jar)
                .args(["--manifest", "AndroidManifest.xml", "-o", "unsigned.apk"]),
        )?;
        let apk = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join("unsigned.apk"))?;
        let mut zip = ZipWriter::new_append(apk).map_err(|_| invalid())?;
        zip.start_file("classes.dex", SimpleFileOptions::default())
            .map_err(|_| invalid())?;
        zip.write_all(&fs::read(dir.join("classes.dex"))?)?;
        zip.finish().map_err(|_| invalid())?;
        exec(
            self.command(self.tools.join("zipalign"))
                .args(["4", "unsigned.apk", "aligned.apk"]),
        )?;
        let password = key()?;
        exec(
            self.command(self.java.join("bin/keytool"))
                .env("SIGN_PASSWORD", &password)
                .args([
                    "-genkeypair",
                    "-noprompt",
                    "-keystore",
                    "local.jks",
                    "-storepass:env",
                    "SIGN_PASSWORD",
                    "-alias",
                    "tapirun",
                    "-keyalg",
                    "RSA",
                    "-keysize",
                    "2048",
                    "-dname",
                    "CN=Tapirun local driver",
                    "-validity",
                    "3650",
                ]),
        )?;
        exec(
            self.command(self.tools.join("apksigner"))
                .env("SIGN_PASSWORD", &password)
                .args([
                    "sign",
                    "--ks",
                    "local.jks",
                    "--ks-pass",
                    "env:SIGN_PASSWORD",
                    "--out",
                    "driver.apk",
                    "aligned.apk",
                ]),
        )?;
        fs::rename(dir.join("driver.apk"), &dest)?;
        Ok(dest)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "requires JDK 17 and local SDK build-tools, no emulator"]
    fn build_bridge() {
        let folder = tempfile::tempdir().unwrap();
        let sdk = Sdk::new(folder.path().join("home")).unwrap();
        let apk = sdk.driver(folder.path()).unwrap();
        let out = text(
            sdk.command(sdk.tools.join("aapt2"))
                .args(["dump", "badging"])
                .arg(&apk),
            20,
        )
        .unwrap();
        assert!(out.contains("package: name='dev.tapirun.driver'"));
        assert_eq!(sdk.driver(folder.path()).unwrap(), apk);
    }
}
