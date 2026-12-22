//! Compile only the synthetic calibration app. The Android class is part
//! of the operating system. There is no Java or Swift test component.
use super::*;
use std::env;
use std::io::Write;
fn run(c: &mut Command) -> Result<()> {
    let status = c.status()?;
    ensure!(status.success(), "{:?} exited {status}", c.get_program());
    Ok(())
}
const MANIFEST: &str = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.tapirun.pattern" android:versionCode="1" android:versionName="1">
  <uses-sdk android:minSdkVersion="30" android:targetSdkVersion="34"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <application android:hasCode="false" android:label="Frame test" android:theme="@android:style/Theme.Material.NoActionBar.Fullscreen" android:allowBackup="false">
    <activity android:name="android.app.NativeActivity" android:screenOrientation="portrait" android:exported="true">
      <meta-data android:name="android.app.lib_name" android:value="tapirun_pattern"/>
      <intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter>
    </activity>
  </application>
</manifest>"#;
pub fn package(out: &Path, provider: &str, port: u16) -> Result<PathBuf> {
    let target = PathBuf::from(env::var_os("CARGO_TARGET_DIR").context("CARGO_TARGET_DIR")?);
    ensure!(target.is_absolute());
    let mut cargo = Command::new("cargo");
    cargo
        .args([
            "build",
            "--offline",
            "--release",
            "--locked",
            "--manifest-path",
        ])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("pattern/Cargo.toml"))
        .env("TAPIRUN_CLOCK_PORT", port.to_string())
        .arg("--target");
    if provider == "ios" {
        run(cargo
            .arg("aarch64-apple-ios-sim")
            .env("IPHONEOS_DEPLOYMENT_TARGET", "17.0"))?;
        let app = out.join("Pattern.app");
        fs::create_dir(&app)?;
        fs::copy(
            target.join("aarch64-apple-ios-sim/release/tapirun-pattern"),
            app.join("Pattern"),
        )?;
        let info = json!({"CFBundleIdentifier":super::APP,"CFBundleExecutable":"Pattern","CFBundleName":"Frame test",
            "CFBundleSupportedPlatforms":["iPhoneSimulator"],"CFBundlePackageType":"APPL","CFBundleVersion":"1","CFBundleShortVersionString":"1.0",
            "MinimumOSVersion":"17.0","UILaunchScreen":{},"UIStatusBarHidden":true,"UISupportedInterfaceOrientations":["UIInterfaceOrientationPortrait"]});
        plist::to_file_xml(app.join("Info.plist"), &info)?;
        return Ok(app);
    }
    run(cargo.args(["aarch64-linux-android", "--lib"]))?;
    let sdk = PathBuf::from(env::var_os("ANDROID_HOME").context("ANDROID_HOME")?);
    let java = PathBuf::from(env::var_os("JAVA_HOME").context("JAVA_HOME")?);
    let tools = sdk.join("build-tools/36.0.0");
    let jar = sdk.join("platforms/android-36/android.jar");
    let tmp = tempfile::tempdir_in(out)?;
    let dir = tmp.path();
    fs::write(dir.join("AndroidManifest.xml"), MANIFEST)?;
    run(Command::new(tools.join("aapt2"))
        .current_dir(dir)
        .args(["link", "-I"])
        .arg(jar)
        .args(["--manifest", "AndroidManifest.xml", "-o", "base.apk"]))?;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.join("base.apk"))?;
    let mut archive = zip::ZipWriter::new_append(file)?;
    archive.start_file(
        "lib/arm64-v8a/libtapirun_pattern.so",
        zip::write::SimpleFileOptions::default(),
    )?;
    archive.write_all(&fs::read(
        target.join("aarch64-linux-android/release/libtapirun_pattern.so"),
    )?)?;
    archive.finish()?;
    run(Command::new(tools.join("zipalign")).current_dir(dir).args([
        "4",
        "base.apk",
        "aligned.apk",
    ]))?;
    let mut random = [0; 24];
    getrandom::fill(&mut random).map_err(|_| anyhow::anyhow!("no OS randomness"))?;
    let password = random
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    run(Command::new(java.join("bin/keytool"))
        .current_dir(dir)
        .env("SIGN_PASSWORD", &password)
        .args([
            "-genkeypair",
            "-noprompt",
            "-keystore",
            "local.jks",
            "-storepass:env",
            "SIGN_PASSWORD",
            "-alias",
            "pattern",
            "-keyalg",
            "RSA",
            "-keysize",
            "2048",
            "-dname",
            "CN=Tapirun test only",
            "-validity",
            "7",
        ]))?;
    run(Command::new(tools.join("apksigner"))
        .current_dir(dir)
        .env("SIGN_PASSWORD", password)
        .args([
            "sign",
            "--ks",
            "local.jks",
            "--ks-pass",
            "env:SIGN_PASSWORD",
            "--out",
            "signed.apk",
            "aligned.apk",
        ]))?;
    let apk = out.join("Pattern.apk");
    fs::rename(dir.join("signed.apk"), &apk)?;
    Ok(apk)
}
