//! No Tapirun installation is required on a user-selected SSH builder.
//! SSH runs a fixed POSIX command. Paths and schemes only occur as quoted
//! positional arguments, never as part of the shell program.
use crate::{Error, Result, app, mobile, tool};
use std::fs::File;
use std::path::Path;
use std::process::Command;

pub fn validate_host(host: &str) -> Result<()> {
    if !host
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        || !host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.@-".contains(&c))
    {
        return Err(Error::bad("usage", "Use an SSH host alias."));
    }
    Ok(())
}

fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

// The local SSH process receives no Tapirun variables. Also clear any set by
// remote login scripts before executing trusted build scripts on that host.
const PREPARE: &str = r#"
set -eu
unset CDPATH
for key in $(env | sed -nE 's/^((IOS_REPLAY_|TAPIRUN_)[a-zA-Z0-9_]*)=.*/\1/p'); do
    unset "$key"
done
case "$1" in
    '~') dir=$HOME ;;
    '~/'*) dir="$HOME/${1#??}" ;;
    /*) dir=$1 ;;
    *) dir="./$1" ;;
esac
cd -P "$dir"
root=$PWD
target=$2
"#;

const GRADLE: &str = r#"
[ -f settings.gradle ] || [ -f settings.gradle.kts ] || exit 2
if [ -L gradlew ]; then exit 2
elif [ -f gradlew ]; then
    if [ -x gradlew ]; then set -- "$root/gradlew"
    else set -- /bin/sh "$root/gradlew"; fi
elif [ -e gradlew ]; then exit 2
else set -- gradle; fi
"$@" --no-daemon --console=plain ":$target:assembleDebug" </dev/null >&2
cd -P "$root/$target/build/outputs/apk/debug"
case "$PWD/" in "$root/"*) ;; *) exit 2 ;; esac
set -- ./*.apk
[ "$#" = 1 ] && [ -f "$1" ] && [ ! -L "$1" ] || exit 2
exec cat "$1"
"#;

const XCODE: &str = r#"
case "$root" in
    *.xcworkspace|*.xcodeproj) project=$root ;;
    *)
        project=
        for suffix in xcworkspace xcodeproj; do
            for candidate in "$root"/*."$suffix"; do
                [ -d "$candidate" ] || continue
                [ -z "$project" ] || exit 2
                project=$candidate
            done
            [ -z "$project" ] || break
        done
        [ -n "$project" ] || exit 2 ;;
esac
case "$project" in *.xcworkspace) flag=-workspace ;; *) flag=-project ;; esac
name=${project##*/}
[ -n "$target" ] || target=${name%.*}
cd -P "${project%/*}"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
derived=$(mktemp -d "${TMPDIR:-/tmp}/ios-replay-build-XXXXXXXX")
trap 'rm -rf -- "$derived"' EXIT
trap 'exit 1' HUP TERM INT
xcrun xcodebuild "$flag" "$project" -scheme "$target" -configuration Debug \
    -destination "generic/platform=iOS Simulator" -derivedDataPath "$derived" \
    CODE_SIGNING_ALLOWED=NO build </dev/null >&2
cd -P "$derived"
base=$PWD
cd -P Build/Products/Debug-iphonesimulator
[ "$PWD" = "$base/Build/Products/Debug-iphonesimulator" ] || exit 2
set -- ./*.app
[ "$#" = 1 ] && [ -d "$1" ] && [ ! -L "$1" ] || exit 2
# Seekable output also supports resources for which Info-ZIP selects STORE.
unset ZIPOPT ZIP
/usr/bin/zip -qry "$base/tapirun-upload.zip" "$1" >&2
cat "$base/tapirun-upload.zip"
"#;

pub(super) fn build(
    host: &str,
    path: &Path,
    android: bool,
    target: &str,
    log: &File,
) -> Result<mobile::Install> {
    let path = path
        .to_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::bad("invalid_project", "Use a UTF-8 project path."))?;
    let (program, target, suffix) = if android {
        (GRADLE, super::gradle_module(target)?, ".apk")
    } else {
        (XCODE, target, ".zip")
    };
    let remote = format!(
        "/bin/sh -c {} build {} {}",
        quote(&format!("{PREPARE}{program}")),
        quote(path),
        quote(target)
    );
    let mut command = Command::new("ssh");
    command
        .args([
            "-T",
            "-oBatchMode=yes",
            "-oConnectTimeout=15",
            host,
            &remote,
        ])
        .stderr(log.try_clone()?);
    let mut temp = tempfile::Builder::new()
        .prefix("ios-replay-build-")
        .suffix(suffix)
        .tempfile()?;
    let status = tool::capture(&mut command, 990, temp.as_file(), app::MAX_ARCHIVE)?;
    if !status.success() {
        return Err(Error::bad(
            "build_failed",
            format!("SSH build failed ({status})."),
        ));
    }
    crate::mcp::verify_remote(temp.as_file_mut(), android)?;
    mobile::prepare_install(Some(temp.path()), None)
}
