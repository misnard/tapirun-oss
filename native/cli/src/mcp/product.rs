//! Validate one immutable, owner-only build before requesting approval.
//! Never extract the archive or execute a project supplied by an MCP caller.
use super::{Arguments, missions::text};
use crate::{Client, Error, Result, json_response, session_id};
use icu_normalizer::ComposingNormalizer;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use regex::Regex;
use reqwest::Method;
use rustix::fs::{Mode, OFlags, open, openat};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};
use std::sync::LazyLock;
use std::time::Duration;
use tapirun_artifact::hex;
use zip::{CompressionMethod, ZipArchive, ZipReadOptions};

const MIB: u64 = 1024 * 1024;
const MAX_SIZE: u64 = tapirun_artifact::MOBILE_UPLOAD_MIB * MIB;
const MAX_EXPANDED: u64 = tapirun_artifact::MOBILE_EXPANDED_MIB * MIB;

fn accepted_size(bytes: u64) -> bool {
    (1..=MAX_SIZE).contains(&bytes)
}
const ESCAPE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

fn snapshot(name: &str, provider: &str) -> Result<Vec<u8>> {
    let path = Path::new(name);
    if !path.is_absolute()
        || path.components().any(|c| c == Component::ParentDir)
        || path.extension().is_none_or(|ext| {
            !ext.eq_ignore_ascii_case(if provider == "android" { "apk" } else { "zip" })
        })
    {
        return Err(Error::new(
            "invalid_path",
            "Choose an absolute .apk or Simulator .zip path.",
            422,
        ));
    }
    let unsafe_file = || {
        Error::new(
            "unsafe_build",
            "Choose your own stable, regular build file without links or shared write access.",
            422,
        )
    };
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let start =
        if cfg!(target_os = "macos") && (path.starts_with("/tmp") || path.starts_with("/var")) {
            "/private"
        } else {
            "/"
        };
    let dirflags = flags | OFlags::DIRECTORY;
    let mut folder = open(start, dirflags, Mode::empty()).map_err(|_| unsafe_file())?;
    for component in path.parent().ok_or_else(unsafe_file)?.components() {
        if let Component::Normal(name) = component {
            folder = openat(&folder, name, dirflags, Mode::empty()).map_err(|_| unsafe_file())?;
        }
    }
    let mut file = File::from(
        openat(
            &folder,
            path.file_name().ok_or_else(unsafe_file)?,
            flags,
            Mode::empty(),
        )
        .map_err(|_| unsafe_file())?,
    );
    let before = file.metadata().map_err(|_| unsafe_file())?;
    if !before.is_file()
        || before.uid() != rustix::process::getuid().as_raw()
        || before.nlink() != 1
        || before.mode() & 0o022 != 0
    {
        return Err(unsafe_file());
    }
    if !accepted_size(before.len()) {
        return Err(Error::new(
            "build_size",
            format!("Use a nonempty build up to {} MiB.", MAX_SIZE / MIB),
            413,
        ));
    }
    let mut bytes = Vec::with_capacity(before.len() as usize);
    file.by_ref()
        .take(before.len() + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unsafe_file())?;
    let after = file.metadata().map_err(|_| unsafe_file())?;
    let stamp = |meta: &std::fs::Metadata| {
        (
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
        )
    };
    if bytes.len() as u64 != before.len() || stamp(&before) != stamp(&after) {
        return Err(unsafe_file());
    }
    Ok(bytes)
}

fn u16_at(b: &[u8], p: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(p..p + 2)?.try_into().ok()?) as usize)
}
fn u32_at(b: &[u8], p: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(p..p + 4)?.try_into().ok()?) as usize)
}

// Read only referenced strings from the Android binary XML string pool.
fn string(pool: &[u8], index: usize) -> Option<String> {
    let header = u16_at(pool, 2)?;
    let count = u32_at(pool, 8)?;
    let start = u32_at(pool, 20)?;
    let end = match u32_at(pool, 24)? {
        0 => pool.len(),
        n => n,
    };
    let pool = pool.get(..end)?;
    if header < 28
        || index >= count
        || start >= end
        || start < header + 4 * (count + u32_at(pool, 12)?)
    {
        return None;
    }
    let mut offset = start + u32_at(pool, header + 4 * index)?;
    if u32_at(pool, 16)? & 0x100 != 0 {
        offset += if pool.get(offset)? & 128 != 0 { 2 } else { 1 };
        let mut size = *pool.get(offset)? as usize;
        offset += 1;
        if size & 128 != 0 {
            size = ((size & 127) << 8) | *pool.get(offset)? as usize;
            offset += 1;
        }
        if size > 1024 || *pool.get(offset + size)? != 0 {
            return None;
        }
        return std::str::from_utf8(pool.get(offset..offset + size)?)
            .ok()
            .map(str::to_owned);
    }
    let units = u16_at(pool, offset)?;
    offset += 2;
    if units > 1024 || u16_at(pool, offset + units * 2)? != 0 {
        return None;
    }
    let decoded = pool
        .get(offset..offset + units * 2)?
        .chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect::<Vec<_>>();
    String::from_utf16(&decoded).ok()
}

fn package(data: &[u8]) -> Option<String> {
    const NONE: usize = u32::MAX as usize;
    if u16_at(data, 0)? != 3 || u16_at(data, 2)? != 8 || u32_at(data, 4)? != data.len() {
        return None;
    }
    let mut chunks = data.get(8..)?;
    let mut strings = None;
    for _ in 0..256 {
        let header = u16_at(chunks, 2)?;
        let size = u32_at(chunks, 4)?;
        if header < 8 || header > size {
            return None;
        }
        let chunk = chunks.get(..size)?;
        chunks = chunks.get(size..)?;
        match u16_at(chunk, 0)? {
            1 if strings.is_none() => strings = Some(chunk),
            0x0180 | 0x0100 => {}
            0x0102 => {
                let pool = strings?;
                let start = u16_at(chunk, header + 8)?;
                let stride = u16_at(chunk, header + 10)?;
                let count = u16_at(chunk, header + 12)?;
                if header < 16
                    || start < 20
                    || stride < 20
                    || count > 256
                    || header + start + count * stride > size
                    || u32_at(chunk, header)? != NONE
                    || string(pool, u32_at(chunk, header + 4)?)? != "manifest"
                {
                    return None;
                }
                let mut found = None;
                for i in 0..count {
                    let p = header + start + i * stride;
                    if u32_at(chunk, p)? == NONE
                        && string(pool, u32_at(chunk, p + 4)?)? == "package"
                    {
                        let raw = u32_at(chunk, p + 8)?;
                        let value = u32_at(chunk, p + 16)?;
                        if u16_at(chunk, p + 12)? != 8
                            || *chunk.get(p + 15)? != 3
                            || (raw != NONE && raw != value)
                            || found.is_some()
                        {
                            return None;
                        }
                        found = Some(string(pool, value)?);
                    }
                }
                return found.filter(|s| (1..=255).contains(&s.chars().count()));
            }
            _ => return None,
        }
    }
    None
}

fn directory_count(data: &[u8], length: usize) -> Option<usize> {
    let start = data.len().saturating_sub(65557);
    let offset = start + data[start..].windows(4).rposition(|w| w == b"PK\x05\x06")?;
    let footer = &data[offset..];
    let entries = u16_at(footer, 10)?;
    let size = u32_at(footer, 12)?;
    if u32_at(footer, 4)? != 0
        || u16_at(footer, 8)? != entries
        || !(1..=40000).contains(&entries)
        || size > 8 * 1024 * 1024
        || u32_at(footer, 16)?.checked_add(size)? != length.checked_sub(footer.len())?
        || 22 + u16_at(footer, 20)? != footer.len()
    {
        return None;
    }
    Some(entries)
}

fn validate(data: &[u8], provider: &str) -> Option<String> {
    if !accepted_size(data.len() as u64) || !data.starts_with(b"PK\x03\x04") {
        return None;
    }
    let count = directory_count(data, data.len())?;
    inspect(Cursor::new(data), count, provider, MAX_EXPANDED).ok()
}

/// Check the streamed builder output with the same parser as mission uploads,
/// but use the larger direct-install limits. Never allocate the whole archive.
pub(crate) fn verify_remote(file: &mut File, android: bool) -> Result<()> {
    verified_bundle(file, android).map(drop)
}

/// One rule set for every consumer of a build: client preflight, mission
/// submission and device installation. The message names what to fix.
pub(crate) fn verified_bundle(file: &mut File, android: bool) -> Result<String> {
    let size = file.metadata()?.len();
    let mut magic = [0; 4];
    file.rewind()?;
    if file.read_exact(&mut magic).is_err() || &magic != b"PK\x03\x04" {
        return Err(refused("The file is not an APK or a ZIP archive."));
    }
    file.seek(SeekFrom::Start(size.saturating_sub(65557)))?;
    let mut tail = Vec::new();
    file.take(65557).read_to_end(&mut tail)?;
    let count = directory_count(&tail, size as usize)
        .ok_or_else(|| refused("The archive is damaged or has more than 40,000 entries."))?;
    file.rewind()?;
    let provider = if android { "android" } else { "ios" };
    let bundle = inspect(file, count, provider, 1024 * MIB)?;
    if !android && !crate::app::bundle_id(&bundle) {
        return Err(refused("CFBundleIdentifier in Info.plist is not valid."));
    }
    Ok(bundle)
}

fn refused(why: impl Into<String>) -> Error {
    Error::bad("invalid_app", why)
}

fn inspect<R: Read + Seek>(
    data: R,
    count: usize,
    provider: &str,
    max_expanded: u64,
) -> Result<String> {
    let damaged = || refused("The archive is damaged.");
    let mut archive = ZipArchive::new(data).map_err(|_| damaged())?;
    if archive.len() != count {
        return Err(damaged());
    }
    let mut names = HashSet::new();
    let mut sizes = HashMap::new();
    let mut total = 0u64;
    let mut root = None;
    let mut metadata = Vec::new();
    for i in 0..count {
        crate::interrupted()?;
        // A tool may trust the local header instead of the central directory.
        let strict = ZipReadOptions::new().enforce_header_consistency(true);
        let mut entry = archive
            .by_index_with_options(i, strict)
            .map_err(|_| damaged())?;
        let size = entry.size();
        total = total.saturating_add(size);
        if total > max_expanded {
            return Err(refused(format!(
                "The app exceeds {} MiB once expanded.",
                max_expanded / MIB
            )));
        }
        let path = entry.name().map_err(|_| damaged())?.into_owned();
        let name = path.strip_suffix('/').unwrap_or(&path);
        let unsafe_entry = || {
            let shown = name.chars().take(120).collect::<String>();
            refused(format!(
                "Remove the link, encrypted, duplicate or unsafe entry {shown:?} from the archive."
            ))
        };
        if name.chars().count() > 1024
            || name.contains(['\\', ':', '\0'])
            || entry.name_raw().contains(&0)
            || name.split('/').any(|part| matches!(part, "" | "." | ".."))
            || entry.encrypted()
            || !matches!(
                entry.compression(),
                CompressionMethod::Stored | CompressionMethod::Deflated
            )
            || !matches!(
                entry.unix_mode().unwrap_or_default() & 0o170000,
                0 | 0o100000 | 0o040000
            )
        {
            return Err(unsafe_entry());
        }
        let normalized = ComposingNormalizer::new_nfc().normalize(name);
        if !names.insert(super::casefold(&normalized)) {
            return Err(unsafe_entry());
        }
        let base = name.split('/').next().unwrap_or_default();
        if provider == "ios" && base != "__MACOSX" && name != ".DS_Store" {
            if !base.ends_with(".app")
                || base == ".app"
                || root.as_deref().is_some_and(|s| s != base)
            {
                return Err(refused(
                    "The ZIP must contain one simulator .app folder at its top level and nothing else.",
                ));
            }
            root = Some(base.to_owned());
        }
        let info = if provider == "ios" {
            path == format!("{base}/Info.plist")
        } else {
            path == "AndroidManifest.xml"
        };
        sizes.insert(path.clone(), size);
        let mut bounded = entry.by_ref().take(size + 1);
        let read = if info {
            if size > 4 * MIB || !metadata.is_empty() {
                return Err(refused(format!("{name} is repeated or exceeds 4 MiB.")));
            }
            bounded.read_to_end(&mut metadata).map_err(|_| damaged())? as u64
        } else {
            std::io::copy(&mut bounded, &mut std::io::sink()).map_err(|_| damaged())?
        };
        if read != size {
            return Err(damaged());
        }
    }
    if provider == "android" {
        return package(&metadata).ok_or_else(|| {
            refused(
                "No readable AndroidManifest.xml. Use one standalone APK, not a bundle or a split.",
            )
        });
    }
    let root = root.unwrap_or_default();
    let plist = plist::Value::from_reader(Cursor::new(metadata)).ok();
    let props = plist
        .as_ref()
        .and_then(plist::Value::as_dictionary)
        .ok_or_else(|| refused("Info.plist is missing or unreadable."))?;
    let text = |key: &str| {
        props
            .get(key)
            .and_then(plist::Value::as_string)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| refused(format!("Info.plist has no {key}.")))
    };
    let executable = text("CFBundleExecutable")?;
    if executable.contains('/')
        || sizes
            .get(&format!("{root}/{executable}"))
            .is_none_or(|size| *size == 0)
    {
        return Err(refused(
            "The executable named by CFBundleExecutable is missing from the app.",
        ));
    }
    if props
        .get("CFBundlePackageType")
        .is_some_and(|t| t.as_string() != Some("APPL"))
    {
        return Err(refused("CFBundlePackageType in Info.plist must be APPL."));
    }
    let platforms = props.get("CFBundleSupportedPlatforms").ok_or_else(|| {
        refused(
            "Info.plist has no CFBundleSupportedPlatforms. Build the .app for iOS Simulator, or add the key with iPhoneSimulator.",
        )
    })?;
    if !platforms.as_array().is_some_and(|items| {
        items
            .iter()
            .any(|p| p.as_string() == Some("iPhoneSimulator"))
    }) {
        return Err(Error::bad(
            "wrong_platform",
            "CFBundleSupportedPlatforms does not list iPhoneSimulator. Build the .app for iOS Simulator.",
        ));
    }
    text("CFBundleIdentifier").map(str::to_owned)
}

fn reason(text: &str) -> String {
    static CONTROLS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"[\x00-\x08\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]").unwrap()
    });
    static SECRET: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(?:bearer|password|token|key|secret|code)\s*[:= ]+\s*\S+").unwrap()
    });
    static URL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?:\bhttps?://\S+|[A-Za-z0-9_+/=-]{28,})").unwrap());
    let text = CONTROLS.replace_all(text, "");
    let text = SECRET.replace_all(&text, "…");
    let text = URL.replace_all(&text, "…");
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    utf8_percent_encode(
        if text.is_empty() {
            "Local build"
        } else {
            &text
        },
        ESCAPE,
    )
    .to_string()
}

pub fn submit(client: &Client, a: &Arguments, path: &str) -> Result<Value> {
    let target = || {
        Error::new(
            "build_target",
            "Select one approved project and exactly one of android or ios.",
            422,
        )
    };
    let project = session_id(a.text("project").ok_or_else(target)?)?;
    let [provider] = a.0["providers"].as_array().ok_or_else(target)?.as_slice() else {
        return Err(target());
    };
    let provider = provider.as_str().ok_or_else(target)?;
    let media = match provider {
        "android" => "application/vnd.android.package-archive",
        "ios" => "application/zip",
        _ => return Err(target()),
    };
    let data = snapshot(path, provider)?;
    let bundle = validate(&data, provider).ok_or_else(|| {
        Error::new(
            "invalid_build",
            "Use a standalone APK or one signed-off Simulator .app ZIP for this project.",
            422,
        )
    })?;
    let sha = hex(&Sha256::digest(&data));
    let default = format!("{provider}-{sha}");
    let reference = a.text("reference").unwrap_or(&default);
    let route = format!("projects/{project}/build-missions/{provider}");
    let mut check = json_response(
        client
            .request(Method::GET, &format!("{route}/approval"))
            .query(&[("sha256", &sha)])
            .header("Idempotency-Key", reference),
    )?;
    if check["project"] != project
        || check["provider"] != provider
        || check["bundle"] != bundle
        || check["sha256"] != sha
        || check["reference"] != reference
    {
        return Err(Error::new(
            "build_mismatch",
            "Approval does not match the requested build.",
            409,
        ));
    }
    if a.flag("check_only") {
        check["bytes"] = json!(data.len());
        check["uploaded"] = json!(false);
        return Ok(check);
    }
    let result = if !check["mission"].is_null() {
        let id = session_id(text(&check, "mission")?)?;
        super::missions::validate_id(client.get(&format!("missions/{id}"))?, id)?
    } else {
        if check["approved"] != true {
            return Err(Error::new(
                "approval_required",
                format!(
                    "Ask the owner to approve {provider} SHA-256 {sha} for project {project}. No upload or reservation."
                ),
                403,
            ));
        }
        let request = client
            .request(Method::POST, &route)
            .timeout(Duration::from_secs(240))
            .header("Idempotency-Key", reference)
            .header("Content-Type", media)
            .header("X-SHA256", &sha)
            .header("X-Stackbrd-Reason", reason(a.required("reason")?))
            .body(data);
        json_response(request).map_err(|e|if e.status<500{e}else{Error::new("upload_interrupted",format!("Check this build with check_only=true and reference {reference}. Never change the reference after an uncertain submission."),503)})?
    };
    if result["project"] != project
        || result["local_build"] != true
        || result["runs"].as_array().is_none_or(|v| v.len() != 1)
        || result["runs"][0]["provider"] != provider
        || result["runs"][0]["build_sha256"] != sha
    {
        return Err(Error::new(
            "build_mismatch",
            "Unexpected mission receipt. Inspect your existing missions.",
            409,
        ));
    }
    Ok(result)
}

#[cfg(test)]
mod import_tests {
    use super::*;

    #[test]
    fn mobile_archive_limits() {
        for size in [1, 64 * MIB + 1, 150 * MIB, 178 * MIB, 256 * MIB] {
            assert!(accepted_size(size));
        }
        for size in [0, 256 * MIB + 1, u64::MAX] {
            assert!(!accepted_size(size));
        }
        assert_eq!(MAX_EXPANDED, 1 << 30);
    }

    #[test]
    fn oversized_files_fail_before_reading_or_contacting_the_server() {
        let dir = tempfile::tempdir().unwrap();
        for (provider, name) in [("android", "app.apk"), ("ios", "app.zip")] {
            let path = dir.path().canonicalize().unwrap().join(name);
            let file = File::create(&path).unwrap();
            file.set_len(MAX_SIZE + 1).unwrap();
            let err = snapshot(path.to_str().unwrap(), provider).unwrap_err();
            assert_eq!(err.code, "build_size");
        }
    }

    fn ios(info: &str, extra: &str) -> Vec<u8> {
        use std::io::Write;
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        for (name, data) in [
            ("Demo.app/Info.plist", info),
            ("Demo.app/Demo", "code"),
            (extra, "x"),
        ] {
            zip.start_file(name, options).unwrap();
            zip.write_all(data.as_bytes()).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn crafted_archives_are_refused() {
        let info = r#"<plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>dev.example.demo</string>
            <key>CFBundleExecutable</key><string>Demo</string>
            <key>CFBundleSupportedPlatforms</key><array><string>iPhoneSimulator</string></array>
            </dict></plist>"#;
        let good = ios(info, "Demo.app/xx/data");
        assert_eq!(validate(&good, "ios").as_deref(), Some("dev.example.demo"));
        let count = directory_count(&good, good.len()).unwrap();
        assert!(inspect(Cursor::new(&good), count, "ios", 100).is_err());

        // The executable's name follows its 30-byte local and 46-byte central headers.
        let name = b"Demo.app/Demo";
        let mut found = (0..good.len()).filter(|i| good[*i..].starts_with(name));
        let (local, central) = (found.next().unwrap() - 30, found.next().unwrap() - 46);
        for (case, bytes) in [
            ("local name", vec![(local + 42, b'0')]),
            ("local method", vec![(local + 8, 0)]),
            ("local checksum", vec![(local + 14, !good[local + 14])]),
            ("local compressed size", vec![(local + 18, 1)]),
            ("local size", vec![(local + 22, 1)]),
            ("local encryption", vec![(local + 6, 1)]),
            ("encryption", vec![(local + 6, 1), (central + 8, 1)]),
            ("compression", vec![(local + 8, 12), (central + 10, 12)]),
            (
                "symlink",
                vec![(central + 41, 0o120000_u16.to_be_bytes()[0])],
            ),
        ] {
            let mut data = good.clone();
            for (offset, byte) in bytes {
                assert_ne!(data[offset], byte, "{case}");
                data[offset] = byte;
            }
            assert!(validate(&data, "ios").is_none(), "{case}");
        }
        // Same-length names bypass the checks made by the writer.
        for name in [
            "Demo.app/../data",
            "Demo.app/x\\data",
            "Demo.app//x/data",
            "Demo.app/DEMO",
        ] {
            let mut data = ios(info, &"x".repeat(name.len()));
            for i in 0..data.len() - name.len() {
                if data[i..].starts_with("x".repeat(name.len()).as_bytes()) {
                    data[i..i + name.len()].copy_from_slice(name.as_bytes());
                }
            }
            assert!(validate(&data, "ios").is_none(), "{name}");
        }
        // plist 1.10 aborts the process on this property list.
        let nested = "<array>".repeat(250_000) + &"</array>".repeat(250_000);
        let deep = ios(
            &format!("<plist version=\"1.0\">{nested}</plist>"),
            "Demo.app/xx/data",
        );
        assert!(validate(&deep, "ios").is_none());
    }

    #[test]
    #[ignore = "requires a private Simulator ZIP and standalone APK"]
    fn verify_local_mobile_archives() {
        for (provider, path_key, bundle_key) in [
            ("ios", "TEST_IOS_ARCHIVE", "TEST_IOS_BUNDLE"),
            ("android", "TEST_ANDROID_ARCHIVE", "TEST_ANDROID_BUNDLE"),
        ] {
            let data = snapshot(&std::env::var(path_key).unwrap(), provider).unwrap();
            assert_eq!(
                validate(&data, provider).unwrap(),
                std::env::var(bundle_key).unwrap()
            );
        }
    }
}
