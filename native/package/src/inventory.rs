//! A conservative inventory includes test, build and target-specific crates.
//! Read licensing material from the original locked archive, not mutable
//! expanded directories. Do not copy dependency code into the public tree.
use super::*;
use flate2::read::GzDecoder;
use regex::Regex;
use std::fmt::Write as _;

#[derive(Args)]
pub struct Options {
    #[arg(long)]
    out: PathBuf,
    #[command(flatten)]
    samples: Option<Samples>,
}
/// Give all four when the archives carry prebuilt samples, otherwise none.
/// Clap reports the missing ones.
#[derive(Args)]
struct Samples {
    /// Gradle's plain debugRuntimeClasspath report for Sentiers.
    #[arg(long, required = false)]
    android_runtime: PathBuf,
    /// Local Gradle user home used for the sample.
    #[arg(long, required = false)]
    gradle_home: PathBuf,
    #[arg(long, required = false)]
    apk: PathBuf,
    #[arg(long, required = false)]
    ios: PathBuf,
}
const LOCKS: [&str; 9] = [
    "native",
    "native/cli",
    "native/guest",
    "native/live",
    "native/sim-display",
    "native/lab",
    "native/lab/pattern",
    "native/lab/linux",
    "native/package",
];
type Notices = BTreeMap<String, BTreeSet<String>>;

fn collect(texts: &mut Notices, who: &str, text: &str) {
    if !text.trim().is_empty() {
        texts
            .entry(text.trim().to_owned())
            .or_default()
            .insert(who.into());
    }
}
fn legal_name(s: &str) -> bool {
    let s = s.to_ascii_lowercase();
    let name = s.rsplit('/').next().unwrap();
    let extension = name.rsplit_once('.').map(|(_, x)| x);
    if !matches!(
        extension,
        None | Some(
            "txt"
                | "md"
                | "rst"
                | "license"
                | "mit"
                | "apache"
                | "0"
                | "1"
                | "2"
                | "bsd"
                | "unicode"
                | "zlib"
        )
    ) {
        return false;
    }
    [
        "copyright",
        "licence",
        "license",
        "notice",
        "copying",
        "unlicense",
    ]
    .iter()
    .any(|key| {
        name.strip_prefix(key)
            .is_some_and(|tail| tail.is_empty() || tail.starts_with(['.', '-', '_']))
    }) || s.split('/').any(|p| p == "licenses")
}
fn archive_info(file: &Path, who: &str, notices: &mut Notices) -> Result<(String, usize)> {
    let mut contents = tar::Archive::new(GzDecoder::new(fs::File::open(file)?));
    let mut license = None;
    let mut count = 0;
    for entry in contents.entries()? {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path()?.into_owned();
        let name = path.strip_prefix(who)?.to_str().context("non utf-8")?;
        if name == "Cargo.toml" {
            let mut s = String::new();
            entry.read_to_string(&mut s)?;
            let info: toml::Value = toml::from_str(&s)?;
            let package = &info["package"];
            license = package
                .get("license")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
                .or_else(|| {
                    package
                        .get("license-file")
                        .map(|_| "LicenseRef-included".into())
                });
        } else if legal_name(name) && entry.size() < 2 << 20 {
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes)?;
            if bytes.contains(&0) {
                continue;
            }
            let text = String::from_utf8_lossy(&bytes);
            collect(notices, who, &text);
            count += 1;
        }
    }
    Ok((
        license.with_context(|| format!("License missing for {who}"))?,
        count,
    ))
}

fn cargo(root: &Path, texts: &mut Notices) -> Result<Vec<Value>> {
    for dir in LOCKS {
        run(Command::new("cargo")
            .args(["fetch", "--locked", "--manifest-path"])
            .arg(root.join(dir).join("Cargo.toml")))?;
    }
    let home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap()).join(".cargo"));
    let caches = fs::read_dir(home.join("registry/cache"))?
        .map(|e| e.map(|v| v.path()))
        .collect::<io::Result<Vec<_>>>()?;
    let mut pkgs = BTreeMap::<(String, String, String), BTreeSet<String>>::new();
    for dir in LOCKS {
        let data: toml::Value =
            toml::from_str(&fs::read_to_string(root.join(dir).join("Cargo.lock"))?)?;
        for p in data["package"].as_array().context("lock packages")? {
            if p.get("source").is_none() {
                continue;
            }
            let field = |key: &str| p[key].as_str().map(str::to_owned).context("lock metadata");
            ensure!(
                field("source")? == "registry+https://github.com/rust-lang/crates.io-index",
                "non-registry dependency"
            );
            pkgs.entry((field("name")?, field("version")?, field("checksum")?))
                .or_default()
                .insert(dir.into());
        }
    }
    let mut list = Vec::new();
    for ((name, version, expected), targets) in pkgs {
        let who = format!("{name}-{version}");
        ensure!(safe(&who) && !who.contains('/'));
        let path = caches
            .iter()
            .map(|d| d.join(format!("{who}.crate")))
            .find(|p| p.is_file())
            .with_context(|| format!("Fetch locked package {who} first"))?;
        ensure!(
            checksum(&path)? == expected,
            "Registry archive differs from Cargo.lock: {who}"
        );
        let (license, documents) = archive_info(&path, &who, texts)?;
        list.push(json!({"name":name,"version":version,"sha256":expected,"license":license,"used_by":targets,"license_documents":documents}));
    }
    Ok(list)
}

fn gradle(data: &str) -> Result<BTreeSet<[String; 3]>> {
    ensure!(
        data.contains("debugRuntimeClasspath")
            && data.contains("BUILD SUCCESSFUL")
            && !data.contains("FAILED")
    );
    let re = Regex::new(r"--- ([\w.-]+):([\w.-]+)(?::([^ ]+))?(?: -> ([^ ]+))?")?;
    let mut result = BTreeSet::new();
    for line in data
        .lines()
        .filter(|l| l.contains("--- ") && !l.ends_with(" (c)"))
    {
        if !line.contains("+--- ") && !line.contains("\\--- ") {
            continue;
        }
        let m = re
            .captures(line)
            .with_context(|| format!("Unknown Gradle dependency {line}"))?;
        let version = m
            .get(4)
            .or_else(|| m.get(3))
            .context("missing version")?
            .as_str();
        let parts = [m[1].to_owned(), m[2].to_owned(), version.to_owned()];
        ensure!(
            parts.iter().all(|v| safe(v) && !v.contains('/')),
            "Unknown component {line}"
        );
        result.insert(parts);
    }
    ensure!(!result.is_empty());
    Ok(result)
}

fn android(o: &Samples, notices: &mut Notices) -> Result<Vec<Value>> {
    let graph = gradle(&fs::read_to_string(&o.android_runtime)?)?;
    let mut list = Vec::new();
    let name = Regex::new(r"(?s)<license>.*?<name>\s*([^<>]+?)\s*</name>.*?</license>")?;
    let parent = Regex::new(
        r"(?s)<parent>\s*<groupId>([\w.-]+)</groupId>\s*<artifactId>([\w.-]+)</artifactId>\s*<version>([\w.-]+)</version>",
    )?;
    let cache = o.gradle_home.join("caches/modules-2/files-2.1");
    for [g, a, v] in graph {
        let who = format!("{g}:{a}:{v}");
        let dir = cache.join(&g).join(&a).join(&v);
        let mut licenses = BTreeSet::new();
        let mut inherited = None;
        let mut hashes = BTreeMap::new();
        if dir.is_dir() {
            for file in relative(&dir)? {
                let base = Path::new(&file).file_name().unwrap().to_str().unwrap();
                let path = dir.join(&file);
                if file.ends_with(".pom") {
                    let data = fs::read_to_string(&path)?;
                    for item in name.captures_iter(&data) {
                        licenses.insert(item[1].trim().to_owned());
                    }
                    if licenses.is_empty()
                        && let Some(p) = parent.captures(&data)
                    {
                        ensure!(p.iter().skip(1).flatten().all(|v| safe(v.as_str())));
                        let base = cache.join(&p[1]).join(&p[2]).join(&p[3]);
                        for pom in relative(&base)?.into_iter().filter(|v| v.ends_with(".pom")) {
                            for item in name.captures_iter(&fs::read_to_string(base.join(pom))?) {
                                licenses.insert(item[1].trim().to_owned());
                                inherited = Some(format!("{}:{}:{}", &p[1], &p[2], &p[3]));
                            }
                        }
                    }
                }
                if file.ends_with(".aar") || file.ends_with(".jar") {
                    hashes.insert(base.to_owned(), checksum(&path)?);
                    let mut z = zip::ZipArchive::new(fs::File::open(&path)?)?;
                    for i in 0..z.len() {
                        let mut item = z.by_index(i)?;
                        if item.is_file() && legal_name(&item.name()?) && item.size() < 2 << 20 {
                            let mut bytes = Vec::new();
                            item.read_to_end(&mut bytes)?;
                            if !bytes.contains(&0) {
                                collect(notices, &who, &String::from_utf8_lossy(&bytes));
                            }
                        }
                    }
                }
            }
        }
        ensure!(
            !licenses.is_empty() || hashes.is_empty(),
            "Missing license metadata for {who}"
        );
        list.push(
            json!({"coordinate":who,"licenses":licenses,"parent_pom":inherited,"archives":hashes}),
        );
    }
    let mut z = zip::ZipArchive::new(fs::File::open(&o.apk)?)?;
    for i in 0..z.len() {
        let mut item = z.by_index(i)?;
        if item.is_file() && legal_name(&item.name()?) && item.size() < 2 << 20 {
            let mut bytes = Vec::new();
            item.read_to_end(&mut bytes)?;
            if !bytes.contains(&0) {
                collect(notices, "Sentiers.apk", &String::from_utf8_lossy(&bytes));
            }
        }
    }
    Ok(list)
}
impl Options {
    pub fn run(&self) -> Result<Value> {
        let root = workspace()?;
        let mut notices = Notices::new();
        let crates = cargo(&root, &mut notices)?;
        let samples = match &self.samples {
            Some(o) => {
                json!({"android":{"sha256":checksum(&o.apk)?,"runtime":android(o, &mut notices)?},
                "ios":{"sha256":checksum(&o.ios)?,"runtime":"system Swift and Apple SDK"}})
            }
            None => Value::Null,
        };
        let historical: toml::Value =
            toml::from_str(&fs::read_to_string(root.join("pyproject.toml"))?)?;
        let optional = &historical["project"];
        let data = json!({"schema":1,"rust_locks_including_test_dependencies":crates,
            "samples":samples,
            "optional_legacy_python_not_bundled":{"core":optional["dependencies"],"extras":optional["optional-dependencies"]},
            "other_tools_not_bundled":["Xcode and CoreSimulator","Android SDK and Emulator","JDK","FFmpeg and FFprobe","Gradle for rebuilding Sentiers","OpenSSL for verification"]});
        let mut legal = fs::read_to_string(root.join("distribution/THIRD_PARTY_NOTICES.md"))?;
        for (text, projects) in &notices {
            writeln!(
                legal,
                "\n\n-----\n{}\n\n{}",
                projects.iter().cloned().collect::<Vec<_>>().join(", "),
                text
            )?;
        }
        create(&self.out)?;
        write(
            &self.out.join("components.json"),
            serde_json::to_vec_pretty(&data)?,
        )?;
        write(&self.out.join("THIRD_PARTY_NOTICES"), legal)?;
        let components = data["samples"]["android"]["runtime"].as_array();
        Ok(
            json!({"rust":crates.len(),"android":components.map_or(0, Vec::len),"documents":notices.len()}),
        )
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn samples_are_given_together_or_not_at_all() {
        use clap::Parser;
        let parse = |extra: &[&str]| {
            crate::Options::try_parse_from(
                [&["tapirun-package", "inventory", "--out", "x"], extra].concat(),
            )
        };
        let all = "--android-runtime a --gradle-home b --apk c --ios d";
        let all = all.split(' ').collect::<Vec<_>>();
        assert!(parse(&[]).is_ok());
        assert!(parse(&all).is_ok());
        assert!(parse(&all[..6]).is_err());
    }
    #[test]
    fn license_documents_exclude_implementation() {
        for path in [
            "LICENSE-MIT",
            "licenses/Apache-2.0.txt",
            "package/NOTICE.md",
            "COPYING",
        ] {
            assert!(super::legal_name(path));
        }
        for path in [
            "src/copying.rs",
            "NOTICE.class",
            "licenses/A.java",
            "licenseScanner.sh",
            "COPYING-report.cpp",
        ] {
            assert!(!super::legal_name(path));
        }
    }
    #[test]
    fn selected_versions_and_constraints() {
        let example = "debugRuntimeClasspath\n+--- foo:bar:2.1 (c)\n|    +--- a:b:1.0 -> 3.2 (*)\n\\--- z:a -> 2.0\nBUILD SUCCESSFUL";
        let result = super::gradle(example).unwrap();
        assert_eq!(result.len(), 2);
        assert!(result.contains(&["a".to_owned(), "b".into(), "3.2".into()]));
        assert!(super::gradle(&format!("{example}\nFAILED")).is_err());
    }
}
