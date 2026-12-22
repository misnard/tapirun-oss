# Contributing

Bug reports, fixes and documentation changes are welcome. Open an
[issue](https://github.com/misnard/tapirun-oss/issues) before a large change, so we
can agree on the approach. Report security problems through the
[private channel](SECURITY.md), never in an issue.

## Report a bug

Include:

- the output of `tapirun --version`, or the commit you built;
- your macOS or Linux version, and the Xcode or Android SDK version;
- the command, the scenario and the error;
- what you expected.

`tapirun doctor --local` prints most of the versions. Use an app and data you can
share. Do not attach reports, recordings, screenshots, credentials or full logs
from a private app.

## Propose a change

1. Work on a branch and keep the change small.
2. Add a test that fails without the change.
3. Run the checks below for each crate you touched.
4. In the pull request, say what you ran and which platforms you could not test.

The `CI` workflow runs on each pull request, on Linux x86-64 and macOS arm64. It
checks the format of every crate, runs Clippy and the tests, and runs the Python
tests with the CLI it built. It also audits the list of public files. It does not
start a simulator or an emulator. If your change touches a device, run the demo on
that platform and give the result.

Do not commit app reports, captures, recordings, keys, packages or machine logs.

## Code rules

New code is in Rust. This includes tests, tools and the browser interface.
Manifests, lock files, sample data and documentation stay declarative.

The Python service, the XCTest and Android drivers and the two Sentiers apps are
older code, kept for compatibility. Their checksums are in
[distribution/legacy.sha256](distribution/legacy.sha256), and the audit rejects any
change to them. To change what they do, first cover the current behavior with Rust
tests: results, errors, permissions, timeouts and shutdown. Then port that part to
Rust, check that it behaves the same, and change it there.

Keep the names `ios-replay`, `ios_replay` and `ios_*`. Existing clients use them.

| Folder | Content |
| --- | --- |
| `native/cli` | The `tapirun` command, the local service, the MCP server and the reports |
| `native/live` | The live viewer, compiled to WebAssembly |
| `native/sim-display` | Screen capture of the iOS Simulator, macOS only |
| `native/artifact` | Checksums and file checks shared by the crates |
| `native/package` | Export of the public sources, audit and release archives |
| `native/lab` | Test bench that uses real simulators, emulators and browsers |
| `native/src`, `native/guest`, `src/ios_replay`, `scripts/compute` | The older service and its Linux VM part |
| `examples` | The Sentiers apps and their scenario |

## Build and test

You need Rust 1.91 and a C compiler. On a Mac, Xcode provides the compiler. The
first build downloads the dependencies listed in the lock files.

```sh
cargo test --locked --manifest-path native/cli/Cargo.toml
cargo clippy --locked --all-targets --manifest-path native/cli/Cargo.toml -- -D warnings
cargo fmt --check --manifest-path native/cli/Cargo.toml
```

Use the same commands with the manifest of the crate you changed. Ignored tests
need an SDK, a browser or an older CLI.

The Python tests cover the older service and compare it with the CLI. Run them in a
virtual environment with Python 3.11 or newer:

```sh
python -m pip install ".[host,test,validation]" ./native
TAPIRUN_TEST_CLI="$PWD/native/cli/target/debug/tapirun" python -m pytest -q
```

One test checks that a change adds no code outside Rust. Commit your change, then
give it the full ID of the commit you started from:

```sh
TAPIRUN_DIFF_BASE=$(git merge-base origin/main HEAD) \
  cargo test --locked --manifest-path native/cli/Cargo.toml --test rust_only
```

## Build the live viewer

The default build shows a JPEG preview. For the smooth viewer, install the
WebAssembly target and the exact `wasm-bindgen` version:

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
```

Then build the module and the CLI from the root of the repository:

```sh
cargo run --locked --manifest-path native/package/Cargo.toml -- web --out ../tapirun-web
TAPIRUN_WEB_DIR="$PWD/../tapirun-web" cargo build --release --locked \
  --manifest-path native/cli/Cargo.toml --features live-web
```

The output folder must not exist yet. The `console-web` feature needs files that
are not public, so it cannot be built from this repository.

## Build the Sentiers app

`tapirun demo` compiles the iOS app on its first run. You can also build each app
yourself, after `tapirun setup`:

```sh
tapirun local build-demo --provider ios
tapirun local build-demo --provider android --allow-downloads
```

The Android app needs JDK 17, Gradle 8.13, Android SDK Platform 36 and
Build Tools 35.0.0. `--allow-downloads` lets Gradle fetch its
dependencies. The result goes to the cache of the profile.

## Check the public files

The files of this repository are listed in
[distribution/public.txt](distribution/public.txt). Add or remove a line when you
add or remove a file. `README.md`, `CONTRIBUTING.md`, `SECURITY.md`,
`THIRD_PARTY_NOTICES.md`, `LICENSE` and `NOTICE` exist twice, here and in
`distribution/`. The files of `.github` and `.gitignore` also have a copy in
`distribution/github/`. Edit both copies, or the audit fails.

`source` copies the listed files to a new folder and checks them. The folder must
not exist yet:

```sh
cargo run --locked --manifest-path native/package/Cargo.toml -- source --out ../tapirun-export
```

`audit --tree` runs the same checks on an existing tree. It rejects any extra
file, so run it on a clean clone or an export, with the build output elsewhere.

A `v*` tag starts the `Release` workflow. The tag must match the version of
`native/cli`. The workflow attests the origin of the archives, then prepares a
draft release with the archives and their checksums. A maintainer publishes it.

Before publishing, check out the reviewed commit and download the three draft
archives and `SHA256SUMS` to an empty directory. From the repository root, run
the check with the tag you intend to release.

```sh
cargo run --locked --manifest-path native/package/Cargo.toml -- verify-release \
  --dir ../download --tag v1.0.0-rc.17 --revision "$(git rev-parse HEAD)" --github
```

The check verifies the GitHub provenance of all four files, including the
signing workflow, tag and commit, then inspects the archives without executing
their binaries. Omit `--github` only for local rehearsals. A local check returns
`github_attestations` equal to zero and provides no proof of origin.

## Test bench

`native/lab` starts real simulators and emulators. Use a machine you own, a
separate profile and fictional data. Run
`cargo run --locked --manifest-path native/lab/Cargo.toml -- --help` for the list
of tests.

For an offline rehearsal, `first-visit --release` accepts the release archive
for this host, its detached OpenSSL SHA-256 signature with a `.sig` suffix and
the corresponding public key in `candidate.pub`. Supply the SHA-256 digest of
that public key through `--fingerprint` from a separate trusted source. Use an
absolute path to a new directory for `--out`. The command times a loopback
download, checks the signature, configures a temporary agent and verifies the
report and offline replay. Android builds Sentiers from the archive and needs
a populated `GRADLE_USER_HOME`. This local signing key is disposable. Always
verify the GitHub attestations separately before publication.

## License of your contributions

Unless you say otherwise, your contributions are under the
[Apache License 2.0](LICENSE), as described in its section 5. Make sure you have
the right to submit them. If you include third-party content, give its source,
its license and the notices to keep.
