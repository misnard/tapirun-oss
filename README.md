# Tapirun

Tapirun runs a scripted test of your iOS or Android app on a temporary
simulator or emulator. You start it from a terminal, or a coding agent starts
it for you through MCP.

- Each run gets its own device. The device is deleted when the run ends.
- You can watch the screen live in a browser. The view is read-only.
- Each run leaves an HTML report with the recording and the result of every step.
- Recordings and reports stay on your machine. There is no account and no
  telemetry.

It is made for developers who want a repeatable check of a user journey, and
for agents that need to see an app run before they say a change works. The CLI
does not need an AI model.

```sh
tapirun run --provider ios \
  --app MyApp.app --scenario scenario.json --video out/notes.mp4
```

Tapirun is a release candidate. Read the [status and limits](#status-and-limits)
before you rely on it.

[Website and recorded runs](https://tapirun.misnard.com/) ·
[Scenario format](docs/scenarios.md) ·
[Profiles, teams and upgrades](docs/self-hosting.md)

## What you need

| To | Install |
| --- | --- |
| Build Tapirun | Rust 1.91 or newer |
| Record any test | `ffmpeg` with libx264, and `ffprobe`, both on your `PATH` |
| Test on iOS | An Apple Silicon Mac, Xcode opened at least once, and an iOS 17 or newer simulator runtime |
| Test on Android | JDK 17 and the [Android SDK packages](#android) for your machine |

## Run the demo

The repository includes Sentiers, a small hiking app. Its interface is in
French, so the labels you see in the demo are French too.

If you downloaded a [release archive](docs/self-hosting.md#release-archives),
verify it, extract it, and add its `bin` directory to your `PATH`. Skip the
compilation below. For a source archive, start in its extracted directory and
skip the first two lines.

```sh
git clone https://github.com/misnard/tapirun-oss.git tapirun
cd tapirun
cargo build --release --locked --manifest-path native/cli/Cargo.toml
export PATH="$PWD/native/cli/target/release:$PATH"
```

Start the local service on the Mac that will run the simulator. For an Android
emulator, follow the [Android instructions](#android) instead.

```sh
tapirun setup --provider ios
```

`setup` checks Xcode and FFmpeg, then starts a service on `127.0.0.1`. If
something is missing, it tells you what to check and starts nothing. Add
`--preview` to see the checks without creating any file.

```sh
tapirun demo --provider ios
```

The first run compiles Sentiers with Xcode. The test then saves a trail, creates
a packing list and checks the favorites. A run took 80 to 95 seconds on our test
Mac. Starting the simulator is the slow part, and it can take several minutes the
first time or on a busy machine. The output ends with a JSON result:

- `passed`: every step succeeded.
- `complete`: the recording, captures and report are all there and unchanged.
- `clean`: the device was deleted.

Open the file shown as `report_path`. The MP4 is at `video_path`.

To see a failed run, let the demo save the wrong trail on purpose:

```sh
tapirun demo --provider ios --regression
```

Step 23 fails and the command exits with code 1. That is the expected result.

## Test your own app

Build your app for the iOS Simulator. An `.ipa` or a build for a physical device
does not work. Then describe the journey in a JSON file:

```json
{
  "version": 1,
  "bundle": "com.example.notes",
  "steps": [
    {"op": "tap", "target": {"text": "New note"}},
    {"op": "tap", "target": {"identifier": "title-field"}},
    {"op": "type", "text": "Groceries"},
    {"op": "tap", "target": {"text": "Save"}},
    {"op": "wait", "target": {"text": "Groceries"}},
    {"op": "screenshot"}
  ]
}
```

A target is found through its accessibility label or identifier. `wait` is the
assertion: it fails if the element does not appear in time. The
[scenario format](docs/scenarios.md) lists every step and option.

Run it on the service you started with `setup`:

```sh
tapirun run --provider ios \
  --app MyApp.app --scenario scenario.json --video out/notes.mp4
```

If the test passes, you get `out/notes.mp4` and `out/notes.html`, and the exit
code is 0. If a step fails, the error names the step and the exit code is 1.
The HTML report is still written, with the recording inside it. Tapirun never
overwrites an existing file, so choose a new name for each run.

Add `--live` to watch the test. Add `--detach` to get a mission ID and your
terminal back at once. A detached run takes no `--video`. This command waits for
the end and prints the paths of the report and the MP4. It exits with code 1 if
the test failed:

```sh
tapirun local follow MISSION_ID
```

## Connect Codex or Claude Code

Look at the MCP entry first, then apply it:

```sh
tapirun setup --provider ios --agent codex --preview
tapirun setup --provider ios --agent codex --apply
```

Use `--agent claude` for Claude Code. If the agent already has another `tapirun`
entry, `setup` stops and changes nothing. Reload the agent, then try:

> Run the Sentiers demo on iOS with Live on. Tell me which trail was saved, then
> show me the report.

The agent gets eight tools:

| Tool | Use |
| --- | --- |
| `tapirun_providers` | See the platforms and free slots. |
| `tapirun_create` | Reserve a device, then install and open an app. |
| `tapirun_inspect` | Read the screen's accessibility tree, or get a Live code. |
| `tapirun_action` | Run one step. |
| `tapirun_scenario` | Run a whole scenario. |
| `tapirun_follow` | Follow a run without starting another. |
| `tapirun_results` | Read the evidence, including from a new conversation. |
| `tapirun_destroy` | Release a device. |

To test your app, the agent calls `tapirun_scenario` with the absolute path of
the build and the scenario itself:

```json
{
  "path": "/absolute/path/MyApp.app",
  "scenario": {"steps": [{"op": "wait", "target": {"text": "New note"}}]},
  "live": true
}
```

`path` can be a simulator `.app`, a `.zip` that contains one, or an `.apk`.
Closing the agent releases the devices it reserved. A detached run continues.

Your agent may send screenshots and text from the app to its model provider.
Use test data. An iOS simulator app runs on your Mac with your rights, so connect
only agents you already trust with a terminal.

## Watch a run live

```sh
tapirun demo --provider ios --live
```

Open the printed address and enter the code within two minutes. The code works
once. You can close the page at any time. The test and the recording continue.

`tapirun local console` opens a page with all the devices of the profile.
`tapirun local live off` cuts every viewer until you run `tapirun local live on`.

The default build shows a JPEG preview. The smoother viewer is a separate
WebAssembly module, described in [CONTRIBUTING](CONTRIBUTING.md#build-the-live-viewer).

## Read the report

The report is one HTML file that opens offline. It shows the verdict, the video
and the list of steps with their time in the video. For a failed step, compare
the expected label with the labels that were on the screen.

The video is embedded in the HTML. Share the report only with people who may see
the app.

Stop the service when you are done. You can still check the last demo from disk:

```sh
tapirun local stop
tapirun local review
```

The next `run` or `demo` starts the service again. To remove Tapirun's service and
credentials, use `tapirun local uninstall`. The recordings stay in
`~/.tapirun/local` until you delete them.

## Android

Install these packages with Android Studio or `sdkmanager`, then set
`ANDROID_HOME` and `JAVA_HOME`:

- platform-tools, the emulator, build-tools 33 or newer and platform 34 or newer
- a phone system image, API 30 or newer, for the processor of your machine:
  ARM64 on Apple Silicon, x86-64 on an Intel or AMD host

On Linux, your user also needs access to `/dev/kvm`. Check the host first:

```sh
tapirun doctor --local --provider android
```

If the service already runs for iOS, stop it with `tapirun local stop`. Then test
an APK. This does not need Gradle:

```sh
tapirun setup --provider android
tapirun run --provider android \
  --app app-debug.apk --scenario scenario.json --video out/android.mp4
```

To run Sentiers, put Gradle 8.13 on your `PATH`, point `JAVA_HOME` at **JDK 17**
and install Android SDK Platform 36 and Build Tools **35.0.0**. Gradle can
download missing packages into a writable SDK. If you use a read-only SDK,
install both packages first. Build Tools 36 alone does not satisfy this build.

```sh
tapirun local build-demo --provider android --allow-downloads
tapirun demo --provider android
```

Without that build, the Android demo stops at once with `demo_missing`.
If Gradle reports different JVM targets for Java and Kotlin, check
`"$JAVA_HOME/bin/java" -version`. We reproduced the mismatch with JDK 23.
Select JDK 17 in this terminal and repeat the build command.
In a container with a read-only home directory, set `ANDROID_USER_HOME` to a
private writable directory for the Android tools and debug keystore. Set
`GRADLE_USER_HOME` to a writable cache. You can omit `--allow-downloads` once
the required Gradle dependencies are cached.

To run both platforms side by side, stop the service and start it again with
`tapirun setup --provider both --slots 2`.

## Share devices in a team

One machine can act as a controller, and Macs or Linux hosts can lend it their
simulators and emulators. Each worker connects out to the controller, so workers
open no port. You provide the SSH tunnel or HTTPS address. The steps are in
[Profiles, teams and upgrades](docs/self-hosting.md#share-devices-in-a-team).

## Status and limits

We ran Sentiers on iOS 26.5 and Android 14 on an Apple Silicon Mac with
Xcode 26.6. We also ran all 24 steps on Android 15 in a container on an
x86-64 Linux host with KVM. That test used a local SDK and cached Gradle
dependencies with networking disabled. First-time setup by someone outside
the project has yet to be measured.

Limits you may meet:

- Simulators and emulators only. No physical devices.
- No step can check that an element is absent.
- No deep link, double tap or pinch.
- No JUnit output. Use the exit code or the JSON result.
- 200 steps and 5 minutes of recording per scenario.
- Up to four devices per profile, one by default.
- The live stream on a Mac uses private CoreSimulator interfaces. Another Xcode
  version can fall back to the JPEG preview.

The repository also contains an older Python service, its OpenAPI files and its
drivers. They stay for compatibility. You do not need them for anything on this
page.

[Report a bug](https://github.com/misnard/tapirun-oss/issues) ·
[Contribute](CONTRIBUTING.md) · [Report a vulnerability](SECURITY.md)

## License

Tapirun is available under the [Apache License 2.0](LICENSE). See also the
[third-party notices](THIRD_PARTY_NOTICES.md).
