# Profiles, teams and upgrades

This page is a reference for people who run the Tapirun service on their own
machines. The [README](../README.md) covers the first run.

- [Profiles](#profiles)
- [Slots and memory](#slots-and-memory)
- [Demo templates](#demo-templates)
- [Live access](#live-access)
- [Share devices in a team](#share-devices-in-a-team)
- [Release archives](#release-archives)
- [Upgrade and roll back](#upgrade-and-roll-back)
- [When a device does not start or is not released](#when-a-device-does-not-start-or-is-not-released)
- [Uninstall](#uninstall)

## Profiles

A profile is one private service with its settings, credentials, devices and
results. Its folder is `~/.tapirun/local/default`, readable only by you. The
service listens on `127.0.0.1`, on a free port unless you pass `--port`.

Use one profile per project. Name it on every command:

```sh
tapirun --local-profile notes setup --provider ios --project notes
tapirun --local-profile notes demo --provider ios
```

A name must use letters, digits, `-` or `_`. You can also give the absolute path
of an empty folder.

`setup`, `demo`, `live`, `local`, `template` and `worker` use the `default`
profile when you name none. If you also configured the older Python service on
this machine, `run`, `create` and `inspect` use that service unless you add
`--local-profile default`.

Results stay in the profile until you delete them. Nothing is cleaned up
automatically, so watch the free disk space.

```sh
tapirun local status
tapirun local stop
```

`status` prints the address and the capacity. `stop` ends the service and keeps
the results. It refuses while a device is in use.

## Slots and memory

A slot is one running device. A profile has one slot by default and four at most.
Stop the service before you change its limits:

```sh
tapirun local stop
tapirun setup --provider both --slots 2
```

`tapirun local status` shows `capacity.free_slots`, and `capacity.can_start` for
each platform. These values reserve nothing.

| Option of `setup` | Default | Effect |
| --- | --- | --- |
| `--slots` | 1 | Devices that can run at the same time, from 1 to 4. |
| `--min-free-mib` | 1536 | No new device starts below this amount of free memory. |
| `--warm-free-mib` | 3072 | No template is prepared below this amount. It must be higher than `--min-free-mib`. |
| `--prewarm` | 1 | Number of templates allowed, from 0 to 4. |

A request that cannot start waits in a queue. The demo waits up to 300 seconds,
and `run` waits for the time given by `--wait-seconds`. Devices that are already
running are never stopped to free memory.

On Linux with a cgroup v2 memory limit, Tapirun uses the smaller of the
host's available memory and the headroom in the cgroup. The estimate includes
inactive file cache that can be reclaimed after copying a template. It excludes
dirty pages and pages being written to disk.

With two slots, `tapirun demo --provider both` starts the two tests together. The
first device to be ready waits up to 75 seconds for the other. With one slot, the
tests run one after the other.

## Demo templates

A template is a device with Sentiers already installed. A demo that starts from
it skips the installation. Templates only work with Sentiers, not with your own
app.

```sh
tapirun template create --provider ios sentiers
tapirun template list
tapirun demo --provider ios --template TEMPLATE_ID
tapirun template remove TEMPLATE_ID
```

Each run uses a copy, so the template never changes. It expires after seven days
and only fits the same project, system version, device model and Sentiers build.
An iOS template keeps a stopped simulator on your Mac.

## Live access

A Live code works once and expires after two minutes. The page it opens stays
valid for one hour at most. These commands control access:

| Command | Effect |
| --- | --- |
| `tapirun local console` | Get a code for a page with all the devices. |
| `tapirun local console --revoke` | Close the console for every viewer. |
| `tapirun --session SESSION_ID live` | Get a code for one device. Add `--alongside OTHER_ID` for a second one. |
| `tapirun --session SESSION_ID live --revoke` | Close the viewers of that device. |
| `tapirun local live off` | Refuse all viewers until `tapirun local live on`. |

`setup --no-live` turns Live off from the start. Recording does not depend on
Live.

On Android, the emulator can use the host GPU or render in software with
SwiftShader. Software rendering shares the CPU with the test, so Tapirun
uses a smaller live stream on those machines. The recording in the report
and the screenshots keep the device resolution.

## Share devices in a team

One machine is the controller. It holds the queue and the results. Each worker is
a Mac or Linux host that lends its simulators or emulators. Workers connect out
to the controller, and the controller only listens on its loopback address. You
provide an SSH tunnel or an HTTPS address between them.

This setup has been tested between a Mac and a Linux virtual machine. It has not
been tested by a real team.

1. On the controller, create a profile with a fixed port:

   ```sh
   tapirun --local-profile team setup --provider controller --project notes --port 18765 --slots 2
   ```

2. Create one invitation per worker. It works once, for five minutes:

   ```sh
   tapirun --local-profile team worker invite --provider ios --slots 1 --file ios-invite.json
   ```

   The file is a secret. Send it over a private channel, and keep its mode at
   0600.

3. On the worker, open a tunnel to the controller:

   ```sh
   ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:28765:127.0.0.1:18765 user@controller
   ```

   Use a worker machine that only you log in to. The invitation identifies the
   controller. Each request uses a single-use challenge and a signature. Keep
   the tunnel open for confidentiality. See
   [what Tapirun trusts](../SECURITY.md#what-tapirun-trusts-and-what-it-does-not).

4. In a second terminal on the worker, join and stay connected:

   ```sh
   tapirun --local-profile ios-host worker join --provider ios --slots 1 \
     --invite-file ios-invite.json --controller http://127.0.0.1:28765
   ```

   The worker runs in the foreground. Delete the invitation once it has joined.
   An iOS worker builds Sentiers on its first demo. To run the Android demo on
   a worker, use an Android invitation and prepare the sample on that host with
   JDK 17, Android platform 36, Build Tools 35.0.0 and Gradle 8.13.
   Use the same profile throughout.

   ```sh
   tapirun --local-profile android-host worker join --provider android --slots 1 \
     --invite-file android-invite.json --controller http://127.0.0.1:28765 --pair-only
   tapirun --local-profile android-host worker build-demo --allow-downloads
   tapirun --local-profile android-host worker listen
   ```

   Omit `--allow-downloads` if Gradle has cached all dependencies. To test your
   own APK, skip the demo build.

5. On the controller, check the workers and run a test:

   ```sh
   tapirun --local-profile team hosts
   tapirun --local-profile team demo --provider ios
   ```

Repeat steps 2 to 4 with a new invitation for each host. To watch Live from
another machine, use a tunnel to the controller as well. Never expose the port on
a public address.

Stop a worker with Ctrl-C when it is idle. Start it again with:

```sh
tapirun --local-profile ios-host worker listen
```

To remove a worker, run this on the controller:

```sh
tapirun --local-profile team worker detach HOST_ID
```

The files kept on the worker stay there.

To pair a host before its SDK is installed, add `--pair-only --defer-checks` to
`worker join`. The host appears offline. The checks run at the first
`worker listen`.

## Release archives

You can build from source, or download an archive from the
[releases page](https://github.com/misnard/tapirun-oss/releases) when a release
exists. Archives are named `tapirun-VERSION-PLATFORM.tar.gz`, where the platform
is `macos-arm64`, `linux-x86_64` or `linux-arm64`.

Download `SHA256SUMS` with the archive. For example, on an Apple Silicon Mac
with the GitHub CLI installed, use the matching release tag and archive name.
On Linux, use `sha256sum --ignore-missing -c SHA256SUMS` and substitute the
Linux archive name in the second command.

```sh
shasum -a 256 --ignore-missing -c SHA256SUMS
gh attestation verify tapirun-1.0.0-rc.17-macos-arm64.tar.gz \
  --repo misnard/tapirun-oss --source-ref refs/tags/v1.0.0-rc.17 \
  --signer-workflow misnard/tapirun-oss/.github/workflows/release.yml
```

Check that the first command reports `OK` for the file you downloaded. The
second verifies the build provenance against the repository, workflow and tag.
If either check fails, stop before extracting the archive. The archives are
not signed or notarized by Apple.

Extract the archive into a new folder, then add its `bin` folder to your `PATH`.
The archive holds the CLI with its live viewer, the guides and the license notices.
It does not hold the Sentiers apps. `tapirun demo` builds the iOS app with Xcode on
its first run. For Android, set `JAVA_HOME` to JDK 17 and build it once with
Android platform 36, Build Tools 35.0.0 and Gradle 8.13.

```sh
tapirun local build-demo --provider android --allow-downloads
```

The Linux builds need glibc 2.28 or newer.

## Upgrade and roll back

The agent entry stores the full path of the `tapirun` binary. Keep the new binary
at the same path, or run `tapirun local uninstall` and `setup` again.

1. Try the new version on a new profile first.
2. Wait until no test is running, then stop the workers and the controller.
3. Copy the profile folders to a private place.
4. Replace the binary, or the whole extracted folder if you use an archive.
5. Start the controller with `tapirun setup`, and check an old result with
   `tapirun local review`.
6. Reconnect one worker, run one test, then reconnect the others.

Use the same version on the controller and its workers.

If upgrading from a build that used bearer credentials for workers, first
finish all sessions and reconcile any missing returns. After upgrading, detach
each old worker on the controller, create a new invitation and join from a new
worker profile. Keep the previous profile for rollback. Old invitations and
worker credentials cannot authenticate with protocol version 2.

To roll back, stop everything and put the previous binary back. If the old version
refuses the profile, restore the copy from step 3. Keep the recent results aside
first.

## When a device does not start or is not released

- **Startup error.** The message points to `results/SESSION_ID/startup/` in the
  profile of the machine that runs the device. The logs there are limited to
  64 KiB per process.
- **Not enough disk.** An Android emulator can ask for about 7 GB of free space
  before it creates its data partition. The amount depends on the system image.
- **Unknown result.** If Tapirun loses contact during a gesture, it does not
  repeat it. Read the state with `tapirun local follow SESSION_ID`.
- **Quarantined slot.** If a device cannot be confirmed as deleted, its slot stays
  blocked. Run `tapirun setup` again on the same profile and reconnect the worker.
  Tapirun then checks its receipts. It only deletes devices that it created.

## Uninstall

Remove the templates, then the profile:

```sh
tapirun template list
tapirun local uninstall
```

This removes the agent entry that `setup` added, and the credentials of the
service. Reports and caches stay in the profile folder. Delete that folder
yourself if you no longer need the results.
