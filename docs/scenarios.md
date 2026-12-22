# Scenario format

A scenario is a JSON file with 1 to 200 steps. Tapirun checks the whole file
before it reserves a device. Unknown fields are rejected, and the error names the
step.

```json
{
  "version": 1,
  "bundle": "com.example.notes",
  "steps": [
    {"op": "wait", "target": {"text": "Notes"}},
    {"op": "tap", "target": {"text": "New note"}},
    {"op": "type", "text": "Groceries"},
    {"op": "wait", "target": {"text": "Groceries", "role": "staticText"}},
    {"op": "screenshot", "format": "jpeg", "width": 804}
  ]
}
```

| Field | Meaning |
| --- | --- |
| `version` | Always `1`. Optional. |
| `bundle` | Bundle identifier or Android package. Optional. If present, it must match the installed app. |
| `steps` | The steps, run in order. The run stops at the first one that fails. |

The [Sentiers scenario](../examples/Sentiers/scenario.json) is a complete
example with 24 steps.

## Steps

| `op` | Fields | What it does |
| --- | --- | --- |
| `tap` | `target`, `timeout` (0 to 30 s, default 4) | Waits for the target, then taps its center. Fails if the control is disabled. |
| `long_press` | `target`, `timeout`, `duration` (0.1 to 5 s, default 0.8) | Same, and holds. |
| `wait` | `target`, `timeout` (0 to 30 s, default 8) | Passes when the target is on screen. This is the assertion. |
| `type` | `text` (up to 1,024 characters), `sensitive` | Types into the focused field. Tap the field first. |
| `key` | `key`: `return`, `delete`, `space`, and on Android `back`, `home`, `recents` | Presses a key. |
| `swipe`, `scroll` | `direction` (`up`, `down`, `left`, `right`), or `start` and `end` points. `velocity` (200 to 5,000) | Moves the finger. `up` moves it up, so the content below appears. `scroll` is shorter and slower than `swipe`. |
| `screenshot` | `format` (`png` or `jpeg`), `width` (128 to 4,096) | Saves a capture with the evidence. |
| `appearance` | `mode`: `dark` or `light` | Changes the system appearance. |
| `rotate` | `orientation`: `portrait`, `left` or `right` | Rotates the device. |
| `location` | `latitude` and `longitude`, or neither to clear | Sets the simulated location. |
| `permission` | `action` (`grant`, `revoke` or `reset`), `service`, `bundle` | Changes one permission of the app under test. |

With `"sensitive": true`, `type` leaves the text out of the recorded action list.
The text can still be visible in the app, and so in the video.

### Permission services

| Service | iOS | Android |
| --- | --- | --- |
| `calendar`, `contacts`, `location`, `location-always`, `microphone`, `motion`, `photos` | Yes | Yes |
| `camera`, `notifications` | No | Yes |
| `photos-add`, `reminders` | Yes | No |

A service that the platform does not support makes the step fail. Changing a
permission can stop the app.

## Targets

Give `text` or `identifier`, not both.

| Field | Meaning |
| --- | --- |
| `text` | Compared with the element's label, value, title and placeholder. The whole text must match. Case is ignored. |
| `contains` | Set to `true` to accept part of the text. |
| `identifier` | Exact accessibility identifier on iOS. Full resource name on Android, such as `com.example.notes:id/save`. |
| `role` | Keeps only one kind of element, such as `button`, `textField`, `switch`, `staticText` or `cell`. |
| `index` | Picks one of several matches. The first is `0`. |

Only elements whose center is on the screen can match. If several match and you
gave neither `role` nor `index`, Tapirun keeps the controls, such as buttons and
fields. If there is still more than one, the step fails with `ambiguous` instead
of guessing.

`tap` and `long_press` also accept a point:
`{"op": "tap", "target": {"x": 201, "y": 430}}`. Points use the screen size given
by `inspect`. Prefer labels, because a point breaks when the layout changes.

## Find the labels of your app

Open the app on an interactive device and read the screen. Start the service with
[`tapirun setup`](../README.md#test-your-own-app) first.

```sh
tapirun create ios
tapirun install MyApp.app
tapirun launch com.example.notes
tapirun inspect
tapirun tap "New note"
tapirun destroy
```

`inspect` lists the visible elements with their role, label and identifier. The
device is also released after 15 minutes without a command, or after one hour.

## Command options

`tapirun run` also accepts these options:

| Option | Effect |
| --- | --- |
| `--pace-ms 450` | Pause before each step except `wait`, from 0 to 5,000 ms. |
| `--touches` | Show the taps in the video. |
| `--trim-idle` | Cut the idle time from the video. |
| `--canvas story` | Frame the video as `native`, `story`, `square` or `wide`. |
| `--model "iPhone 16 Pro"` | Choose a device model. |
| `--ios 26.5`, `--android 34` | Choose an installed system version. |
| `--settle-seconds 5` | Wait before opening the app, up to 120 seconds. |
| `--wait-seconds 90` | How long to wait for a free slot, up to 300 seconds. The default is 90, or 300 with `--detach`. |
| `--live` | Print an address and a code to watch the test. |
| `--detach` | Return a mission ID at once. Cannot be used with `--video`. |

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Every step passed and the device was released. |
| 1 | A step failed, the scenario targets another app, or the device or the recording failed. |
| 2 | The command, the scenario or an action is not valid. |

`tapirun local follow` and `tapirun local review` also exit with 1 when the test
failed.

The error is one line of JSON on stderr, with a `code` and a `message`. With
`--json`, it goes to stdout.

## Limits

- An app upload can be 512 MiB, and 1 GiB once unpacked.
- A recording stops at 5 minutes.
- There is no step to check that an element is absent, open a deep link, double
  tap or pinch.
- There are no conditions, loops or variables.
