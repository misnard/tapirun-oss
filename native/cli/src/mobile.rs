use crate::client::expand;
use crate::{Args, Client, Error, Result, json_response, save_media};
use clap::Subcommand;
use reqwest::{Method, blocking::Body};
use serde_json::{Value, json};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

#[derive(Subcommand)]
pub enum Command {
    /// List the elements on screen, with their labels and identifiers.
    Inspect {
        /// Print the whole accessibility tree.
        #[arg(long)]
        full: bool,
        /// Most elements to list.
        #[arg(long, default_value_t = 80)]
        limit: i32,
    },
    /// Show the recent logs of the app, and any crash.
    Logs {
        /// Most lines to show.
        #[arg(long, default_value_t = 100)]
        lines: i32,
        /// Read the system log too.
        #[arg(long)]
        unified: bool,
    },
    /// Install an app on the session's device.
    Install {
        /// Simulator .app or .zip for iOS, .apk for Android.
        #[arg(required_unless_present = "product", conflicts_with = "product")]
        path: Option<PathBuf>,
        #[arg(long, hide = true)]
        product: Option<String>,
    },
    /// Open an installed app.
    Launch {
        /// Bundle identifier or Android package.
        bundle: String,
    },
    /// Remove an app from the device.
    Uninstall {
        /// Bundle identifier or Android package.
        bundle: String,
    },
    /// Close the app.
    Stop {
        /// Bundle identifier or Android package. Uses the open app if omitted.
        bundle: Option<String>,
    },
    /// Erase the data of the app.
    Reset {
        /// Bundle identifier or Android package. Uses the open app if omitted.
        bundle: Option<String>,
    },
    /// Tap an element or a point.
    Tap(Touch),
    /// Press and hold an element or a point.
    LongPress {
        #[command(flatten)]
        tap: Touch,
        /// How long to hold, from 0.1 to 5 seconds.
        #[arg(long, default_value_t = 0.8)]
        duration: f64,
    },
    /// Wait until an element is on screen.
    Wait {
        #[command(flatten)]
        target: Target,
        /// How long to wait, up to 30 seconds.
        #[arg(long, default_value_t = 8.)]
        timeout: f64,
    },
    /// Swipe in a direction or between two points.
    Swipe(Motion),
    /// Scroll in a direction or between two points.
    Scroll(Motion),
    /// Type into the focused field. Tap the field first.
    Type {
        /// Text to type.
        text: Option<String>,
        /// Read the text from stdin.
        #[arg(long)]
        stdin: bool,
        /// Leave the text out of the recorded action list.
        #[arg(long)]
        sensitive: bool,
    },
    /// Press a key.
    Key {
        /// Key to press. The last three are for Android.
        #[arg(value_parser=["return","delete","space","back","home","recents"])]
        key: String,
    },
    /// Press Back (Android).
    Back,
    /// Press Home (Android).
    Home,
    /// Open the recent apps (Android).
    Recents,
    /// Switch between the light and dark appearance.
    Appearance {
        /// Appearance to use.
        #[arg(value_parser=["light","dark"])]
        mode: String,
    },
    /// Rotate the device.
    Rotate {
        /// Orientation to use.
        #[arg(value_parser=["portrait","left","right"])]
        orientation: String,
    },
    /// Set or clear the simulated location.
    Location {
        /// Latitude, or 'clear' to remove the location.
        #[arg(allow_negative_numbers = true)]
        latitude: String,
        /// Longitude.
        #[arg(allow_negative_numbers = true)]
        longitude: Option<f64>,
    },
    /// Change one permission of the app.
    Permission {
        /// What to do with the permission.
        #[arg(value_parser=["grant","revoke","reset"])]
        action: String,
        /// Permission to change.
        #[arg(value_parser=["camera","notifications","calendar","contacts","location","location-always","photos","photos-add","microphone","motion","reminders"])]
        service: String,
        /// Bundle identifier or Android package.
        bundle: String,
    },
    /// Capture the screen and download the image.
    Screenshot {
        /// Image format.
        #[arg(long,default_value="png",value_parser=["png","jpeg"])]
        format: String,
        /// Width in pixels, from 128 to 4096.
        #[arg(long)]
        width: Option<u32>,
    },
    /// Create the HTML report of the session and download it.
    Report,
    /// Record the screen.
    #[command(subcommand)]
    Record(Record),
}

#[derive(Subcommand)]
pub enum Record {
    /// Start a recording.
    Start {
        /// Frame of the video.
        #[arg(long,default_value="native",value_parser=["native","story","square","wide"])]
        canvas: String,
        /// Show the taps in the video.
        #[arg(long)]
        touches: bool,
        /// Cut the idle time from the video.
        #[arg(long)]
        trim_idle: bool,
    },
    /// Finish the recording and download the video.
    Stop,
}

#[derive(clap::Args)]
pub struct Target {
    /// Label, value, title or placeholder of the element.
    text: Option<String>,
    /// Accessibility identifier or Android resource name, instead of the text.
    #[arg(long)]
    id: Option<String>,
    /// Keep one kind of element, such as button or textField.
    #[arg(long)]
    role: Option<String>,
    /// Pick one of several matches. The first is 0.
    #[arg(long)]
    index: Option<u32>,
    /// Accept an element that contains the text.
    #[arg(long)]
    contains: bool,
}

#[derive(clap::Args)]
pub struct Touch {
    #[command(flatten)]
    target: Target,
    /// Point to touch, instead of an element.
    #[arg(long, num_args = 2, value_names = ["X", "Y"])]
    at: Vec<f64>,
    /// How long to wait for the element, up to 30 seconds.
    #[arg(long, default_value_t = 4.)]
    timeout: f64,
}

#[derive(clap::Args)]
pub struct Motion {
    /// Direction the finger moves.
    #[arg(value_parser=["up","down","left","right"])]
    direction: Option<String>,
    /// Point where the finger lands, instead of a direction.
    #[arg(long, num_args = 2, value_names = ["X", "Y"])]
    from: Vec<f64>,
    /// Point where the finger lifts.
    #[arg(long, num_args = 2, value_names = ["X", "Y"])]
    to: Vec<f64>,
    /// Speed of the finger, from 200 to 5000 points per second.
    #[arg(long)]
    velocity: Option<f64>,
}

fn point(coords: &[f64]) -> Result<Value> {
    if coords.len() != 2 || !coords.iter().all(|n| (0.0..=10000.).contains(n)) {
        return Err(Error::invalid("Invalid coordinates."));
    }
    Ok(json!({"x":coords[0],"y":coords[1]}))
}

impl Target {
    fn step(&self, op: &str, at: &[f64], timeout: f64, duration: f64) -> Result<Value> {
        if !(0.0..=30.0).contains(&timeout) || !(0.1..=5.).contains(&duration) {
            return Err(Error::invalid("Invalid gesture duration or timeout."));
        }
        let mut target = json!({});
        for (k, v, max) in [
            ("text", &self.text, 1024),
            ("identifier", &self.id, 1024),
            ("role", &self.role, 64),
        ] {
            if let Some(value) = v {
                if !(1..=max).contains(&value.chars().count()) {
                    return Err(Error::invalid("Invalid selector."));
                }
                target[k] = json!(value);
            }
        }
        if let Some(i) = self.index {
            if i > 10000 {
                return Err(Error::invalid("Invalid index."));
            }
            target["index"] = json!(i);
        }
        if self.contains {
            target["contains"] = json!(true);
        }
        if !at.is_empty() {
            if target != json!({}) {
                return Err(Error::bad(
                    "usage",
                    "Combine --at only with a duration or timeout.",
                ));
            }
            target = point(at)?;
        } else if self.text.is_none() == self.id.is_none() {
            return Err(Error::invalid(
                "Value error, Provide either text or identifier.",
            ));
        } else if self.contains && self.text.is_none() {
            return Err(Error::invalid("Value error, contains requires text."));
        }
        let mut step = json!({"op":op,"target":target});
        if duration != 0.8 {
            step["duration"] = json!(duration);
        }
        if timeout != if op == "wait" { 8. } else { 4. } {
            step["timeout"] = json!(timeout);
        }
        Ok(step)
    }
}

impl Motion {
    fn step(&self, op: &str) -> Result<Value> {
        let mut data = json!({"op":op});
        if let Some(direction) = &self.direction {
            if !self.from.is_empty() || !self.to.is_empty() {
                return Err(Error::invalid(
                    "Value error, Choose a direction or two points.",
                ));
            }
            data["direction"] = json!(direction);
        } else {
            if self.from == self.to || self.from.is_empty() || self.to.is_empty() {
                return Err(Error::invalid(
                    "Value error, Provide a direction or two different points.",
                ));
            }
            data["start"] = point(&self.from)?;
            data["end"] = point(&self.to)?;
        }
        if let Some(n) = self.velocity {
            if !(200.0..=5000.0).contains(&n) {
                return Err(Error::invalid("Invalid gesture velocity."));
            }
            data["velocity"] = json!(n);
        }
        Ok(data)
    }
}

pub enum Install {
    Product(String),
    Upload(App),
}

pub struct App {
    file: File,
    size: u64,
    apk: bool,
}

impl App {
    /// A fresh reader over the same open descriptor, optionally preceded by
    /// the plan of a detached mission. Only one body may be in use at a time.
    pub fn body(&self, head: Vec<u8>) -> Result<Body> {
        let mut file = self.file.try_clone()?;
        file.rewind()?;
        let size = head.len() as u64 + self.size;
        Ok(Body::sized(
            io::Cursor::new(head).chain(file.take(self.size)),
            size,
        ))
    }

    pub fn provider(&self) -> &'static str {
        if self.apk { "android" } else { "ios" }
    }

    /// Apply the local service's own rules before it reserves a device.
    pub fn verify(&mut self, provider: &str, scenario: &Value) -> Result<String> {
        if provider != self.provider() {
            return Err(Error::bad(
                "wrong_platform",
                format!(
                    "This build targets {}. Select that provider, or pass {}.",
                    self.provider(),
                    if self.apk {
                        "a simulator .app or .zip"
                    } else {
                        "an .apk"
                    }
                ),
            ));
        }
        crate::local::verify_app(&mut self.file, self.apk, scenario)
    }
}

impl Install {
    pub fn send(self, client: &Client, sid: &str) -> Result<Value> {
        let route = format!("sessions/{}", crate::session_id(sid)?);
        match self {
            Self::Product(name) => {
                client.post(&format!("{route}/install-product"), json!({"name":name}))
            }
            Self::Upload(app) => json_response(
                client
                    .request(Method::POST, &format!("{route}/install"))
                    .header(
                        "Content-Type",
                        if app.apk {
                            "application/vnd.android.package-archive"
                        } else {
                            "application/zip"
                        },
                    )
                    .body(app.body(Vec::new())?),
            ),
        }
    }
}

pub(crate) fn not_found(code: &str, path: &Path) -> Error {
    Error::bad(code, format!("Application not found: {}.", path.display()))
}

/// Open the private upload before creating a disposable session. Hold the same
/// descriptor until the request, even if the build path is replaced meanwhile.
pub fn prepare_install(path: Option<&Path>, product: Option<&str>) -> Result<Install> {
    if let Some(name) = product {
        if !(5..=255).contains(&name.chars().count()) {
            return Err(Error::invalid("Invalid product name."));
        }
        return Ok(Install::Product(name.to_owned()));
    }
    let path = expand(path.ok_or_else(|| Error::bad("usage", "Select an app."))?);
    let apk = path
        .extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("apk"));
    let invalid = || {
        if apk {
            Error::bad("invalid_apk", "Choose a regular APK file up to 512 MiB.")
        } else {
            Error::bad(
                "invalid_app",
                "Select a simulator .app directory or a .zip containing one.",
            )
        }
    };
    if !path.exists() {
        let code = if apk { "invalid_apk" } else { "invalid_app" };
        return Err(not_found(code, &path));
    }
    let f = if path.extension().is_some_and(|s| s == "app") {
        crate::app::archive(&path)?
    } else {
        if !apk && path.extension().is_none_or(|s| s != "zip") {
            return Err(invalid());
        }
        OpenOptions::new()
            .read(true)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
            )
            .open(path)
            .map_err(|_| invalid())?
    };
    let props = f.metadata()?;
    if !props.is_file() || (apk && props.len() == 0) {
        return Err(invalid());
    }
    if props.len() > crate::app::MAX_ARCHIVE {
        return Err(if apk {
            invalid()
        } else {
            Error::new(
                "archive_too_large",
                "Compressed upload exceeds 512 MiB.",
                413,
            )
        });
    }
    Ok(Install::Upload(App {
        size: props.len(),
        file: f,
        apk,
    }))
}

impl Command {
    pub fn execute(&self, client: &Client, args: &Args) -> Result<Value> {
        let sid = client.selected(args.session.as_deref())?;
        let route = format!("sessions/{sid}");
        let post = |path: &str, body: Value| client.post(&format!("{route}/{path}"), body);
        let app = |s: &Option<String>| {
            s.as_ref()
                .filter(|s| !s.is_empty())
                .map_or(Value::Null, |bundle| json!({"bundle":bundle}))
        };
        let step = match self {
            Self::Inspect { full, limit } => {
                return json_response(
                    client
                        .request(Method::GET, &format!("{route}/inspect"))
                        .query(&[("full", full)])
                        .query(&[("limit", limit)]),
                );
            }
            Self::Logs { lines, unified } => {
                return json_response(
                    client
                        .request(Method::GET, &format!("{route}/logs"))
                        .query(&[("lines", lines)])
                        .query(&[("unified", unified)]),
                );
            }
            Self::Install { path, product } => {
                return prepare_install(path.as_deref(), product.as_deref())?.send(client, &sid);
            }
            Self::Launch { bundle } => return post("launch", json!({"bundle":bundle})),
            Self::Uninstall { bundle } => return post("uninstall", json!({"bundle":bundle})),
            Self::Stop { bundle } => return post("stop", app(bundle)),
            Self::Reset { bundle } => return post("reset", app(bundle)),
            Self::Record(Record::Start {
                canvas,
                touches,
                trim_idle,
            }) => {
                return post(
                    "record/start",
                    json!({"canvas":canvas,"touches":touches,"trim_idle":trim_idle}),
                );
            }
            Self::Record(Record::Stop) => {
                return save_media(client, args, &sid, post("record/stop", Value::Null)?);
            }
            Self::Report => return save_media(client, args, &sid, post("report", Value::Null)?),
            Self::Tap(t) => t.target.step("tap", &t.at, t.timeout, 0.8)?,
            Self::LongPress { tap: t, duration } => {
                t.target.step("long_press", &t.at, t.timeout, *duration)?
            }
            Self::Wait { target, timeout } => target.step("wait", &[], *timeout, 0.8)?,
            Self::Swipe(m) => m.step("swipe")?,
            Self::Scroll(m) => m.step("scroll")?,
            Self::Type {
                text,
                stdin,
                sensitive,
            } => {
                if *stdin == text.is_some() {
                    return Err(Error::bad("usage", "Provide text or --stdin."));
                }
                let mut value = text.clone().unwrap_or_default();
                if *stdin {
                    io::stdin().lock().take(4100).read_to_string(&mut value)?;
                    value = value.replace("\r\n", "\n").replace('\r', "\n");
                    if value.ends_with('\n') {
                        value.pop();
                    }
                }
                if !(1..=1024).contains(&value.chars().count()) {
                    return Err(Error::invalid("Invalid text length."));
                }
                let mut step = json!({"op":"type","text":value});
                if *sensitive {
                    step["sensitive"] = json!(true);
                }
                step
            }
            Self::Key { key } => json!({"op":"key","key":key}),
            Self::Back => json!({"op":"key","key":"back"}),
            Self::Home => json!({"op":"key","key":"home"}),
            Self::Recents => json!({"op":"key","key":"recents"}),
            Self::Appearance { mode } => json!({"op":"appearance","mode":mode}),
            Self::Rotate { orientation } => json!({"op":"rotate","orientation":orientation}),
            Self::Location {
                latitude,
                longitude,
            } => {
                if latitude == "clear" && longitude.is_none() {
                    json!({"op":"location"})
                } else {
                    let lat = latitude
                        .parse::<f64>()
                        .ok()
                        .filter(|n| (-90.0..=90.0).contains(n));
                    let lon = longitude.filter(|n| (-180.0..=180.0).contains(n));
                    if lat.is_none() || lon.is_none() {
                        return Err(Error::invalid("Invalid location."));
                    }
                    json!({"op":"location","latitude":lat,"longitude":lon})
                }
            }
            Self::Permission {
                action,
                service,
                bundle,
            } => {
                if !crate::app::bundle_id(bundle) {
                    return Err(Error::invalid("Invalid bundle identifier."));
                }
                json!({"op":"permission","action":action,"service":service,"bundle":bundle})
            }
            Self::Screenshot { format, width } => {
                let mut step = json!({"op":"screenshot"});
                if format != "png" {
                    step["format"] = json!(format);
                }
                if let Some(n) = width {
                    if !(128..=4096).contains(n) {
                        return Err(Error::invalid("Invalid screenshot width."));
                    }
                    step["width"] = json!(n);
                }
                step
            }
        };
        save_media(client, args, &sid, post("actions", step)?)
    }
}
