use crate::mission::Mission;
use crate::{Args, Client, Error, Result, json_response, session_id};
use clap::Subcommand;
use reqwest::Method;
use serde_json::{Value, json};
use std::io::{self, IsTerminal};

#[derive(Subcommand)]
pub enum Command {
    /// Show which platforms can start a device now.
    Providers,
    /// List the device models and system versions you can choose.
    Devices {
        /// Platform to list.
        #[arg(long,default_value="ios",value_parser=["ios","android","vm"])]
        provider: String,
    },
    /// List the apps approved on the server.
    #[command(hide = true)]
    Products,
    /// Check the tools needed to run a test.
    #[command(display_order = 7)]
    Doctor {
        /// Check this machine directly. The service does not have to be running.
        #[arg(long)]
        local: bool,
        /// With --local, check only this mobile toolchain and exit 1 if unavailable.
        #[arg(long, requires = "local", value_parser = ["ios", "android"])]
        provider: Option<String>,
    },
    /// Show the load of the server.
    #[command(hide = true)]
    Stats,
    /// Show the usage of the organization.
    #[command(hide = true)]
    Usage {
        #[arg(long)]
        statement: bool,
    },
    /// Show free slots and what is running or waiting.
    Capacity,
    /// Show the identity and rights of the current credentials.
    #[command(hide = true)]
    Whoami,
    /// Check that the server responds.
    #[command(hide = true)]
    Health,
    /// List the VM images.
    #[command(hide = true)]
    Images,
    /// List past sessions.
    #[command(hide = true)]
    History,
    /// List the active sessions.
    Sessions,
    /// Show the version of the hosted controller.
    #[command(hide = true)]
    Deployment,
    /// List worker outages.
    #[command(hide = true)]
    Incidents {
        #[arg(long)]
        worker: Option<String>,
    },
    /// List the machines that run tests.
    #[command(display_order = 92)]
    Hosts {
        /// What to do. A local profile only supports 'list'.
        #[arg(default_value="list",value_parser=["list","describe","drain","resume","revoke"])]
        verb: String,
        /// Host ID, for every action except 'list'.
        id: Option<String>,
    },
    /// Show a session, even after its device was deleted.
    Job {
        /// Session ID.
        id: String,
    },
    /// Cancel a session that is waiting for a device, or release its device.
    Cancel {
        /// Session ID.
        id: String,
    },
    /// Start a device to use step by step.
    Create(Box<Create>),
    /// Delete the device of a session.
    Destroy {
        /// Session ID. Uses the last session created if omitted.
        id: Option<String>,
    },
    /// List, show, start or delete sessions.
    #[command(subcommand)]
    Session(Session),
    /// List or retire the projects of an organization.
    #[command(subcommand, hide = true)]
    Project(Project),
    /// List detached runs, or show one.
    #[command(subcommand)]
    Mission(Mission),
}

#[derive(clap::Args)]
pub struct Create {
    /// Platform of the device. 'vm' needs a hosted controller.
    #[arg(value_parser=["ios","android","vm"])]
    pub(crate) provider: String,
    #[command(flatten)]
    pub(crate) device: Device,
    /// Run on this host. See 'tapirun hosts'.
    #[arg(long)]
    pub(crate) host: Option<String>,
    #[arg(long, hide = true)]
    pub(crate) image: Option<String>,
    #[arg(long,hide=true,value_parser=["arm64","aarch64","x86_64","amd64"])]
    pub(crate) arch: Option<String>,
    #[arg(long, hide = true)]
    pub(crate) cpu: Option<u32>,
    #[arg(long,hide=true,value_parser=size)]
    pub(crate) memory: Option<u64>,
    #[arg(long,hide=true,value_parser=size)]
    pub(crate) disk: Option<u64>,
    #[arg(long, hide = true)]
    pub(crate) priority: Option<u8>,
    #[arg(long, hide = true)]
    pub(crate) project: Option<String>,
    /// Repeat a request with the same key without starting a second device.
    #[arg(long, value_name = "KEY")]
    pub(crate) idempotency_key: Option<String>,
    /// Return the session ID at once and start the device when a slot is free.
    #[arg(long)]
    pub(crate) enqueue: bool,
    /// How long to wait for a free slot, up to 300 seconds.
    #[arg(long, default_value_t = 0.)]
    pub(crate) wait_seconds: f64,
}

fn size(input: &str) -> std::result::Result<u64, &'static str> {
    let digits = input.bytes().take_while(u8::is_ascii_digit).count();
    let (number, suffix) = input.split_at(digits);
    let error = "Use MiB or GiB, for example 1024MiB or 1GB.";
    if digits > 9 || number.starts_with('0') {
        return Err(error);
    }
    let n = number.parse::<u64>().map_err(|_| error)?;
    match suffix.to_ascii_lowercase().as_str() {
        "" | "m" | "mb" | "mib" => Ok(n),
        "g" | "gb" | "gib" => Ok(n * 1024),
        _ => Err(error),
    }
}

#[derive(clap::Args)]
pub struct Device {
    /// Device model, for example "iPhone 16 Pro". See 'tapirun devices'.
    #[arg(long, alias = "device")]
    pub(crate) model: Option<String>,
    /// iOS version, for example 26.5.
    #[arg(long, value_name = "VERSION")]
    pub(crate) ios: Option<String>,
    /// Android API level or system image.
    #[arg(long, value_name = "VERSION")]
    pub(crate) android: Option<String>,
    /// Start the emulator from its saved state (Android).
    #[arg(long)]
    pub(crate) snapshot: bool,
}

impl Device {
    pub fn body(&self, provider: &str, wait_seconds: f64) -> Result<Value> {
        if self.ios.is_some() && provider != "ios" {
            return Err(Error::invalid(
                "Value error, Only the iOS provider accepts an iOS version.",
            ));
        }
        if (self.android.is_some() || self.snapshot) && provider != "android" {
            return Err(Error::invalid(
                "Value error, Select provider android for Android images and snapshots.",
            ));
        }
        if !(0.0..=300.0).contains(&wait_seconds) {
            return Err(Error::invalid("Invalid wait time."));
        }
        let mut data =
            json!({"provider":provider,"snapshot":self.snapshot,"wait_seconds":wait_seconds});
        for (field, option, limit) in [
            ("model", &self.model, 140),
            ("ios", &self.ios, 100),
            ("android", &self.android, 160),
        ] {
            if let Some(value) = option {
                if value.chars().count() > limit {
                    return Err(Error::invalid(format!(
                        "String should have at most {limit} characters"
                    )));
                }
                data[field] = json!(value);
            }
        }
        Ok(data)
    }
}

impl Create {
    pub(crate) fn execute(&self, client: &Client) -> Result<Value> {
        let mut body = self.device.body(&self.provider, self.wait_seconds)?;
        let extra = json!({"host":self.host,"image":self.image,"arch":self.arch,"cpu":self.cpu,
            "memory_mib":self.memory,"disk_mib":self.disk,"priority":self.priority,"project":self.project});
        for (k, v) in extra.as_object().unwrap() {
            if !v.is_null() {
                body[k] = v.clone();
            }
        }
        if self.enqueue || extra.as_object().unwrap().values().any(|v| !v.is_null()) {
            if let Some(host) = &self.host {
                session_id(host)?;
            }
            if let Some(img) = &self.image
                && (img.chars().count() > 140
                    || (!img.is_empty()
                        && (self.provider != "vm"
                            || self
                                .device
                                .model
                                .as_ref()
                                .is_some_and(|s| !s.is_empty() && s != img))))
            {
                return Err(Error::invalid("Value error, Select exactly one VM image."));
            }
            let project = self.project.as_deref().unwrap_or("default");
            if !(1..=80).contains(&project.chars().count())
                || !project
                    .chars()
                    .all(|c| c.is_alphanumeric() || "_ .@+-".contains(c))
                || self.cpu.is_some_and(|n| !(1..=256).contains(&n))
                || self.memory.is_some_and(|n| !(128..=1048576).contains(&n))
                || self.disk.is_some_and(|n| !(128..=10485760).contains(&n))
                || self.priority.is_some_and(|n| n > 10)
            {
                return Err(Error::invalid("Invalid placement parameters."));
            }
            body["project"] = json!(project);
            body["priority"] = json!(self.priority.unwrap_or_default());
            if self.enqueue && self.wait_seconds == 0.0 {
                body["wait_seconds"] = json!(300.0);
            }
        }
        let key = self.idempotency_key.as_deref();
        if client.is_local() && !self.enqueue {
            return crate::local::open_session(client, &body, key);
        }
        client.create(&body, self.enqueue, key)
    }
}

#[derive(Subcommand)]
pub enum Session {
    /// Start a device to use step by step.
    Create {
        /// Platform of the device.
        #[arg(long,default_value="ios",value_parser=["ios","android"])]
        provider: String,
        #[command(flatten)]
        device: Device,
        /// How long to wait for a free slot, up to 300 seconds.
        #[arg(long, default_value_t = 0.)]
        wait_seconds: f64,
    },
    /// Prepare a device on the server before it is needed.
    #[command(hide = true)]
    Prewarm {
        #[arg(long,default_value="ios",value_parser=["ios","android"])]
        provider: String,
        #[command(flatten)]
        device: Device,
    },
    /// List the active sessions.
    List,
    /// Show the selected session.
    Show,
    /// Shut the device down and keep its session.
    #[command(hide = true)]
    Shutdown,
    /// Start the device again after a shutdown.
    #[command(hide = true)]
    Boot,
    /// Delete the devices prepared in advance.
    #[command(hide = true)]
    Cool,
    /// Delete the device of the selected session.
    Destroy,
}

impl Session {
    fn execute(&self, client: &Client, args: &Args) -> Result<Value> {
        match self {
            Self::Create {
                provider,
                device,
                wait_seconds,
            } => {
                let body = device.body(provider, *wait_seconds)?;
                if client.is_local() {
                    return crate::local::open_session(client, &body, None);
                }
                client.create(&body, false, None)
            }
            Self::Prewarm { provider, device } => {
                client.post("prewarm", device.body(provider, 0.)?)
            }
            Self::List => client.get("sessions"),
            Self::Cool => client.delete("prewarm"),
            other => {
                let sid = client.selected(args.session.as_deref())?;
                match other {
                    Self::Show => client.get(&format!("sessions/{sid}")),
                    Self::Destroy => client.destroy(&sid),
                    Self::Boot => client.post(&format!("sessions/{sid}/boot"), Value::Null),
                    Self::Shutdown => client.post(&format!("sessions/{sid}/shutdown"), Value::Null),
                    _ => unreachable!(),
                }
            }
        }
    }
}

#[derive(Subcommand)]
pub enum Project {
    List,
    Retire { id: String },
}

impl Command {
    pub fn delegated(&self, compact: bool, has_python: bool) -> bool {
        has_python
            && !compact
            && io::stdout().is_terminal()
            && (matches!(self, Self::Incidents { .. })
                || matches!(self, Self::Hosts{verb,..} if matches!(verb.as_str(),"list"|"describe")))
    }

    pub fn execute(&self, client: &Client, args: &Args) -> Result<Value> {
        match self {
            Self::Providers => client.get("providers"),
            Self::Devices { provider } => json_response(
                client
                    .request(Method::GET, "devices")
                    .query(&[("provider", provider)]),
            ),
            Self::Doctor { .. } => client.get("doctor"),
            Self::Stats => client.get("stats"),
            Self::Products => client.get("products"),
            Self::Usage { statement } => client.get(if *statement {
                "usage/statement"
            } else {
                "usage"
            }),
            Self::Capacity => client.get("capacity"),
            Self::Whoami => client.get("whoami"),
            Self::Health => client.get("health"),
            Self::Images => client.get("images"),
            Self::History => client.get("history"),
            Self::Sessions => client.get("sessions"),
            Self::Deployment => client.get("deployment"),
            Self::Incidents { worker } => {
                let mut req = client.request(Method::GET, "incidents");
                if let Some(id) = worker {
                    req = req.query(&[("worker", id)]);
                }
                json_response(req)
            }
            Self::Hosts { verb, id } => {
                if verb == "list" {
                    return client.get("hosts");
                }
                let id = session_id(id.as_deref().unwrap_or_default())?;
                if verb == "describe" {
                    client.get(&format!("hosts/{id}"))
                } else {
                    client.post(&format!("hosts/{id}/{verb}"), Value::Null)
                }
            }
            Self::Job { id } => client.get(&format!("jobs/{}", session_id(id)?)),
            Self::Cancel { id } => client.delete(&format!("jobs/{}", session_id(id)?)),
            Self::Create(command) => command.execute(client),
            Self::Destroy { id } => {
                client.destroy(&client.selected(id.as_deref().or(args.session.as_deref()))?)
            }
            Self::Session(cmd) => cmd.execute(client, args),
            Self::Project(Project::List) => client.get("projects"),
            Self::Project(Project::Retire { id }) => {
                client.delete(&format!("projects/{}", session_id(id)?))
            }
            Self::Mission(cmd) => cmd.execute(client, args),
        }
    }
}
