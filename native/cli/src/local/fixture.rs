//! Only linked into the unit-test binary. The synthetic accessibility tree
//! follows its own state machine and never reads the scenario or expected steps.
use super::{
    admission::Lease,
    device::{Driver, Host},
    profile::Config,
    service::Hub,
    *,
};
use std::fs;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Stands for any app that is not the demonstration.
pub const OWN_APP: &str = "test.own.app";

pub fn config() -> Config {
    Config {
        version: 1,
        id: id().unwrap(),
        project: "sandbox".into(),
        provider: "controller".into(),
        slots: 2,
        port: 0,
        live: true,
        prewarm: 2,
        min_free_mib: 128,
        warm_free_mib: 256,
    }
}
pub fn host(root: &Path, cfg: &Config, providers: &[&str]) -> Host {
    let mut catalog = json!({});
    for p in providers {
        catalog[p] = json!([{"id":"test-os","version":"30","models":[{"id":"test-model","name":"Fixture"}]}]);
    }
    Host {
        root: root.to_owned(),
        cfg: cfg.clone(),
        catalog,
        sessions: Default::default(),
        simulated: true,
    }
}
pub fn boot(
    _host: &Host,
    work: &Path,
    lease: &Lease,
    r: &Value,
    m: &Value,
    seed: Option<&Value>,
) -> Result<(Box<dyn Driver>, Value)> {
    let marker = work.parent().unwrap().join("created");
    fs::File::create_new(&marker)?;
    let phone = Phone {
        dir: work.parent().unwrap().to_path_buf(),
        android: lease.binding.provider == "android",
        page: 0,
        selected: 0,
        saved: false,
        name: String::new(),
        count: 1,
        packed: false,
        installed: seed.is_some(),
        withheld: Vec::new(),
    };
    Ok((
        Box::new(phone),
        json!({"model":m["name"],&lease.binding.provider:r["version"],"boot_ms":0,"runner_ms":0,"ready_ms":0}),
    ))
}
struct Phone {
    dir: PathBuf,
    android: bool,
    page: u8,
    selected: usize,
    saved: bool,
    name: String,
    count: u8,
    packed: bool,
    installed: bool,
    withheld: Vec<String>,
}
impl Phone {
    fn nodes(&self) -> Vec<(u8, String)> {
        let button = |s: &str| (9, s.into());
        let title = |s: &str| (48, s.into());
        let names = ["Lac d’Anterne", "Les Ocres de Rustrel"];
        match self.page {
            0 => vec![title("Où partir ?"), button(names[0]), button(names[1])],
            1 => vec![
                button(if self.saved {
                    "Retirer des favoris"
                } else {
                    "Ajouter aux favoris"
                }),
                button("Préparer ma sortie"),
            ],
            2 => vec![
                (49, "Prénom".into()),
                button("Increment"),
                title(&format!("{} marcheurs", self.count)),
                button("Créer ma liste"),
            ],
            3 => vec![
                title(&format!("Sortie de {}", self.name)),
                button("Gourde"),
                title(if self.packed {
                    "1 / 12 équipements"
                } else {
                    "0 / 12 équipements"
                }),
            ],
            4 => vec![button("Voir mes favoris")],
            5 => vec![title("Mes favoris"), button(names[self.selected])],
            _ => vec![],
        }
    }
    fn inspect(&self) -> Value {
        let mut children = Vec::new();
        for (i, (role, label)) in self.nodes().iter().enumerate() {
            let y = 100 + 60 * i;
            let name = if label == "Increment" {
                Some("Increment")
            } else {
                None
            };
            if self.android {
                let role = match role {
                    9 => "button",
                    49 => "textField",
                    _ => "staticText",
                };
                children.push(json!({"role":role,"label":label,"frame":[10,y,300,50],"id":name}));
            } else {
                children.push(json!({"elementType":role,"label":label,"frame":{"X":10,"Y":y,"Width":300,"Height":50},"identifier":name}));
            }
        }
        let root = if self.android {
            json!({"role":"application","frame":[0,0,320,680],"children":children})
        } else {
            json!({"elementType":2,"frame":{"X":0,"Y":0,"Width":320,"Height":680},"children":children})
        };
        json!({"root":root})
    }
}
impl Driver for Phone {
    fn android(&self) -> bool {
        self.android
    }
    fn withheld(&mut self) -> &mut Vec<String> {
        &mut self.withheld
    }
    fn call(&mut self, c: &Value) -> Result<Value> {
        match c["op"].as_str() {
            Some("inspect") => return Ok(self.inspect()),
            Some("drag") if self.page == 3 => self.page = 4,
            Some("type" | "text") if self.page == 2 => {
                self.name.push_str(c["text"].as_str().unwrap_or("").trim())
            }
            Some("tap") => {
                let index = ((c["y"].as_f64().unwrap() as usize).saturating_sub(100)) / 60;
                match (self.page, index) {
                    (0, 1 | 2) => {
                        self.selected = index - 1;
                        self.page = 1;
                    }
                    (1, 0) => self.saved = !self.saved,
                    (1, 1) => self.page = 2,
                    (2, 0) => (),
                    (2, 1) => self.count += 1,
                    (2, 3) => self.page = 3,
                    (3, 1) => self.packed = true,
                    (4, 0) => self.page = 5,
                    _ => return Err(invalid()),
                }
            }
            _ => return Err(invalid()),
        }
        Ok(json!({"started":now()}))
    }
    fn system(&mut self, c: &Value) -> Result<Value> {
        if c["key"] == "return" {
            Ok(json!({}))
        } else {
            Err(invalid())
        }
    }
    fn install(&mut self, _: &Path, bundle: &str) -> Result<()> {
        assert!([device::sample::BUNDLE, OWN_APP].contains(&bundle));
        self.installed = true;
        Ok(())
    }
    fn launch(&mut self, _: &str) -> Result<u32> {
        if !self.installed {
            return Err(missing());
        }
        self.page = 0;
        Ok(42)
    }
    fn app(&mut self, op: &str, id: &str) -> Result<Value> {
        Ok(json!({"bundle":id,"stopped":op=="stop"}))
    }
    fn logs(&mut self, id: &str, pid: u32, _: usize, _: bool) -> Result<Value> {
        Ok(json!({"bundle":id,"pid":pid,"state":"running","lines":[],"crash":null}))
    }
    fn screen(&self) -> Result<capture::Screen> {
        // Chosen by a file at the root of the test profile.
        let profile = self.dir.parent().and_then(Path::parent).unwrap();
        for (name, broken) in [("still", false), ("broken", true)] {
            if profile.join(name).exists() {
                return Ok(capture::Screen::Still { broken });
            }
        }
        Ok(capture::Screen::Pattern)
    }
    fn prepare(&mut self, _: &Path) -> Result<Value> {
        assert!(self.installed && !self.saved && self.name.is_empty());
        Ok(json!({"clean":true}))
    }
    fn destroy(&mut self) -> Result<()> {
        fs::File::create_new(self.dir.join("destroyed"))?;
        if self.dir.join("slow").exists() {
            std::thread::sleep(Duration::from_millis(300));
        }
        if self.dir.join("uncertain").exists() {
            return Err(device::mismatch());
        }
        Ok(())
    }
}
pub struct Server {
    pub hub: Arc<Hub>,
    pub origin: String,
    pub token: String,
    pub temp: tempfile::TempDir,
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Server {
    pub fn new(providers: &[&str]) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let cfg = config();
        let token = key().unwrap();
        let host = host(temp.path(), &cfg, providers);
        let hub = Hub::new(temp.path().to_owned(), cfg, token.clone(), host).unwrap();
        admission::guard(&hub.admission.ledger).memory = Default::default();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let (cancel, rx) = tokio::sync::oneshot::channel::<()>();
        let router = service::app(hub.clone());
        let thread = std::thread::spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    axum::serve(listener, router)
                        .with_graceful_shutdown(async {
                            let _ = rx.await;
                        })
                        .await
                        .unwrap();
                });
        });
        Self {
            hub,
            temp,
            origin: format!("http://{addr}"),
            token,
            thread: Some(thread),
            cancel: Some(cancel),
        }
    }
    pub fn client(&self) -> Client {
        Client::for_profile(self.origin.clone(), self.token.clone(), self.temp.path()).unwrap()
    }
    pub fn create(&self, actor: &str, p: &str, detached: bool) -> Arc<Lease> {
        let b = admission::Binding::new(&self.hub.cfg, actor, p, None).unwrap();
        let l = Lease::new(self.temp.path(), b, detached).unwrap();
        self.hub.reserve(&l, json!({"provider":p}), false).unwrap();
        l
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.cancel.take().unwrap().send(());
        self.thread.take().unwrap().join().unwrap();
    }
}
pub fn until(seconds: u64, mut check: impl FnMut() -> bool) {
    let start = Instant::now();
    while !check() {
        assert!(
            start.elapsed() < Duration::from_secs(seconds),
            "deadline exceeded"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}
