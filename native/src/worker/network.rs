//! Outbound-only worker HTTP. No environmental proxy, redirects, or automatic
//! retries. Only the durable receipt protocol may resubmit an operation.
use super::scheduler::{WorkerScheduler, WorkerTick};
use crate::transfer::UploadBlocks;
use bytes::{Bytes, BytesMut};
use futures_util::stream;
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use pyo3::types::PyBytes;
use reqwest::{Body, Client, Method, RequestBuilder, Url, header};
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{Mutex, watch};
use tokio::task::AbortHandle;
use tokio::time::{sleep, timeout};

const BLOCK: usize = 64 * 1024;
type Reply = (u16, Vec<(String, Vec<u8>)>, Bytes);

struct Pacer {
    gate: Mutex<()>,
    bytes_per_second: f64,
}

impl Pacer {
    async fn pace(&self, len: usize) {
        let _turn = self.gate.lock().await;
        sleep(Duration::from_secs_f64(len as f64 / self.bytes_per_second)).await;
    }
}

fn classify(error: reqwest::Error) -> &'static str {
    match (error.is_timeout(), error.is_connect()) {
        (true, true) => "connect_timeout",
        (true, false) => "timeout",
        (false, true) => "connect",
        _ => "interrupted",
    }
}

async fn exchange(
    request: RequestBuilder,
    data: Bytes,
    pacing: Option<Arc<Pacer>>,
    idle: Duration,
) -> Result<Reply, &'static str> {
    // Network deadlines are per idle interval. An upload with a low owner
    // budget can take minutes while each individual chunk makes progress.
    let (progress, mut seen) = watch::channel(());
    let request = match &pacing {
        Some(pacer) if !data.is_empty() => {
            let len = data.len();
            let pace = Arc::clone(pacer);
            let tick = progress.clone();
            let chunks = stream::unfold(data, move |mut rest| {
                let pace = Arc::clone(&pace);
                let tick = tick.clone();
                async move {
                    if rest.is_empty() {
                        return None;
                    }
                    let part = rest.split_to(rest.len().min(BLOCK));
                    pace.pace(part.len()).await;
                    tick.send_replace(());
                    Some((Ok::<_, io::Error>(part), rest))
                }
            });
            request
                .header(header::CONTENT_LENGTH, len)
                .body(Body::wrap_stream(chunks))
        }
        _ => request.body(data),
    };
    let send = request.send();
    tokio::pin!(send);
    let mut response = loop {
        tokio::select! {
            result = &mut send => break result.map_err(classify)?,
            _ = seen.changed() => continue,
            _ = sleep(idle) => return Err("timeout"),
        }
    };
    drop(progress);
    let headers = response
        .headers()
        .iter()
        .map(|(key, value)| (key.to_string(), value.as_bytes().to_vec()))
        .collect();
    let mut body = BytesMut::new();
    while let Some(part) = timeout(idle, response.chunk())
        .await
        .map_err(|_| "timeout")?
        .map_err(classify)?
    {
        if let Some(pacer) = &pacing {
            for block in part.chunks(BLOCK) {
                pacer.pace(block.len()).await;
                body.extend_from_slice(block);
            }
        } else {
            body.extend_from_slice(&part);
        }
    }
    Ok((response.status().as_u16(), headers, body.freeze()))
}

/// Keep chunks and checksum calculations entirely out of the interpreter. The
/// next block is never read until the controller acknowledges the previous one.
async fn upload(
    http: Client,
    mut url: Url,
    aid: String,
    mut blocks: UploadBlocks,
    pacing: Option<Arc<Pacer>>,
) -> Result<(Reply, usize), &'static str> {
    loop {
        let (file, block) = tokio::task::spawn_blocking(move || {
            let block = blocks.read_chunk();
            (blocks, block)
        })
        .await
        .map_err(|_| "disk")?;
        blocks = file;
        let (offset, bytes, sha) = block.map_err(|_| "disk")?;
        url.set_query(Some(&format!("offset={offset}")));
        let started = Instant::now();
        let reply = exchange(
            http.put(url.clone()).header("X-SHA256", sha),
            Bytes::from(bytes),
            pacing.clone(),
            Duration::from_secs(30),
        )
        .await?;
        if !(200..300).contains(&reply.0) {
            return Ok((reply, blocks.block_bytes));
        }
        let receipt: serde_json::Value = serde_json::from_slice(&reply.2).map_err(|_| "receipt")?;
        if receipt["id"] != aid {
            return Err("receipt");
        }
        let next = receipt["offset"].as_u64().ok_or("receipt")?;
        let completed = !receipt.get("completed").ok_or("receipt")?.is_null();
        blocks
            .acknowledge(next, completed, started.elapsed().as_secs_f64())
            .map_err(|_| "receipt")?;
        if completed {
            return Ok((reply, blocks.block_bytes));
        }
    }
}

fn deliver(complete: Py<PyAny>, result: Result<(Reply, usize), &'static str>) {
    // The callback schedules delivery on the owning asyncio thread.
    // Cancellation and loop shutdown may have won the race.
    let _ = Python::try_attach(|py| -> PyResult<()> {
        match result {
            Ok(((status, headers, body), block_bytes)) => {
                let headers: Vec<_> = headers
                    .into_iter()
                    .map(|(key, value)| (key, PyBytes::new(py, &value)))
                    .collect();
                complete.call1(
                    py,
                    ("", status, headers, PyBytes::new(py, &body), block_bytes),
                )?;
            }
            Err(reason) => {
                complete.call1(py, (reason, 0, py.None(), py.None(), 0))?;
            }
        }
        Ok(())
    });
}

fn client(token: &str, connect: u64) -> PyResult<Client> {
    let mut auth = header::HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| PyValueError::new_err("Invalid worker credential."))?;
    auth.set_sensitive(true);
    let mut headers = header::HeaderMap::new();
    headers.insert(header::AUTHORIZATION, auth);
    headers.insert(
        header::ACCEPT_ENCODING,
        header::HeaderValue::from_static("identity"),
    );
    Client::builder()
        .default_headers(headers)
        .connect_timeout(Duration::from_secs(connect))
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_proxy()
        .build()
        .map_err(|_| PyRuntimeError::new_err("Could not initialize worker HTTP client."))
}

fn allowed_origin(url: &Url) -> bool {
    if !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
    {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    url.scheme() == "https"
        || (url.scheme() == "http"
            && (host == "localhost"
                || host
                    .trim_matches(['[', ']'])
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())))
}

#[pyclass(module = "_tapirun_native")]
struct WorkerTransport {
    runtime: Option<Runtime>,
    origin: Url,
    standard: Client,
    live_read: Client,
    live_write: Client,
    pacing: Option<Arc<Pacer>>,
}

#[pyclass(module = "_tapirun_native")]
struct WorkerRequest(AbortHandle);

#[pymethods]
impl WorkerRequest {
    fn cancel(&self) {
        self.0.abort();
    }
}

impl Drop for WorkerTransport {
    fn drop(&mut self) {
        self.close();
    }
}

#[pymethods]
impl WorkerTransport {
    #[new]
    fn new(base: &str, token: &str, network_mib_s: Option<u32>) -> PyResult<Self> {
        let origin = Url::parse(base)
            .ok()
            .filter(|url| allowed_origin(url) && url.path() == "/" && url.query().is_none())
            .ok_or_else(|| PyValueError::new_err("Invalid controller origin."))?;
        let pacing = match network_mib_s {
            None => None,
            Some(rate @ 1..=1024) => Some(Arc::new(Pacer {
                gate: Mutex::new(()),
                bytes_per_second: f64::from(rate) * 1024. * 1024.,
            })),
            _ => return Err(PyValueError::new_err("Invalid owner network budget.")),
        };
        let runtime = Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("tapirun-worker")
            .enable_all()
            .build()?;
        Ok(Self {
            origin,
            pacing,
            standard: client(token, 5)?,
            live_read: client(token, 9)?,
            live_write: client(token, 2)?,
            runtime: Some(runtime),
        })
    }

    fn schedule(
        &self,
        dispatch: Py<PyAny>,
        heartbeat: f64,
        catalog: f64,
    ) -> PyResult<WorkerScheduler> {
        let runtime = self
            .runtime
            .as_ref()
            .ok_or_else(|| PyRuntimeError::new_err("Worker transport closed."))?;
        WorkerScheduler::start(runtime, dispatch, heartbeat, catalog)
    }

    fn submit(
        &self,
        complete: Py<PyAny>,
        method: &str,
        target: &str,
        headers: (Option<String>, Option<String>),
        data: PyBackedBytes,
        timeout_seconds: f64,
    ) -> PyResult<WorkerRequest> {
        let runtime = self
            .runtime
            .as_ref()
            .ok_or_else(|| PyRuntimeError::new_err("Worker transport closed."))?;
        let invalid = || PyValueError::new_err("Invalid worker request.");
        let url = Url::parse(target).map_err(|_| invalid())?;
        if !allowed_origin(&url)
            || url.origin() != self.origin.origin()
            || !url.path().starts_with("/v1/worker/")
            || !matches!(method, "POST" | "PUT" | "GET")
        {
            return Err(invalid());
        }
        let idle = Duration::try_from_secs_f64(timeout_seconds).map_err(|_| invalid())?;
        let path = url.path();
        let http = match (method, path) {
            ("GET", "/v1/worker/live") => &self.live_read,
            ("PUT", path) if path.starts_with("/v1/worker/live/") => &self.live_write,
            _ => &self.standard,
        };
        let pacing = if ["/jobs/", "/uploads/", "/worker/live/"]
            .iter()
            .any(|bulk| path.contains(bulk))
        {
            self.pacing.clone()
        } else {
            None
        };
        // The controller requires an explicit length even for empty polls
        // and acknowledgements. Hyper may omit it for an empty body.
        let empty_write = method != "GET" && data.is_empty();
        let method = Method::from_bytes(method.as_bytes()).map_err(|_| invalid())?;
        let mut request = http.request(method, url);
        if empty_write {
            request = request.header(header::CONTENT_LENGTH, "0");
        }
        if let Some(mime) = headers.0 {
            request = request.header(header::CONTENT_TYPE, mime);
        }
        if let Some(hash) = headers.1 {
            request = request.header("X-SHA256", hash);
        }
        let data = Bytes::from_owner(data);
        let task = runtime.spawn(async move {
            let result = exchange(request, data, pacing, idle).await;
            deliver(complete, result.map(|reply| (reply, 0)));
        });
        Ok(WorkerRequest(task.abort_handle()))
    }

    fn upload(
        &self,
        complete: Py<PyAny>,
        aid: String,
        source: (PathBuf, u64, u64, usize, u64),
    ) -> PyResult<WorkerRequest> {
        let runtime = self
            .runtime
            .as_ref()
            .ok_or_else(|| PyRuntimeError::new_err("Worker transport closed."))?;
        if !super::journal::valid_sid(&aid) {
            return Err(PyValueError::new_err("Invalid upload ID."));
        }
        let (path, size, offset, block_bytes, attempts) = source;
        let blocks = UploadBlocks::new(path, size, offset, block_bytes, attempts)?;
        let mut url = self.origin.clone();
        url.set_path(&format!("/v1/worker/uploads/{aid}"));
        let http = self.standard.clone();
        let pacing = self.pacing.clone();
        let task = runtime.spawn(async move {
            deliver(complete, upload(http, url, aid, blocks, pacing).await);
        });
        Ok(WorkerRequest(task.abort_handle()))
    }

    fn close(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            // No joining threads while holding the interpreter lock.
            runtime.shutdown_background();
        }
    }
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<WorkerScheduler>()?;
    module.add_class::<WorkerTick>()?;
    module.add_class::<WorkerTransport>()?;
    module.add_class::<WorkerRequest>()
}
