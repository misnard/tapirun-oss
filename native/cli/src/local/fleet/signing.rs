//! Fleet v2. Pin the controller from the private invitation. Prove possession
//! of the invitation once and the worker key thereafter. No synchronized clock
//! or persistent replay database is required, even across a controller restart.
use super::*;
use axum::{
    body::{Body, to_bytes},
    extract::Request,
    http::{HeaderMap, HeaderValue, Method},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use reqwest::blocking::{RequestBuilder, Response as Reply};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use service::header;
use std::io::Read;

const ROOT: &str = "/v1/private/worker/";
const SIGNATURE: &str = "x-tapirun-signature";
const NONCE: &str = "x-tapirun-nonce";
const HASH: &str = "x-tapirun-content";
pub(super) const INVITE: &str = "x-tapirun-invite";
const LIMIT: usize = 16 << 20;

fn pair(secret: &str) -> Result<Ed25519KeyPair> {
    use ring::digest::{SHA256, digest};
    let seed = digest(&SHA256, format!("tapirun-fleet-v2/key/{secret}").as_bytes());
    Ed25519KeyPair::from_seed_unchecked(seed.as_ref()).map_err(|_| invalid())
}
pub(super) fn public(secret: &str) -> Result<String> {
    Ok(B64.encode(pair(secret)?.public_key()))
}
pub(super) fn read_key(value: &Value) -> Result<&str> {
    value
        .as_str()
        .filter(|s| B64.decode(s).is_ok_and(|v| v.len() == 32))
        .ok_or_else(invalid)
}
fn sign(key: &Ed25519KeyPair, message: &str) -> String {
    B64.encode(key.sign(message.as_bytes()))
}
fn denied() -> Error {
    Error::new(
        "unauthorized",
        "Worker proof failed. Check the tunnel, controller and pairing.",
        401,
    )
}
fn verify(key: &str, message: &str, headers: &HeaderMap) -> Result<()> {
    let signature = header(headers, SIGNATURE).ok_or_else(denied)?;
    UnparsedPublicKey::new(&ED25519, B64.decode(key).map_err(|_| denied())?)
        .verify(
            message.as_bytes(),
            &B64.decode(signature).map_err(|_| denied())?,
        )
        .map_err(|_| denied())
}
fn challenge(client: &str, server: &str) -> String {
    format!("tapirun-fleet-v2/challenge/{client}/{server}")
}
fn request_message(method: &Method, path: &str, headers: &HeaderMap) -> Result<String> {
    let mut fields = Vec::new();
    for name in [
        NONCE,
        HASH,
        INVITE,
        "x-offset",
        "x-bytes",
        "x-sha256",
        "x-source-frame",
        "x-live-mode",
    ] {
        let value = header(headers, name);
        if headers.contains_key(name) && value.is_none() {
            return Err(denied());
        }
        fields.push(value);
    }
    Ok(json!(["tapirun-fleet-v2/request", method.as_str(), path, fields]).to_string())
}
fn response_message(proof: &str, status: u16, body: &[u8]) -> String {
    format!(
        "tapirun-fleet-v2/response/{proof}/{status}/{}",
        digest(body)
    )
}
fn insert(headers: &mut HeaderMap, name: &'static str, value: &str) -> Result<()> {
    headers.insert(name, HeaderValue::from_str(value).map_err(|_| invalid())?);
    Ok(())
}

pub(super) struct Controller {
    key: Ed25519KeyPair,
    pending: Mutex<BTreeMap<String, Instant>>,
}
impl Controller {
    pub(super) fn new(secret: &str) -> Result<Self> {
        Ok(Self {
            key: pair(secret)?,
            pending: Default::default(),
        })
    }
    pub(super) fn public(&self) -> String {
        B64.encode(self.key.public_key())
    }
    fn issue(&self, client: &str) -> Result<Response> {
        crate::session_id(client)?;
        let nonce = id()?;
        let mut pending = guard(&self.pending);
        pending.retain(|_, deadline| *deadline > Instant::now());
        if pending.len() >= 1024 {
            return Err(busy());
        }
        pending.insert(nonce.clone(), Instant::now() + Duration::from_secs(30));
        drop(pending);
        let mut response = ().into_response();
        insert(response.headers_mut(), NONCE, &nonce)?;
        insert(
            response.headers_mut(),
            SIGNATURE,
            &sign(&self.key, &challenge(client, &nonce)),
        )?;
        response
            .headers_mut()
            .insert("cache-control", HeaderValue::from_static("no-store"));
        Ok(response)
    }
    fn authorize(&self, request: &Request, key: &str) -> Result<String> {
        let h = request.headers();
        let nonce = header(h, NONCE).ok_or_else(denied)?;
        let message = request_message(request.method(), request.uri().path(), h)?;
        verify(key, &message, h)?;
        if guard(&self.pending)
            .remove(nonce)
            .is_none_or(|deadline| deadline <= Instant::now())
        {
            return Err(denied());
        }
        Ok(header(h, SIGNATURE).ok_or_else(denied)?.into())
    }
}

pub(in crate::local) async fn serve(hub: Arc<Hub>, request: Request) -> Result<Response> {
    let route = request
        .uri()
        .path()
        .strip_prefix(ROOT)
        .ok_or_else(missing)?;
    if request.uri().query().is_some() || request.headers().contains_key("authorization") {
        return Err(denied());
    }
    let controller = &hub.fleet.signing;
    if request.method() == Method::GET
        && let Some(client) = route.strip_prefix("challenge/")
    {
        return controller.issue(client);
    }
    let info = if route == "join" {
        None
    } else {
        let (host, _) = route.split_once('/').ok_or_else(missing)?;
        Some(
            guard(&hub.fleet.registry)
                .saved
                .get(host)
                .cloned()
                .ok_or_else(denied)?,
        )
    };
    let key = match &info {
        Some(i) => i.public_key.as_deref().ok_or_else(denied)?,
        None => {
            let invitation = header(request.headers(), INVITE).ok_or_else(denied)?;
            if guard(&hub.fleet.registry)
                .invites
                .get(invitation)
                .is_none_or(|i| i.deadline <= Instant::now())
            {
                return Err(denied());
            }
            invitation
        }
    };
    let proof = controller.authorize(&request, key)?;
    let limit = match (request.method(), route.split('/').nth(1)) {
        (&Method::GET, Some("input")) => 0,
        (&Method::PUT, Some("artifact")) => PART,
        (&Method::PUT, Some("frame")) => live::MAX_BYTES,
        (&Method::POST, _) if info.is_none() => 64 << 10,
        (&Method::POST, _) => 4 << 20,
        _ => return Err(missing()),
    };
    let route = route.to_owned();
    let method = request.method().clone();
    let headers = request.headers().clone();
    let data = if limit == 0 {
        Bytes::new()
    } else {
        service::bytes(request, limit).await?
    };
    if header(&headers, HASH) != Some(digest(&data).as_str()) {
        return Err(denied());
    }
    let result = broker::dispatch_request(hub.clone(), method, route, info, headers, data).await;
    // The signed offer already commits to the exact length and SHA-256 of
    // the app. The worker verifies both before installing it. Avoid a second
    // copy of a potentially large input here.
    if limit == 0 && result.is_ok() {
        return result;
    }
    let (mut parts, body) = result
        .unwrap_or_else(IntoResponse::into_response)
        .into_parts();
    let bytes = to_bytes(body, LIMIT).await.map_err(|_| invalid())?;
    let message = response_message(&proof, parts.status.as_u16(), &bytes);
    insert(
        &mut parts.headers,
        SIGNATURE,
        &sign(&controller.key, &message),
    )?;
    Ok(Response::from_parts(parts, Body::from(bytes)))
}

pub(super) struct Signer {
    key: Ed25519KeyPair,
    controller: String,
}
impl Signer {
    pub(super) fn new(secret: &str, controller: &str) -> Result<Self> {
        Ok(Self {
            key: pair(secret)?,
            controller: controller.into(),
        })
    }
    pub(super) fn prepare(&self, builder: RequestBuilder) -> Result<RequestBuilder> {
        let (client, request) = builder.build_split();
        let mut request = request?;
        let mut url = request.url().clone();
        let client_nonce = id()?;
        url.set_path(&format!("{ROOT}challenge/{client_nonce}"));
        let mut probe = client.get(url);
        if let Some(timeout) = request.timeout() {
            probe = probe.timeout((*timeout).min(Duration::from_secs(6)));
        }
        let challenge_reply = probe.send()?;
        if !challenge_reply.status().is_success() {
            return Err(denied());
        }
        let h = challenge_reply.headers();
        let nonce = header(h, NONCE).ok_or_else(denied)?;
        crate::session_id(nonce)?;
        verify(&self.controller, &challenge(&client_nonce, nonce), h)?;
        let hash = match request.body() {
            Some(body) => digest(body.as_bytes().ok_or_else(invalid)?),
            None => digest([]),
        };
        let join = request.url().path() == format!("{ROOT}join");
        let h = request.headers_mut();
        if join {
            insert(h, INVITE, &B64.encode(self.key.public_key()))?;
        }
        insert(h, NONCE, nonce)?;
        insert(h, HASH, &hash)?;
        let message = request_message(request.method(), request.url().path(), request.headers())?;
        insert(request.headers_mut(), SIGNATURE, &sign(&self.key, &message))?;
        Ok(RequestBuilder::from_parts(client, request))
    }
    pub(super) fn input(&self, builder: RequestBuilder) -> Result<Reply> {
        let reply = self.prepare(builder)?.send()?;
        if reply.status().is_success() {
            Ok(reply)
        } else {
            Err(lost())
        }
    }
    pub(super) fn json(&self, builder: RequestBuilder) -> Result<Value> {
        let (client, request) = self.prepare(builder)?.build_split();
        let request = request?;
        let proof = header(request.headers(), SIGNATURE)
            .ok_or_else(denied)?
            .to_owned();
        let mut response = client.execute(request)?;
        let status = response.status();
        let mut bytes = Vec::new();
        (&mut response)
            .take(LIMIT as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > LIMIT {
            return Err(invalid());
        }
        verify(
            &self.controller,
            &response_message(&proof, status.as_u16(), &bytes),
            response.headers(),
        )?;
        let data: Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if !status.is_success() {
            let error = &data["error"];
            return Err(Error::new(
                error["code"].as_str().ok_or_else(invalid)?,
                error["message"].as_str().ok_or_else(invalid)?,
                status.as_u16(),
            ));
        }
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_proof_binds_request_status_and_body() {
        let c = Controller::new(&key().unwrap()).unwrap();
        let reply = response_message("request-a", 200, b"{}");
        let mut h = HeaderMap::new();
        insert(&mut h, SIGNATURE, &sign(&c.key, &reply)).unwrap();
        verify(&c.public(), &reply, &h).unwrap();
        for other in [
            response_message("request-b", 200, b"{}"),
            response_message("request-a", 403, b"{}"),
            response_message("request-a", 200, b"[]"),
        ] {
            assert!(verify(&c.public(), &other, &h).is_err());
        }
    }
}
