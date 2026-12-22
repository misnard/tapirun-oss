//! Confidential Google web client. Destinations are fixed, tokens are never
//! returned to the browser or interpolated into a diagnostic. The caller
//! consumes the state cookie before exchange and checks membership afterwards.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{
    Algorithm, DecodingKey, DecodingKeyKind, Validation,
    crypto::{CryptoProvider, JwkUtils, JwtVerifier},
    decode, decode_header,
    errors::ErrorKind,
    signature::{self, Verifier},
};
use pyo3::prelude::*;
pyo3::import_exception!(ios_replay.common, ReplayError);
use reqwest::{Client, Response, Url};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

const ISSUER: &str = "https://accounts.google.com";
const CALLBACK: &str = "/v1/google/callback";
const AUTH: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN: &str = "https://oauth2.googleapis.com/token";
const CERTS: &str = "https://www.googleapis.com/oauth2/v3/certs";
const MAX_RESPONSE: usize = 256 * 1024;
type Identity = (String, String);

/// Verify with the ring already linked for TLS. The backends bundled with
/// jsonwebtoken would add aws-lc, or an RSA crate with an unfixed advisory.
static RING: CryptoProvider = CryptoProvider {
    signer_factory: |_, _| Err(ErrorKind::InvalidAlgorithm.into()),
    verifier_factory: |algorithm, key| match algorithm {
        Algorithm::RS256 => Ok(Box::new(Rs256(key.clone()))),
        _ => Err(ErrorKind::InvalidAlgorithm.into()),
    },
    jwk_utils: JwkUtils::new_unimplemented(),
};
struct Rs256(DecodingKey);
impl Verifier<Vec<u8>> for Rs256 {
    fn verify(&self, message: &[u8], signature: &Vec<u8>) -> Result<(), signature::Error> {
        let DecodingKeyKind::RsaModulusExponent { n, e } = self.0.kind() else {
            return Err(signature::Error::new());
        };
        RsaPublicKeyComponents { n, e }
            .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
            .map_err(|_| signature::Error::new())
    }
}
impl JwtVerifier for Rs256 {
    fn algorithm(&self) -> Algorithm {
        Algorithm::RS256
    }
}

fn denied() -> PyErr {
    ReplayError::new_err((
        "google_denied",
        "Check the account and invitation, then start again.",
        403,
    ))
}

#[pyfunction]
fn google_authorize(
    origin: &str,
    client: &str,
    state: &str,
    nonce: &str,
    verifier: &str,
) -> PyResult<String> {
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let mut url = Url::parse(AUTH).map_err(|_| denied())?;
    url.query_pairs_mut().extend_pairs([
        ("client_id", client),
        ("redirect_uri", &format!("{origin}{CALLBACK}")),
        ("response_type", "code"),
        ("scope", "openid email"),
        ("prompt", "select_account"),
        ("state", state),
        ("nonce", nonce),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ]);
    Ok(url.into())
}

fn valid_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    email.chars().count() <= 254
        && (1..=64).contains(&local.chars().count())
        && !email.chars().any(char::is_whitespace)
        && !domain.contains('@')
        && domain.contains('.')
        && domain.split('.').all(|part| !part.is_empty())
}

fn verify(token: &str, keys: &Value, client: &str, nonce_hash: &str) -> Option<Identity> {
    let header = decode_header(token).ok()?;
    if header.alg != Algorithm::RS256 {
        return None;
    }
    let kid = header.kid.filter(|s| !s.is_empty())?;
    let mut candidates = keys["keys"].as_array()?.iter().filter(|k| k["kid"] == kid);
    let jwk = candidates.next()?;
    if candidates.next().is_some()
        || jwk["kty"] != "RSA"
        || jwk.get("use").is_some_and(|s| s != "sig")
        || jwk.get("alg").is_some_and(|s| s != "RS256")
    {
        return None;
    }
    let key = DecodingKey::from_rsa_components(jwk["n"].as_str()?, jwk["e"].as_str()?).ok()?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.leeway = 0;
    validation.validate_nbf = true;
    validation.set_required_spec_claims(&["sub", "exp", "iss", "aud"]);
    validation.set_audience(&[client]);
    validation.set_issuer(&[ISSUER, "accounts.google.com"]);
    let claims = decode::<Value>(token, &key, &validation).ok()?.claims;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let subject = claims["sub"].as_str()?;
    let email = claims["email"].as_str()?;
    let nonce = crate::hash(claims["nonce"].as_str()?);
    if claims["aud"].as_str()? != client
        || claims.get("azp").is_some_and(|azp| azp != client)
        || claims["email_verified"] != true
        || claims["iat"].as_u64()? > now
        || claims["exp"].as_u64()? <= now
        || claims
            .get("nbf")
            .is_some_and(|n| n.as_u64().is_none_or(|v| v > now))
        || !(1..=255).contains(&subject.chars().count())
        || !valid_email(email)
        || !bool::from(nonce.as_bytes().ct_eq(nonce_hash.as_bytes()))
    {
        return None;
    }
    Some((subject.to_owned(), email.to_owned()))
}

async fn read(mut response: Response) -> Option<Value> {
    if response.status() != reqwest::StatusCode::OK
        || response
            .content_length()
            .is_some_and(|n| n > MAX_RESPONSE as u64)
    {
        return None;
    }
    let mut data = Vec::new();
    while let Some(part) = response.chunk().await.ok()? {
        if data.len() + part.len() > MAX_RESPONSE {
            return None;
        }
        data.extend_from_slice(&part);
    }
    serde_json::from_slice(&data).ok()
}

async fn exchange(
    origin: &str,
    client: &str,
    secret: &str,
    code: &str,
    verifier: &str,
    nonce: &str,
) -> Option<Identity> {
    let http = Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .ok()?;
    let response = http
        .post(TOKEN)
        .form(&[
            ("code", code),
            ("client_id", client),
            ("client_secret", secret),
            ("grant_type", "authorization_code"),
            ("redirect_uri", &format!("{origin}{CALLBACK}")),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .ok()?;
    let token = read(response).await?;
    let token = token["id_token"].as_str()?;
    let keys = read(
        http.get(CERTS)
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .ok()?,
    )
    .await?;
    verify(token, &keys, client, nonce)
}

// Offline interoperability check. The live exchange always fetches the
// signing keys from CERTS and never accepts a URL or key from a token.
#[pyfunction]
fn google_verify(token: &str, jwks: &str, client: &str, nonce_hash: &str) -> PyResult<Identity> {
    let keys = serde_json::from_str(jwks).map_err(|_| denied())?;
    verify(token, &keys, client, nonce_hash).ok_or_else(denied)
}
#[pyfunction]
fn google_exchange(
    py: Python<'_>,
    origin: &str,
    client: &str,
    secret: &str,
    code: &str,
    verifier: &str,
    nonce_hash: &str,
) -> PyResult<Identity> {
    py.detach(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()?;
        rt.block_on(exchange(origin, client, secret, code, verifier, nonce_hash))
    })
    .ok_or_else(denied)
}
pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    // Fails only when already installed, such as on a second import.
    let _ = RING.install_default();
    module.add_function(wrap_pyfunction!(google_authorize, module)?)?;
    module.add_function(wrap_pyfunction!(google_verify, module)?)?;
    module.add_function(wrap_pyfunction!(google_exchange, module)?)
}
