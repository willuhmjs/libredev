//! Google Compute Engine signed JSON Web Token validation.
//!
//! GCE metadata serves a JWS (compact serialization) whose payload carries
//! `google.compute_engine.instance_id`. The token is RS256-signed by Google;
//! the trust path is Google's published OAuth2 JWKS over TLS — the same
//! posture as the reference lane's token validator (audience pinned to
//! `libredev`, signature verified against the keyed public value):
//!
//! 1. strictly `RS256` header (no `none`, no algorithm confusion);
//! 2. `iss` is `https://accounts.google.com`;
//! 3. `aud` is exactly `libredev`;
//! 4. `exp` is present and unexpired;
//! 5. the signature verifies under the key the header's `kid` selects from
//!    the JWKS source.
//!
//! The JWKS source is injectable; the production default fetches
//! [`DEFAULT_GOOGLE_JWKS_URL`] (overridable with `LIBREDEV_GOOGLE_JWKS_URL`)
//! with a process-wide cache refreshed on expiry of the TTL. Every fetch is
//! screened through [`crate::net::validated_dial`] with the connection pinned
//! to the validated addresses, matching the OIDC and GitHub sign-in lanes
//! (see [`HttpJwksSource`]).

use std::sync::Mutex;

use async_trait::async_trait;
use base64::Engine as _;
use serde::Deserialize;

use super::IdentityError;
use super::der::{DerError, integer, sequence};

/// Google's OAuth2 signing-key JWKS, the same document the reference
/// token-validator resolves.
pub const DEFAULT_GOOGLE_JWKS_URL: &str = "https://www.googleapis.com/oauth2/v3/certs";
/// Environment override for the JWKS URL (tests, private mirrors).
pub const GOOGLE_JWKS_URL_ENV: &str = "LIBREDEV_GOOGLE_JWKS_URL";
/// The pinned JWT audience for instance identity exchange.
pub const GOOGLE_JWT_AUDIENCE: &str = "libredev";
/// Cached JWKS lifetime; matches the reference validator's five-minute key
/// refresh cadence.
const JWKS_TTL: std::time::Duration = std::time::Duration::from_secs(300);

#[derive(Debug, Clone)]
pub(crate) struct JwkKey {
    pub(crate) kid: Option<String>,
    /// DER `RSAPublicKey` (PKCS#1): the JWK `n`/`e` pair re-encoded.
    public_key: Vec<u8>,
}

impl JwkKey {
    pub(crate) fn new(kid: Option<String>, public_key: Vec<u8>) -> Self {
        Self { kid, public_key }
    }

    pub(crate) fn public_key(&self) -> Result<rsa::PublicKey, IdentityError> {
        use rsa::pkcs1::DecodeRsaPublicKey as _;
        rsa::PublicKey::from_pkcs1_der(&self.public_key)
            .map_err(|error| IdentityError::Internal(format!("JWK key: {error}")))
    }
}

#[async_trait]
pub(crate) trait JwksSource: Send + Sync + std::fmt::Debug {
    /// Fetch the current signing keys.
    async fn fetch(&self) -> Result<Vec<JwkKey>, IdentityError>;
}

#[derive(Debug, Deserialize)]
struct JwksDocument {
    keys: Vec<JwkEntry>,
}

#[derive(Debug, Deserialize)]
struct JwkEntry {
    kid: Option<String>,
    kty: String,
    alg: Option<String>,
    n: Option<String>,
    e: Option<String>,
    x5c: Option<Vec<String>>,
}

/// HTTP-backed JWKS with a TTL cache shared across validators.
///
/// SSRF posture (spec 18 item 15): every fetch resolves through
/// [`crate::net::validated_dial`] and pins its one-shot reqwest client to the
/// validated addresses (`resolve_to_addrs`), so screening and connect are one
/// atomic decision and the connect path never re-resolves the host (the
/// DNS-rebinding window is closed). Redirects are disabled. The JWKS base is
/// operator configuration — the [`GOOGLE_JWKS_URL_ENV`] override exists for
/// private mirrors — so private ranges pass the screen, while metadata,
/// link-local, unspecified, and multicast addresses are denied always.
#[derive(Debug)]
pub(crate) struct HttpJwksSource {
    url: String,
    cache: Mutex<Option<(std::time::Instant, Vec<JwkKey>)>>,
}

impl HttpJwksSource {
    pub(crate) fn from_env() -> Self {
        Self::new(
            std::env::var(GOOGLE_JWKS_URL_ENV)
                .unwrap_or_else(|_| DEFAULT_GOOGLE_JWKS_URL.to_owned()),
        )
    }

    /// Explicit JWKS base URL (used by `from_env` and by tests).
    pub(crate) fn new(url: String) -> Self {
        Self {
            url,
            cache: Mutex::new(None),
        }
    }

    /// One screened fetch of the JWKS document, with the connection pinned
    /// to the validated addresses (see [`HttpJwksSource`]'s posture docs).
    async fn fetch_live(&self) -> Result<Vec<JwkKey>, IdentityError> {
        let url = url::Url::parse(&self.url)
            .map_err(|error| IdentityError::Internal(format!("invalid JWKS url: {error}")))?;
        let dial = crate::net::validated_dial(&url, true)
            .await
            .map_err(|reason| IdentityError::Internal(format!("JWKS dial refused: {reason}")))?;
        let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
        if let Some(host) = dial.host() {
            builder = builder.resolve_to_addrs(host, dial.addresses());
        }
        let client = builder
            .build()
            .map_err(|error| IdentityError::Internal(error.to_string()))?;
        let response = client
            .get(url)
            .send()
            .await
            .map_err(|error| IdentityError::Internal(error.to_string()))?;
        let document: JwksDocument = response
            .json()
            .await
            .map_err(|error| IdentityError::Internal(error.to_string()))?;
        let keys = document
            .keys
            .iter()
            .map(entry_to_key)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        if keys.is_empty() {
            return Err(IdentityError::Internal(
                "Google JWKS contained no usable RSA keys".into(),
            ));
        }
        Ok(keys)
    }
}

#[async_trait]
impl JwksSource for HttpJwksSource {
    async fn fetch(&self) -> Result<Vec<JwkKey>, IdentityError> {
        if let Some((fetched, keys)) = self.cache.lock().ok().and_then(|guard| guard.clone())
            && fetched.elapsed() < JWKS_TTL
        {
            return Ok(keys);
        }
        let keys = self.fetch_live().await?;
        if let Ok(mut guard) = self.cache.lock() {
            *guard = Some((std::time::Instant::now(), keys.clone()));
        }
        Ok(keys)
    }
}

fn entry_to_key(entry: &JwkEntry) -> Result<Option<JwkKey>, IdentityError> {
    // Any non-RSA or non-RS256 material is skipped, never mistaken for the
    // signing key.
    if entry.kty != "RSA"
        || matches!(&entry.alg, Some(alg) if alg != "RS256")
        || entry.x5c.is_some()
    {
        return Ok(None);
    }
    let (Some(n), Some(e)) = (&entry.n, &entry.e) else {
        return Ok(None);
    };
    let decode = |value: &str| -> Result<Vec<u8>, IdentityError> {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(value)
            .map_err(|error| IdentityError::Internal(format!("JWK component: {error}")))
    };
    let modulus = decode(n)?;
    let exponent = decode(e)?;
    let public_key = pkcs1_rsa_public_key(&modulus, &exponent)?;
    Ok(Some(JwkKey::new(entry.kid.clone(), public_key)))
}

/// Assemble the DER `RSAPublicKey` SEQUENCE from unsigned big-endian
/// modulus/exponent octet strings.
fn pkcs1_rsa_public_key(modulus: &[u8], exponent: &[u8]) -> Result<Vec<u8>, IdentityError> {
    let n = integer(modulus);
    let e = integer(exponent);
    Ok(sequence(&[&n, &e]))
}

/// Static key set (tests, offline deployments).
#[derive(Debug)]
#[allow(dead_code)] // exercised by unit tests; usable for offline deployments
pub(crate) struct StaticJwksSource(pub(crate) Vec<JwkKey>);

#[async_trait]
impl JwksSource for StaticJwksSource {
    async fn fetch(&self) -> Result<Vec<JwkKey>, IdentityError> {
        Ok(self.0.clone())
    }
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JwtClaims {
    iss: Option<String>,
    aud: Option<String>,
    exp: Option<i64>,
    google: Option<GoogleClaims>,
}

#[derive(Debug, Deserialize)]
struct GoogleClaims {
    #[serde(rename = "compute_engine")]
    compute_engine: Option<ComputeEngineClaims>,
}

#[derive(Debug, Deserialize)]
struct ComputeEngineClaims {
    #[serde(rename = "instance_id")]
    instance_id: Option<String>,
}

/// Validate a signed JWT; returns the instance id.
pub(crate) async fn validate_identity(
    source: &dyn JwksSource,
    audience: &str,
    jwt: &str,
    now: i64,
) -> Result<String, IdentityError> {
    let (header_b64, claims_b64, signature) = split_jwt(jwt)?;
    let header_json = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| IdentityError::Invalid("JWT header is not valid base64url".into()))?;
    let header: JwtHeader = serde_json::from_slice(&header_json)
        .map_err(|_| IdentityError::Invalid("JWT header is not valid JSON".into()))?;
    if header.alg != "RS256" {
        return Err(IdentityError::Invalid(format!(
            "JWT algorithm {:?} is not RS256",
            header.alg
        )));
    }
    let claims_json = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(claims_b64)
        .map_err(|_| IdentityError::Invalid("JWT claims are not valid base64url".into()))?;
    let claims: JwtClaims = serde_json::from_slice(&claims_json)
        .map_err(|_| IdentityError::Invalid("JWT claims are not valid JSON".into()))?;
    if claims.iss.as_deref() != Some("https://accounts.google.com") {
        return Err(IdentityError::Invalid(
            "JWT issuer is not https://accounts.google.com".into(),
        ));
    }
    if claims.aud.as_deref() != Some(audience) {
        return Err(IdentityError::Invalid(format!(
            "JWT audience is not {audience:?}"
        )));
    }
    let exp = claims
        .exp
        .ok_or_else(|| IdentityError::Invalid("JWT carries no exp claim".into()))?;
    if exp <= now {
        return Err(IdentityError::Invalid("JWT has expired".into()));
    }
    let instance_id = claims
        .google
        .as_ref()
        .and_then(|google| google.compute_engine.as_ref())
        .and_then(|engine| engine.instance_id.as_deref())
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| {
            IdentityError::Invalid("JWT carries no google.compute_engine.instance_id".into())
        })?
        .to_owned();

    let keys = source.fetch().await?;
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| IdentityError::Invalid("JWT signature is not valid base64url".into()))?;
    let signing_input = format!("{header_b64}.{claims_b64}");
    let prehash = super::der::DigestKind::Sha256.hash(signing_input.as_bytes());
    let candidates: Vec<&JwkKey> = match &header.kid {
        Some(kid) => keys
            .iter()
            .filter(|key| key.kid.as_deref() == Some(kid.as_str()))
            .collect(),
        None => keys.iter().collect(),
    };
    let verified =
        candidates
            .iter()
            .try_fold(false, |acc, key| -> Result<bool, IdentityError> {
                if acc {
                    return Ok(true);
                }
                let public = key.public_key()?;
                Ok(super::certs::verify_rsa_sha2(
                    &public,
                    super::der::DigestKind::Sha256,
                    &prehash,
                    &signature,
                )
                .is_ok())
            })?;
    if verified {
        Ok(instance_id)
    } else {
        Err(IdentityError::Invalid(
            "JWT signature does not verify under any current Google key".into(),
        ))
    }
}

fn split_jwt(jwt: &str) -> Result<(&str, &str, &str), IdentityError> {
    let mut parts = jwt.split('.');
    let (Some(header), Some(claims), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(IdentityError::Invalid(
            "JWT must have exactly three dot-separated segments".into(),
        ));
    };
    if header.is_empty() || claims.is_empty() || signature.is_empty() {
        return Err(IdentityError::Invalid(
            "JWT segments must not be empty".into(),
        ));
    }
    Ok((header, claims, signature))
}

impl From<DerError> for IdentityError {
    fn from(error: DerError) -> Self {
        Self::Internal(error.to_string())
    }
}

#[cfg(test)]
mod pinned_dial_tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::{HttpJwksSource, IdentityError, JwksSource};

    /// Minimal scripted HTTP/1.1 responder on loopback (GET-only surface):
    /// answers every request with `response` and counts hits. Tests stay
    /// fully local; no live external service is contacted.
    struct ScriptedServer {
        address: SocketAddr,
        hits: Arc<AtomicUsize>,
    }

    impl ScriptedServer {
        async fn serving(response: String) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let address = listener.local_addr().expect("addr");
            let hits = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&hits);
            tokio::spawn(async move {
                while let Ok((mut socket, _)) = listener.accept().await {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let mut request = Vec::new();
                    let mut chunk = [0_u8; 512];
                    // Drain the request head (GET requests carry no body);
                    // stop at the blank line or when the peer stops talking.
                    loop {
                        match socket.read(&mut chunk).await {
                            Ok(0) => break,
                            Ok(read) => {
                                request.extend_from_slice(&chunk[..read]);
                                if request.ends_with(b"\r\n\r\n") {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                }
            });
            Self { address, hits }
        }

        fn url(&self, path: &str) -> String {
            format!("http://{}{path}", self.address)
        }

        fn hits(&self) -> usize {
            self.hits.load(Ordering::SeqCst)
        }
    }

    fn http_response(status: &str, location: Option<&str>, body: &str) -> String {
        let mut response = format!("HTTP/1.1 {status}\r\n");
        if let Some(location) = location {
            response.push_str(&format!("Location: {location}\r\n"));
        }
        response.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ));
        response
    }

    /// A syntactically valid single-key JWKS. `fetch` only re-encodes the
    /// modulus/exponent (signature verification parses the key later), so
    /// placeholder components exercise the parse path without live keys.
    const JWKS_BODY: &str = r#"{"keys":[{"kid":"test-key","kty":"RSA","alg":"RS256","n":"0ut7y5ObKqYRz3fXWUv1oQ","e":"AQAB"}]}"#;

    #[tokio::test]
    async fn jwks_dials_refuse_blocked_endpoints() {
        // Spec 18 item 15: the env-overridable JWKS base must never steer a
        // socket at metadata/link-local/unspecified/multicast space, even
        // with the operator private-mirror posture in force. Numeric hosts
        // keep this offline-deterministic: no DNS is needed.
        for url in [
            "https://169.254.169.254/oauth2/v3/certs",
            "https://169.254.36.36/oauth2/v3/certs",
            "http://0.0.0.0/oauth2/v3/certs",
            "https://224.0.0.1/oauth2/v3/certs",
            "http://[fe80::dead:beef]/oauth2/v3/certs",
        ] {
            let source = HttpJwksSource::new(url.to_owned());
            let error = source
                .fetch()
                .await
                .expect_err("kill-path JWKS bases must be refused before connect");
            match error {
                IdentityError::Internal(reason) => assert!(
                    reason.contains("blocked"),
                    "{url}: the address-class refusal must name the blocked address: {reason}"
                ),
                other => panic!("{url}: expected an Internal refusal, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn jwks_fetch_does_not_follow_redirects() {
        // The redirect target would answer with a perfectly usable JWKS; a
        // client that followed the 302 would silently trust it. The pinned
        // client disables redirects, so the 302 must surface as a fetch
        // failure and the target must never be dialed.
        let target = ScriptedServer::serving(http_response("200 OK", None, JWKS_BODY)).await;
        let redirector =
            ScriptedServer::serving(http_response("302 Found", Some(&target.url("/certs")), ""))
                .await;
        let source = HttpJwksSource::new(redirector.url("/certs"));
        assert!(
            source.fetch().await.is_err(),
            "a 302 from the JWKS base must not become a key set"
        );
        assert_eq!(redirector.hits(), 1);
        assert_eq!(target.hits(), 0, "the redirect target must never be dialed");
    }

    #[tokio::test]
    async fn jwks_fetch_serves_the_operator_private_mirror_and_caches() {
        // The private-mirror escape hatch (operator-set env override):
        // loopback/private bases still work; metadata refusal above proves
        // the always-blocked ranges stayed shut. The TTL cache must also
        // keep answering without a second dial.
        let mirror = ScriptedServer::serving(http_response("200 OK", None, JWKS_BODY)).await;
        let source = HttpJwksSource::new(mirror.url("/certs"));
        let keys = source
            .fetch()
            .await
            .expect("operator-configured mirror passes the screen");
        assert_eq!(keys.len(), 1);
        assert_eq!(mirror.hits(), 1);
        source.fetch().await.expect("cached answer");
        assert_eq!(mirror.hits(), 1, "the TTL cache must not re-dial");
    }
}
