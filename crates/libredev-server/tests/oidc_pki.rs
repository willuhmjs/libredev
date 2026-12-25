//! Scripted-IdP integration tests for OIDC PKI/JWT client-assertion
//! authentication (`private_key_jwt`, RFC 7521/7523).
//!
//! The mock identity provider in these tests is an *assertion verifier*:
//! the token endpoint refuses anything whose RS256 signature does not
//! validate under the enrolled RSA key, whose `iss`/`sub`/`aud` claims
//! differ from the wiring, whose lifetime exceeds the bounded window, or
//! whose `jti` was already spent. That way an end-to-end 200 response from
//! `OpenidConnectProvider::exchange`/`refresh` proves the seam produced a
//! cryptographically valid assertion, not merely a syntactically shaped
//! form parameter. Everything is offline (wiremock on loopback; kill-path
//! issuers are numeric so the SSRF refusals need no DNS). No live provider
//! is ever contacted.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::Utc;
use libredev_server::oidc::{
    pki::{self, AssertionParams, X5tMode},
    provider::{OidcProvider, OpenidConnectProvider, ProviderError, ProviderSettings},
};
use rsa::{
    PrivateKey,
    pkcs1v15::{Signature, VerifyingKey},
    signature::{Signer as _, SignatureEncoding as _},
};
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, Request, ResponseTemplate,
    matchers::{method, path},
};

const CLIENT_ID: &str = "libredev-pki-test";
const CLIENT_SECRET: &str = "s3cret-flow";
const NONCE: &str = "flow-nonce-1";
const JWK_KID: &str = "pki-enrolled-key";

// ---------------------------------------------------------------------------
// test-only crypto fixtures: RSA keys, self-signed certs, JWT signing
// ---------------------------------------------------------------------------

/// `rsa` 0.10 keys need a `rand_core::TryCryptoRng`; adapt the OS source.
#[derive(Default)]
struct TestRng;

impl rsa::rand_core::TryRng for TestRng {
    type Error = getrandom::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        getrandom::fill(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        getrandom::fill(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst)
    }
}

impl rsa::rand_core::TryCryptoRng for TestRng {}

fn generate_key() -> PrivateKey {
    PrivateKey::new(&mut TestRng::default(), 1024).expect("test rsa keygen")
}

fn write_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes.iter().position(|byte| *byte != 0).unwrap_or(7);
        out.push(0x80 | (8 - first) as u8);
        out.extend_from_slice(&bytes[first..]);
    }
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    write_der_len(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for part in parts {
        body.extend_from_slice(part);
    }
    tlv(0x30, &body)
}

fn integer(bytes: &[u8]) -> Vec<u8> {
    let mut trimmed = bytes;
    while trimmed.len() > 1 && trimmed[0] == 0 {
        trimmed = &trimmed[1..];
    }
    let body = if trimmed[0] & 0x80 != 0 {
        [&[0u8], trimmed].concat()
    } else {
        trimmed.to_vec()
    };
    tlv(0x02, &body)
}

fn oid(arcs: &[u64]) -> Vec<u8> {
    let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for arc in &arcs[2..] {
        let mut stack = Vec::new();
        let mut value = *arc;
        loop {
            stack.push((value & 0x7f) as u8);
            value >>= 7;
            if value == 0 {
                break;
            }
        }
        stack.reverse();
        for (index, byte) in stack.iter().enumerate() {
            let last = index + 1 == stack.len();
            body.push(if last { *byte } else { byte | 0x80 });
        }
    }
    tlv(0x06, &body)
}

fn null() -> Vec<u8> {
    vec![0x05, 0x00]
}

fn bit_string(payload: &[u8]) -> Vec<u8> {
    tlv(0x03, [&[0u8], payload].concat())
}

fn context(tag: u8, body: &[u8]) -> Vec<u8> {
    tlv(0xA0 | tag, body)
}

fn name_cn(cn: &str) -> Vec<u8> {
    let utf8 = tlv(0x0C, cn.as_bytes());
    sequence(&[&sequence(&[&oid(&[2, 5, 4, 3]), &utf8])])
}

fn sha256_with_rsa() -> Vec<u8> {
    sequence(&[&oid(&[1, 2, 840, 113_549, 1, 1, 11]), &null()])
}

fn utctime(when: chrono::DateTime<chrono::Utc>) -> Vec<u8> {
    when.format("%y%m%d%H%M%SZ").to_string().into_bytes()
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ascii"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn pkcs8_pem(key: &PrivateKey) -> String {
    use rsa::pkcs8::EncodePrivateKey as _;
    pem_encode(
        "PRIVATE KEY",
        key.to_pkcs8_der().expect("pkcs8 der").as_bytes(),
    )
}

/// Self-signed X.509v3 certificate binding `key` (hand-built DER; the IdP
/// only needs the modulus/exponent out of it, the production pairing paths
/// only consume the PEM round-trip). Validity dates are a fixed timestamp:
/// nothing here evaluates validity, and determinism lets the thumbprint
/// test pre-compute the certificate the IdP will enroll.
fn self_signed_cert_der(key: &PrivateKey, cn: &str) -> Vec<u8> {
    use rsa::{pkcs1::EncodeRsaPublicKey as _, pkcs1v15::SigningKey};
    let pkcs1 = key.to_public_key().to_pkcs1_der().expect("pkcs1 der");
    let now = chrono::DateTime::from_timestamp(1_768_000_000, 0).expect("fixed epoch");
    let subject = name_cn(cn);
    let spki = sequence(&[
        &sequence(&[&oid(&[1, 2, 840, 113_549, 1, 1, 1]), &null()]),
        &bit_string(pkcs1.as_bytes()),
    ]);
    let tbs = sequence(&[
        &context(0, &[&integer(&[2])]),
        &integer(&[0x5c, 0x11, 0x37]),
        &sha256_with_rsa(),
        &subject,
        &sequence(&[
            &tlv(0x17, &utctime(now - chrono::Duration::hours(1))),
            &tlv(0x17, &utctime(now + chrono::Duration::hours(24))),
        ]),
        &subject,
        &spki,
    ]);
    let signature = SigningKey::<sha2::Sha256>::new(key.clone())
        .sign(&tbs)
        .to_bytes()
        .to_vec();
    sequence(&[&tbs, &sha256_with_rsa(), &bit_string(&signature)])
}

fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn sign_json_jwt(key: &PrivateKey, header: &Value, claims: &Value) -> String {
    use rsa::pkcs1v15::SigningKey;
    let signing_input = format!(
        "{}.{}",
        b64url(&serde_json::to_vec(header).expect("header")),
        b64url(&serde_json::to_vec(claims).expect("claims")),
    );
    let signature = SigningKey::<sha2::Sha256>::new(key.clone())
        .sign(signing_input.as_bytes())
        .to_bytes()
        .to_vec();
    format!("{signing_input}.{}", b64url(&signature))
}

/// (n, e) big-endian bytes for the JWK the IdP publishes, taken from the
/// test certificate's SPKI through the same parser production uses.
fn rsa_jwk_parameters(cert_der: &[u8]) -> (String, String) {
    use x509_parser::prelude::{FromDer as _, X509Certificate};
    use x509_parser::public_key::PublicKey;
    let (_, parsed) = X509Certificate::from_der(cert_der).expect("test cert parses");
    let PublicKey::RSA(rsa_key) = parsed
        .tbs_certificate
        .subject_pki
        .parsed()
        .expect("rsa spki")
    else {
        panic!("test cert binds an RSA key");
    };
    let strip = |bytes: &[u8]| -> Vec<u8> {
        let mut trimmed = bytes;
        while trimmed.len() > 1 && trimmed[0] == 0 {
            trimmed = &trimmed[1..];
        }
        trimmed.to_vec()
    };
    (
        b64url(&strip(rsa_key.modulus)),
        b64url(&strip(rsa_key.exponent)),
    )
}

// ---------------------------------------------------------------------------
// scripted, assertion-verifying IdP
// ---------------------------------------------------------------------------

/// What the token endpoint expects for client authentication.
#[derive(Clone, Debug)]
enum AuthMode {
    /// Assertion mode: validate the JWT against the enrolled key and check
    /// claims, lifetime, `jti` uniqueness, and the thumbprint header.
    Assertion {
        expected_x5t: Option<(&'static str, String)>,
        expected_sub: String,
    },
    /// Secret mode: require HTTP Basic and reject any assertion parameter.
    Secret,
}

/// One observed token-endpoint call, in whatever shape it arrived.
#[derive(Clone, Debug)]
struct SeenRequest {
    grant_type: String,
    has_assertion: bool,
    has_secret_param: bool,
    has_basic_auth: bool,
}

/// One verified RS256 assertion, as decoded by the IdP responder.
#[derive(Clone, Debug)]
struct VerifiedAssertion {
    header: Value,
    claims: Value,
}

fn form(request: &Request) -> HashMap<String, String> {
    url::form_urlencoded::new(&request.body)
        .into_owned()
        .collect()
}

fn invalid_client(reason: impl Into<String>) -> ResponseTemplate {
    ResponseTemplate::new(400).set_body_json(json!({
        "error": "invalid_client",
        "error_description": reason.into(),
    }))
}

struct ScriptIdP {
    key: Arc<PrivateKey>,
    cert_der: Vec<u8>,
    server: MockServer,
    seen: Arc<Mutex<Vec<SeenRequest>>>,
    verified: Arc<Mutex<Vec<VerifiedAssertion>>>,
    spent_jtis: Arc<Mutex<HashSet<String>>>,
}

impl ScriptIdP {
    async fn start(mode: AuthMode, omit_refresh_id_token: bool) -> Self {
        Self::with_material(generate_key(), mode, omit_refresh_id_token, false).await
    }

    /// Build an IdP enrolling `key` as its signing/JWKS key. With
    /// `fail_first_token_call` the first token POST answers 500 (transport
    /// failure seam) before the verifying responder takes over.
    async fn with_material(
        key: PrivateKey,
        mode: AuthMode,
        omit_refresh_id_token: bool,
        fail_first_token_call: bool,
    ) -> Self {
        let server = MockServer::start().await;
        let key = Arc::new(key);
        let cert_der = self_signed_cert_der(&key, "libredev-pki-client");
        let base = server.uri();
        let (n, e) = rsa_jwk_parameters(&cert_der);

        let discovery = json!({
            "issuer": base,
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{base}/token"),
            "jwks_uri": format!("{base}/jwks"),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
        });
        Mock::given(method("GET"))
            .and(path("/.well-known/openid-configuration"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_json(discovery),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "keys": [{
                    "kty": "RSA",
                    "use": "sig",
                    "kid": JWK_KID,
                    "alg": "RS256",
                    "n": n,
                    "e": e,
                }],
            })))
            .mount(&server)
            .await;

        let seen = Arc::new(Mutex::new(Vec::new()));
        let verified = Arc::new(Mutex::new(Vec::new()));
        let spent_jtis = Arc::new(Mutex::new(HashSet::new()));
        // Same (default) priority: registration order decides, so the
        // one-shot failure must be mounted first to intercept call #1.
        if fail_first_token_call {
            Mock::given(method("POST"))
                .and(path("/token"))
                .respond_with(ResponseTemplate::new(500).set_body_string("idp exploded"))
                .up_to_n_times(1)
                .mount(&server)
                .await;
        }
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(TokenResponder {
                mode,
                omit_refresh_id_token,
                key: Arc::clone(&key),
                base: base.clone(),
                seen: Arc::clone(&seen),
                verified: Arc::clone(&verified),
                spent_jtis: Arc::clone(&spent_jtis),
            })
            .mount(&server)
            .await;

        Self {
            key,
            cert_der,
            server,
            seen,
            verified,
            spent_jtis,
        }
    }

    fn issuer(&self) -> String {
        self.server.uri()
    }

    fn pkcs8_pem(&self) -> String {
        pkcs8_pem(&self.key)
    }

    fn cert_pem(&self) -> String {
        pem_encode("CERTIFICATE", &self.cert_der)
    }

    fn settings(&self, client_secret: &str) -> ProviderSettings {
        ProviderSettings {
            issuer: self.issuer(),
            client_id: CLIENT_ID.to_owned(),
            client_secret: client_secret.to_owned(),
            redirect_url: "https://libredev.test/api/v1/auth/oidc/callback".to_owned(),
            scopes: vec!["openid".to_owned(), "email".to_owned()],
            prompt: None,
            offline_access: true,
        }
    }

    fn seen(&self) -> Vec<SeenRequest> {
        self.seen.lock().expect("unpoisoned").clone()
    }

    fn verified(&self) -> Vec<VerifiedAssertion> {
        self.verified.lock().expect("unpoisoned").clone()
    }

    fn spent_jti_count(&self) -> usize {
        self.spent_jtis.lock().expect("unpoisoned").len()
    }
}

/// Captured state for the wiremock responder (must stay `Send + Sync`).
struct TokenResponder {
    mode: AuthMode,
    omit_refresh_id_token: bool,
    key: Arc<PrivateKey>,
    base: String,
    seen: Arc<Mutex<Vec<SeenRequest>>>,
    verified: Arc<Mutex<Vec<VerifiedAssertion>>>,
    spent_jtis: Arc<Mutex<HashSet<String>>>,
}

impl TokenResponder {
    fn handle(&self, request: &Request) -> ResponseTemplate {
        let form = form(request);
        let grant_type = form
            .get("grant_type")
            .cloned()
            .unwrap_or_else(|| "<missing>".to_owned());
        let has_basic_auth = request.headers.contains_key("authorization");
        let has_secret_param = form.contains_key("client_secret");
        let assertion = form.get("client_assertion").cloned();
        self.seen.lock().expect("unpoisoned").push(SeenRequest {
            grant_type: grant_type.clone(),
            has_assertion: assertion.is_some(),
            has_secret_param,
            has_basic_auth,
        });

        let client_auth = match (&self.mode, assertion, form.get("client_assertion_type")) {
            (AuthMode::Secret, None, None) => {
                let expected = format!(
                    "Basic {}",
                    STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
                );
                let presented = request
                    .headers
                    .get("authorization")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default();
                if presented != expected {
                    return invalid_client("missing or wrong client_secret basic auth");
                }
                Ok(())
            }
            (AuthMode::Secret, _, _) => {
                return invalid_client("secret-mode client must not send client_assertion");
            }
            (
                AuthMode::Assertion {
                    expected_x5t,
                    expected_sub,
                },
                Some(jwt),
                Some(assertion_type),
            ) => self.verify_assertion(jwt, assertion_type, expected_x5t.as_ref(), expected_sub),
            (AuthMode::Assertion { .. }, _, _) => {
                return invalid_client("client_assertion/client_assertion_type missing");
            }
        };
        if let Err(reason) = client_auth {
            return invalid_client(reason);
        }
        if has_basic_auth || has_secret_param {
            return invalid_client("assertion mode must carry no client secret at all");
        }

        match grant_type.as_str() {
            "authorization_code" => {
                if form.get("code").map(String::as_str) != Some("test-code") {
                    return invalid_client("unknown code");
                }
                if form.get("code_verifier").is_none_or(String::is_empty) {
                    return invalid_client("missing pkce verifier");
                }
                self.token_response(Some(&json!({"nonce": NONCE})), "at-1", "rt-1", 3600)
            }
            "refresh_token" => {
                if form.get("refresh_token").map(String::as_str) != Some("rt-1") {
                    return invalid_client("unknown refresh token");
                }
                if self.omit_refresh_id_token {
                    self.token_response(None, "at-2", "rt-2", 1800)
                } else {
                    self.token_response(Some(&json!({})), "at-2", "rt-2", 1800)
                }
            }
            other => invalid_client(format!("unsupported grant_type {other}")),
        }
    }

    /// Issue a token response; `id_extra = None` omits the `id_token`
    /// entirely (the honest refresh-response shape some providers use).
    fn token_response(
        &self,
        id_extra: Option<&Value>,
        access: &str,
        refresh: &str,
        expires_in: i64,
    ) -> ResponseTemplate {
        let now = Utc::now().timestamp();
        let mut body = json!({
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": expires_in,
            "refresh_token": refresh,
        });
        if let Some(extra) = id_extra {
            let mut claims = json!({
                "iss": self.base,
                "sub": "user-1",
                "aud": CLIENT_ID,
                "iat": now,
                "exp": now + 3600,
            });
            if let (Some(claims_obj), Some(extra_obj)) =
                (claims.as_object_mut(), extra.as_object())
            {
                claims_obj.extend(extra_obj.clone());
            }
            body["id_token"] = json!(sign_json_jwt(
                &self.key,
                &json!({"alg": "RS256", "typ": "JWT", "kid": JWK_KID}),
                &claims,
            ));
        }
        ResponseTemplate::new(200).set_body_json(body)
    }

    /// Full assertion verification: envelope, RS256 signature under the
    /// enrolled key, claim binding, bounded lifetime, `jti` uniqueness, and
    /// the configured thumbprint header. Returns the rejection reason.
    fn verify_assertion(
        &self,
        jwt: String,
        assertion_type: &str,
        expected_x5t: Option<&(&'static str, String)>,
        expected_sub: &str,
    ) -> Result<(), String> {
        use rsa::signature::hazmat::PrehashVerifier as _;
        if assertion_type != pki::CLIENT_ASSERTION_TYPE_JWT_BEARER {
            return Err(format!("bad client_assertion_type: {assertion_type}"));
        }
        let (header, claims, signature) = decode_compact_jwt(&jwt).ok_or("malformed jwt")?;
        if header["alg"] != "RS256" || header["typ"] != "JWT" {
            return Err(format!("unexpected assertion header: {header}"));
        }
        let signing_input = jwt.rsplit_once('.').ok_or("malformed jwt")?.0;
        let verifying = VerifyingKey::<sha2::Sha256>::from_public_key(&self.key.to_public_key());
        let digest = <sha2::Sha256 as sha2::Digest>::digest(signing_input.as_bytes());
        Signature::try_from(signature.as_slice())
            .and_then(|signature| verifying.verify_prehash(&digest, &signature))
            .map_err(|_| "assertion signature does not verify under the enrolled key".to_owned())?;
        if header.get("kid").is_some() {
            return Err("unexpected kid header".to_owned());
        }
        match expected_x5t {
            Some((name, value)) => {
                if header.get(*name).and_then(Value::as_str) != Some(value.as_str()) {
                    return Err(format!("missing or wrong {name} header"));
                }
            }
            None => {
                if header.get("x5t").is_some() || header.get("x5t#S256").is_some() {
                    return Err("unexpected thumbprint header".to_owned());
                }
            }
        }
        let now = Utc::now().timestamp();
        let iss = claims["iss"].as_str().unwrap_or_default();
        let sub = claims["sub"].as_str().unwrap_or_default();
        let aud = claims["aud"].as_str().unwrap_or_default();
        if iss != CLIENT_ID {
            return Err(format!("assertion iss must be the client id, got {iss}"));
        }
        if sub != expected_sub {
            return Err(format!("assertion sub must be {expected_sub}, got {sub}"));
        }
        if aud != format!("{}/token", self.base) {
            return Err(format!("assertion aud must be the token endpoint, got {aud}"));
        }
        let iat = claims["iat"].as_i64().ok_or("missing iat")?;
        let exp = claims["exp"].as_i64().ok_or("missing exp")?;
        let jti = claims["jti"].as_str().ok_or("missing jti")?.to_owned();
        if jti.len() < 32 {
            return Err("jti must carry >= 128 bits of entropy".to_owned());
        }
        if exp <= now {
            return Err("assertion already expired".to_owned());
        }
        if exp - iat > pki::ASSERTION_LIFETIME_MAX_SECS {
            return Err(format!(
                "assertion lifetime exceeds the {} second bound",
                pki::ASSERTION_LIFETIME_MAX_SECS
            ));
        }
        if (iat - now).abs() > 60 {
            return Err("assertion iat outside clock skew".to_owned());
        }
        if !self
            .spent_jtis
            .lock()
            .expect("unpoisoned")
            .insert(jti)
        {
            return Err("jti replay detected".to_owned());
        }
        self.verified.lock().expect("unpoisoned").push(VerifiedAssertion {
            header,
            claims,
        });
        Ok(())
    }
}

impl wiremock::Respond for TokenResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        self.handle(request)
    }
}

fn decode_compact_jwt(jwt: &str) -> Option<(Value, Value, Vec<u8>)> {
    let mut parts = jwt.split('.');
    let header = URL_SAFE_NO_PAD.decode(parts.next()?).ok()?;
    let claims = URL_SAFE_NO_PAD.decode(parts.next()?).ok()?;
    let signature = URL_SAFE_NO_PAD.decode(parts.next()?).ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((
        serde_json::from_slice(&header).ok()?,
        serde_json::from_slice(&claims).ok()?,
        signature,
    ))
}

// ---------------------------------------------------------------------------
// end-to-end: authorization-code exchange with assertions
// ---------------------------------------------------------------------------

#[tokio::test]
async fn code_exchange_sends_a_verified_rs256_assertion_and_no_secret() {
    let idp = ScriptIdP::start(
        AuthMode::Assertion {
            expected_x5t: None,
            expected_sub: CLIENT_ID.to_owned(),
        },
        false,
    )
    .await;
    let material = pki::ClientAssertionKey::from_pem(
        idp.pkcs8_pem().as_bytes(),
        None,
        AssertionParams::default(),
    )
    .expect("key-only material");
    let provider =
        OpenidConnectProvider::new_with_client_assertion(idp.settings(""), Arc::new(material))
            .expect("assertion provider");

    let tokens = provider
        .exchange("test-code", "pkce-verifier-value", NONCE)
        .await
        .expect("scripted IdP must accept the minted assertion");
    assert_eq!(tokens.access_token.as_deref(), Some("at-1"));
    assert_eq!(tokens.refresh_token.as_deref(), Some("rt-1"));
    assert_eq!(tokens.id_token_claims["sub"], "user-1");
    assert!(tokens.refresh_expires_at.is_some());

    let seen = idp.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].grant_type, "authorization_code");
    assert!(seen[0].has_assertion);
    assert!(
        !seen[0].has_secret_param && !seen[0].has_basic_auth,
        "assertion mode must never send a secret"
    );
    let verified = idp.verified();
    assert_eq!(verified.len(), 1, "the IdP signature-checked the assertion");
    let claims = &verified[0].claims;
    assert_eq!(claims["iss"], CLIENT_ID);
    assert_eq!(claims["sub"], CLIENT_ID, "subject defaults to the client id");
    assert_eq!(claims["aud"], format!("{}/token", idp.issuer()));
    let jti = claims["jti"].as_str().expect("jti");
    assert_eq!(jti.len(), 32, "128 random bits as hex");
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        pki::ASSERTION_LIFETIME_DEFAULT_SECS
    );
    assert_eq!(idp.spent_jti_count(), 1);
}

#[tokio::test]
async fn refresh_exchanges_with_a_fresh_unique_assertion() {
    let idp = ScriptIdP::start(
        AuthMode::Assertion {
            expected_x5t: None,
            // This deployment federates under a fixed subject, so that is
            // what the scripted IdP must demand on every assertion.
            expected_sub: "fixed-federation-subject".to_owned(),
        },
        false,
    )
    .await;
    let material = pki::ClientAssertionKey::from_pem(
        idp.pkcs8_pem().as_bytes(),
        None,
        AssertionParams {
            subject: Some("fixed-federation-subject".to_owned()),
            ..Default::default()
        },
    )
    .expect("key-only material");
    let provider =
        OpenidConnectProvider::new_with_client_assertion(idp.settings(""), Arc::new(material))
            .expect("assertion provider");

    provider
        .exchange("test-code", "pkce-verifier-value", NONCE)
        .await
        .expect("code exchange");
    let tokens = provider
        .refresh("rt-1")
        .await
        .expect("refresh through the scripted IdP");
    assert_eq!(tokens.access_token.as_deref(), Some("at-2"));
    assert_eq!(tokens.refresh_token.as_deref(), Some("rt-2"));
    assert_eq!(
        tokens.id_token_claims["sub"], "user-1",
        "the refresh id_token verifies signature/iss/aud/exp"
    );

    let verified = idp.verified();
    assert_eq!(verified.len(), 2, "one assertion per token call");
    assert_eq!(
        verified[1].claims["sub"], "fixed-federation-subject",
        "subject override flows into refresh assertions too"
    );
    let jtis: Vec<&str> = verified
        .iter()
        .map(|entry| entry.claims["jti"].as_str().expect("jti"))
        .collect();
    let unique: HashSet<&str> = jtis.iter().copied().collect();
    assert_eq!(unique.len(), 2, "each mint gets a fresh jti");
    let seen = idp.seen();
    assert_eq!(seen[1].grant_type, "refresh_token");
    assert!(seen[1].has_assertion && !seen[1].has_secret_param);
}

#[tokio::test]
async fn refresh_tolerates_a_provider_that_omits_the_refresh_id_token() {
    let idp = ScriptIdP::start(
        AuthMode::Assertion {
            expected_x5t: None,
            expected_sub: CLIENT_ID.to_owned(),
        },
        true,
    )
    .await;
    let material = pki::ClientAssertionKey::from_pem(
        idp.pkcs8_pem().as_bytes(),
        None,
        AssertionParams::default(),
    )
    .expect("material");
    let provider =
        OpenidConnectProvider::new_with_client_assertion(idp.settings(""), Arc::new(material))
            .expect("assertion provider");
    provider
        .exchange("test-code", "pkce-verifier-value", NONCE)
        .await
        .expect("code exchange");
    let tokens = provider
        .refresh("rt-1")
        .await
        .expect("refresh without id_token");
    assert_eq!(tokens.access_token.as_deref(), Some("at-2"));
    assert!(
        tokens.id_token_claims.is_null(),
        "an absent refresh id_token maps to Null, not a fabricated success"
    );
}

// ---------------------------------------------------------------------------
// provider-specific x5t variants
// ---------------------------------------------------------------------------

#[tokio::test]
async fn certificate_thumbprint_headers_match_the_enrolled_certificate() {
    for (mode, name, algorithm) in [
        (X5tMode::Sha1, "x5t", &ring::digest::SHA1_FOR_LEGACY_USE_ONLY),
        (X5tMode::Sha256, "x5t#S256", &ring::digest::SHA_256),
    ] {
        let key = generate_key();
        let cert_der = self_signed_cert_der(&key, "libredev-pki-client");
        let expected = b64url(ring::digest::digest(algorithm, &cert_der).as_ref());
        // The responder enrolls the expected thumbprint, so a wrong or
        // missing header fails the end-to-end exchange outright.
        let idp = ScriptIdP::with_material(
            key,
            AuthMode::Assertion {
                expected_x5t: Some((name, expected.clone())),
                expected_sub: CLIENT_ID.to_owned(),
            },
            false,
            false,
        )
        .await;
        let material = pki::ClientAssertionKey::from_pem(
            idp.pkcs8_pem().as_bytes(),
            Some(idp.cert_pem().as_bytes()),
            AssertionParams {
                thumbprint: mode,
                ..Default::default()
            },
        )
        .expect("paired material");
        let provider =
            OpenidConnectProvider::new_with_client_assertion(idp.settings(""), Arc::new(material))
                .expect("assertion provider");
        provider
            .exchange("test-code", "pkce-verifier-value", NONCE)
            .await
            .unwrap_or_else(|error| panic!("{name} mode must verify end to end: {error}"));
        let verified = idp.verified();
        assert_eq!(verified.len(), 1);
        assert_eq!(
            verified[0].header[name].as_str().expect("thumbprint"),
            expected,
            "{name} must be the thumbprint over the full certificate DER"
        );
        let other = if name == "x5t" { "x5t#S256" } else { "x5t" };
        assert!(verified[0].header.get(other).is_none());
    }
}

// ---------------------------------------------------------------------------
// compatibility + misconfiguration
// ---------------------------------------------------------------------------

#[tokio::test]
async fn existing_client_secret_flow_is_unchanged() {
    let idp = ScriptIdP::start(AuthMode::Secret, false).await;
    let provider = OpenidConnectProvider::new(idp.settings(CLIENT_SECRET)).expect("provider");
    let tokens = provider
        .exchange("test-code", "pkce-verifier-value", NONCE)
        .await
        .expect("secret-mode code exchange");
    assert_eq!(tokens.access_token.as_deref(), Some("at-1"));
    let tokens = provider
        .refresh("rt-1")
        .await
        .expect("secret-mode refresh");
    assert_eq!(tokens.access_token.as_deref(), Some("at-2"));

    let seen = idp.seen();
    assert_eq!(seen.len(), 2);
    for request in &seen {
        assert!(
            request.has_basic_auth && !request.has_assertion && !request.has_secret_param,
            "secret flow stays on HTTP Basic with no assertion: {request:?}"
        );
    }
    assert!(idp.verified().is_empty());
}

#[tokio::test]
async fn assertion_construction_refuses_a_configured_client_secret() {
    let idp = ScriptIdP::start(AuthMode::Secret, false).await;
    let material = pki::ClientAssertionKey::from_pem(
        idp.pkcs8_pem().as_bytes(),
        None,
        AssertionParams::default(),
    )
    .expect("material");
    let error = OpenidConnectProvider::new_with_client_assertion(
        idp.settings(CLIENT_SECRET),
        Arc::new(material),
    )
    .expect_err("secret + assertion must refuse construction");
    assert!(
        matches!(error, ProviderError::Configuration(ref reason) if reason.contains("mutually exclusive")),
        "got {error:?}"
    );
}

#[tokio::test]
async fn mismatched_key_certificate_pairing_fails_before_any_dial() {
    let idp = ScriptIdP::start(
        AuthMode::Assertion {
            expected_x5t: None,
            expected_sub: CLIENT_ID.to_owned(),
        },
        false,
    )
    .await;
    let foreign = generate_key();
    let error = pki::resolve_client_credential(
        "",
        Some(pkcs8_pem(&foreign).as_bytes()),
        Some(idp.cert_pem().as_bytes()),
        AssertionParams::default(),
    )
    .expect_err("a stale key/cert pairing must fail the boot resolution");
    assert_eq!(error, pki::PkiError::KeyCertificateMismatch);
    let error = pki::resolve_client_credential("", None, None, AssertionParams::default())
        .expect_err("no credential at all must fail closed");
    assert_eq!(error, pki::PkiError::MissingClientCredential);
}

// ---------------------------------------------------------------------------
// SSRF preservation + non-disclosure
// ---------------------------------------------------------------------------

#[tokio::test]
async fn assertion_mode_refuses_kill_path_issuers_before_dispatching_anything() {
    // The assertion seam must not weaken the dial-time address policy: the
    // first dial screens the issuer and every discovered endpoint, so a
    // kill-path issuer refuses before any socket opens and before a single
    // assertion leaves the process. Numeric hosts keep this
    // offline-deterministic.
    let material = Arc::new(
        pki::ClientAssertionKey::from_pem(
            pkcs8_pem(&generate_key()).as_bytes(),
            None,
            AssertionParams::default(),
        )
        .expect("material"),
    );
    for issuer in [
        "http://169.254.169.254",
        "https://169.254.36.36",
        "http://[fe80::dead:beef]",
        "http://0.0.0.0",
        "https://224.0.0.1",
    ] {
        let provider = OpenidConnectProvider::new_with_client_assertion(
            ProviderSettings {
                issuer: issuer.to_owned(),
                client_id: CLIENT_ID.to_owned(),
                client_secret: String::new(),
                redirect_url: "https://libredev.test/api/v1/auth/oidc/callback".to_owned(),
                scopes: vec!["openid".to_owned()],
                prompt: None,
                offline_access: false,
            },
            Arc::clone(&material),
        )
        .expect("construction is lazy; screening happens at first dial");
        let error = provider
            .exchange("test-code", "verifier", NONCE)
            .await
            .expect_err("kill-path issuers must be refused before connect");
        assert!(
            matches!(&error, ProviderError::Discovery(reason) if reason.contains("blocked")),
            "{issuer}: expected a Discovery refusal naming the blocked address, got {error:?}"
        );
        let error = provider
            .refresh("rt-1")
            .await
            .expect_err("refresh shares the same dial gate");
        assert!(
            matches!(&error, ProviderError::Discovery(reason) if reason.contains("blocked")),
            "{issuer}: refresh must not dial a refused issuer, got {error:?}"
        );
    }
}

#[tokio::test]
async fn provider_errors_and_debug_never_leak_key_material() {
    let idp = ScriptIdP::with_material(
        generate_key(),
        AuthMode::Assertion {
            expected_x5t: None,
            expected_sub: CLIENT_ID.to_owned(),
        },
        false,
        true, // first token call answers 500 mid-exchange
    )
    .await;
    let key_pem = idp.pkcs8_pem();
    let marker = key_pem
        .lines()
        .find(|line| line.len() > 40 && !line.starts_with("-----"))
        .expect("long pkcs8 body line")[..32]
        .to_owned();
    let material =
        pki::ClientAssertionKey::from_pem(key_pem.as_bytes(), None, AssertionParams::default())
            .expect("material");
    let provider =
        OpenidConnectProvider::new_with_client_assertion(idp.settings(""), Arc::new(material))
            .expect("provider");

    let error = provider
        .exchange("test-code", "pkce-verifier-value", NONCE)
        .await
        .expect_err("a provider-side 500 must surface as an exchange failure");
    let mut rendered = error.to_string();
    rendered.push_str(&format!("{provider:?}"));

    // The wiremock request log proves the seam minted and dispatched a
    // real assertion on the call that then failed (the verifying responder
    // never ran for it): exactly one token POST, carrying the RFC 7523
    // parameters and no secret of any kind.
    let received = idp
        .server
        .received_requests()
        .await
        .expect("request log is always recorded");
    let token_posts: Vec<_> = received
        .iter()
        .filter(|request| request.method.as_str() == "POST" && request.url.path() == "/token")
        .collect();
    assert_eq!(token_posts.len(), 1, "one token call before the 500");
    let params = form(token_posts[0]);
    assert_eq!(
        params.get("client_assertion_type").map(String::as_str),
        Some(pki::CLIENT_ASSERTION_TYPE_JWT_BEARER),
        "token request must carry the jwt-bearer assertion type"
    );
    assert!(
        params.contains_key("client_assertion"),
        "assertion must be on the wire"
    );
    assert!(
        !params.contains_key("client_secret")
            && !token_posts[0].headers.contains_key("authorization"),
        "assertion mode must never send a secret (param or Basic header)"
    );
    assert!(
        !rendered.contains(&marker),
        "private key material leaked into error/debug surfaces"
    );
}
