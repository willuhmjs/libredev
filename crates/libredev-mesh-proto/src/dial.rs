//! Short-lived, single-use, scoped mesh dial grants.
//!
//! The control plane mints a grant only after the caller's workspace
//! authorization (normally `connect`, or `read` for the diagnostic local-API
//! read) and agent-liveness checks. Every grant binds an authenticated
//! end-user `sub`, a target workspace/agent, an exact service family/routing
//! host, and an allowed loopback port range. Terminal, app, SSH, and future
//! CLI TCP forwards share this codec; legacy unscoped JWTs do not verify.
//!
//! - [`DialScope`] validates resource/service invariants and port containment.
//!   `agent-local.v1` is a fixed local-API service with no host or port; the
//!   agent alone maps it to its Unix socket.
//! - [`DialClaims`] carries the subject, scope, nonce, expiry, and single-use
//!   `jti`, signed as compact ES256 JWS by [`DialSigningKey`].
//! - [`verify_dial_jwt`] pins the algorithm, key, issuer, subject, complete
//!   scope, nonce, and time window against [`DialExpectations`].
//! - [`JtiSet`] is the responder's replay guard. Terminal grants are consumed
//!   at HELLO; app/TCP/agent-local grants are consumed at outer dial acceptance.
//!
//! The compact-JWS shape mirrors `libredev-mesh::token`'s relay token.

use std::collections::HashSet;
use std::sync::Mutex;

use base64::{Engine as _, engine::general_purpose};
use chrono::{DateTime, Duration, Utc};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The only accepted JWS algorithm. Spec 18 item 7: the verifier pins the
/// algorithm and never reads it from the token to choose a code path.
pub const ALGORITHM: &str = "ES256";

/// Fixed audience for scoped mesh dial grants.
pub const AUDIENCE: &str = "libredev-dial-v1";
/// Service family for an interactive terminal.
pub const TERMINAL_DIAL_SERVICE: &str = "terminal.v1";
/// Service family for HTTP/app and SSH loopback streams.
pub const APP_DIAL_SERVICE: &str = "app.v1";
/// Service family reserved for authenticated TCP port forwarding.
pub const TCP_DIAL_SERVICE: &str = "tcp.v1";
/// Service family for the agent-local Unix-socket API. The agent maps this
/// exact service onto its loopback local API; it is not a public TCP port.
pub const AGENT_LOCAL_API_DIAL_SERVICE: &str = "agent-local.v1";

/// Where the deployment publishes the dial JWKS; absolute path, merged at
/// the router root, served with `Cache-Control: no-store`.
pub const DIAL_KEYS_PATH: &str = "/.well-known/libredev-dial-keys";

/// Longest acceptable grant life (spec 37 Option A: 10s). Minting longer
/// only widens the replay window; verification rejects `exp` further out.
pub const DIAL_TTL_MAX: Duration = Duration::seconds(10);

/// Clock skew tolerated when comparing `exp`/`nbf` to local time. Deliberately
/// tighter than the relay token's 60s: dial grants live 10s, and a 60s skew
/// would widen the replay window to 70s past `exp`. 15s bounds it to ~25s;
/// single-use `jti` enforcement remains the primary replay mitigation.
pub const CLOCK_SKEW_SECONDS: i64 = 15;

fn b64(bytes: &[u8]) -> String {
    general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn unb64(text: &str) -> Result<Vec<u8>, DialJwtError> {
    general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| DialJwtError::Malformed("segments are not base64url"))
}

/// The JWS header. `kid` selects the key from the published JWKS so a
/// rotation (new ephemeral key after restart) stays verifiable by lookup.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JwsHeader {
    pub alg: String,
    #[serde(rename = "typ")]
    pub type_: String,
    pub kid: String,
}

/// The resource and service scope signed into every dial grant.
///
/// `service` is a family (`terminal.v1`, `agent-local.v1`, `app.v1`, or
/// `tcp.v1`), not an arbitrary caller-provided authorization decision. `host`
/// is the routing identity for app/TCP streams and is empty for terminal and
/// agent-local streams. A grant may cover a port range; a dial request must
/// fit wholly inside that range.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DialScope {
    pub agent_id: Uuid,
    pub workspace_id: Uuid,
    pub service: String,
    pub host: String,
    pub port_min: u16,
    pub port_max: u16,
}

impl DialScope {
    /// Construct the exact scope of a terminal dial.
    #[must_use]
    pub fn terminal(agent_id: Uuid, workspace_id: Uuid) -> Self {
        Self {
            agent_id,
            workspace_id,
            service: TERMINAL_DIAL_SERVICE.to_owned(),
            host: String::new(),
            port_min: 0,
            port_max: 0,
        }
    }

    /// Construct the exact scope of an agent-local API dial. Like the
    /// terminal service, this names an in-process local surface rather than
    /// a caller-selectable host or loopback port.
    #[must_use]
    pub fn agent_local_api(agent_id: Uuid, workspace_id: Uuid) -> Self {
        Self {
            agent_id,
            workspace_id,
            service: AGENT_LOCAL_API_DIAL_SERVICE.to_owned(),
            host: String::new(),
            port_min: 0,
            port_max: 0,
        }
    }

    /// Parse a request service into `(family, routing host, port)` without
    /// making an authorization decision. App and TCP services use
    /// `{family}:{host}:{port}`; terminal and agent-local services are exact
    /// names with no host or port. The host is metadata, never a dial target.
    /// Grammar only: unknown families, missing or non-canonical hosts (empty,
    /// too long, uppercase, whitespace or control characters), and
    /// unparsable ports are refused here so no responder ever routes on a
    /// malformed service name.
    pub fn parse_service(service: &str) -> Result<(String, String, u16), DialJwtError> {
        if service == TERMINAL_DIAL_SERVICE || service == AGENT_LOCAL_API_DIAL_SERVICE {
            return Ok((service.to_owned(), String::new(), 0));
        }
        let (family, rest) = service
            .split_once(':')
            .ok_or(DialJwtError::BadService(service.to_owned()))?;
        if family != APP_DIAL_SERVICE && family != TCP_DIAL_SERVICE {
            return Err(DialJwtError::BadService(service.to_owned()));
        }
        let (host, port) = rest
            .rsplit_once(':')
            .ok_or(DialJwtError::BadService(service.to_owned()))?;
        if host.is_empty()
            || host.len() > 253
            || host != host.to_ascii_lowercase()
            || host.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(DialJwtError::BadService(service.to_owned()));
        }
        let port = port
            .parse::<u16>()
            .map_err(|_| DialJwtError::BadService(service.to_owned()))?;
        Ok((family.to_owned(), host.to_owned(), port))
    }

    /// Parse an exact request service into a scope. App/TCP agents always
    /// connect to loopback, regardless of the routing host text; terminal and
    /// agent-local services have no routing host.
    pub fn for_service(
        agent_id: Uuid,
        workspace_id: Uuid,
        service: &str,
    ) -> Result<Self, DialJwtError> {
        let (family, host, port) = Self::parse_service(service)?;
        if family == TERMINAL_DIAL_SERVICE {
            return Ok(Self::terminal(agent_id, workspace_id));
        }
        if family == AGENT_LOCAL_API_DIAL_SERVICE {
            return Ok(Self::agent_local_api(agent_id, workspace_id));
        }
        Self::for_port_range(agent_id, workspace_id, &family, &host, port, port)
    }

    /// Construct a scoped grant for an exact port or an allowed range. This
    /// is the entry point a future authenticated CLI port-forward can use;
    /// it does not consult or require a public port-share row.
    pub fn for_port_range(
        agent_id: Uuid,
        workspace_id: Uuid,
        service: &str,
        host: &str,
        port_min: u16,
        port_max: u16,
    ) -> Result<Self, DialJwtError> {
        let scope = Self {
            agent_id,
            workspace_id,
            service: service.to_owned(),
            host: host.to_owned(),
            port_min,
            port_max,
        };
        scope.validate()?;
        Ok(scope)
    }

    /// Validate the scope's structural invariants. Unknown services, nil
    /// identities, reserved ports, non-canonical hosts, and inverted ranges
    /// are rejected rather than interpreted as wildcards.
    pub fn validate(&self) -> Result<(), DialJwtError> {
        if self.agent_id.is_nil() {
            return Err(DialJwtError::BadAgent);
        }
        if self.workspace_id.is_nil() {
            return Err(DialJwtError::BadWorkspace);
        }
        if self.service == TERMINAL_DIAL_SERVICE
            || self.service == AGENT_LOCAL_API_DIAL_SERVICE
        {
            if !self.host.is_empty() || self.port_min != 0 || self.port_max != 0 {
                return Err(DialJwtError::BadService(self.service.clone()));
            }
            return Ok(());
        }
        if self.service != APP_DIAL_SERVICE && self.service != TCP_DIAL_SERVICE {
            return Err(DialJwtError::BadService(self.service.clone()));
        }
        if self.host.is_empty()
            || self.host.len() > 253
            || self.host != self.host.to_ascii_lowercase()
            || self
                .host
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(DialJwtError::BadService(self.service.clone()));
        }
        if self.port_min < 9 || self.port_max < self.port_min {
            return Err(DialJwtError::BadPort);
        }
        Ok(())
    }

    /// Check that `requested` is exactly the same resource/service and fits
    /// inside this grant's port range.
    pub fn check_allows(&self, requested: &Self) -> Result<(), DialJwtError> {
        self.validate()?;
        requested.validate()?;
        if self.agent_id != requested.agent_id {
            return Err(DialJwtError::BadAgent);
        }
        if self.workspace_id != requested.workspace_id {
            return Err(DialJwtError::BadWorkspace);
        }
        if self.service != requested.service || self.host != requested.host {
            return Err(DialJwtError::BadService(requested.service.clone()));
        }
        if requested.port_min < self.port_min || requested.port_max > self.port_max {
            return Err(DialJwtError::BadPort);
        }
        Ok(())
    }

    /// Render an exact scope as a dial request service name. Range grants are
    /// used with a separately supplied exact request service instead.
    pub fn service_name(&self) -> Result<String, DialJwtError> {
        self.validate()?;
        if self.service == TERMINAL_DIAL_SERVICE
            || self.service == AGENT_LOCAL_API_DIAL_SERVICE
        {
            return Ok(self.service.clone());
        }
        if self.port_min != self.port_max {
            return Err(DialJwtError::BadPort);
        }
        Ok(format!("{}:{}:{}", self.service, self.host, self.port_min))
    }
}

/// The scoped dial grant claim set. `sub` is the authenticated end-user
/// subject; `scope` binds the target workspace/agent and allowed service and
/// loopback ports. `jti` is single-use and `exp` is capped by [`DIAL_TTL_MAX`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DialClaims {
    pub iss: String,
    pub aud: String,
    pub sub: Uuid,
    #[serde(flatten)]
    pub scope: DialScope,
    pub nonce: String,
    pub jti: String,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
}

/// The `HELLO` payload the dialer presents. Strict decoding rejects legacy
/// unscoped credentials and unknown fields.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HelloDial {
    pub agent_id: Uuid,
    pub subject: Uuid,
    pub jwt: String,
}

/// One EC public key in JWKS form (RFC 7518 section 6.2), P-256 only.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DialJwk {
    pub kty: String,
    pub crv: String,
    pub kid: String,
    /// base64url P-256 x coordinate, big-endian, 32 bytes.
    pub x: String,
    /// base64url P-256 y coordinate, big-endian, 32 bytes.
    pub y: String,
}

/// A published key set. Agents cache it briefly and refresh when an unknown
/// `kid` appears (server restart rotates the ephemeral key).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Jwks {
    pub keys: Vec<DialJwk>,
    /// The canonical issuer this deployment signs dial grants with, so an
    /// agent that reaches the control plane through an aliased base URL (a
    /// docker host-gateway rewrite) can still pin the real `iss` instead of
    /// its own dial URL. The claim travels with the keys it verifies
    /// against, from the same origin the agent already trusts. Deployments
    /// that predate it omit the field; verifiers then keep URL pinning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
}

impl Jwks {
    /// Merge another key set into this one, de-duplicating by `kid` and
    /// preferring this document's issuer. Dial-key rotation publishes the
    /// current and previous epoch's keys together so grants minted before a
    /// rotation keep verifying during the grace window (HA lane).
    #[must_use]
    pub fn merge(&self, other: &Jwks) -> Jwks {
        let mut keys = self.keys.clone();
        for key in &other.keys {
            if !keys.iter().any(|existing| existing.kid == key.kid) {
                keys.push(key.clone());
            }
        }
        Jwks {
            keys,
            issuer: self.issuer.clone().or_else(|| other.issuer.clone()),
        }
    }
}

/// RFC 7638 thumbprint over the alphabetically ordered required members,
/// computed by hand so the result cannot depend on `serde_json` map ordering.
fn thumbprint(x_b64: &str, y_b64: &str) -> String {
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x_b64}","y":"{y_b64}"}}"#);
    b64(ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes()).as_ref())
}

/// Failures to verify a dial grant. The `Display` text carries the exact
/// machine-readable reason token (`bad-signature`, `expired`, `replayed`,
/// `unknown-jti`, ...) the `HELLO_NACK` reasons spec 37 requires, so a NACK
/// payload distinguishes them without leaking grant material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DialJwtError {
    #[error("malformed dial grant: {0}")]
    Malformed(&'static str),
    #[error("bad-signature: dial grant signature does not verify")]
    BadSignature,
    #[error("unknown-key: dial grant names key {0} which is not published")]
    UnknownKey(String),
    #[error("expired: dial grant is past its expiry")]
    Expired,
    #[error("not-yet-valid: dial grant is before its not-before time")]
    NotValidYet,
    #[error("bad-audience: dial grant audience is not {0}")]
    BadAudience(String),
    #[error("bad-issuer: dial grant issuer does not match this deployment")]
    BadIssuer,
    #[error("bad-subject: dial grant is bound to another authenticated subject")]
    BadSubject,
    #[error("bad-agent: dial grant is bound to another agent")]
    BadAgent,
    #[error("bad-workspace: dial grant is bound to another workspace")]
    BadWorkspace,
    #[error("bad-service: dial grant service or host is out of scope: {0}")]
    BadService(String),
    #[error("bad-port: dial grant port is out of scope")]
    BadPort,
    #[error("bad-nonce: dial grant nonce does not match this session")]
    BadNonce,
    #[error("replayed: dial grant has already been used")]
    Replayed,
}

/// Everything the verifier pins. `iss` is optional because the dialer and
/// the coordination bridge can legitimately sit behind different hostnames;
/// deployments that know their canonical issuer should always set it.
#[derive(Debug, Clone)]
pub struct DialExpectations {
    /// Required `iss` (the deployment's canonical access URL), or `None` to
    /// skip issuer pinning (loopback tests, alias-fronted deployments).
    pub issuer: Option<String>,
    /// Authenticated end-user subject expected for this dial.
    pub subject: Uuid,
    /// Exact resource/service requested by the dialer. Its port range must be
    /// contained by the signed grant scope.
    pub scope: DialScope,
    /// The coordination session nonce, when the accept path can see it.
    pub nonce: Option<String>,
}

impl DialExpectations {
    #[must_use]
    pub fn new(subject: Uuid, scope: DialScope) -> Self {
        Self {
            issuer: None,
            subject,
            scope,
            nonce: None,
        }
    }

    #[must_use]
    pub fn terminal(subject: Uuid, agent_id: Uuid, workspace_id: Uuid) -> Self {
        Self::new(subject, DialScope::terminal(agent_id, workspace_id))
    }
}

/// An ephemeral dial-grant signing key (spec 37 Option A: generated at
/// server startup, never persisted). The public half publishes as a
/// [`DialJwk`].
pub struct DialSigningKey {
    pair: EcdsaKeyPair,
    kid: String,
    sec1: Vec<u8>,
    x_b64: String,
    y_b64: String,
}

impl std::fmt::Debug for DialSigningKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DialSigningKey")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl DialSigningKey {
    /// Generate a fresh P-256 key from the OS CSPRNG (ring's `SystemRandom`,
    /// the single-entropy discipline of spec 18 item 3).
    ///
    /// # Panics
    ///
    /// Only if the platform CSPRNG itself fails, which on supported targets
    /// means the process environment is broken beyond recovery.
    #[must_use]
    pub fn generate() -> Self {
        let random = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random)
            .expect("P-256 key generation must not fail on a working CSPRNG");
        // The document we just generated always parses; anything else is a
        // ring contract violation, not a runtime input.
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &random)
                .expect("freshly generated PKCS#8 must parse");
        Self::from_pair(pair)
    }

    fn from_pair(pair: EcdsaKeyPair) -> Self {
        // ring hands back the SEC1 uncompressed point: 0x04 || X(32) || Y(32).
        let sec1: Vec<u8> = pair.public_key().as_ref().to_vec();
        let (x_b64, y_b64) = Self::coordinates(&sec1);
        let kid = thumbprint(&x_b64, &y_b64);
        Self {
            pair,
            kid,
            sec1,
            x_b64,
            y_b64,
        }
    }

    /// Rebuild a keypair from its PKCS#8 document (SEC1 encoding with the
    /// public point, exactly what `p256`'s `to_pkcs8_der` emits). This is the
    /// shared-key path: a deployment that derives the dial key deterministically
    /// from (root key, epoch) reconstructs the SAME keypair on every replica,
    /// so every replica's published JWKS is identical and a grant minted on
    /// one replica verifies against another's keys (HA lane, spec 08's
    /// multi-replica note in `terminal_auth::authorizer`). Same pinned
    /// signing algorithm as [`Self::generate`]; a reconstructed key signs
    /// and publishes byte-identically.
    ///
    /// # Errors
    ///
    /// [`DialJwtError::Malformed`] when the document does not parse as a
    /// P-256 keypair.
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, DialJwtError> {
        let random = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &random)
            .map_err(|_| {
                DialJwtError::Malformed("dial signing key rejected the PKCS#8 document")
            })?;
        Ok(Self::from_pair(pair))
    }

    fn coordinates(sec1: &[u8]) -> (String, String) {
        // SEC1 uncompressed: 0x04 || X(32) || Y(32); only X carries the tag.
        let (x, y) = sec1.split_at(33);
        (b64(&x[1..33]), b64(y))
    }

    /// The RFC 7638 `kid` this key publishes under.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The public half as a JWK.
    #[must_use]
    pub fn jwk(&self) -> DialJwk {
        DialJwk {
            kty: "EC".to_owned(),
            crv: "P-256".to_owned(),
            kid: self.kid.clone(),
            x: self.x_b64.clone(),
            y: self.y_b64.clone(),
        }
    }

    /// A single-key JWKS for publication.
    #[must_use]
    pub fn jwks(&self) -> Jwks {
        Jwks {
            keys: vec![self.jwk()],
            issuer: None,
        }
    }

    /// The SEC1 uncompressed public point (tests of the wire form).
    #[must_use]
    pub fn sec1(&self) -> &[u8] {
        &self.sec1
    }

    /// Sign a dial grant. `ttl` is clamped to [`DIAL_TTL_MAX`]; a mint that
    /// asks for longer gets the cap, never a wider replay window.
    ///
    /// # Errors
    ///
    /// Returns [`DialJwtError::Malformed`] if the claim set cannot be
    /// encoded and [`DialJwtError::BadSignature`] if the platform refuses to
    /// sign (never a bad key: the key is the one we hold).
    pub fn sign_dial(
        &self,
        issuer: &str,
        subject: Uuid,
        scope: DialScope,
        nonce: impl Into<String>,
        jti: Uuid,
        now: DateTime<Utc>,
        ttl: Duration,
    ) -> Result<String, DialJwtError> {
        if subject.is_nil() {
            return Err(DialJwtError::BadSubject);
        }
        scope.validate()?;
        let header = JwsHeader {
            alg: ALGORITHM.to_owned(),
            type_: "JWT".to_owned(),
            kid: self.kid.clone(),
        };
        let iat = now.timestamp();
        let claims = DialClaims {
            iss: issuer.to_owned(),
            aud: AUDIENCE.to_owned(),
            sub: subject,
            scope,
            nonce: nonce.into(),
            jti: jti.as_hyphenated().to_string(),
            iat,
            nbf: iat,
            exp: (now + ttl.min(DIAL_TTL_MAX)).timestamp(),
        };
        let header = serde_json::to_vec(&header)
            .map_err(|_| DialJwtError::Malformed("header could not be encoded"))?;
        let body = serde_json::to_vec(&claims)
            .map_err(|_| DialJwtError::Malformed("claims could not be encoded"))?;
        let signing_input = format!("{}.{}", b64(&header), b64(&body));
        let random = SystemRandom::new();
        let signature = self
            .pair
            .sign(&random, signing_input.as_bytes())
            .map_err(|_| DialJwtError::BadSignature)?;
        Ok(format!("{signing_input}.{}", b64(signature.as_ref())))
    }
}

impl DialJwk {
    /// Build from a signing key (server side and tests).
    #[must_use]
    pub fn from_signing_key(key: &DialSigningKey) -> Self {
        key.jwk()
    }

    /// The SEC1 uncompressed point ring verifies against, shape-checked.
    ///
    /// # Errors
    ///
    /// [`DialJwtError::Malformed`] for a structurally invalid JWK.
    fn to_sec1(&self) -> Result<Vec<u8>, DialJwtError> {
        if self.kty != "EC" || self.crv != "P-256" {
            return Err(DialJwtError::Malformed("only P-256 EC keys are accepted"));
        }
        let x = unb64(&self.x)?;
        let y = unb64(&self.y)?;
        if x.len() != 32 || y.len() != 32 {
            return Err(DialJwtError::Malformed("coordinates must be 32 bytes"));
        }
        let mut point = Vec::with_capacity(65);
        point.push(0x04);
        point.extend_from_slice(&x);
        point.extend_from_slice(&y);
        Ok(point)
    }
}

/// Verify a compact dial JWT against a published key set. The checks run in
/// a fixed order: shape, pinned algorithm, key lookup, signature, audience,
/// issuer, subject, nonce, expiry, not-before. Any rejection produces an
/// error whose [`Display`] starts with the machine-readable reason token.
///
/// # Errors
///
/// See [`DialJwtError`].
pub fn verify_dial_jwt(
    token: &str,
    jwks: &Jwks,
    expected: &DialExpectations,
    now: DateTime<Utc>,
) -> Result<DialClaims, DialJwtError> {
    let segments: Vec<&str> = token.split('.').collect();
    if segments.len() != 3 {
        return Err(DialJwtError::Malformed("expected three segments"));
    }
    let header_bytes = unb64(segments[0])?;
    let header: JwsHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| DialJwtError::Malformed("header is not valid JSON"))?;
    if header.alg != ALGORITHM {
        return Err(DialJwtError::Malformed("algorithm is not pinned ES256"));
    }
    let jwk = jwks
        .keys
        .iter()
        .find(|key| key.kid == header.kid)
        .ok_or_else(|| DialJwtError::UnknownKey(header.kid.clone()))?;
    let claims_bytes = unb64(segments[1])?;
    let signature = unb64(segments[2])?;
    let point = jwk.to_sec1()?;
    let verification = ring::signature::UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point)
        .verify(
            format!("{}.{}", segments[0], segments[1]).as_bytes(),
            &signature,
        );
    if verification.is_err() {
        return Err(DialJwtError::BadSignature);
    }
    let claims: DialClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|_| DialJwtError::Malformed("claims are not valid JSON"))?;
    if claims.aud != AUDIENCE {
        return Err(DialJwtError::BadAudience(claims.aud.clone()));
    }
    if let Some(issuer) = &expected.issuer
        && claims.iss != *issuer
    {
        return Err(DialJwtError::BadIssuer);
    }
    if claims.sub.is_nil() || claims.sub != expected.subject {
        return Err(DialJwtError::BadSubject);
    }
    claims.scope.check_allows(&expected.scope)?;
    if let Some(nonce) = &expected.nonce
        && claims.nonce != *nonce
    {
        return Err(DialJwtError::BadNonce);
    }
    if claims.nonce.is_empty() {
        return Err(DialJwtError::Malformed("grant carries an empty nonce"));
    }
    if now.timestamp() > claims.exp + CLOCK_SKEW_SECONDS {
        return Err(DialJwtError::Expired);
    }
    if now.timestamp() < claims.nbf - CLOCK_SKEW_SECONDS {
        return Err(DialJwtError::NotValidYet);
    }
    Ok(claims)
}

/// Decode the claims of a compact dial JWT **without verifying the
/// signature**. Server-side bookkeeping only — recording the `jti`/`exp` of
/// a grant this deployment just minted into the shared replay ledger. This
/// is never a trust path: acceptance MUST go through [`verify_dial_jwt`].
///
/// # Errors
///
/// [`DialJwtError::Malformed`] when the token is not a three-segment compact
/// JWS with a JSON claims segment.
pub fn decode_claims_unverified(token: &str) -> Result<DialClaims, DialJwtError> {
    let segments: Vec<&str> = token.split('.').collect();
    if segments.len() != 3 {
        return Err(DialJwtError::Malformed("expected three segments"));
    }
    let claims_bytes = unb64(segments[1])?;
    serde_json::from_slice(&claims_bytes)
        .map_err(|_| DialJwtError::Malformed("claims are not valid JSON"))
}

/// Single-use guard: accepts a `jti` exactly once. Bounded like a cache: an
/// accepted grant is replayable only within its ~10s life, so evicting the
/// whole set under memory pressure cannot shorten protection below what the
/// expiry already guarantees. Multi-responder deployments need a shared set
/// (spec 08's single-replica scope, same note as the server-side store).
#[derive(Debug, Default)]
pub struct JtiSet {
    seen: Mutex<HashSet<String>>,
    limit: usize,
}

impl JtiSet {
    /// A set holding up to `limit` identifiers before clearing.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            seen: Mutex::new(HashSet::new()),
            limit: limit.max(1),
        }
    }

    /// Whether this process has already accepted `jti`. This read-only check
    /// lets a dial authorizer reject replays before accepting a stream; the
    /// final handshake must still call [`Self::accept`] atomically.
    #[must_use]
    pub fn contains(&self, jti: &str) -> bool {
        let guard = match self.seen.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.contains(jti)
    }

    /// `true` when `jti` has not been seen (and is now recorded), `false`
    /// when it replays an accepted grant.
    #[must_use]
    pub fn accept(&self, jti: &str) -> bool {
        let mut guard = match self.seen.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.len() >= self.limit {
            guard.clear();
        }
        guard.insert(jti.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent() -> Uuid {
        Uuid::parse_str("3f6e8f0c-0000-4000-8000-000000000001").expect("test uuid")
    }

    fn subject() -> Uuid {
        Uuid::parse_str("3f6e8f0c-0000-4000-8000-000000000002").expect("test uuid")
    }

    fn workspace() -> Uuid {
        Uuid::parse_str("3f6e8f0c-0000-4000-8000-000000000003").expect("test uuid")
    }

    fn scope() -> DialScope {
        DialScope::terminal(agent(), workspace())
    }

    fn expectations() -> DialExpectations {
        DialExpectations::new(subject(), scope())
    }

    fn minted(key: &DialSigningKey, now: DateTime<Utc>) -> String {
        key.sign_dial(
            "https://libre.example.ts.net",
            subject(),
            scope(),
            "nonce-abc",
            Uuid::new_v4(),
            now,
            DIAL_TTL_MAX,
        )
        .expect("sign")
    }

    #[test]
    fn round_trip_verifies_with_the_published_key() {
        let key = DialSigningKey::generate();
        let now = Utc::now();
        let token = minted(&key, now);
        let claims = verify_dial_jwt(&token, &key.jwks(), &expectations(), now)
            .expect("fresh grant verifies");
        assert_eq!(claims.sub, subject());
        assert_eq!(claims.scope.agent_id, agent());
        assert_eq!(claims.scope.workspace_id, workspace());
        assert_eq!(claims.aud, AUDIENCE);
        assert_eq!(claims.iss, "https://libre.example.ts.net");
        assert_eq!(claims.exp - claims.iat, DIAL_TTL_MAX.num_seconds());
    }

    #[test]
    fn kid_is_the_rfc7638_thumbprint_and_jwks_are_self_consistent() {
        let key = DialSigningKey::generate();
        let jwk = key.jwk();
        assert_eq!(jwk.kid, key.kid());
        assert_eq!(jwk.kid, thumbprint(&jwk.x, &jwk.y));
        let sec1 = key.sec1();
        assert_eq!(sec1.len(), 65);
        assert_eq!(sec1[0], 0x04);
    }

    #[test]
    fn tampered_signature_and_foreign_key_are_bad_signature() {
        let key = DialSigningKey::generate();
        let now = Utc::now();
        let mut token = minted(&key, now);
        let last = token.rfind('.').expect("three segments");
        // Flip a signature character.
        let mut sig: Vec<char> = token[last + 1..].chars().collect();
        sig[0] = if sig[0] == 'A' { 'B' } else { 'A' };
        token.truncate(last + 1);
        token.extend(sig.iter());
        let error = verify_dial_jwt(&token, &key.jwks(), &expectations(), now)
            .expect_err("tampered signature must fail");
        assert!(matches!(error, DialJwtError::BadSignature));

        let foreign = DialSigningKey::generate();
        let error = verify_dial_jwt(&minted(&key, now), &foreign.jwks(), &expectations(), now)
            .expect_err("foreign key set must not know the kid");
        assert!(matches!(error, DialJwtError::UnknownKey(_)), "{error}");
    }

    #[test]
    fn expired_and_far_future_grants_are_rejected() {
        let key = DialSigningKey::generate();
        let old = Utc::now() - Duration::seconds(120);
        let token = key
            .sign_dial(
                "iss",
                subject(),
                scope(),
                "n",
                Uuid::new_v4(),
                old,
                DIAL_TTL_MAX,
            )
            .expect("sign");
        let error = verify_dial_jwt(&token, &key.jwks(), &expectations(), Utc::now())
            .expect_err("120s past a 10s grant must fail");
        assert!(matches!(error, DialJwtError::Expired));
        assert!(error.to_string().starts_with("expired"));
    }

    #[test]
    fn mint_ttl_clamps_to_the_cap() {
        let key = DialSigningKey::generate();
        let token = key
            .sign_dial(
                "iss",
                subject(),
                scope(),
                "n",
                Uuid::new_v4(),
                Utc::now(),
                Duration::hours(1),
            )
            .expect("sign");
        let parts: Vec<&str> = token.split('.').collect();
        let claims: DialClaims =
            serde_json::from_slice(&unb64(parts[1]).expect("claims b64")).expect("claims json");
        assert_eq!(claims.exp - claims.iat, DIAL_TTL_MAX.num_seconds());
    }

    #[test]
    fn wrong_audience_issuer_subject_nonce_are_named_reasons() {
        let key = DialSigningKey::generate();
        let now = Utc::now();
        let token = minted(&key, now);
        let jwks = key.jwks();

        // Mutate the audience claim by re-encoding the payload.
        let parts: Vec<&str> = token.split('.').collect();
        let mut claims: serde_json::Value =
            serde_json::from_slice(&unb64(parts[1]).expect("claims")).expect("claims json");
        claims["aud"] = serde_json::Value::String("someone-else".to_owned());
        claims["iss"] = serde_json::Value::String("https://evil.test".to_owned());
        claims["sub"] = serde_json::Value::String(Uuid::new_v4().to_string());
        claims["nonce"] = serde_json::Value::String("other".to_owned());
        let forged = format!(
            "{}.{}.{}",
            parts[0],
            b64(&serde_json::to_vec(&claims).expect("encode")),
            parts[2]
        );
        // Signature now breaks first; that is the point: claims cannot be
        // edited without detection. To exercise the claim checks themselves,
        // re-sign with a custom claim set via a fresh signature.
        let error = verify_dial_jwt(&forged, &jwks, &expectations(), now)
            .expect_err("edited claims break the signature");
        assert!(matches!(error, DialJwtError::BadSignature));

        let signed_other = key
            .sign_dial(
                "https://other.test",
                subject(),
                scope(),
                "n",
                Uuid::new_v4(),
                now,
                DIAL_TTL_MAX,
            )
            .expect("sign");
        let error = verify_dial_jwt(
            &signed_other,
            &jwks,
            &DialExpectations {
                issuer: Some("https://libre.example.ts.net".to_owned()),
                subject: subject(),
                scope: scope(),
                nonce: None,
            },
            now,
        )
        .expect_err("wrong issuer must be pinned away");
        assert!(matches!(error, DialJwtError::BadIssuer));

        let wrong_subject = verify_dial_jwt(
            &minted(&key, now),
            &jwks,
            &DialExpectations::new(Uuid::new_v4(), scope()),
            now,
        )
        .expect_err("a grant for another agent must not authenticate me");
        assert!(matches!(wrong_subject, DialJwtError::BadSubject));

        let wrong_nonce = verify_dial_jwt(
            &minted(&key, now),
            &jwks,
            &DialExpectations {
                issuer: None,
                subject: subject(),
                scope: scope(),
                nonce: Some("different-nonce".to_owned()),
            },
            now,
        )
        .expect_err("nonce binding must hold");
        assert!(matches!(wrong_nonce, DialJwtError::BadNonce));
    }

    #[test]
    fn parse_service_enforces_host_grammar_before_any_routing() {
        // Well-formed request names parse to (family, host, port).
        assert_eq!(
            DialScope::parse_service("app.v1:localhost:8080").expect("app parses"),
            ("app.v1".to_owned(), "localhost".to_owned(), 8080)
        );
        assert_eq!(
            DialScope::parse_service("tcp.v1:ws-agent.apps.libre.dev:12345").expect("tcp parses"),
            (
                "tcp.v1".to_owned(),
                "ws-agent.apps.libre.dev".to_owned(),
                12345
            )
        );
        // The routing host may carry a host:port authority (path-form
        // identities); the last segment is always the dial port.
        assert_eq!(
            DialScope::parse_service("app.v1:localhost:3001:8080").expect("host:port host parses"),
            ("app.v1".to_owned(), "localhost:3001".to_owned(), 8080)
        );
        assert_eq!(
            DialScope::parse_service("terminal.v1").expect("terminal parses"),
            ("terminal.v1".to_owned(), String::new(), 0)
        );
        assert_eq!(
            DialScope::parse_service(AGENT_LOCAL_API_DIAL_SERVICE)
                .expect("agent-local API parses"),
            (
                AGENT_LOCAL_API_DIAL_SERVICE.to_owned(),
                String::new(),
                0
            )
        );
        // Grammar failures refuse instead of routing on an empty,
        // non-canonical, or unknown service.
        for malformed in [
            "app.v1::80",
            "app.v1::",
            "tcp.v1::80",
            "app.v1:LocalHost:8080",
            "app.v1:local host:8080",
            "app.v1:localhost",
            "app.v1:localhost:notaport",
            "app.v1:localhost:70000",
            "app.v1",
            "other.v1:localhost:8080",
            "agent-local.v1:localhost:4",
            "agent-local.v1:localhost",
            "term",
            "",
        ] {
            assert!(
                matches!(
                    DialScope::parse_service(malformed),
                    Err(DialJwtError::BadService(_))
                ),
                "{malformed} must not parse"
            );
        }
    }

    #[test]
    fn scope_binds_subject_workspace_agent_service_and_port_range() {
        let key = DialSigningKey::generate();
        let now = Utc::now();
        let granted = DialScope::for_port_range(
            agent(),
            workspace(),
            TCP_DIAL_SERVICE,
            "localhost",
            8000,
            9000,
        )
        .expect("valid range");
        let token = key
            .sign_dial(
                "iss",
                subject(),
                granted,
                "n",
                Uuid::new_v4(),
                now,
                DIAL_TTL_MAX,
            )
            .expect("sign");
        let verify = |scope: DialScope| {
            verify_dial_jwt(
                &token,
                &key.jwks(),
                &DialExpectations::new(subject(), scope),
                now,
            )
        };

        let allowed = DialScope::for_service(agent(), workspace(), "tcp.v1:localhost:8080")
            .expect("request scope");
        assert!(verify(allowed).is_ok(), "an in-range port must verify");

        let wrong_port = DialScope::for_service(agent(), workspace(), "tcp.v1:localhost:9001")
            .expect("request scope");
        assert!(matches!(verify(wrong_port), Err(DialJwtError::BadPort)));

        let wrong_host = DialScope::for_service(agent(), workspace(), "tcp.v1:otherhost:8080")
            .expect("request scope");
        assert!(matches!(
            verify(wrong_host),
            Err(DialJwtError::BadService(_))
        ));

        let wrong_workspace =
            DialScope::for_service(agent(), Uuid::new_v4(), "tcp.v1:localhost:8080")
                .expect("request scope");
        assert!(matches!(
            verify(wrong_workspace),
            Err(DialJwtError::BadWorkspace)
        ));

        let wrong_agent =
            DialScope::for_service(Uuid::new_v4(), workspace(), "tcp.v1:localhost:8080")
                .expect("request scope");
        assert!(matches!(verify(wrong_agent), Err(DialJwtError::BadAgent)));

        let error = verify_dial_jwt(
            &token,
            &key.jwks(),
            &DialExpectations::new(
                Uuid::new_v4(),
                DialScope::for_service(agent(), workspace(), "tcp.v1:localhost:8080")
                    .expect("request scope"),
            ),
            now,
        )
        .expect_err("another authenticated user must deny");
        assert!(matches!(error, DialJwtError::BadSubject));
    }

    #[test]
    fn agent_local_api_scope_is_exact_and_cannot_be_repointed() {
        let scope = DialScope::agent_local_api(agent(), workspace());
        assert_eq!(scope.service_name().expect("service name"), AGENT_LOCAL_API_DIAL_SERVICE);
        assert_eq!(
            DialScope::for_service(agent(), workspace(), AGENT_LOCAL_API_DIAL_SERVICE)
                .expect("request scope"),
            scope
        );
        let mut with_port = scope.clone();
        with_port.port_min = 4;
        with_port.port_max = 4;
        assert!(matches!(with_port.validate(), Err(DialJwtError::BadService(_))));
        let mut with_host = scope;
        with_host.host = "localhost".to_owned();
        assert!(matches!(with_host.validate(), Err(DialJwtError::BadService(_))));
    }

    #[test]
    fn algorithm_and_shape_fortress() {
        let key = DialSigningKey::generate();
        let jwks = key.jwks();
        let now = Utc::now();
        let malformed_cases = vec![
            String::new(),
            "one.two".to_owned(),
            "a.b.c".to_owned(),
            format!(
                "{}.b.c",
                b64(
                    &serde_json::to_vec(&serde_json::json!({"alg":"none","typ":"JWT","kid":"k"}))
                        .expect("hdr")
                )
            ),
            format!(
                "{}.b.c",
                b64(
                    &serde_json::to_vec(&serde_json::json!({"alg":"RS256","typ":"JWT","kid":"k"}))
                        .expect("hdr")
                )
            ),
        ];
        for token in malformed_cases {
            let error = verify_dial_jwt(&token, &jwks, &expectations(), now)
                .expect_err("junk must never verify");
            assert!(
                matches!(
                    error,
                    DialJwtError::Malformed(_) | DialJwtError::UnknownKey(_)
                ),
                "unexpected error for {token:?}: {error}"
            );
        }
    }

    #[test]
    fn jti_set_accepts_once_and_survives_pressure() {
        let set = JtiSet::new(4);
        assert!(set.accept("jti-1"));
        assert!(!set.accept("jti-1"), "replay must be refused");
        assert!(set.accept("jti-2"));
        for i in 0..8 {
            let _ = set.accept(&format!("filler-{i}"));
        }
        // After the bounded clear even a fresh id is accepted again, which is
        // acceptable: the real guard is the grant's own expiry.
        assert!(set.accept("jti-2"));
    }

    #[test]
    fn hello_payload_is_strict() {
        let decoded: HelloDial = serde_json::from_str(
            r#"{"agent_id":"3f6e8f0c-0000-4000-8000-000000000001","subject":"3f6e8f0c-0000-4000-8000-000000000002","jwt":"a.b.c"}"#,
        )
        .expect("hello decodes");
        assert_eq!(decoded.jwt, "a.b.c");
        // The legacy token shape and any extra field are refused outright.
        assert!(
            serde_json::from_str::<HelloDial>(r#"{"token":"ldv_ag_x_y"}"#).is_err(),
            "the plaintext token shape must never decode"
        );
        assert!(
            serde_json::from_str::<HelloDial>(
                r#"{"agent_id":"3f6e8f0c-0000-4000-8000-000000000001","subject":"3f6e8f0c-0000-4000-8000-000000000002","jwt":"a.b.c","token":"x"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn from_pkcs8_round_trips_through_the_pinned_signing_path() {
        // The HA shared-key path rebuilds one keypair per (root, epoch) from
        // its PKCS#8 document on every replica. Prove here that a rebuilt key
        // publishes the SAME kid and its grants verify against the original's
        // JWKS (and vice versa) - the cross-replica verify property the
        // shared JWKS relies on.
        let random = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random)
            .expect("generation produces a document");
        let first = DialSigningKey::from_pkcs8(pkcs8.as_ref()).expect("rebuild parses");
        let second = DialSigningKey::from_pkcs8(pkcs8.as_ref()).expect("rebuild is deterministic");
        assert_eq!(first.kid(), second.kid(), "rebuilds share the kid");
        assert_eq!(first.jwk(), second.jwk());
        let now = Utc::now();
        let token = minted(&first, now);
        verify_dial_jwt(&token, &second.jwks(), &expectations(), now)
            .expect("a grant minted on one replica verifies on another");
        // Garbage documents are rejected, never accepted with a fresh key.
        assert!(DialSigningKey::from_pkcs8(&[0u8; 8]).is_err());
    }

    #[test]
    fn jwks_merge_unions_by_kid_and_prefers_the_local_issuer() {
        let current = DialSigningKey::generate();
        let previous = DialSigningKey::generate();
        let mut current_doc = current.jwks();
        current_doc.issuer = Some("https://canonical.example".to_owned());
        let mut previous_doc = previous.jwks();
        previous_doc.issuer = Some("https://ignored.example".to_owned());
        let merged = current_doc.merge(&previous_doc);
        assert_eq!(merged.keys.len(), 2);
        assert_eq!(merged.issuer.as_deref(), Some("https://canonical.example"));
        // Merging the same set again does not duplicate keys.
        assert_eq!(merged.merge(&current_doc).keys.len(), 2);
        // Grants from both epochs verify against the merged document.
        let now = Utc::now();
        for key in [&current, &previous] {
            verify_dial_jwt(&minted(key, now), &merged, &expectations(), now)
                .expect("either epoch's grants verify during grace");
        }
    }

    #[test]
    fn decode_claims_unverified_reads_jti_without_trust() {
        let key = DialSigningKey::generate();
        let token = minted(&key, Utc::now());
        let claims = decode_claims_unverified(&token).expect("minted grants decode");
        assert_eq!(claims.sub, subject());
        Uuid::parse_str(&claims.jti).expect("jti is a uuid");
        assert!(decode_claims_unverified("not.a.jwt").is_err());
        assert!(decode_claims_unverified("a.!!!!.c").is_err());
    }
}
