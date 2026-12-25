//! OIDC issuer-migration analysis and guided recovery (operator workflow,
//! no HTTP surface).
//!
//! When a deployment's identity provider changes its issuer URL (realm
//! rename, host move, `http` → `https` upgrade), every `user_identities`
//! row keyed on `(method, issuer, external_id)` (0001 baseline;
//! [`super::store`]) silently stops matching what the new provider asserts,
//! and the affected population can no longer sign in through OIDC. This
//! module implements the domain workflow an operator runs around that
//! event:
//!
//! 1. **Offline discovery + analysis** ([`analyze`]): read the identity
//!    projection, group links per issuer against the configured current
//!    issuer, and render a readable affected-population report. Analysis is
//!    strictly read-only — the DRY-RUN default.
//! 2. **Discovery of both providers** ([`discover_issuer`]): the standard
//!    OIDC discovery document, fetched through the existing
//!    [`crate::net::validated_dial`] resolve-once-then-pin SSRF boundary
//!    (spec 18 item 6) with timeouts and a response cap. Tests script the
//!    [`DiscoveryFetcher`] seam; no test ever dials a live provider.
//! 3. **Guided recovery planning** ([`plan_recovery`]): a pure planner that
//!    turns the snapshot plus explicit operator confirmation plus subject
//!    continuity evidence ([`assess_subject_continuity`]) into a
//!    [`RelinkPlan`]. Without explicit confirmation the planner refuses —
//!    nothing mutates.
//! 4. **Transactional apply** ([`MigrationStore::apply_relink`]): one
//!    PostgreSQL transaction takes the advisory lock, re-verifies the
//!    actor's site-owner role, re-verifies every guarded row, moves only
//!    same-subject links (`external_id` unchanged) from the stale issuer to
//!    the configured one, clears the stale provider token columns, and
//!    records per-user and batch audit events with `record_tx` so the
//!    mutation and the trail commit or roll back together.
//!
//! ## What this deliberately is not
//!
//! * **Not email-based linking.** LibreDev refuses email auto-linking (see
//!   the `user_identities` DDL comment in 0001); this workflow never
//!   matches users by email. The relink path moves a row keyed on the
//!   *provider subject* only, and only with configuration evidence that
//!   the subject is stable across the two issuer spellings.
//! * **Not a bulk unlink/reauth tool.** The behavioral reference (Coder's
//!   `server_fix_oidc_links` / `authlink`) resets `linked_id` so users
//!   re-login; that representation is not ported (LICENSE.enterprise, and
//!   because resetting links is exactly the silent identity reset this
//!   lane refuses). Users whose subjects cannot be proven stable are
//!   **routed to the existing verified conversion flow**
//!   ([`super::conversion`]: `POST /users/{user}/oidc/convert` — password
//!   proof or owner-authorized) instead of having identities silently
//!   reset or rebound.
//! * **Not an account-takeover path.** No cross-issuer identity merging:
//!   a subject that already exists under the target issuer under a
//!   *different* account aborts the plan; nothing is written for those
//!   users, and multi-link accounts go to manual review.
//!
//! ## Session handling
//!
//! A same-subject relink does not change *who* a user is, so existing
//! sessions stay valid (nothing here touches `api_keys`). The stored
//! provider token columns (`oauth_access_token`, `oauth_refresh_token`,
//! `oauth_expiry`) *are* cleared: that material was issued by the old
//! issuer's endpoints and cannot be refreshed against the new one, and the
//! next OIDC login re-establishes it. Routed (unrecovered) users keep
//! their password sessions so they can reach the conversion flow.
//!
//! ## Credential non-disclosure
//!
//! No type in this module carries token material, client secrets, or
//! claims; the projection excludes those columns entirely. Validation and
//! discovery errors are built through [`redact_url`], so a URL that tried
//! to smuggle credentials (`https://user:pass@idp/…`) is refused *and*
//! echoed without the credentials.

use std::{
    collections::{BTreeMap, HashSet},
    fmt::Write as _,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use url::Url;
use uuid::Uuid;

use crate::{
    audit::{
        AuditAction, AuditDiffField, AuditEvent, AuditRecorder, AuditResource, AuditResourceType,
        AuditUser,
    },
    authn::store::UserStatus,
};

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Every failure mode of the issuer-migration workflow. The rendered
/// messages never carry token material or client credentials; URL-bearing
/// variants are constructed through [`redact_url`].
#[derive(Debug, thiserror::Error)]
pub enum MigrationError {
    #[error("invalid OIDC issuer URL: {0}")]
    InvalidIssuer(String),
    #[error(
        "refusing non-HTTPS issuer URL {0}: pass --allow-insecure-http only for a private \
         issuer migration you have vetted"
    )]
    InsecureIssuer(String),
    #[error("provider discovery failed: {0}")]
    Discovery(String),
    #[error("discovery document for {0} is not usable: {1}")]
    DiscoveryDocument(String, String),
    #[error(
        "subject continuity between the issuers is unverified ({}); guided recovery is \
         refused — affected accounts must be routed through verified account linking \
         (POST /api/v1/users/{{user}}/oidc/convert)",
        reasons.join("; ")
    )]
    ContinuityUnverified { reasons: Vec<String> },
    #[error("recovery is dry-run by default: re-run with --confirm-issuer {0} to apply")]
    ConfirmationRequired(String),
    #[error("confirmation does not match the target issuer (expected exactly {0})")]
    ConfirmationMismatch(String),
    #[error("no OIDC identities are linked to issuer {0}")]
    NoStaleLinks(String),
    #[error("recovery target must be the deployment's configured OIDC issuer ({0})")]
    TargetNotConfigured(String),
    #[error("source and target issuers are identical; recovery would change nothing")]
    NoopPlan,
    #[error("the operator account is not a deployment owner; recovery refused")]
    NotAuthorized,
    #[error("no live user named {0} exists; cannot attribute the migration to that operator")]
    OperatorNotFound(String),
    #[error(
        "identity state changed after the analysis (a link moved, appeared, or vanished); \
         nothing was applied — re-run the analysis"
    )]
    StalePlan,
    #[error(
        "a provider subject from the source issuer is already linked to another account \
         under the target issuer; the entire plan was refused (identity merging is never \
         automatic)"
    )]
    SubjectCollision,
    #[error("issuer migration store failure: {0}")]
    Store(String),
    #[error("issuer migration audit failure: {0}")]
    Audit(String),
}

// ---------------------------------------------------------------------------
// Issuer URL policy (offline, no DNS)
// ---------------------------------------------------------------------------

/// Policy knobs for issuer URL acceptance. Defaults to the hard posture:
/// HTTPS only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IssuerUrlPolicy {
    /// Permit `http://` issuers. Only meaningful for a private-issuer
    /// migration on a vetted network; every dial still passes the shared
    /// address policy.
    pub allow_insecure_http: bool,
}

/// Render a URL without any userinfo, query, or fragment. This is the only
/// way URLs reach error strings and rendered output, so a URL attempting
/// to smuggle credentials is echoed harmlessly.
#[must_use]
pub fn redact_url(url: &Url) -> String {
    let mut redacted = url.clone();
    let _ = redacted.set_username("");
    let _ = redacted.set_password(None);
    redacted.set_query(None);
    redacted.set_fragment(None);
    redacted.to_string()
}

/// Parse and validate one issuer URL offline: absolute, http(s) (https
/// unless the policy opts into http), a real host, no userinfo (credentials
/// never ride an issuer URL), no query or fragment.
///
/// # Errors
///
/// [`MigrationError::InvalidIssuer`] or [`MigrationError::InsecureIssuer`];
/// messages carry the redacted URL only.
pub fn validate_issuer_url(raw: &str, policy: &IssuerUrlPolicy) -> Result<Url, MigrationError> {
    let parsed = Url::parse(raw.trim())
        .map_err(|error| MigrationError::InvalidIssuer(format!("cannot be parsed: {error}")))?;
    validate_parsed_issuer_url(&parsed, policy)
}

fn validate_parsed_issuer_url(
    parsed: &Url,
    policy: &IssuerUrlPolicy,
) -> Result<Url, MigrationError> {
    match parsed.scheme() {
        "https" => {}
        "http" if policy.allow_insecure_http => {}
        "http" => return Err(MigrationError::InsecureIssuer(redact_url(parsed))),
        other => {
            return Err(MigrationError::InvalidIssuer(format!(
                "scheme {other:?} is not an OIDC issuer scheme (expected https)"
            )));
        }
    }
    if parsed.host_str().unwrap_or_default().is_empty() {
        return Err(MigrationError::InvalidIssuer(
            "issuer URL has no host".to_owned(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(MigrationError::InvalidIssuer(format!(
            "{} carries userinfo credentials; issuer URLs never include them",
            redact_url(parsed)
        )));
    }
    if parsed.query().is_some() {
        return Err(MigrationError::InvalidIssuer(format!(
            "{} carries a query string; OIDC issuers are path-scoped URLs",
            redact_url(parsed)
        )));
    }
    if parsed.fragment().is_some() {
        return Err(MigrationError::InvalidIssuer(format!(
            "{} carries a fragment",
            redact_url(parsed)
        )));
    }
    Ok(parsed)
}

/// Canonical comparison form for an issuer: lower-case scheme, no trailing
/// slash. Two issuer strings that differ only in these spellings denote
/// the same OIDC issuer.
#[must_use]
pub fn normalize_issuer(url: &Url) -> String {
    let text = url.as_str().trim_end_matches('/');
    match text.find("://") {
        Some(position) => {
            let (scheme, rest) = text.split_at(position);
            format!("{}{}", scheme.to_ascii_lowercase(), rest)
        }
        None => text.to_owned(),
    }
}

/// Normalize a stored issuer string for comparison. Values the URL parser
/// rejects (legacy rows) normalize to their trimmed form so grouping still
/// happens honestly instead of dropping rows.
#[must_use]
pub fn normalize_issuer_str(raw: &str) -> String {
    Url::parse(raw.trim()).map_or_else(
        |_| raw.trim().trim_end_matches('/').to_owned(),
        |url| normalize_issuer(&url),
    )
}

/// Append the standard discovery path to a validated issuer URL.
///
/// # Errors
///
/// [`MigrationError::InvalidIssuer`] when the base cannot host a path.
pub fn wellknown_url(issuer: &Url) -> Result<Url, MigrationError> {
    let mut url = issuer.clone();
    let prefix = if issuer.path() == "/" {
        String::new()
    } else {
        issuer.path().trim_end_matches('/').to_owned()
    };
    url.set_path(&format!("{prefix}/.well-known/openid-configuration"));
    Ok(url)
}

// ---------------------------------------------------------------------------
// Discovery (fetch behind a seam; tests never dial live providers)
// ---------------------------------------------------------------------------

/// Ceiling on a discovery document body (OIDC documents are a few KiB).
pub const DISCOVERY_MAX_BYTES: u64 = 256 * 1024;
/// Default per-fetch timeout (connect + headers + body).
pub const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(10);

/// Fetch seam for discovery documents. Production uses
/// [`PinnedDiscoveryFetcher`]; tests script responses so no live provider
/// call happens under `cargo test`.
#[async_trait]
pub trait DiscoveryFetcher: Send + Sync {
    /// Fetch and parse one JSON document. The `Err` string must never
    /// carry credentials (validated URLs never contain userinfo).
    async fn fetch_json(&self, url: &Url) -> Result<Value, String>;
}

/// Production fetcher: resolve-once-then-pin through
/// [`crate::net::validated_dial`] (the same DNS-rebinding guard as
/// [`super::provider`]), redirects disabled, timeout and byte cap applied.
/// Like the provider dials, the issuer is admin configuration, so private
/// ranges pass when `allow_private_networks` is true (self-hosted IdPs on
/// internal networks); always-blocked ranges (loopback, metadata,
/// link-local, unspecified, multicast) refuse regardless.
pub struct PinnedDiscoveryFetcher {
    pub allow_private_networks: bool,
    pub timeout: Duration,
}

impl Default for PinnedDiscoveryFetcher {
    fn default() -> Self {
        Self {
            allow_private_networks: true,
            timeout: DISCOVERY_TIMEOUT,
        }
    }
}

impl std::fmt::Debug for PinnedDiscoveryFetcher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PinnedDiscoveryFetcher")
            .field("allow_private_networks", &self.allow_private_networks)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl PinnedDiscoveryFetcher {
    /// Build a single-use HTTP client pinned to the addresses
    /// [`crate::net::validated_dial`] accepted for `url`. Exposed for the
    /// dial-guard tests; callers only reach it through [`Self::fetch_json`].
    ///
    /// # Errors
    ///
    /// The shared address-policy refusal reason, or a client-build failure.
    pub async fn validated_client(
        url: &Url,
        allow_private_networks: bool,
    ) -> Result<reqwest::Client, String> {
        let dial = crate::net::validated_dial(url, allow_private_networks).await?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(DISCOVERY_TIMEOUT);
        if let Some(host) = dial.host() {
            builder = builder.resolve_to_addrs(host, dial.addresses());
        }
        builder.build().map_err(|error| error.to_string())
    }
}

#[async_trait]
impl DiscoveryFetcher for PinnedDiscoveryFetcher {
    async fn fetch_json(&self, url: &Url) -> Result<Value, String> {
        let dial = crate::net::validated_dial(url, self.allow_private_networks).await?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(self.timeout);
        if let Some(host) = dial.host() {
            builder = builder.resolve_to_addrs(host, dial.addresses());
        }
        let client = builder
            .build()
            .map_err(|error| format!("discovery client build failed: {error}"))?;
        let response = client
            .get(url.clone())
            .send()
            .await
            .map_err(|error| format!("discovery dial failed: {error}"))?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!(
                "discovery endpoint answered HTTP {}",
                status.as_u16()
            ));
        }
        if let Some(length) = response.content_length() {
            if length > DISCOVERY_MAX_BYTES {
                return Err(format!(
                    "discovery document exceeds the {DISCOVERY_MAX_BYTES}-byte cap"
                ));
            }
        }
        let body = response
            .bytes()
            .await
            .map_err(|error| format!("discovery body read failed: {error}"))?;
        if body.len() as u64 > DISCOVERY_MAX_BYTES {
            return Err(format!(
                "discovery document exceeds the {DISCOVERY_MAX_BYTES}-byte cap"
            ));
        }
        serde_json::from_slice(&body)
            .map_err(|_| "discovery document is not valid JSON".to_owned())
    }
}

/// The discovery fields this workflow reasons about. Nothing in this type
/// is secret material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredIssuer {
    /// The `issuer` value the provider asserted (validated against the
    /// requested URL before construction).
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub userinfo_endpoint: Option<String>,
    pub subject_types_supported: Vec<String>,
    pub sector_identifier_uri: Option<String>,
}

const MAX_ENDPOINT_LEN: usize = 2048;
const MAX_SUBJECT_TYPES: usize = 8;

/// Validate and interpret one fetched discovery document for `requested`
/// (the issuer URL the operator entered). Pure so tests can drive every
/// rejection without a transport.
///
/// # Errors
///
/// [`MigrationError::DiscoveryDocument`] with the failing field; the
/// message never echoes document content beyond a field name.
pub fn parse_discovery_document(
    requested: &Url,
    document: &Value,
    policy: &IssuerUrlPolicy,
) -> Result<DiscoveredIssuer, MigrationError> {
    let redacted_requested = redact_url(requested);
    let reason = |field: &str, detail: String| {
        MigrationError::DiscoveryDocument(redacted_requested.clone(), format!("{field}: {detail}"))
    };
    let asserted = document
        .get("issuer")
        .and_then(Value::as_str)
        .ok_or_else(|| reason("issuer", "missing".to_owned()))?;
    let asserted_url =
        Url::parse(asserted).map_err(|error| reason("issuer", format!("unparseable ({error})")))?;
    if normalize_issuer(&asserted_url) != normalize_issuer(requested) {
        return Err(reason(
            "issuer",
            "provider asserted a different issuer than requested (a mismatched discovery \
             document would steer this migration)"
                .to_owned(),
        ));
    }
    let endpoint =
        |field: &'static str, required: bool| -> Result<Option<String>, MigrationError> {
            let Some(value) = document.get(field) else {
                if required {
                    return Err(reason(field, "missing".to_owned()));
                }
                return Ok(None);
            };
            let text = value
                .as_str()
                .filter(|text| !text.is_empty() && text.len() <= MAX_ENDPOINT_LEN)
                .ok_or_else(|| reason(field, "is not a bounded string".to_owned()))?;
            let parsed = Url::parse(text)
                .map_err(|error| reason(field, format!("unparseable ({error})")))?;
            match parsed.scheme() {
                "https" => {}
                "http" if policy.allow_insecure_http => {}
                "http" => {
                    return Err(reason(field, "endpoint is not HTTPS".to_owned()));
                }
                other => {
                    return Err(reason(field, format!("scheme {other:?} is not an endpoint scheme")));
                }
            }
            if parsed.host_str().unwrap_or_default().is_empty() {
                return Err(reason(field, "endpoint has no host".to_owned()));
            }
            if !parsed.username().is_empty() || parsed.password().is_some() {
                return Err(reason(field, "endpoint carries userinfo credentials".to_owned()));
            }
            Ok(Some(redact_url(&parsed)))
        };
    let authorization_endpoint = endpoint("authorization_endpoint", true)?.unwrap_or_default();
    let token_endpoint = endpoint("token_endpoint", true)?.unwrap_or_default();
    let jwks_uri = endpoint("jwks_uri", true)?.unwrap_or_default();
    let userinfo_endpoint = endpoint("userinfo_endpoint", false)?;
    let subject_types: Vec<String> = document
        .get("subject_types_supported")
        .and_then(Value::as_array)
        .filter(|entries| !entries.is_empty() && entries.len() <= MAX_SUBJECT_TYPES)
        .ok_or_else(|| {
            reason(
                "subject_types_supported",
                "missing or malformed (required for subject continuity assessment)".to_owned(),
            )
        })?
        .iter()
        .map(|entry| {
            entry
                .as_str()
                .filter(|text| !text.is_empty() && text.len() <= 32)
                .map(str::to_owned)
                .ok_or_else(|| {
                    reason("subject_types_supported", "entry is not a string".to_owned())
                })
        })
        .collect::<Result<_, _>>()?;
    if !subject_types.iter().any(|entry| entry == "public" || entry == "pairwise") {
        return Err(reason(
            "subject_types_supported",
            "offers neither public nor pairwise subjects".to_owned(),
        ));
    }
    let sector_identifier_uri = match document.get("sector_identifier_uri") {
        None | Some(Value::Null) => None,
        Some(value) => {
            let text = value
                .as_str()
                .filter(|text| !text.is_empty() && text.len() <= MAX_ENDPOINT_LEN)
                .ok_or_else(|| {
                    reason("sector_identifier_uri", "is not a bounded string".to_owned())
                })?;
            let parsed = Url::parse(text)
                .map_err(|error| reason("sector_identifier_uri", format!("unparseable ({error})")))?;
            if parsed.scheme() != "https"
                || parsed.host_str().unwrap_or_default().is_empty()
                || !parsed.username().is_empty()
                || parsed.password().is_some()
            {
                return Err(reason(
                    "sector_identifier_uri",
                    "must be an HTTPS URL without credentials".to_owned(),
                ));
            }
            Some(redact_url(&parsed))
        }
    };
    Ok(DiscoveredIssuer {
        issuer: normalize_issuer(&asserted_url),
        authorization_endpoint,
        token_endpoint,
        jwks_uri,
        userinfo_endpoint,
        subject_types_supported: subject_types,
        sector_identifier_uri,
    })
}

/// Fetch and validate one provider's discovery document: offline issuer
/// URL policy first, then the fetch through the pinned transport, then
/// strict document validation.
///
/// # Errors
///
/// Validation, dial, or document failures; messages stay credential-free.
pub async fn discover_issuer(
    raw: &str,
    fetcher: &dyn DiscoveryFetcher,
    policy: &IssuerUrlPolicy,
) -> Result<DiscoveredIssuer, MigrationError> {
    let issuer = validate_issuer_url(raw, policy)?;
    let document_url = wellknown_url(&issuer)?;
    let document = fetcher
        .fetch_json(&document_url)
        .await
        .map_err(MigrationError::Discovery)?;
    parse_discovery_document(&issuer, &document, policy)
}

// ---------------------------------------------------------------------------
// Subject continuity assessment
// ---------------------------------------------------------------------------

/// Evidence about whether provider subjects (`external_id` values) are
/// stable across two issuer spellings. The *only* bases the guided relink
/// accepts are configuration facts that keep the `sub` derivation stable;
/// anything else refuses automatic recovery rather than guessing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "evidence")]
pub enum SubjectContinuity {
    /// Both issuers publish the identical `jwks_uri`: the same provider
    /// instance behind a new URL, so per-client subjects are unchanged.
    SameSigningKeys,
    /// Both providers derive pairwise subjects from the same explicit
    /// `sector_identifier_uri`, so pairwise `sub` values are anchored to
    /// the same sector identifier on both sides.
    PairwiseAnchorStable { sector_identifier_uri: String },
    /// No evidence supports automatic recovery. Affected users must go
    /// through the verified conversion flow.
    Unverified { reasons: Vec<String> },
}

fn same_endpoint(left: &str, right: &str) -> bool {
    match (Url::parse(left), Url::parse(right)) {
        (Ok(left), Ok(right)) => normalize_issuer(&left) == normalize_issuer(&right),
        (Err(_), Err(_)) => left == right,
        _ => false,
    }
}

/// Assess subject continuity between the previous (stale) and next
/// (configured) issuers from their discovery documents alone. Honest by
/// construction: absence of proof is `Unverified`, never a silent pass.
#[must_use]
pub fn assess_subject_continuity(
    previous: &DiscoveredIssuer,
    next: &DiscoveredIssuer,
) -> SubjectContinuity {
    if same_endpoint(&previous.jwks_uri, &next.jwks_uri) {
        return SubjectContinuity::SameSigningKeys;
    }
    let pairwise = |issuer: &DiscoveredIssuer| {
        issuer
            .subject_types_supported
            .iter()
            .any(|entry| entry == "pairwise")
    };
    if pairwise(previous)
        && pairwise(next)
        && let (Some(previous_sector), Some(next_sector)) =
            (&previous.sector_identifier_uri, &next.sector_identifier_uri)
        && same_endpoint(previous_sector, next_sector)
    {
        return SubjectContinuity::PairwiseAnchorStable {
            sector_identifier_uri: next_sector.clone(),
        };
    }
    let mut reasons = vec![
        "the providers do not publish an identical jwks_uri, so this is not a same-instance \
         issuer rename"
            .to_owned(),
    ];
    if !(pairwise(previous) && pairwise(next)) {
        reasons.push(
            "pairwise subject support is not established on both discovery documents".to_owned(),
        );
    } else {
        reasons.push(
            "no explicit, identical sector_identifier_uri anchors the pairwise subjects \
             (without one, a host change changes every pairwise subject)"
                .to_owned(),
        );
    }
    reasons.push(
        "public subjects across two distinct issuers are provider-local values and cannot be \
         assumed equal"
            .to_owned(),
    );
    SubjectContinuity::Unverified { reasons }
}

// ---------------------------------------------------------------------------
// Identity projection + store seam
// ---------------------------------------------------------------------------

/// One live OIDC identity row joined with the user fields the workflow
/// needs. Deliberately excludes `claims`, `oauth_*`, and every other
/// credential column: this projection cannot carry secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IdentityLink {
    pub identity_id: Uuid,
    pub user_id: Uuid,
    pub username: String,
    pub email: String,
    pub status: UserStatus,
    /// The account can start a verified conversion itself (password login
    /// available); otherwise only an owner-initiated conversion is on the
    /// table, and an owner break-glass may be needed first.
    pub can_verify_conversion: bool,
    pub issuer: String,
    /// The provider subject (`sub`). Empty strings are legacy/edge rows;
    /// they are reported, never migrated.
    pub external_id: String,
    pub linked_at: DateTime<Utc>,
}

/// Full read-only projection for one analysis run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IdentitySnapshot {
    pub links: Vec<IdentityLink>,
    /// OIDC identity rows whose user row is missing or soft-deleted. They
    /// are never migrated; the count is reported for honesty.
    pub orphan_identity_rows: u64,
}

/// A single identity row a relink plan will move. `stored_issuer` is the
/// verbatim stored issuer string so the apply-side guard matches exactly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RelinkRow {
    pub identity_id: Uuid,
    pub user_id: Uuid,
    pub username: String,
    pub external_id: String,
    pub stored_issuer: String,
}

/// Where an affected user goes instead of an automatic relink.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryRoute {
    /// Route the user through `POST /users/{user}/oidc/convert` (the
    /// existing verified, password-proved linking flow) themselves.
    VerifiedConversion,
    /// Verified conversion needs an owner to initiate it because the
    /// account has no password login available.
    ConversionNeedsOwner,
    /// Ambiguous state (multi-link account or subject collision under the
    /// target issuer); an admin must inspect before any change.
    ManualReview,
}

/// One affected user routed away from automatic recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RoutedUser {
    pub user_id: Uuid,
    pub username: String,
    pub route: RecoveryRoute,
    pub note: String,
}

/// The operator running the workflow (the CLI caller). Audit events are
/// attributed to this account, and the durable apply re-verifies its
/// site-owner role inside the transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MigrationActor {
    pub user_id: Uuid,
    pub username: String,
}

/// The exact, confirmed mutation set. Producing this value is the only way
/// anything writes; [`plan_recovery`] refuses without explicit confirmation
/// and verified subject continuity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RelinkPlan {
    pub migration_id: Uuid,
    pub source_issuer: String,
    pub target_issuer: String,
    /// Every spelling of the target issuer observed in the snapshot (plus
    /// the normalized form), so the apply-side collision guard catches
    /// occupants stored under a variant spelling.
    pub target_issuer_variants: Vec<String>,
    pub continuity: SubjectContinuity,
    pub rows: Vec<RelinkRow>,
    pub routed: Vec<RoutedUser>,
    /// Accounts whose subject is already linked under the target issuer by
    /// the same account — an idempotent skip, reported for honesty.
    pub already_current_accounts: usize,
    pub actor: MigrationActor,
    pub planned_at: DateTime<Utc>,
}

/// Result of one [`MigrationStore::apply_relink`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RelinkOutcome {
    pub migrated_identities: u64,
    /// Rows whose `oauth_*` columns were reset to the unset sentinel
    /// (stale provider tokens cannot refresh against the new issuer).
    pub provider_token_rows_cleared: u64,
    pub audit_events: u64,
    /// Always zero: a same-subject relink does not sign anyone out. The
    /// field exists so "sessions untouched" is a visible, tested fact.
    pub sessions_revoked: u64,
}

/// Input the pure planner needs (see [`plan_recovery`]).
#[derive(Debug, Clone)]
pub struct RecoveryRequest {
    pub actor: MigrationActor,
    /// The stale issuer being migrated away from.
    pub previous_issuer: String,
    /// The configured issuer to migrate onto.
    pub target_issuer: String,
    /// The operator's literal confirmation string
    /// (`--confirm-issuer`). `None` keeps the run in dry-run.
    pub confirm_issuer: Option<String>,
    /// The deployment's configured OIDC issuer, when OIDC is enabled.
    pub configured_issuer: Option<String>,
    pub continuity: SubjectContinuity,
    pub policy: IssuerUrlPolicy,
}

/// Read-only snapshot + transactional guided recovery over
/// `user_identities`. The Postgres implementation ([`PgIssuerMigrationStore`])
/// is the production path; [`InMemoryIssuerMigrationStore`] pairs with the
/// in-memory assemblies and tests.
#[async_trait]
pub trait MigrationStore: Send + Sync {
    /// Full projection for analysis. Never fails on data shape — honest
    /// reporting is the whole point.
    async fn list_identity_links(&self) -> Result<IdentitySnapshot, MigrationError>;

    /// Apply one confirmed plan atomically. Any failure (authorization,
    /// drift, collision, audit) rolls the whole transaction back: zero
    /// partial migrations, zero orphan audit rows.
    async fn apply_relink(&self, plan: &RelinkPlan) -> Result<RelinkOutcome, MigrationError>;
}

// ---------------------------------------------------------------------------
// Postgres implementation
// ---------------------------------------------------------------------------

/// Advisory-lock namespace for issuer-migration applies, mirroring the
/// `lockFirstUserSetup` idiom in [`super::store`].
const ISSUER_MIGRATION_LOCK_KEY: i64 = 0x6c69_6272_2d6f_6900; // "libr-oi\0"

const LIST_LINKS_SQL: &str = "
    SELECT i.id AS identity_id, i.user_id, i.issuer, i.external_id, i.linked_at,
           u.username, u.email, u.status::text AS user_status,
           (u.login_type = 'password' AND u.hashed_password IS NOT NULL) AS can_verify_conversion
      FROM user_identities i
      JOIN users u ON u.id = i.user_id AND u.deleted_at IS NULL
     WHERE i.method = 'oidc'
     ORDER BY i.issuer, u.username, i.id";

const COUNT_ORPHAN_LINKS_SQL: &str = "
    SELECT count(*)::bigint
      FROM user_identities i
      LEFT JOIN users u ON u.id = i.user_id AND u.deleted_at IS NULL
     WHERE i.method = 'oidc' AND u.id IS NULL";

/// In-transaction re-verification of the operator's site-owner role
/// (same predicate as the users store's durable owner check).
const OWNER_CHECK_SQL: &str = "
    SELECT EXISTS (SELECT 1 FROM role_assignments ra
      JOIN roles r ON r.id = ra.role_id
     WHERE ra.user_id = $1 AND r.deleted_at IS NULL
       AND r.organization_id IS NULL AND lower(r.name) = 'owner')";

const SELECT_IDENTITY_GUARD_SQL: &str = "
    SELECT user_id, issuer, external_id
      FROM user_identities
     WHERE id = $1 AND method = 'oidc'";

/// Target-side collision probe across every observed spelling of the
/// target issuer. Both sides are compared through a conservative
/// normalization (`lower` + trailing-slash trim; lower-casing paths can
/// only *over*-match, and an over-match fails safe as a refused plan), so
/// an occupant stored as `https://ID/` is caught even when the plan's
/// normalized target is `https://id`.
const SELECT_TARGET_OCCUPANT_SQL: &str = "
    SELECT user_id
      FROM user_identities
     WHERE method = 'oidc' AND rtrim(lower(issuer), '/') = ANY($1) AND external_id = $2
       AND external_id <> ''
     LIMIT 1";

/// Moves one same-subject row and clears the stale provider token columns
/// in the same statement. The full predicate (id, method, stored issuer,
/// subject, owner) is the drift guard: any concurrent change makes the
/// statement affect zero rows and aborts the transaction.
const UPDATE_IDENTITY_ISSUER_SQL: &str = "
    UPDATE user_identities
       SET issuer = $2,
           oauth_access_token = '',
           oauth_refresh_token = '',
           oauth_expiry = NULL,
           updated_at = now()
     WHERE id = $1 AND method = 'oidc' AND issuer = $3 AND external_id = $4 AND user_id = $5";

/// Production store. Follows the [`super::reconcile`] precedent: the module
/// owns its SQL against the shared tables instead of widening
/// [`super::store::OidcStore`].
pub struct PgIssuerMigrationStore {
    pool: PgPool,
    audit: Arc<AuditRecorder>,
}

impl std::fmt::Debug for PgIssuerMigrationStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PgIssuerMigrationStore")
    }
}

impl PgIssuerMigrationStore {
    #[must_use]
    pub fn new(pool: PgPool, audit: Arc<AuditRecorder>) -> Self {
        Self { pool, audit }
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

#[async_trait]
impl MigrationStore for PgIssuerMigrationStore {
    async fn list_identity_links(&self) -> Result<IdentitySnapshot, MigrationError> {
        let rows = sqlx::query(LIST_LINKS_SQL)
            .fetch_all(&self.pool)
            .await
            .map_err(|error| MigrationError::Store(error.to_string()))?;
        let mut links = Vec::with_capacity(rows.len());
        for row in rows {
            let status = parse_status(
                row.try_get::<String, _>("user_status")
                    .map_err(|error| MigrationError::Store(error.to_string()))?
                    .as_str(),
            );
            links.push(IdentityLink {
                identity_id: row
                    .try_get("identity_id")
                    .map_err(|error| MigrationError::Store(error.to_string()))?,
                user_id: row
                    .try_get("user_id")
                    .map_err(|error| MigrationError::Store(error.to_string()))?,
                username: row
                    .try_get("username")
                    .map_err(|error| MigrationError::Store(error.to_string()))?,
                email: row
                    .try_get("email")
                    .map_err(|error| MigrationError::Store(error.to_string()))?,
                status,
                can_verify_conversion: row
                    .try_get("can_verify_conversion")
                    .map_err(|error| MigrationError::Store(error.to_string()))?,
                issuer: row
                    .try_get("issuer")
                    .map_err(|error| MigrationError::Store(error.to_string()))?,
                external_id: row
                    .try_get("external_id")
                    .map_err(|error| MigrationError::Store(error.to_string()))?,
                linked_at: row
                    .try_get("linked_at")
                    .map_err(|error| MigrationError::Store(error.to_string()))?,
            });
        }
        let orphan_identity_rows = sqlx::query_scalar::<_, i64>(COUNT_ORPHAN_LINKS_SQL)
            .fetch_one(&self.pool)
            .await
            .map_err(|error| MigrationError::Store(error.to_string()))?;
        Ok(IdentitySnapshot {
            links,
            orphan_identity_rows: u64::try_from(orphan_identity_rows)
                .unwrap_or(orphan_identity_rows.unsigned_abs()),
        })
    }

    async fn apply_relink(&self, plan: &RelinkPlan) -> Result<RelinkOutcome, MigrationError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| MigrationError::Store(error.to_string()))?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(ISSUER_MIGRATION_LOCK_KEY)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|error| MigrationError::Store(error.to_string()))?;
        let owned = sqlx::query_scalar::<_, bool>(OWNER_CHECK_SQL)
            .bind(plan.actor.user_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|error| MigrationError::Store(error.to_string()))?;
        if !owned {
            return Err(MigrationError::NotAuthorized);
        }
        let mut migrated = 0_u64;
        let target_variants: Vec<String> = plan
            .target_issuer_variants
            .iter()
            .map(|variant| normalize_issuer_str(variant).to_ascii_lowercase())
            .collect();
        for row in &plan.rows {
            let guard = sqlx::query(SELECT_IDENTITY_GUARD_SQL)
                .bind(row.identity_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|error| MigrationError::Store(error.to_string()))?;
            let Some(guard) = guard else {
                return Err(MigrationError::StalePlan);
            };
            let owner: Uuid = guard
                .try_get("user_id")
                .map_err(|error| MigrationError::Store(error.to_string()))?;
            let stored_issuer: String = guard
                .try_get("issuer")
                .map_err(|error| MigrationError::Store(error.to_string()))?;
            let external_id: String = guard
                .try_get("external_id")
                .map_err(|error| MigrationError::Store(error.to_string()))?;
            if owner != row.user_id
                || stored_issuer != row.stored_issuer
                || external_id != row.external_id
            {
                return Err(MigrationError::StalePlan);
            }
            let occupant = sqlx::query_scalar::<_, Uuid>(SELECT_TARGET_OCCUPANT_SQL)
                .bind(&target_variants)
                .bind(&row.external_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|error| MigrationError::Store(error.to_string()))?;
            if let Some(occupant) = occupant {
                // Planning refused collisions; seeing one here means the
                // world moved under the plan. Any occupant aborts the whole
                // transaction — no merges, no partial applies.
                return Err(if occupant == row.user_id {
                    MigrationError::StalePlan
                } else {
                    MigrationError::SubjectCollision
                });
            }
            let result = sqlx::query(UPDATE_IDENTITY_ISSUER_SQL)
                .bind(row.identity_id)
                .bind(&plan.target_issuer)
                .bind(&row.stored_issuer)
                .bind(&row.external_id)
                .bind(row.user_id)
                .execute(&mut *tx)
                .await
                .map_err(|error| MigrationError::Store(error.to_string()))?;
            if result.rows_affected() != 1 {
                return Err(MigrationError::StalePlan);
            }
            let event = user_relink_event(plan, row);
            self.audit
                .record_tx(&mut *tx, &event)
                .await
                .map_err(|error| MigrationError::Audit(error.to_string()))?;
            migrated += 1;
        }
        let summary = RelinkOutcome {
            migrated_identities: migrated,
            provider_token_rows_cleared: migrated,
            audit_events: migrated + u64::from(!plan.rows.is_empty()),
            sessions_revoked: 0,
        };
        if !plan.rows.is_empty() {
            let event = batch_event(plan, &summary);
            self.audit
                .record_tx(&mut *tx, &event)
                .await
                .map_err(|error| MigrationError::Audit(error.to_string()))?;
        }
        tx.commit()
            .await
            .map_err(|error| MigrationError::Store(error.to_string()))?;
        Ok(summary)
    }
}

fn parse_status(raw: &str) -> UserStatus {
    match raw {
        "active" => UserStatus::Active,
        "suspended" => UserStatus::Suspended,
        _ => UserStatus::Dormant,
    }
}

// ---------------------------------------------------------------------------
// Audit event construction (shared by both store implementations)
// ---------------------------------------------------------------------------

/// Audit resource type for the batch summary row. `audit_resource_types`
/// resolves by name without a migration, so a new type is additive.
pub const MIGRATION_RESOURCE_TYPE: &str = "oidc_issuer_migration";

/// Per-user audit row: a `write` on the user resource whose diff is exactly
/// the issuer move (subject is unchanged by design; the provider token
/// columns are reset). The affected account is the recorded subject of the
/// row, and the operator is carried in `additional` (never a credential).
#[must_use]
pub fn user_relink_event(plan: &RelinkPlan, row: &RelinkRow) -> AuditEvent {
    let mut diff = BTreeMap::new();
    diff.insert(
        "oidc_issuer".to_owned(),
        AuditDiffField {
            old: Some(Value::String(row.stored_issuer.clone())),
            new: Some(Value::String(plan.target_issuer.clone())),
            secret: false,
        },
    );
    let additional = json!({
        "oidc_relink": {
            "migration_id": plan.migration_id,
            "identity_id": row.identity_id,
            "external_id": row.external_id,
            "provider_tokens_cleared": true,
            "sessions_revoked": false,
            "initiator_user_id": plan.actor.user_id,
            "initiator_username": plan.actor.username,
        }
    });
    AuditEvent::background(
        AuditAction::Write,
        AuditResource::new(AuditResourceType::User, row.user_id.to_string())
            .with_target(row.username.clone()),
    )
    .with_actor(AuditUser {
        id: row.user_id,
        username: row.username.clone(),
        name: row.username.clone(),
        avatar_url: String::new(),
        email: String::new(),
        status: String::new(),
    })
    .with_diff_map(diff)
    .with_additional(additional)
}

/// One batch summary row (operator-attributed) so a single audit search
/// reconstructs the whole run: counts, both issuers, and the continuity
/// evidence that authorized it.
#[must_use]
pub fn batch_event(plan: &RelinkPlan, outcome: &RelinkOutcome) -> AuditEvent {
    let mut additional = json!({
        "oidc_issuer_migration": {
            "migration_id": plan.migration_id,
            "source_issuer": plan.source_issuer,
            "target_issuer": plan.target_issuer,
            "initiator_user_id": plan.actor.user_id,
            "initiator_username": plan.actor.username,
        }
    });
    if let Ok(Value::Object(evidence)) = serde_json::to_value(&plan.continuity) {
        if let Some(map) = additional.as_object_mut() {
            map.insert("continuity".to_owned(), Value::Object(evidence));
        }
    }
    if let Some(map) = additional.as_object_mut() {
        map.insert(
            "summary".to_owned(),
            json!({
                "migrated_identities": outcome.migrated_identities,
                "provider_token_rows_cleared": outcome.provider_token_rows_cleared,
                "sessions_revoked": outcome.sessions_revoked,
                "routed_to_manual_or_conversion": plan.routed.len(),
                "already_current_accounts": plan.already_current_accounts,
            }),
        );
    }
    AuditEvent::background(
        AuditAction::Write,
        AuditResource::new(
            AuditResourceType::Other(MIGRATION_RESOURCE_TYPE.to_owned()),
            plan.migration_id.to_string(),
        )
        .with_target(plan.target_issuer.clone()),
    )
    .with_actor(AuditUser {
        id: plan.actor.user_id,
        username: plan.actor.username.clone(),
        name: plan.actor.username.clone(),
        avatar_url: String::new(),
        email: String::new(),
        status: String::new(),
    })
    .with_additional(additional)
}

// ---------------------------------------------------------------------------
// In-memory implementation (tests + memory-only assemblies)
// ---------------------------------------------------------------------------

/// A seeded in-memory identity row. `tokens_present` stands in for stored
/// provider token material: the apply must clear it.
#[derive(Debug, Clone)]
pub struct SeededIdentity {
    pub identity_id: Uuid,
    pub user_id: Uuid,
    pub username: String,
    pub email: String,
    pub status: UserStatus,
    pub can_verify_conversion: bool,
    pub issuer: String,
    pub external_id: String,
    pub linked_at: DateTime<Utc>,
    pub tokens_present: bool,
}

#[derive(Debug, Clone, Default)]
struct MemoryState {
    links: Vec<SeededIdentity>,
    orphan_rows: u64,
    mutations: u64,
}

/// In-memory [`MigrationStore`] with the same refusal set as Postgres
/// (stale plans, collisions, unauthorized actors, audit failure) so the
/// workflow's safety properties are testable without a database.
#[derive(Default)]
pub struct InMemoryIssuerMigrationStore {
    state: Mutex<MemoryState>,
    audit: Option<Arc<AuditRecorder>>,
    authorized_actors: Option<HashSet<Uuid>>,
}

impl std::fmt::Debug for InMemoryIssuerMigrationStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("InMemoryIssuerMigrationStore")
    }
}

impl InMemoryIssuerMigrationStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach an audit recorder: applies record the same events the
    /// Postgres path writes, and a recorder failure rolls the in-memory
    /// mutation back (mirroring `record_tx` aborting the transaction).
    #[must_use]
    pub fn with_audit(mut self, audit: Arc<AuditRecorder>) -> Self {
        self.audit = Some(audit);
        self
    }

    /// Restrict which actors may apply (test seam for the durable
    /// site-owner check; `None` accepts any plan's actor).
    #[must_use]
    pub fn with_authorized_actors(mut self, actors: HashSet<Uuid>) -> Self {
        self.authorized_actors = Some(actors);
        self
    }

    /// Seed one identity row (test seam).
    pub fn seed(&self, link: SeededIdentity) {
        self.state
            .lock()
            .expect("memory store lock")
            .links
            .push(link);
    }

    /// Seed orphan-row counts (test seam).
    pub fn observe_orphans(&self, count: u64) {
        self.state.lock().expect("memory store lock").orphan_rows = count;
    }

    /// Total successful mutations (dry-run tests assert this stays zero).
    #[must_use]
    pub fn mutations(&self) -> u64 {
        self.state.lock().expect("memory store lock").mutations
    }
}

#[async_trait]
impl MigrationStore for InMemoryIssuerMigrationStore {
    async fn list_identity_links(&self) -> Result<IdentitySnapshot, MigrationError> {
        let state = self.state.lock().expect("memory store lock");
        Ok(IdentitySnapshot {
            links: state
                .links
                .iter()
                .map(|link| IdentityLink {
                    identity_id: link.identity_id,
                    user_id: link.user_id,
                    username: link.username.clone(),
                    email: link.email.clone(),
                    status: link.status,
                    can_verify_conversion: link.can_verify_conversion,
                    issuer: link.issuer.clone(),
                    external_id: link.external_id.clone(),
                    linked_at: link.linked_at,
                })
                .collect(),
            orphan_identity_rows: state.orphan_rows,
        })
    }

    async fn apply_relink(&self, plan: &RelinkPlan) -> Result<RelinkOutcome, MigrationError> {
        if let Some(actors) = &self.authorized_actors
            && !actors.contains(&plan.actor.user_id)
        {
            return Err(MigrationError::NotAuthorized);
        }
        let target_variants: Vec<String> = if plan.target_issuer_variants.is_empty() {
            vec![plan.target_issuer.to_ascii_lowercase()]
        } else {
            plan.target_issuer_variants
                .iter()
                .map(|variant| normalize_issuer_str(variant).to_ascii_lowercase())
                .collect()
        };
        // Phase 1 — validate and stage. The lock never crosses an await
        // (the recorder is async), and failures here mutate nothing.
        let (staged, cleared) = {
            let state = self.state.lock().expect("memory store lock");
            let mut staged = state.clone();
            let mut cleared = 0_u64;
            for row in &plan.rows {
                let drift = !staged.links.iter().any(|link| {
                    link.identity_id == row.identity_id
                        && link.user_id == row.user_id
                        && link.issuer == row.stored_issuer
                        && link.external_id == row.external_id
                });
                if drift {
                    return Err(MigrationError::StalePlan);
                }
                let collision = staged.links.iter().any(|other| {
                    other.identity_id != row.identity_id
                        && !other.external_id.is_empty()
                        && other.external_id == row.external_id
                        && target_variants
                            .contains(&normalize_issuer_str(&other.issuer).to_ascii_lowercase())
                });
                if collision {
                    return Err(MigrationError::SubjectCollision);
                }
                let link = staged
                    .links
                    .iter_mut()
                    .find(|link| link.identity_id == row.identity_id)
                    .expect("row presence checked above");
                if link.tokens_present {
                    link.tokens_present = false;
                    cleared += 1;
                }
                link.issuer = plan.target_issuer.clone();
            }
            (staged, cleared)
        };
        let outcome = RelinkOutcome {
            migrated_identities: plan.rows.len() as u64,
            provider_token_rows_cleared: cleared,
            audit_events: plan.rows.len() as u64 + u64::from(!plan.rows.is_empty()),
            sessions_revoked: 0,
        };
        // Phase 2 — audit first. A recorder failure returns before the
        // staged mutation is ever committed, mirroring the Postgres
        // `record_tx` path aborting the transaction.
        if let Some(audit) = &self.audit {
            let mut events: Vec<AuditEvent> = plan
                .rows
                .iter()
                .map(|row| user_relink_event(plan, row))
                .collect();
            if !plan.rows.is_empty() {
                events.push(batch_event(plan, &outcome));
            }
            for event in &events {
                if let Err(error) = audit.record(event).await {
                    return Err(MigrationError::Audit(error.to_string()));
                }
            }
        }
        // Phase 3 — commit the staged state.
        {
            let mut state = self.state.lock().expect("memory store lock");
            *state = staged;
            state.mutations += plan.rows.len() as u64;
        }
        Ok(outcome)
    }
}

// ---------------------------------------------------------------------------
// Analysis (pure)
// ---------------------------------------------------------------------------

/// How one observed issuer group relates to the deployment's current OIDC
/// configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssuerState {
    /// Matches the configured `oidc.issuer`: these links still sign people
    /// in.
    Current,
    /// Does not match the configured issuer: OIDC sign-in for these
    /// accounts is broken until migrated or re-linked.
    Stale,
    /// The deployment has no configured OIDC issuer, so no group can be
    /// classified current/stale.
    Unset,
}

/// One account inside an issuer group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IssuerMember {
    pub user_id: Uuid,
    pub username: String,
    pub status: UserStatus,
    pub can_verify_conversion: bool,
    pub has_provider_subject: bool,
}

/// One issuer group of the affected population.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IssuerGroup {
    pub issuer: String,
    pub state: IssuerState,
    pub identity_rows: usize,
    pub accounts: usize,
    pub members: Vec<IssuerMember>,
}

/// The affected-population report. DRY-RUN default output: rendering and
/// serializing this value never writes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IssuerAnalysis {
    pub generated_at: DateTime<Utc>,
    pub configured_issuer: Option<String>,
    pub orphan_identity_rows: u64,
    pub groups: Vec<IssuerGroup>,
}

/// Group the snapshot per (normalized) issuer and classify each group
/// against the configured current issuer. Pure: no clock reads beyond the
/// injected `now`, no I/O.
#[must_use]
pub fn analyze(
    snapshot: &IdentitySnapshot,
    configured_issuer: Option<&str>,
    now: DateTime<Utc>,
) -> IssuerAnalysis {
    let configured = configured_issuer.map(normalize_issuer_str);
    let mut ordered: Vec<(String, Vec<&IdentityLink>)> = Vec::new();
    for link in &snapshot.links {
        let key = normalize_issuer_str(&link.issuer);
        if let Some((_, members)) = ordered.iter_mut().find(|(issuer, _)| *issuer == key) {
            members.push(link);
        } else {
            ordered.push((key, vec![link]));
        }
    }
    let mut groups: Vec<IssuerGroup> = ordered
        .into_iter()
        .map(|(issuer, links)| {
            let state = match &configured {
                None => IssuerState::Unset,
                Some(current) => {
                    if *current == issuer {
                        IssuerState::Current
                    } else {
                        IssuerState::Stale
                    }
                }
            };
            let mut seen = HashSet::new();
            let accounts = links.iter().filter(|link| seen.insert(link.user_id)).count();
            IssuerGroup {
                issuer,
                state,
                identity_rows: links.len(),
                accounts,
                members: links
                    .iter()
                    .map(|link| IssuerMember {
                        user_id: link.user_id,
                        username: link.username.clone(),
                        status: link.status,
                        can_verify_conversion: link.can_verify_conversion,
                        has_provider_subject: !link.external_id.is_empty(),
                    })
                    .collect(),
            }
        })
        .collect();
    groups.sort_by(|left, right| match (left.state, right.state) {
        (IssuerState::Stale, IssuerState::Stale) => right
            .identity_rows
            .cmp(&left.identity_rows)
            .then_with(|| left.issuer.cmp(&right.issuer)),
        (IssuerState::Stale, _) => std::cmp::Ordering::Less,
        (_, IssuerState::Stale) => std::cmp::Ordering::Greater,
        _ => left.issuer.cmp(&right.issuer),
    });
    IssuerAnalysis {
        generated_at: now,
        configured_issuer: configured.clone(),
        orphan_identity_rows: snapshot.orphan_identity_rows,
        groups,
    }
}

// ---------------------------------------------------------------------------
// Planning (pure)
// ---------------------------------------------------------------------------

/// Turn a snapshot plus explicit confirmation plus continuity evidence
/// into the exact relink set. Refusals are the point:
///
/// * no/incorrect confirmation → refused (DRY-RUN DEFAULT);
/// * `Unverified` continuity → refused; affected users belong in the
///   verified conversion flow, not a bulk write;
/// * target must be the configured issuer (relinking onto an issuer the
///   deployment will not use would re-break the population);
/// * subject-less rows, multi-link accounts, and target-side collisions
///   are routed to `routed` guidance, never written.
///
/// # Errors
///
/// Any of the refusal variants on [`MigrationError`].
pub fn plan_recovery(
    snapshot: &IdentitySnapshot,
    request: &RecoveryRequest,
) -> Result<RelinkPlan, MigrationError> {
    let previous = validate_issuer_url(&request.previous_issuer, &request.policy)?;
    let target = validate_issuer_url(&request.target_issuer, &request.policy)?;
    let previous_key = normalize_issuer(&previous);
    let target_key = normalize_issuer(&target);
    if previous_key == target_key {
        return Err(MigrationError::NoopPlan);
    }
    if let Some(configured) = &request.configured_issuer {
        if normalize_issuer_str(configured) != target_key {
            return Err(MigrationError::TargetNotConfigured(normalize_issuer_str(
                configured,
            )));
        }
    }
    if !snapshot
        .links
        .iter()
        .any(|link| normalize_issuer_str(&link.issuer) == previous_key)
    {
        return Err(MigrationError::NoStaleLinks(previous_key));
    }
    match request.confirm_issuer.as_deref() {
        None => return Err(MigrationError::ConfirmationRequired(target_key)),
        Some(confirm) => {
            let normalized = if Url::parse(confirm.trim()).is_ok() {
                normalize_issuer_str(confirm)
            } else {
                confirm.trim().to_owned()
            };
            if normalized != target_key {
                return Err(MigrationError::ConfirmationMismatch(target_key));
            }
        }
    }
    if let SubjectContinuity::Unverified { reasons } = &request.continuity {
        return Err(MigrationError::ContinuityUnverified {
            reasons: reasons.clone(),
        });
    }

    let previous_links: Vec<&IdentityLink> = snapshot
        .links
        .iter()
        .filter(|link| normalize_issuer_str(&link.issuer) == previous_key)
        .collect();
    // Distinct provider subjects per account. Multiple *identical* subjects
    // (an account mid-migration, holding the same subject under both
    // issuers) are not "multi-link"; two different subjects are, because an
    // automatic relink would silently decide which identity is authoritative.
    let mut subjects_per_user: Vec<(Uuid, Vec<String>)> = Vec::new();
    for link in &snapshot.links {
        if link.external_id.is_empty() {
            continue;
        }
        if let Some((_, subjects)) = subjects_per_user
            .iter_mut()
            .find(|(user, _)| *user == link.user_id)
        {
            if !subjects.contains(&link.external_id) {
                subjects.push(link.external_id.clone());
            }
        } else {
            subjects_per_user.push((link.user_id, vec![link.external_id.clone()]));
        }
    }
    let target_rows: Vec<&IdentityLink> = snapshot
        .links
        .iter()
        .filter(|link| normalize_issuer_str(&link.issuer) == target_key)
        .collect();
    let mut target_issuer_variants: Vec<String> = vec![target_key.clone()];
    for link in &target_rows {
        if !target_issuer_variants.contains(&link.issuer) {
            target_issuer_variants.push(link.issuer.clone());
        }
    }

    let mut rows = Vec::new();
    let mut routed: Vec<RoutedUser> = Vec::new();
    let mut already_current_accounts = 0_usize;
    for link in &previous_links {
        let mk_route = |route: RecoveryRoute, note: String| RoutedUser {
            user_id: link.user_id,
            username: link.username.clone(),
            route,
            note,
        };
        if link.external_id.is_empty() {
            // No provider subject: a relink is not definable. The honest
            // path is the verified conversion flow — chosen by whether the
            // account can prove a password itself.
            let conversion = if link.can_verify_conversion
                && matches!(link.status, UserStatus::Active)
            {
                mk_route(
                    RecoveryRoute::VerifiedConversion,
                    "identity row carries no provider subject, so no relink is definable; the \
                     account can complete verified account linking itself (password proof) via \
                     POST /api/v1/users/me/oidc/convert"
                        .to_owned(),
                )
            } else {
                mk_route(
                    RecoveryRoute::ConversionNeedsOwner,
                    "identity row carries no provider subject and the account cannot prove a \
                     password, so verified account linking must be initiated by a deployment \
                     owner (POST /api/v1/users/{user}/oidc/convert with owner authorization; \
                     a suspended account must be unsuspended first)"
                        .to_owned(),
                )
            };
            push_routed(&mut routed, conversion);
            continue;
        }
        if let Some(occupant) = target_rows
            .iter()
            .find(|candidate| candidate.external_id == link.external_id)
        {
            if occupant.user_id == link.user_id {
                // Same account, same subject, already at the target: an
                // idempotent re-run state. Moving the stale twin would
                // collide with the account's own current row, so skip it.
                already_current_accounts += 1;
                continue;
            }
            push_routed(
                &mut routed,
                mk_route(
                    RecoveryRoute::ManualReview,
                    "this account's provider subject is already linked to a different account \
                     under the target issuer; automatic relink would merge identities and is \
                     refused — an admin must resolve which account owns the subject"
                        .to_owned(),
                ),
            );
            continue;
        }
        let multi_link = subjects_per_user
            .iter()
            .any(|(user, subjects)| *user == link.user_id && subjects.len() > 1);
        if multi_link {
            push_routed(
                &mut routed,
                mk_route(
                    RecoveryRoute::ManualReview,
                    "account holds multiple distinct OIDC subjects; automatic relink would \
                     change which identity is authoritative, so an admin must decide (the \
                     verified conversion flow, POST /api/v1/users/{user}/oidc/convert, can \
                     re-link each identity with proof)"
                        .to_owned(),
                ),
            );
            continue;
        }
        rows.push(RelinkRow {
            identity_id: link.identity_id,
            user_id: link.user_id,
            username: link.username.clone(),
            external_id: link.external_id.clone(),
            stored_issuer: link.issuer.clone(),
        });
    }
    Ok(RelinkPlan {
        migration_id: Uuid::now_v7(),
        source_issuer: previous_key,
        target_issuer: target_key,
        target_issuer_variants,
        continuity: request.continuity.clone(),
        rows,
        routed,
        already_current_accounts,
        actor: request.actor.clone(),
        planned_at: Utc::now(),
    })
}

fn push_routed(routed: &mut Vec<RoutedUser>, entry: RoutedUser) {
    if !routed.iter().any(|existing| {
        existing.user_id == entry.user_id && existing.route == entry.route
    }) {
        routed.push(entry);
    }
}

// ---------------------------------------------------------------------------
// Rendering (readable operator output; never any credential material)
// ---------------------------------------------------------------------------

/// Render the affected-population report. The DRY-RUN banner is part of
/// the output so a scrolled-back terminal always shows whether anything
/// could have changed.
#[must_use]
pub fn render_analysis(analysis: &IssuerAnalysis, dry_run: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} OIDC issuer-migration analysis ({})",
        if dry_run { "DRY RUN" } else { "ANALYSIS" },
        analysis.generated_at.to_rfc3339()
    );
    match &analysis.configured_issuer {
        Some(issuer) => {
            let _ = writeln!(out, "configured issuer: {issuer}");
        }
        None => {
            let _ = writeln!(
                out,
                "configured issuer: (none — the deployment has no OIDC issuer configured)"
            );
        }
    }
    if analysis.orphan_identity_rows > 0 {
        let _ = writeln!(
            out,
            "orphaned OIDC identity rows (no live user): {} (never migrated)",
            analysis.orphan_identity_rows
        );
    }
    if analysis.groups.is_empty() {
        let _ = writeln!(out, "no OIDC identity links found.");
        return out;
    }
    for group in &analysis.groups {
        let banner = match group.state {
            IssuerState::Current => "CURRENT",
            IssuerState::Stale => "STALE",
            IssuerState::Unset => "UNKNOWN",
        };
        let _ = writeln!(
            out,
            "\n[{banner}] {} — {} identity rows across {} account(s)",
            group.issuer, group.identity_rows, group.accounts
        );
        for member in &group.members {
            let mut notes = Vec::new();
            if !member.has_provider_subject {
                notes.push("no provider subject");
            }
            if !matches!(member.status, UserStatus::Active) {
                notes.push(match member.status {
                    UserStatus::Suspended => "suspended",
                    _ => "dormant",
                });
            }
            if !member.can_verify_conversion && group.state != IssuerState::Current {
                notes.push("verified conversion needs an owner (no password login)");
            }
            let suffix = if notes.is_empty() {
                String::new()
            } else {
                format!(" ({})", notes.join(", "))
            };
            let _ = writeln!(out, "  - {}{suffix}", member.username);
        }
    }
    out
}

/// Render what a confirmed plan *would* do (shown before the apply and in
/// every dry run that requested `--from`).
#[must_use]
pub fn render_plan(plan: &RelinkPlan) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "planned migration {}:", plan.migration_id);
    let _ = writeln!(out, "  from: {}", plan.source_issuer);
    let _ = writeln!(out, "  to:   {}", plan.target_issuer);
    let _ = writeln!(
        out,
        "  subject continuity evidence: {}",
        continuity_label(&plan.continuity)
    );
    if plan.rows.is_empty() {
        let _ = writeln!(out, "  nothing eligible for automatic relink");
    } else {
        let _ = writeln!(
            out,
            "  relink {} link(s) (same provider subject, issuer only):",
            plan.rows.len()
        );
        for row in &plan.rows {
            let _ = writeln!(out, "    - {} (subject {})", row.username, row.external_id);
        }
    }
    if plan.already_current_accounts > 0 {
        let _ = writeln!(
            out,
            "  {} account(s) already hold the subject under the target issuer (skipped)",
            plan.already_current_accounts
        );
    }
    if !plan.routed.is_empty() {
        let _ = writeln!(
            out,
            "  route {} account(s) through guided follow-up (never automatic):",
            plan.routed.len()
        );
        for entry in &plan.routed {
            let _ = writeln!(
                out,
                "    - [{}] {} — {}",
                route_label(entry.route),
                entry.username,
                entry.note
            );
        }
    }
    out
}

/// Render the applied outcome.
#[must_use]
pub fn render_outcome(plan: &RelinkPlan, outcome: &RelinkOutcome) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "migration {} applied: {} link(s) moved from {} to {}; provider token columns reset \
         on {} row(s); {} audit event(s) committed; no sessions revoked.",
        plan.migration_id,
        outcome.migrated_identities,
        plan.source_issuer,
        plan.target_issuer,
        outcome.provider_token_rows_cleared,
        outcome.audit_events,
    );
    if !plan.routed.is_empty() {
        let _ = writeln!(
            out,
            "{} account(s) were NOT recovered automatically and need the follow-up listed \
             above (verified account linking: POST /api/v1/users/{{user}}/oidc/convert).",
            plan.routed.len()
        );
    }
    out
}

#[must_use]
fn continuity_label(continuity: &SubjectContinuity) -> &'static str {
    match continuity {
        SubjectContinuity::SameSigningKeys => "identical jwks_uri (same provider instance)",
        SubjectContinuity::PairwiseAnchorStable { .. } => {
            "pairwise subjects share an explicit sector_identifier_uri"
        }
        SubjectContinuity::Unverified { .. } => "unverified (recovery refused)",
    }
}

#[must_use]
fn route_label(route: RecoveryRoute) -> &'static str {
    match route {
        RecoveryRoute::VerifiedConversion => "verified-conversion",
        RecoveryRoute::ConversionNeedsOwner => "conversion-needs-owner",
        RecoveryRoute::ManualReview => "manual-review",
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    fn policy() -> IssuerUrlPolicy {
        IssuerUrlPolicy::default()
    }

    fn link(user: (Uuid, &str), issuer: &str, subject: &str) -> IdentityLink {
        IdentityLink {
            identity_id: Uuid::now_v7(),
            user_id: user.0,
            username: user.1.to_owned(),
            email: format!("{}@example.com", user.1),
            status: UserStatus::Active,
            can_verify_conversion: true,
            issuer: issuer.to_owned(),
            external_id: subject.to_owned(),
            linked_at: Utc::now(),
        }
    }

    fn actor() -> MigrationActor {
        MigrationActor {
            user_id: Uuid::now_v7(),
            username: "operator".to_owned(),
        }
    }

    fn document(issuer: &str) -> Value {
        json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/jwks"),
            "subject_types_supported": ["pairwise", "public"],
        })
    }

    #[derive(Default)]
    struct Scripted {
        answers: Mutex<VecDeque<Result<Value, String>>>,
    }

    #[async_trait]
    impl DiscoveryFetcher for Scripted {
        async fn fetch_json(&self, _url: &Url) -> Result<Value, String> {
            self.answers
                .lock()
                .expect("script lock")
                .pop_front()
                .unwrap_or_else(|| Err("script exhausted".to_owned()))
        }
    }

    fn scripted(answers: Vec<Result<Value, String>>) -> Scripted {
        Scripted {
            answers: Mutex::new(answers.into()),
        }
    }

    // -- issuer URL validation -------------------------------------------------

    #[test]
    fn accepts_canonical_https_issuers() {
        for raw in [
            "https://id.example.com",
            "https://id.example.com/",
            "https://id.example.com/realms/main",
            "https://10.0.0.5/realms/main",
            "https://id.example.com:8443",
        ] {
            let parsed = validate_issuer_url(raw, &policy()).expect(raw);
            assert_eq!(parsed.scheme(), "https");
        }
    }

    #[test]
    fn refuses_schemes_and_smuggled_credentials() {
        assert!(matches!(
            validate_issuer_url("http://id.example.com", &policy()),
            Err(MigrationError::InsecureIssuer(_))
        ));
        let insecure = IssuerUrlPolicy {
            allow_insecure_http: true,
        };
        assert!(validate_issuer_url("http://id.example.com", &insecure).is_ok());
        for raw in ["ftp://id.example.com", "file:///etc/passwd", "id.example.com"] {
            assert!(
                matches!(
                    validate_issuer_url(raw, &policy()),
                    Err(MigrationError::InvalidIssuer(_))
                ),
                "{raw}"
            );
        }
        let smuggled = validate_issuer_url("https://user:hunter2@id.example.com", &policy())
            .expect_err("userinfo must be refused");
        let rendered = smuggled.to_string();
        assert!(
            !rendered.contains("hunter2") && !rendered.contains("user@"),
            "credential leaked in {rendered}"
        );
        assert!(matches!(
            validate_issuer_url("https://id.example.com/?client_secret=s3cret", &policy()),
            Err(MigrationError::InvalidIssuer(_))
        ));
        assert!(matches!(
            validate_issuer_url("https://id.example.com/#frag", &policy()),
            Err(MigrationError::InvalidIssuer(_))
        ));
    }

    #[test]
    fn normalization_equates_spelling_variants() {
        let a = Url::parse("https://IDP.example.com/realm/").expect("url");
        let b = Url::parse("https://idp.example.com/realm").expect("url");
        assert_eq!(normalize_issuer(&a), normalize_issuer(&b));
        assert_eq!(
            normalize_issuer_str("https://idp.example.com/"),
            "https://idp.example.com"
        );
        assert_eq!(normalize_issuer_str("legacy idp"), "legacy idp");
    }

    #[test]
    fn wellknown_joins_paths_once() {
        let base = Url::parse("https://id.example.com/realms/main/").expect("url");
        assert_eq!(
            wellknown_url(&base)
                .expect("wellknown")
                .as_str(),
            "https://id.example.com/realms/main/.well-known/openid-configuration"
        );
        let root = Url::parse("https://id.example.com/").expect("url");
        assert_eq!(
            wellknown_url(&root).expect("wellknown").as_str(),
            "https://id.example.com/.well-known/openid-configuration"
        );
    }

    // -- SSRF boundary (literal hosts only: no DNS in tests) -------------------

    #[tokio::test]
    async fn dial_guard_refuses_dangerous_hosts_even_opted_in() {
        for blocked in [
            "https://127.0.0.1/.well-known/openid-configuration",
            "https://169.254.169.254/.well-known/openid-configuration",
            "https://0.0.0.0/.well-known/openid-configuration",
            "https://[::1]/.well-known/openid-configuration",
        ] {
            let url = Url::parse(blocked).expect("url");
            let error = PinnedDiscoveryFetcher::validated_client(&url, true)
                .await
                .expect_err("always-blocked literals refuse even opted-in");
            assert!(error.contains("blocked"), "{blocked}: {error}");
        }
        // Private ranges need (and get) the opt-in, same posture as the
        // provider dials; the client is built here, nothing is dialed.
        let private =
            Url::parse("https://10.0.0.5/.well-known/openid-configuration").expect("url");
        PinnedDiscoveryFetcher::validated_client(&private, true)
            .await
            .expect("private opted-in");
        let error = PinnedDiscoveryFetcher::validated_client(&private, false)
            .await
            .expect_err("private refuses by default");
        assert!(error.contains("blocked"), "{error}");
    }

    // -- discovery document validation -----------------------------------------

    #[tokio::test]
    async fn discovery_accepts_matching_document() {
        let fetcher = scripted(vec![Ok(document("https://id.example.com/realm/main"))]);
        let discovered =
            discover_issuer("https://id.example.com/realm/main/", &fetcher, &policy())
                .await
                .expect("discovery");
        assert_eq!(discovered.issuer, "https://id.example.com/realm/main");
        assert!(discovered.userinfo_endpoint.is_none());
    }

    #[tokio::test]
    async fn discovery_refuses_mismatched_asserted_issuer() {
        let fetcher = scripted(vec![Ok(document("https://evil.example.com/other"))]);
        let error = discover_issuer("https://id.example.com/realm/main", &fetcher, &policy())
            .await
            .expect_err("mismatch must refuse");
        assert!(matches!(error, MigrationError::DiscoveryDocument(_, _)), "{error}");
    }

    #[tokio::test]
    async fn discovery_refuses_credential_carrying_endpoints_and_missing_fields() {
        let mut smuggled = document("https://id.example.com");
        smuggled["jwks_uri"] = json!("https://keys:s3cret@id.example.com/jwks");
        let fetcher = scripted(vec![Ok(smuggled)]);
        let error = discover_issuer("https://id.example.com", &fetcher, &policy())
            .await
            .expect_err("userinfo endpoint refuses");
        assert!(!error.to_string().contains("s3cret"), "{error}");

        let mut missing = document("https://id.example.com");
        missing
            .as_object_mut()
            .expect("map")
            .remove("subject_types_supported");
        let fetcher = scripted(vec![Ok(missing)]);
        assert!(matches!(
            discover_issuer("https://id.example.com", &fetcher, &policy())
                .await
                .expect_err("subject types are required"),
            MigrationError::DiscoveryDocument(_, _)
        ));

        let mut insecure = document("https://id.example.com");
        insecure["token_endpoint"] = json!("http://id.example.com/token");
        let fetcher = scripted(vec![Ok(insecure)]);
        assert!(matches!(
            discover_issuer("https://id.example.com", &fetcher, &policy())
                .await
                .expect_err("http endpoint refuses"),
            MigrationError::DiscoveryDocument(_, _)
        ));
    }

    #[tokio::test]
    async fn discovery_surfaces_transport_refusal() {
        let fetcher =
            scripted(vec![Err("resolved address 169.254.169.254 is blocked".to_owned())]);
        let error = discover_issuer("https://id.example.com", &fetcher, &policy())
            .await
            .expect_err("dial refusal surfaces");
        assert!(matches!(error, MigrationError::Discovery(_)), "{error}");
    }

    // -- subject continuity -----------------------------------------------------

    fn discovered_with(issuer: &str, jwks: &str, sector: Option<&str>) -> DiscoveredIssuer {
        DiscoveredIssuer {
            issuer: issuer.to_owned(),
            authorization_endpoint: format!("{issuer}/authorize"),
            token_endpoint: format!("{issuer}/token"),
            jwks_uri: jwks.to_owned(),
            userinfo_endpoint: None,
            subject_types_supported: vec!["pairwise".to_owned(), "public".to_owned()],
            sector_identifier_uri: sector.map(str::to_owned),
        }
    }

    #[test]
    fn continuity_same_keys_and_shared_sector_pass_public_and_sector_changes_refuse() {
        let old = discovered_with(
            "https://old.example.com",
            "https://keys.example.com/jwks",
            None,
        );
        let renamed = discovered_with(
            "https://new.example.com",
            "https://keys.example.com/jwks",
            None,
        );
        assert_eq!(
            assess_subject_continuity(&old, &renamed),
            SubjectContinuity::SameSigningKeys
        );

        let anchored_old = discovered_with(
            "https://old.example.com",
            "https://old.example.com/jwks",
            Some("https://tenant.example.com/sector.json"),
        );
        let anchored_new = discovered_with(
            "https://new.example.com",
            "https://new.example.com/jwks",
            Some("https://tenant.example.com/sector.json"),
        );
        assert!(matches!(
            assess_subject_continuity(&anchored_old, &anchored_new),
            SubjectContinuity::PairwiseAnchorStable { .. }
        ));

        let mut public_renamed = renamed.clone();
        public_renamed.subject_types_supported = vec!["public".to_owned()];
        assert!(matches!(
            assess_subject_continuity(&old, &public_renamed),
            SubjectContinuity::Unverified { .. }
        ));

        let drifted_sector = discovered_with(
            "https://new.example.com",
            "https://new.example.com/jwks",
            Some("https://elsewhere.example.com/sector.json"),
        );
        assert!(matches!(
            assess_subject_continuity(&anchored_old, &drifted_sector),
            SubjectContinuity::Unverified { .. }
        ));
    }

    // -- analysis grouping -------------------------------------------------------

    #[test]
    fn analysis_groups_stale_and_current_and_reports_edges() {
        let alice = (Uuid::now_v7(), "alice");
        let bob = (Uuid::now_v7(), "bob");
        let carol = (Uuid::now_v7(), "carol");
        let snapshot = IdentitySnapshot {
            links: vec![
                link(alice, "https://old.example.com/realm", "sub-alice"),
                link(bob, "https://old.example.com/realm/", "sub-bob"),
                link(carol, "https://id.example.com", "sub-carol"),
                link(bob, "https://old.example.com/realm", ""),
            ],
            orphan_identity_rows: 2,
        };
        let report = analyze(&snapshot, Some("https://id.example.com/"), Utc::now());
        assert_eq!(report.orphan_identity_rows, 2);
        assert_eq!(report.groups.len(), 2);
        let stale = &report.groups[0];
        assert_eq!(stale.state, IssuerState::Stale);
        assert_eq!(stale.issuer, "https://old.example.com/realm");
        assert_eq!(stale.identity_rows, 3);
        assert_eq!(stale.accounts, 2);
        assert!(
            stale
                .members
                .iter()
                .any(|member| member.username == "bob" && !member.has_provider_subject)
        );
        let current = &report.groups[1];
        assert_eq!(current.state, IssuerState::Current);
        assert_eq!(current.members.len(), 1);

        let unconfigured = analyze(&snapshot, None, Utc::now());
        assert!(
            unconfigured
                .groups
                .iter()
                .all(|group| group.state == IssuerState::Unset)
        );
    }

    #[test]
    fn rendered_output_and_json_carry_no_credential_columns() {
        let alice = (Uuid::now_v7(), "alice");
        let snapshot = IdentitySnapshot {
            links: vec![link(alice, "https://old.example.com", "sub-a")],
            orphan_identity_rows: 0,
        };
        let report = analyze(&snapshot, Some("https://id.example.com"), Utc::now());
        let rendered = render_analysis(&report, true);
        assert!(rendered.starts_with("DRY RUN"));
        assert!(rendered.contains("[STALE]"));
        let json = serde_json::to_value(&report).expect("json");
        let text = json.to_string();
        for forbidden in [
            "oauth_access_token",
            "oauth_refresh_token",
            "client_secret",
            "\"claims\"",
        ] {
            assert!(!text.contains(forbidden), "projection leaked {forbidden}");
        }
    }

    // -- planning: dry-run default + refusals ------------------------------------

    fn request_for(previous: &str, target: &str, confirm: Option<&str>) -> RecoveryRequest {
        RecoveryRequest {
            actor: actor(),
            previous_issuer: previous.to_owned(),
            target_issuer: target.to_owned(),
            confirm_issuer: confirm.map(str::to_owned),
            configured_issuer: Some(target.to_owned()),
            continuity: SubjectContinuity::SameSigningKeys,
            policy: policy(),
        }
    }

    fn stale_snapshot() -> IdentitySnapshot {
        IdentitySnapshot {
            links: vec![link(
                (Uuid::nil(), "alice"),
                "https://old.example.com",
                "sub-alice",
            )],
            orphan_identity_rows: 0,
        }
    }

    #[test]
    fn planning_refuses_without_confirmation_and_on_mismatch() {
        let snapshot = stale_snapshot();
        let unconfirmed = plan_recovery(
            &snapshot,
            &request_for("https://old.example.com", "https://id.example.com", None),
        )
        .expect_err("dry-run default: no confirmation, no plan");
        assert!(
            matches!(unconfirmed, MigrationError::ConfirmationRequired(ref expected)
                if expected == "https://id.example.com"),
            "{unconfirmed}"
        );
        assert!(matches!(
            plan_recovery(
                &snapshot,
                &request_for(
                    "https://old.example.com",
                    "https://id.example.com",
                    Some("https://attacker.example.com")
                ),
            )
            .expect_err("wrong confirmation refuses"),
            MigrationError::ConfirmationMismatch(_)
        ));
        // A spelling-variant confirmation still means the same target.
        let planned = plan_recovery(
            &snapshot,
            &request_for(
                "https://old.example.com",
                "https://id.example.com",
                Some("https://id.example.com/"),
            ),
        )
        .expect("canonical confirmation accepts");
        assert_eq!(planned.rows.len(), 1);
        assert!(
            planned
                .target_issuer_variants
                .contains(&"https://id.example.com".to_owned())
        );
    }

    #[test]
    fn planning_refuses_unverified_continuity_wrong_target_and_noop() {
        let snapshot = stale_snapshot();
        let mut unverified = request_for(
            "https://old.example.com",
            "https://id.example.com",
            Some("https://id.example.com"),
        );
        unverified.continuity = SubjectContinuity::Unverified {
            reasons: vec!["providers differ".to_owned()],
        };
        let error = plan_recovery(&snapshot, &unverified)
            .expect_err("unverified continuity refuses");
        assert!(
            matches!(error, MigrationError::ContinuityUnverified { .. }),
            "{error}"
        );

        let mut wrong_target = request_for(
            "https://old.example.com",
            "https://other.example.com",
            Some("https://other.example.com"),
        );
        // The deployment's configured issuer stays the real one: migrating
        // onto any *other* issuer would re-break the population.
        wrong_target.configured_issuer = Some("https://id.example.com".to_owned());
        assert!(matches!(
            plan_recovery(&snapshot, &wrong_target).expect_err("target must be configured"),
            MigrationError::TargetNotConfigured(_)
        ));

        let same = request_for(
            "https://old.example.com",
            "https://old.example.com",
            Some("https://old.example.com"),
        );
        assert!(matches!(
            plan_recovery(&snapshot, &same).expect_err("noop refuses"),
            MigrationError::NoopPlan
        ));

        let absent = request_for(
            "https://nowhere.example.com",
            "https://id.example.com",
            Some("https://id.example.com"),
        );
        assert!(matches!(
            plan_recovery(&snapshot, &absent).expect_err("nothing to migrate"),
            MigrationError::NoStaleLinks(_)
        ));
    }

    #[test]
    fn planning_routes_edge_populations_instead_of_writing_them() {
        let grace = (Uuid::now_v7(), "grace");
        let alice = (Uuid::now_v7(), "alice");
        let bob = (Uuid::now_v7(), "bob");
        let carol = (Uuid::now_v7(), "carol");
        let dave = (Uuid::now_v7(), "dave");
        let erin = (Uuid::now_v7(), "erin");
        let mut snapshot = IdentitySnapshot {
            links: vec![
                // Grace: plain relink.
                link(grace, "https://old.example.com", "sub-grace"),
                // Alice: mid-migration — she already holds her own subject
                // under the target (idempotent skip, not a collision).
                link(alice, "https://old.example.com", "sub-alice"),
                link(alice, "https://id.example.com", "sub-alice"),
                // Bob holds two distinct subjects: manual review.
                link(bob, "https://old.example.com", "sub-bob-old"),
                link(bob, "https://elsewhere.example.com", "sub-bob-other"),
                // Dave's subject belongs to carol under the target: a
                // collision (dave is routed; carol is untouched).
                link(dave, "https://old.example.com", "sub-clash"),
                link(carol, "https://id.example.com", "sub-clash"),
            ],
            orphan_identity_rows: 0,
        };
        // Erin's row has no subject but she can prove a password.
        snapshot.links.push(link(erin, "https://old.example.com", ""));
        // Frank's row has no subject and no password login: owner-initiated
        // conversion only.
        let frank = (Uuid::now_v7(), "frank");
        let mut frank_row = link(frank, "https://old.example.com", "");
        frank_row.can_verify_conversion = false;
        snapshot.links.push(frank_row);
        let plan = plan_recovery(
            &snapshot,
            &request_for(
                "https://old.example.com",
                "https://id.example.com",
                Some("https://id.example.com"),
            ),
        )
        .expect("plan");
        assert_eq!(plan.rows.len(), 1);
        assert_eq!(plan.rows[0].username, "grace");
        assert_eq!(plan.already_current_accounts, 1);
        let routes: Vec<(Uuid, RecoveryRoute)> = plan
            .routed
            .iter()
            .map(|entry| (entry.user_id, entry.route))
            .collect();
        assert!(routes.contains(&(bob.0, RecoveryRoute::ManualReview)));
        assert!(routes.contains(&(dave.0, RecoveryRoute::ManualReview)));
        assert!(routes.contains(&(erin.0, RecoveryRoute::VerifiedConversion)));
        assert!(routes.contains(&(frank.0, RecoveryRoute::ConversionNeedsOwner)));
        assert!(!routes.iter().any(|(user, _)| *user == carol.0));
        assert!(!routes.iter().any(|(user, _)| *user == alice.0));
        let rendered = render_plan(&plan);
        assert!(rendered.contains("manual-review"));
        assert!(rendered.contains("verified-conversion"));
        assert!(rendered.contains("conversion-needs-owner"));
        assert!(rendered.contains("already hold the subject"));
    }

    #[test]
    fn idempotent_replan_after_apply_refuses_no_stale_links() {
        let alice = (Uuid::now_v7(), "alice");
        let snapshot = IdentitySnapshot {
            links: vec![link(alice, "https://old.example.com", "sub-alice")],
            orphan_identity_rows: 0,
        };
        let plan = plan_recovery(
            &snapshot,
            &request_for(
                "https://old.example.com",
                "https://id.example.com",
                Some("https://id.example.com"),
            ),
        )
        .expect("first plan");
        assert_eq!(plan.rows.len(), 1);
        let after = IdentitySnapshot {
            links: vec![link(alice, "https://id.example.com", "sub-alice")],
            orphan_identity_rows: 0,
        };
        assert!(matches!(
            plan_recovery(
                &after,
                &request_for(
                    "https://old.example.com",
                    "https://id.example.com",
                    Some("https://id.example.com"),
                ),
            )
            .expect_err("second run sees no stale links"),
            MigrationError::NoStaleLinks(_)
        ));
    }

    // -- in-memory apply: success, rollback, tokens, audit ------------------------

    fn seeded_identity(user: (Uuid, &str), issuer: &str, subject: &str) -> SeededIdentity {
        SeededIdentity {
            identity_id: Uuid::now_v7(),
            user_id: user.0,
            username: user.1.to_owned(),
            email: format!("{}@example.com", user.1),
            status: UserStatus::Active,
            can_verify_conversion: true,
            issuer: issuer.to_owned(),
            external_id: subject.to_owned(),
            linked_at: Utc::now(),
            tokens_present: true,
        }
    }

    async fn planned_for(
        store: &InMemoryIssuerMigrationStore,
        actor: MigrationActor,
    ) -> RelinkPlan {
        let snapshot = store.list_identity_links().await.expect("snapshot");
        let request = RecoveryRequest {
            actor,
            previous_issuer: "https://old.example.com".to_owned(),
            target_issuer: "https://id.example.com".to_owned(),
            confirm_issuer: Some("https://id.example.com".to_owned()),
            configured_issuer: Some("https://id.example.com".to_owned()),
            continuity: SubjectContinuity::SameSigningKeys,
            policy: policy(),
        };
        plan_recovery(&snapshot, &request).expect("plan")
    }

    #[tokio::test]
    async fn apply_moves_rows_clears_tokens_and_keeps_sessions() {
        let alice = (Uuid::now_v7(), "alice");
        let store = InMemoryIssuerMigrationStore::new();
        store.seed(seeded_identity(alice, "https://old.example.com", "sub-alice"));
        let plan = planned_for(&store, actor()).await;
        let outcome = store.apply_relink(&plan).await.expect("apply");
        assert_eq!(outcome.migrated_identities, 1);
        assert_eq!(outcome.provider_token_rows_cleared, 1);
        assert_eq!(outcome.sessions_revoked, 0);
        assert_eq!(store.mutations(), 1);
        let after = store.list_identity_links().await.expect("after");
        assert_eq!(after.links[0].issuer, "https://id.example.com");
        assert_eq!(after.links[0].external_id, "sub-alice");
        let rendered = render_outcome(&plan, &outcome);
        assert!(rendered.contains("no sessions revoked"), "{rendered}");
    }

    #[tokio::test]
    async fn apply_rolls_back_when_the_audit_recorder_fails() {
        struct FailingAudit;
        #[async_trait]
        impl crate::audit::AuditStore for FailingAudit {
            async fn record(&self, _event: &AuditEvent) -> Result<(), crate::audit::AuditError> {
                Err(crate::audit::AuditError::Store("forced failure".to_owned()))
            }
        }
        let alice = (Uuid::now_v7(), "alice");
        let store = InMemoryIssuerMigrationStore::new().with_audit(Arc::new(
            AuditRecorder::new(Arc::new(FailingAudit)).without_exporters(),
        ));
        store.seed(seeded_identity(alice, "https://old.example.com", "sub-alice"));
        let plan = planned_for(&store, actor()).await;
        let error = store
            .apply_relink(&plan)
            .await
            .expect_err("audit failure must roll back");
        assert!(matches!(error, MigrationError::Audit(_)), "{error}");
        let after = store.list_identity_links().await.expect("after");
        assert_eq!(after.links[0].issuer, "https://old.example.com");
        assert_eq!(store.mutations(), 0, "rollback must restore zero mutations");
    }

    #[tokio::test]
    async fn apply_records_per_user_and_batch_audit_events() {
        let memory = Arc::new(crate::audit::InMemoryStore::new());
        let recorder = Arc::new(
            AuditRecorder::new(memory.clone() as Arc<dyn crate::audit::AuditStore>)
                .without_exporters(),
        );
        let alice = (Uuid::now_v7(), "alice");
        let store = InMemoryIssuerMigrationStore::new().with_audit(recorder);
        store.seed(seeded_identity(alice, "https://old.example.com", "sub-alice"));
        let plan = planned_for(&store, actor()).await;
        store.apply_relink(&plan).await.expect("apply");
        let events = memory.events();
        assert_eq!(events.len(), 2, "one user row plus the batch summary");
        assert!(
            events
                .iter()
                .any(|event| event.resource_type == AuditResourceType::User),
        );
        assert!(events.iter().any(|event| matches!(
            &event.resource_type,
            AuditResourceType::Other(kind) if kind == MIGRATION_RESOURCE_TYPE
        )));
        let text = format!("{events:?}");
        for forbidden in ["oauth_access_token", "client_secret"] {
            assert!(!text.contains(forbidden), "audit leaked {forbidden}");
        }
    }

    #[tokio::test]
    async fn apply_refuses_unauthorized_actors_and_drifted_rows() {
        let alice = (Uuid::now_v7(), "alice");
        let authorized = Uuid::now_v7();
        let store = InMemoryIssuerMigrationStore::new().with_authorized_actors([authorized].into());
        store.seed(seeded_identity(alice, "https://old.example.com", "sub-alice"));
        let stranger = actor();
        let plan = planned_for(&store, stranger).await;
        assert!(matches!(
            store.apply_relink(&plan).await.expect_err("stranger refuses"),
            MigrationError::NotAuthorized
        ));
        assert_eq!(store.mutations(), 0);

        let store = InMemoryIssuerMigrationStore::new();
        let seed = seeded_identity(alice, "https://old.example.com", "sub-alice");
        let identity_id = seed.identity_id;
        store.seed(seed);
        let plan = planned_for(&store, actor()).await;
        // Concurrent drift: the row moved under another issuer.
        {
            let mut state = store.state.lock().expect("lock");
            state.links.iter_mut().for_each(|row| {
                if row.identity_id == identity_id {
                    row.issuer = "https://third.example.com".to_owned();
                }
            });
        }
        assert!(matches!(
            store.apply_relink(&plan).await.expect_err("drift refuses"),
            MigrationError::StalePlan
        ));
        // The failed apply restored the pre-apply state, including the drift
        // (no partial writes on the way out).
        assert_eq!(store.mutations(), 0);
    }

    #[tokio::test]
    async fn apply_refuses_subject_collision_at_the_target_spelling_variant() {
        let alice = (Uuid::now_v7(), "alice");
        let carol = (Uuid::now_v7(), "carol");
        let store = InMemoryIssuerMigrationStore::new();
        store.seed(seeded_identity(alice, "https://old.example.com", "sub-clash"));
        let plan = planned_for(&store, actor()).await;
        assert_eq!(plan.rows.len(), 1);
        // The world moves between analysis and apply: carol links the same
        // subject under the target, stored with a trailing slash (a spelling
        // only the variants-aware guard catches).
        store.seed(seeded_identity(
            carol,
            "https://id.example.com/",
            "sub-clash",
        ));
        let error = store
            .apply_relink(&plan)
            .await
            .expect_err("collision refuses even at a variant spelling");
        assert!(
            matches!(error, MigrationError::SubjectCollision),
            "{error}"
        );
        assert_eq!(store.mutations(), 0);
        let after = store.list_identity_links().await.expect("after");
        assert_eq!(
            after
                .links
                .iter()
                .find(|row| row.user_id == alice.0)
                .expect("alice row")
                .issuer,
            "https://old.example.com",
            "collision must leave the stale row untouched"
        );
    }

    #[test]
    fn event_shapes_stay_credential_free() {
        let alice = (Uuid::now_v7(), "alice");
        let snapshot = IdentitySnapshot {
            links: vec![link(alice, "https://old.example.com", "sub-alice")],
            orphan_identity_rows: 0,
        };
        let request = request_for(
            "https://old.example.com",
            "https://id.example.com",
            Some("https://id.example.com"),
        );
        let plan = plan_recovery(&snapshot, &request).expect("plan");
        let row = &plan.rows[0];
        let event = user_relink_event(&plan, row);
        assert_eq!(event.diff.len(), 1);
        assert!(!event.diff["oidc_issuer"].secret);
        let outcome = RelinkOutcome {
            migrated_identities: 1,
            ..RelinkOutcome::default()
        };
        let summary = batch_event(&plan, &outcome);
        let rendered = format!("{event:?} {summary:?}");
        assert!(!rendered.contains("oauth_access_token"), "{rendered}");
        assert!(!rendered.contains("hunter2"));
    }

    #[test]
    fn unverified_continuity_rendering_is_honest_about_conversion() {
        let error = MigrationError::ContinuityUnverified {
            reasons: vec!["providers publish different keys".to_owned()],
        };
        let text = error.to_string();
        assert!(text.contains("oidc/convert"), "{text}");
    }
}
