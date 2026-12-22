//! Claim mapping and email policy for verified OIDC tokens (spec 10 "OIDC RP
//! flow" / Claims and Email bullets).
//!
//! All functions here are pure so the mapping table, precedence rules, and
//! fail-closed email policy are testable without an `IdP`. Dot-paths traverse
//! JSON objects only; array traversal is intentionally unsupported (no
//! configured field needs it).

use serde_json::Value;

/// Username collision policy from spec 10: base name plus up to 10 suffixed
/// alternatives before the login fails `409`.
pub const MAX_USERNAME_ATTEMPTS: usize = 10;

const USERNAME_MAX_LEN: usize = 64;

/// Configured claim field names (dot-paths into the merged claims document).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimConfig {
    /// Field carrying the username (config `oidc.username_field`).
    pub username_field: Option<String>,
    /// Field carrying the email address (config `oidc.email_field`).
    pub email_field: Option<String>,
    /// Field carrying the display name (config `oidc.name_field`, HANDOFF:
    /// not yet present in `libredev_config::OidcConfig`).
    pub name_field: Option<String>,
    /// Field carrying groups (config `oidc.group_field`).
    pub group_field: Option<String>,
}

/// Mapping/validation failures, all surfacing as user-refusable logins.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ClaimError {
    #[error("id_token is missing a stable subject (`sub`)")]
    MissingSubject,
    #[error("claims are missing a usable email address")]
    MissingEmail,
    #[error("email address failed domain policy")]
    EmailDomainDenied,
    #[error("provider did not assert a verified email address")]
    EmailUnverified,
}

/// Claims extracted from the merged document after policy checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedClaims {
    /// Stable provider subject; the identity key alongside the issuer.
    pub subject: String,
    /// Lowercased email address; guaranteed present and domain-approved.
    pub email: String,
    /// Raw (non-lowercased) name for profile mirroring.
    pub name: Option<String>,
    /// Sanitized username candidate (may still collide at the store).
    pub username: String,
    /// Group strings, when a group field is configured and present.
    pub groups: Vec<String>,
}

/// Look up a dotted claim path (`"user.username"`), returning the JSON value.
#[must_use]
pub fn claim_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = root;
    for segment in path.split('.') {
        current = current.get(segment)?;
    }
    if current.is_null() || current == &Value::String(String::new()) {
        None
    } else {
        Some(current)
    }
}

/// Coerce a claim value to a string. Strings pass through; numbers and bools
/// stringify (some `IdPs` send `email`-adjacent scalars loosely); a one-element
/// array unwraps.
#[must_use]
pub fn claim_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Array(items) if items.len() == 1 => items.first().and_then(claim_string),
        _ => None,
    }
}

/// Merge `id_token` claims with `userinfo` claims. The `id_token` is truth:
/// userinfo may only fill fields the `id_token` does not carry, never override
/// one that exists (spec 10 "Never let userinfo override an `id_token` field").
#[must_use]
pub fn merge_claims(id_token: &Value, userinfo: Option<&Value>) -> Value {
    let (Value::Object(base), Some(Value::Object(extra))) = (id_token.clone(), userinfo) else {
        return id_token.clone();
    };
    let mut merged = base.clone();
    for (key, value) in extra {
        merged.entry(key).or_insert(value.clone());
    }
    Value::Object(merged)
}

/// Coerce `email_verified` per spec: booleans pass, the exact strings
/// `"true"`/`"false"` (case-insensitive) and the numbers `1`/`0` coerce;
/// anything else is "uncoercable" and counts as unverified (fail-closed).
#[must_use]
pub fn coerce_email_verified(value: Option<&Value>) -> Option<bool> {
    match value? {
        Value::Bool(flag) => Some(*flag),
        Value::String(text) => match text.to_ascii_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        Value::Number(number) => number.as_i64().map(|n| n == 1),
        _ => None,
    }
}

/// Enforce the email policy and produce mapped claims from the merged claim
/// document.
///
/// Failures, in spec order: missing subject; missing email; unverified email
/// unless `ignore_email_verified` (a flagged override that must log a boot
/// warning, HANDOFF); domain allowlist (empty allowlist allows all).
pub fn extract_claims(
    claims: &Value,
    config: &ClaimConfig,
    allowed_email_domains: &[String],
    ignore_email_verified: bool,
) -> Result<MappedClaims, ClaimError> {
    let subject = claim_string(claims.get("sub").unwrap_or(&Value::Null))
        .ok_or(ClaimError::MissingSubject)?;
    let email_field = config.email_field.as_deref().unwrap_or("email");
    let email = claim_path(claims, email_field)
        .and_then(claim_string)
        .ok_or(ClaimError::MissingEmail)?
        .trim()
        .to_lowercase();
    if !is_plausible_email(&email) {
        return Err(ClaimError::MissingEmail);
    }
    let email_verified = coerce_email_verified(claims.get("email_verified"));
    if !ignore_email_verified && email_verified != Some(true) {
        return Err(ClaimError::EmailUnverified);
    }
    if !email_domain_allowed(&email, allowed_email_domains) {
        return Err(ClaimError::EmailDomainDenied);
    }
    let username = config
        .username_field
        .as_deref()
        .and_then(|field| claim_path(claims, field))
        .and_then(claim_string)
        .or_else(|| claims.get("preferred_username").and_then(claim_string));
    let username = normalize_username(username.as_deref(), &email);
    let name = config
        .name_field
        .as_deref()
        .and_then(|field| claim_path(claims, field))
        .and_then(claim_string);
    let groups = config
        .group_field
        .as_deref()
        .and_then(|field| claim_path(claims, field))
        .map_or_else(Vec::new, |value| match value {
            Value::Array(items) => items
                .iter()
                .filter_map(claim_string)
                .filter(|item| !item.trim().is_empty())
                .collect(),
            other => claim_string(other).into_iter().collect(),
        });
    Ok(MappedClaims {
        subject,
        email,
        name,
        username,
        groups,
    })
}

/// Whether `email`'s domain passes the optional allowlist (case-insensitive).
#[must_use]
pub fn email_domain_allowed(email: &str, allowed_domains: &[String]) -> bool {
    if allowed_domains.is_empty() {
        return true;
    }
    let Some((_, domain)) = email.split_once('@') else {
        return false;
    };
    allowed_domains
        .iter()
        .any(|allowed| allowed.trim().to_lowercase().trim_start_matches('@') == domain)
}

/// Minimal shape check (matches `authn::handlers::validate_identity` scope;
/// that helper is private, duplicated here by design since this module must
/// not modify it).
#[must_use]
pub fn is_plausible_email(email: &str) -> bool {
    email.len() <= 320
        && email.len() >= 3
        && email.contains('@')
        && !email.starts_with('@')
        && !email.ends_with('@')
        && !email.contains(' ')
}

/// Best-effort username from a claim or the email local-part: lowercased,
/// reduced to `[a-z0-9_-]`, capped at 64 chars, never empty.
#[must_use]
pub fn normalize_username(raw: Option<&str>, email: &str) -> String {
    let source = raw.unwrap_or(email.split('@').next().unwrap_or("user"));
    let cleaned: String = source
        .trim()
        .chars()
        .filter_map(|ch| {
            let lowered = ch.to_ascii_lowercase();
            matches!(lowered, 'a'..='z' | '0'..='9' | '-' | '_').then_some(lowered)
        })
        .take(USERNAME_MAX_LEN)
        .collect();
    if cleaned.is_empty() {
        "user".to_owned()
    } else {
        cleaned
    }
}

/// Username attempts for provisioning: the base name, then `base-<suffix>`
/// alternatives. Durable callers retry [`MAX_USERNAME_ATTEMPTS`] suffixed
/// attempts after a collision (spec 10: "collisions get suffixed usernames").
#[must_use]
pub fn candidate_usernames<I>(base: &str, suffixes: I) -> Vec<String>
where
    I: Iterator<Item = String>,
{
    std::iter::once(base.to_owned())
        .chain(
            suffixes
                .take(MAX_USERNAME_ATTEMPTS)
                .map(|suffix| format!("{base}-{suffix}")),
        )
        .collect()
}

/// Random lowercase-alphanumeric suffixes for username collision retries.
///
/// # Errors
///
/// Returns an error text when the operating-system entropy source fails.
pub fn random_suffixes(count: usize) -> Result<Vec<String>, String> {
    use crate::authn::tokens::rand_bytes;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let mut bytes = [0u8; 4];
        rand_bytes(&mut bytes).map_err(|error| error.to_string())?;
        let mut suffix = String::with_capacity(5);
        for byte in bytes {
            suffix.push((b'a' + byte % 26) as char);
        }
        out.push(suffix);
    }
    Ok(out)
}
