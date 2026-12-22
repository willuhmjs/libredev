//! Secret redaction helpers.
//!
//! Secrets never reach logs or error details: [`SecretString`] hides itself in
//! `Debug`/`Display` and zeroes its memory on drop; [`scrub_tokens`] redacts
//! any `ldv_` token that leaked into free-form text (spec 17 section 2.5).
//!
//! The rules are named constants ([`REDACTED`], [`SENSITIVE_EXACT`],
//! [`SENSITIVE_SUFFIXES`]) so every redaction point in the workspace (the
//! logging layer in [`crate::logging`], CSP report clipping in the server,
//! support dumps) shares one canonical list, per spec 17 section 2.1:
//! "nothing secrets-bearing (no tokens, no connection strings) reaches
//! `detail`".

use std::fmt;

use zeroize::Zeroizing;

/// Replacement written wherever a secret was removed.
pub const REDACTED: &str = "[redacted]";

/// Field names that are secrets verbatim (compared after normalization:
/// lowercased, `-` folded to `_`).
pub const SENSITIVE_EXACT: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "tokens",
    "psk",
    "key",
    "private_key",
    "api_key",
    "apikey",
    "authorization",
    "proxy_authorization",
    "cookie",
    "set_cookie",
    "credential",
    "credentials",
    "setup_token",
    "session_token",
    "refresh_token",
    "access_token",
    "id_token",
    "client_secret",
    "csrf_token",
    "totp",
    "backup_code",
    "connection_string",
    "database_url",
];

/// Suffixes that make any field sensitive (`smtp_password`, `flow_cookie_key`,
/// `provisioner_psk`, `oidc_client_secret`, ...). Conservative on purpose: a
/// false positive hides a harmless value, a false positive leak is an incident.
/// Note `*_key` also hides public keys; acceptable for log and error output.
pub const SENSITIVE_SUFFIXES: &[&str] = &[
    "_password",
    "_passwd",
    "_passphrase",
    "_secret",
    "_token",
    "_psk",
    "_key",
    "_apikey",
    "_api_key",
    "_credential",
    "_credentials",
    "_authorization",
    "_cookie",
];

/// Normalize a field name for rule matching: lowercase, `-` and `.` to `_`.
fn normalize(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '-' | '.' => '_',
            other => other.to_ascii_lowercase(),
        })
        .collect()
}

/// Whether a field/object key names a secret per [`SENSITIVE_EXACT`] or
/// [`SENSITIVE_SUFFIXES`].
#[must_use]
pub fn is_sensitive_field(name: &str) -> bool {
    let name = normalize(name);
    SENSITIVE_EXACT.contains(&name.as_str())
        || SENSITIVE_SUFFIXES
            .iter()
            .any(|suffix| name.ends_with(suffix))
}

/// A string secret that prints as `***` and zeroes its storage on drop.
///
/// The only way to read the contents is the deliberately noisy
/// [`SecretString::expose_secret`].
#[derive(Clone)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Store a new secret.
    #[must_use]
    pub fn new(secret: impl Into<String>) -> Self {
        Self(Zeroizing::new(secret.into()))
    }

    /// Read the secret. Call sites should stay rare and reviewable.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// Length of the hidden secret in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(\"***\")")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

/// Redact every `ldv_` token in free-form text, keeping the type segment so
/// support can still tell which token kind leaked (e.g. `ldv_at_[redacted]`).
///
/// Tokens are `ldv_<type>_<id12>_<secret43>` (spec 22 section 3.8); anything
/// from the `ldv_` prefix up to the next delimiter is replaced.
#[must_use]
pub fn scrub_tokens(text: &str) -> String {
    const PREFIX: &str = "ldv_";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find(PREFIX) {
        out.push_str(&rest[..idx]);
        let tail = &rest[idx + PREFIX.len()..];
        let kind_len = tail
            .find(|c: char| !c.is_ascii_alphanumeric())
            .unwrap_or(tail.len());
        let kind = &tail[..kind_len];
        if kind.is_empty() {
            out.push_str("[redacted]");
        } else {
            out.push_str(PREFIX);
            out.push_str(kind);
            out.push_str("_[redacted]");
        }
        // Skip token body: continue until a delimiter outside the token.
        let after_kind = &tail[kind_len..];
        let end = after_kind
            .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ',' || c == '}')
            .unwrap_or(after_kind.len());
        rest = &after_kind[end..];
    }
    out.push_str(rest);
    out
}

/// Redact `Authorization`-style credential material in free-form text:
/// a `bearer` or `basic` scheme word (case-insensitive, at a word boundary)
/// followed by a token run keeps the scheme and replaces the value with
/// [`REDACTED`].
///
/// Idempotent: scrubbing already-scrubbed text is a no-op.
#[must_use]
pub fn scrub_credentials(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut search = 0usize;
    while search < lower.len() {
        let bearer = lower[search..].find("bearer ");
        let basic = lower[search..].find("basic ");
        let first_scheme = || match (bearer, basic) {
            (None, None) => None,
            (Some(b), Some(x)) => Some(search + b.min(x)),
            (Some(b), None) => Some(search + b),
            (None, Some(x)) => Some(search + x),
        };
        let Some(at) = first_scheme() else {
            break;
        };
        let scheme_len = if lower[at..].starts_with("bearer ") {
            7
        } else {
            6
        };
        let boundary_ok = at == 0
            || bytes[at - 1].is_ascii_whitespace()
            || matches!(
                bytes[at - 1],
                b'"' | b'\'' | b'(' | b'[' | b'{' | b':' | b',' | b'='
            );
        let value_start = lower[at + scheme_len..]
            .find(|c: char| !c.is_whitespace())
            .map_or(lower.len(), |skip| at + scheme_len + skip);
        if !boundary_ok || value_start >= lower.len() {
            search = at + scheme_len;
            continue;
        }
        // Already-redacted value: skip it so scrubbing is idempotent.
        if lower[value_start..].starts_with(REDACTED) {
            search = value_start + REDACTED.len();
            continue;
        }
        let value_end = lower[value_start..]
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}' | ']'))
            .map_or(lower.len(), |e| value_start + e);
        out.push_str(&text[cursor..value_start]);
        out.push_str(REDACTED);
        cursor = value_end;
        search = value_end;
    }
    out.push_str(&text[cursor..]);
    out
}

/// Redact `user:password@host` credentials from URLs in free-form text
/// (postgres connection strings are the real case; spec 17 section 2.1 keeps
/// connection strings out of `detail`). The scheme, host, and path stay so
/// support can still diagnose routing; the userinfo is replaced with
/// [`REDACTED`]. Userinfo without a `:` (no password) is left alone, so
/// `https://host/path` and `git://` URLs are untouched.
#[must_use]
pub fn scrub_url_credentials(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut search = 0usize;
    while let Some(rel) = lower[search..].find("://") {
        let scheme_end = search + rel + 3;
        let run_end = lower[scheme_end..]
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}' | ']'))
            .map_or(lower.len(), |e| scheme_end + e);
        let userinfo = lower[scheme_end..run_end].find('@').map(|a| scheme_end + a);
        if let Some(at) = userinfo
            && lower[scheme_end..at].contains(':')
        {
            out.push_str(&text[cursor..scheme_end]);
            out.push_str(REDACTED);
            cursor = at;
        }
        search = run_end;
    }
    out.push_str(&text[cursor..]);
    out
}

/// Scrub every known secret shape out of free-form text: scheme credentials
/// and URL userinfo ([`scrub_credentials`], [`scrub_url_credentials`]) first,
/// then `ldv_` tokens ([`scrub_tokens`]). This is the single entry point the
/// logging layer uses on every string (spec 17 section 2.5).
#[must_use]
pub fn scrub_text(text: &str) -> String {
    scrub_tokens(&scrub_credentials(&scrub_url_credentials(text)))
}

/// Redact a JSON document in place: object values under sensitive keys
/// ([`is_sensitive_field`]) become [`REDACTED`], and every string anywhere is
/// run through [`scrub_text`] so tokens inside prose, URLs, or nested blobs
/// cannot escape. Used at the logging layer boundary and for support-dump
/// config (spec 17 section 2.5).
pub fn redact_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                if is_sensitive_field(key) {
                    if !child.is_null() {
                        *child = serde_json::Value::String(REDACTED.to_owned());
                    }
                } else {
                    redact_json(child);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                redact_json(item);
            }
        }
        serde_json::Value::String(text) => {
            let scrubbed = scrub_text(text);
            if scrubbed != *text {
                *text = scrubbed;
            }
        }
        _ => {}
    }
}

/// Owned, redacted clone of a JSON document. See [`redact_json`].
#[must_use]
pub fn redacted_json(value: &serde_json::Value) -> serde_json::Value {
    let mut copy = value.clone();
    redact_json(&mut copy);
    copy
}

/// `Debug` view of any value with secrets scrubbed, safe to embed in error
/// `detail` or log fields when the underlying type's `Debug` is untrustworthy
/// (spec 17 section 2.1: `detail` must carry no secrets).
#[must_use]
pub fn debug_redacted<T: fmt::Debug>(value: &T) -> String {
    scrub_text(&format!("{value:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_never_prints() {
        let secret = SecretString::new("ldv_pat_0123456789ab_abcdefghijklmnop");
        assert_eq!(format!("{secret:?}"), "SecretString(\"***\")");
        assert_eq!(format!("{secret}"), "***");
        assert!(!format!("{:?}", vec![secret.clone()]).contains("abcdefghijklmnop"));
        assert_eq!(
            secret.expose_secret(),
            "ldv_pat_0123456789ab_abcdefghijklmnop"
        );
        assert!(!secret.is_empty());
        assert_eq!(SecretString::from("x").len(), 1);
    }

    #[test]
    fn scrubber_redacts_tokens_keeps_kind() {
        assert_eq!(
            scrub_tokens("used token ldv_at_019a5f3e7d2c_abcdefghijklmnopqrstuvwxyz0123 to auth"),
            "used token ldv_at_[redacted] to auth"
        );
        assert_eq!(
            scrub_tokens(r#"{"token":"ldv_ag_0123456789ab_deadbeef","n":1}"#),
            r#"{"token":"ldv_ag_[redacted]","n":1}"#
        );
        assert_eq!(scrub_tokens("ldv_ bare"), "[redacted] bare");
        assert_eq!(scrub_tokens("nothing here"), "nothing here");
        assert_eq!(
            scrub_tokens("a ldv_pat_1_2 b ldv_ot_3_4 c"),
            "a ldv_pat_[redacted] b ldv_ot_[redacted] c"
        );
    }

    /// Every sensitive field-name shape the product actually uses, from
    /// libredev-config (`postgres.url`, `provisioner.psk`, `oidc.client_secret`,
    /// `smtp.password`, `initial_setup.setup_token`) plus header forms.
    const SENSITIVE_NAMES: &[&str] = &[
        "password",
        "Password",
        "smtp_password",
        "passwd",
        "secret",
        "client_secret",
        "oidc-client-secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "session_token",
        "setup_token",
        "psk",
        "provisioner_psk",
        "private_key",
        "tls_private_key",
        "api_key",
        "apikey",
        "key",
        "flow_cookie_key",
        "authorization",
        "Authorization",
        "cookie",
        "set-cookie",
        "connection_string",
        "database_url",
        "credential",
        "totp",
    ];

    /// Value shapes: plain prose, an `ldv_` token, base64 material, a PEM
    /// private key body, and a URL with embedded credentials.
    const SECRET_VALUE_SHAPES: &[(&str, &str)] = &[
        ("plain", "hunter2-super-secret"),
        (
            "ldv-token",
            "ldv_at_019a5f3e7d2c_abcdefghijklmnopqrstuvwxyz0123",
        ),
        ("base64", "c3VwZXItc2VjcmV0LW1hdGVyaWFsCg=="),
        (
            "pem",
            "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgqhki\\n-----END PRIVATE KEY-----",
        ),
        (
            "url",
            "postgres://admin:not-telling@db.internal:5432/libredev",
        ),
    ];

    /// Property-style table: for every (sensitive name, secret shape) pair,
    /// `redact_json` over flat/nested/array views must not leave the secret
    /// in output; for shapes with recognizable structure (`ldv_` tokens, URL
    /// credentials) the free-prose and `Debug` scrub paths must catch it too
    /// (spec 17 sections 2.1 and 2.5).
    #[test]
    fn every_sensitive_name_and_shape_is_replaced() {
        for &name in SENSITIVE_NAMES {
            for &(shape, secret) in SECRET_VALUE_SHAPES {
                let mut doc = serde_json::json!({
                    "flat": { name: secret },
                    "nested": [{ "deep": { name: secret } }],
                    "prose": { "message": format!("while loading {name} = {secret}, retrying") },
                });
                redact_json(&mut doc);
                let rendered = doc.to_string();
                let structured = matches!(shape, "ldv-token" | "url");
                if structured {
                    assert!(
                        !rendered.contains(secret),
                        "shape {shape} leaked anywhere: {rendered}"
                    );
                    let debug = debug_redacted(&format!("auth failed: {secret}"));
                    assert!(!debug.contains(secret), "Debug path leaked {name}/{shape}");
                }
                let flat = &doc["flat"][name];
                assert_eq!(flat, REDACTED, "field {name} shape {shape} not replaced");
                let nested = &doc["nested"][0]["deep"][name];
                assert_eq!(
                    nested, REDACTED,
                    "nested field {name} shape {shape} not replaced"
                );
            }
        }
    }

    #[test]
    fn sensitive_matching_is_normalized_and_prefixed() {
        for name in SENSITIVE_NAMES {
            assert!(is_sensitive_field(name), "{name} must be sensitive");
            assert!(
                is_sensitive_field(&name.to_uppercase()),
                "{name} must match case-insensitively"
            );
        }
        // Exact-ish and hyphen/dot normalized forms.
        assert!(is_sensitive_field("SMTP-PASSWORD"));
        assert!(is_sensitive_field("db.password"));
        // Non-secret field names must not be redacted (log contract fields).
        for ok in [
            "message",
            "level",
            "target",
            "timestamp",
            "request_id",
            "trace_id",
            "span_id",
            "client_session_id",
            "user_id",
            "user_email",
            "method",
            "route",
            "status",
            "duration_ms",
            "workspace_id",
        ] {
            assert!(!is_sensitive_field(ok), "{ok} must not be sensitive");
        }
    }

    #[test]
    fn credential_schemes_and_urls_are_scrubbed() {
        assert_eq!(
            scrub_credentials("Authorization: Bearer abc.def.ghi next"),
            "Authorization: Bearer [redacted] next"
        );
        assert_eq!(
            scrub_credentials(r#"header "basic  s3cret" failed"#),
            r#"header "basic  [redacted]" failed"#
        );
        assert_eq!(
            scrub_credentials("db url postgres://admin:pw@h/db"),
            "db url postgres://admin:pw@h/db",
            "scheme pass leaves URLs to the URL rule"
        );
        assert_eq!(
            scrub_url_credentials("db url postgres://admin:pw@h/db"),
            "db url postgres://[redacted]@h/db"
        );
        assert_eq!(
            scrub_url_credentials("https://host/path and ssh://git@h/r"),
            "https://host/path and ssh://git@h/r",
            "URLs without a password in userinfo stay intact"
        );
        assert_eq!(
            scrub_credentials("db url postgres://[redacted]@h/db"),
            "db url postgres://[redacted]@h/db"
        );
        assert_eq!(
            scrub_credentials("db url [redacted]"),
            "db url [redacted]",
            "scrubbing must be idempotent"
        );
        // Word-boundary discipline: "nonbearer" is not a scheme.
        assert_eq!(scrub_credentials("nonbearer keep"), "nonbearer keep");
        // scrub_text combines token and credential scrubbing.
        assert_eq!(
            scrub_text("Bearer ldv_at_0123456789ab_deadbeef"),
            "Bearer [redacted]"
        );
    }

    #[test]
    fn non_sensitive_json_is_preserved_but_token_prose_is_scrubbed() {
        let mut doc = serde_json::json!({
            "user": {"name": "ada", "user_id": "01J"},
            "note": "used ldv_at_0123456789ab_deadbeef to connect",
            "count": 3,
            "ok": true,
            "skip": null,
        });
        redact_json(&mut doc);
        assert_eq!(doc["user"]["name"], "ada");
        assert_eq!(doc["count"], 3);
        assert_eq!(doc["ok"], true);
        assert!(doc["skip"].is_null());
        assert_eq!(
            doc["note"], "used ldv_at_[redacted] to connect",
            "tokens inside nested strings must be scrubbed"
        );
        // The input document is untouched by redacted_json (clone helper).
        let source = serde_json::json!({"token": "ldv_at_1_2"});
        let _ = redacted_json(&source);
        assert_eq!(source["token"], "ldv_at_1_2");
    }

    #[test]
    fn sensitive_null_is_left_as_null() {
        // `None` secrets serialize as null and must stay null so schemas hold.
        let mut doc = serde_json::json!({"password": null, "psk": null});
        redact_json(&mut doc);
        assert!(doc["password"].is_null());
        assert!(doc["psk"].is_null());
    }
}
