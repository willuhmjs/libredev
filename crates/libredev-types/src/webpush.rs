//! Web Push payloads (owner-scoped browser push surface).
//!
//! Wire definitions for the routes mounted by
//! `crates/libredev-server/src/webpush/routes.rs`:
//!
//! - `GET /notifications/webpush`: the public settings document — whether
//!   push is available and the public VAPID key, plus the caller's own
//!   readable CSRF proof when the request carried the cookie. This type
//!   structurally cannot carry the VAPID PRIVATE key: the server never
//!   emits it and unknown keys (a rogue `private_key` field) are dropped
//!   at decode, so re-serialization and `Debug` cannot leak it either.
//! - `POST`/`DELETE /users/{user}/webpush/subscription` and
//!   `POST /users/{user}/webpush/test`: subscription input documents and
//!   the bodyless test dispatch. All three answer `204` with no body, so
//!   no response DTO exists (delivery failures answer the spec 17
//!   envelope: `VALIDATION_FAILED` with a `subscription` field error,
//!   `FORBIDDEN` when the template is disabled, `UNAVAILABLE` when
//!   delivery is paused or a push endpoint is temporarily unreachable).
//!
//! `{user}` resolves like the rest of the user-addressed surface: `me`,
//! an id string, or a username (case-insensitive). Self-addressed writes
//! ride the `update_personal` credential scope plus the owner-scoped
//! self-service floor; foreign-addressed writes keep the generic `update`
//! scope plus ordinary-verb RBAC.

use serde::{Deserialize, Serialize};

/// `GET /notifications/webpush` response. `public_key` is the VAPID
/// application public key (absent when push is unconfigured); the private
/// half has no field on this type and never crosses this wire.
/// `csrf_token` is the caller's own readable double-submit proof
/// (returned only to an authenticated same-origin caller so a service
/// worker can rotate subscriptions) and is therefore redacted from
/// `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WebpushPublicConfig {
    pub enabled: bool,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub csrf_token: Option<String>,
}

impl std::fmt::Debug for WebpushPublicConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WebpushPublicConfig")
            .field("enabled", &self.enabled)
            .field("public_key", &self.public_key)
            .field("csrf_token", &self.csrf_token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// `POST /users/{user}/webpush/subscription` body: one browser push
/// subscription. The server validates with a real test push before
/// storing (a dead endpoint never lands). The endpoint URL is
/// credential-bearing (push services embed a secret in it) and both key
/// materials are secrets, so `Debug` redacts all three fields.
///
/// Canonical wire keys are `auth_key`/`p256dh_key`; the server also
/// accepts the browser `PushSubscription.toJSON()` aliases `auth` and
/// `p256dh` on input (modeled by [`WebpushSubscriptionInput::from_browser_json`]).
#[derive(Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WebpushSubscriptionInput {
    pub endpoint: String,
    pub auth_key: String,
    pub p256dh_key: String,
}

impl WebpushSubscriptionInput {
    #[must_use]
    pub fn new(
        endpoint: impl Into<String>,
        auth_key: impl Into<String>,
        p256dh_key: impl Into<String>,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            auth_key: auth_key.into(),
            p256dh_key: p256dh_key.into(),
        }
    }

    /// Decode the exact `PushSubscription.toJSON()` shape
    /// (`{"endpoint": …, "keys": {"auth": …, "p256dh": …}}`) into the
    /// canonical input.
    ///
    /// # Errors
    ///
    /// Returns the serde error when the browser JSON is malformed or a
    /// key is missing.
    pub fn from_browser_json(value: serde_json::Value) -> serde_json::Result<Self> {
        #[derive(Deserialize)]
        struct BrowserKeys {
            auth: String,
            p256dh: String,
        }

        #[derive(Deserialize)]
        struct BrowserJson {
            endpoint: String,
            keys: BrowserKeys,
        }

        let BrowserJson { endpoint, keys } = serde_json::from_value(value)?;
        Ok(Self {
            endpoint,
            auth_key: keys.auth,
            p256dh_key: keys.p256dh,
        })
    }
}

impl<'de> Deserialize<'de> for WebpushSubscriptionInput {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Wire {
            endpoint: String,
            #[serde(alias = "auth")]
            auth_key: String,
            #[serde(alias = "p256dh")]
            p256dh_key: String,
        }

        let wire = Wire::deserialize(deserializer)?;
        Ok(Self {
            endpoint: wire.endpoint,
            auth_key: wire.auth_key,
            p256dh_key: wire.p256dh_key,
        })
    }
}

impl std::fmt::Debug for WebpushSubscriptionInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WebpushSubscriptionInput")
            .field("endpoint", &"<redacted>")
            .field("auth_key", &"<redacted>")
            .field("p256dh_key", &"<redacted>")
            .finish()
    }
}

/// `DELETE /users/{user}/webpush/subscription` body: the endpoint is the
/// ownership/idempotency key; a foreign endpoint reads as not-found.
/// `Debug` redacts it (the endpoint URL carries a push-service secret).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WebpushSubscriptionDelete {
    pub endpoint: String,
}

impl WebpushSubscriptionDelete {
    #[must_use]
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
        }
    }
}

impl std::fmt::Debug for WebpushSubscriptionDelete {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WebpushSubscriptionDelete")
            .field("endpoint", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod wire_tests {
    use super::*;
    use serde_json::json;

    const ENDPOINT: &str = "https://push.example/secret-token-abc";

    #[test]
    fn public_config_returns_only_the_public_vapid_key() {
        let config: WebpushPublicConfig = serde_json::from_value(json!({
            "enabled": true,
            "public_key": "BPub-key-material",
            "csrf_token": "csrf-proof-marker",
        }))
        .expect("configured");
        assert!(config.enabled);
        assert_eq!(config.public_key.as_deref(), Some("BPub-key-material"));
        // A rogue body smuggling private key material drops the unknown
        // field at decode; nothing can re-serialize or Debug-print it.
        let rogue: WebpushPublicConfig = serde_json::from_value(json!({
            "enabled": true,
            "public_key": "BPub-key-material",
            "private_key": "MUST-NEVER-BE-READ",
        }))
        .expect("rogue keys dropped");
        let rendered = format!("{rogue:?}");
        assert!(!rendered.contains("MUST-NEVER-BE-READ"), "{rendered}");
        assert!(
            !serde_json::to_string(&rogue)
                .expect("serialize")
                .contains("MUST-NEVER-BE-READ")
        );
    }

    #[test]
    fn public_config_redacts_the_csrf_proof() {
        let config: WebpushPublicConfig = serde_json::from_value(json!({
            "enabled": true,
            "public_key": "BPub",
            "csrf_token": "csrf-proof-marker",
        }))
        .expect("configured");
        let rendered = format!("{config:?}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        assert!(!rendered.contains("csrf-proof-marker"), "{rendered}");
        assert!(rendered.contains("BPub"), "public key stays readable: {rendered}");
    }

    #[test]
    fn unavailable_push_omits_the_csrf_and_the_key() {
        let config: WebpushPublicConfig =
            serde_json::from_value(json!({"enabled": false})).expect("unconfigured");
        assert!(!config.enabled);
        assert_eq!(config.public_key, None);
        assert_eq!(config.csrf_token, None);
        // Re-serialization keeps the omitted-csrf convention (`skip`
        // equivalent: the field round-trips as null, never as an empty
        // proof).
        let value = serde_json::to_value(&config).expect("serialize");
        assert_eq!(value["enabled"], json!(false));
        assert!(value.get("public_key").is_none() || value["public_key"].is_null());
    }

    #[test]
    fn subscription_serializes_canonical_keys_and_accepts_browser_aliases() {
        let input = WebpushSubscriptionInput::new(ENDPOINT, "auth-secret", "p256dh-secret");
        assert_eq!(
            serde_json::to_value(&input).expect("serialize"),
            json!({"endpoint": ENDPOINT, "auth_key": "auth-secret", "p256dh_key": "p256dh-secret"})
        );
        // Server-accepted aliases decode to the same value.
        let aliased: WebpushSubscriptionInput = serde_json::from_value(json!({
            "endpoint": ENDPOINT, "auth": "auth-secret", "p256dh": "p256dh-secret",
        }))
        .expect("alias form");
        assert_eq!(aliased, input);
        // And the exact `PushSubscription.toJSON()` shape converts.
        let browser = WebpushSubscriptionInput::from_browser_json(json!({
            "endpoint": ENDPOINT, "keys": {"auth": "auth-secret", "p256dh": "p256dh-secret"},
        }))
        .expect("browser json");
        assert_eq!(browser, input);
        assert!(
            WebpushSubscriptionInput::from_browser_json(json!({"endpoint": ENDPOINT})).is_err(),
            "missing keys are an error, not empty secrets"
        );
    }

    #[test]
    fn subscription_debug_never_renders_endpoint_or_key_material() {
        let input = WebpushSubscriptionInput::new(ENDPOINT, "auth-secret", "p256dh-secret");
        let rendered = format!("{input:?}");
        for secret in [ENDPOINT, "auth-secret", "p256dh-secret"] {
            assert!(!rendered.contains(secret), "{secret} leaked: {rendered}");
        }
        let deleted = WebpushSubscriptionDelete::new(ENDPOINT);
        assert!(!format!("{deleted:?}").contains("secret-token"), "endpoint leaked");
        assert_eq!(
            serde_json::to_value(&deleted).expect("serialize"),
            json!({"endpoint": ENDPOINT})
        );
    }
}
