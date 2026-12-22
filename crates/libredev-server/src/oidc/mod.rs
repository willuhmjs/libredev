//! OIDC relying party: `GET /api/v1/auth/oidc/login` and
//! `GET /api/v1/auth/oidc/callback` (spec 10 "OIDC RP flow").
//!
//! Wiring (one router line, added by HANDOFF, deliberately not done here so
//! this module lands as new files only):
//!
//! ```text
//! // in router::api_router_with_auth, after .merge(auth_routes(...)):
//! .merge(crate::oidc::oidc_routes_for(state, &auth).unwrap_or_default())
//! ```
//!
//! and `pub mod oidc;` in `lib.rs`. See the module tests for building the
//! service with a scripted provider in tests.
//!
//! Rate-limit hook points (documented per task):
//!
//! 1. The global per-caller limiter in [`crate::router::base_router`]
//!    (512/min default) already covers both endpoints.
//! 2. [`OidcService::check_login_rate`] / [`OidcService::check_callback_rate`]
//!    implement spec 10's dedicated 10/min/IP budget for begin+callback,
//!    keyed on the resolved [`crate::middleware::ClientIp`]. Handlers call
//!    them as the first statement.
//! 3. Authenticated user-ID keying (to stop shared-NAT pooling) can be added
//!    at the same two call sites; the callback has no session at check time,
//!    so IP is the only key until the identity resolves.

pub mod claims;
pub mod flow;
pub mod handlers;
pub mod provider;
pub mod store;

use std::{sync::Arc, time::Duration};

use url::Url;

use crate::{
    audit::AuditRecorder,
    authn::store::StoreHandle,
    middleware::RateLimiter,
    oidc::provider::{OpenidConnectProvider, ProviderError, ProviderSettings},
};

use self::{claims::ClaimConfig, flow::derive_flow_key, provider::OidcProvider, store::OidcStore};

/// Spec 10: "Rate limit: 10/min/IP on both endpoints."
pub const OIDC_RATE_LIMIT_PER_MINUTE: u32 = 10;

/// Callback path under `/api/v1`, used to derive the static redirect URI.
pub const CALLBACK_PATH: &str = "/api/v1/auth/oidc/callback";

/// Effective OIDC deployment settings: everything the flow needs, mapped
/// from [`libredev_config::OidcConfig`] (the config surface landed with the
/// config lane, so the map is total).
#[derive(Debug, Clone)]
pub struct OidcSettings {
    /// Provider settings (issuer/client/redirect/scopes).
    pub provider: ProviderSettings,
    /// Claim field mapping.
    pub claims: ClaimConfig,
    /// Email domain allowlist (`oidc.allowed_email_domains`).
    pub allowed_email_domains: Vec<String>,
    /// Auto-provision unknown identities (`oidc.allow_signups`; spec flag
    /// name `--oidc-auto-provision`).
    pub auto_provision: bool,
    /// `--oidc-ignore-email-verified` override. Must warn at boot
    /// ([`OidcSettings::log_warnings`]).
    pub ignore_email_verified: bool,
    /// Fetch userinfo for fields missing from the `id_token`.
    /// `--oidc-use-userinfo={never,auto,always}` (config HANDOFF).
    pub use_userinfo: UserinfoMode,
    /// HMAC key for the flow cookie (`oidc.flow_cookie_key`; when unset,
    /// derived from the client secret).
    pub flow_cookie_key: Vec<u8>,
}

/// `--oidc-use-userinfo` modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UserinfoMode {
    /// Never call the userinfo endpoint.
    Never,
    /// Call it only when the `id_token` lacks a mapped field.
    #[default]
    Auto,
    /// Always merge userinfo claims.
    Always,
}

impl OidcSettings {
    /// Build effective settings from the deployment config.
    ///
    /// The redirect URI is static: `oidc.redirect_url`, else derived from
    /// `access_url` + [`CALLBACK_PATH`]. No dynamic host allowlist exists by
    /// design (spec 10 explicitly skips Coder's).
    ///
    /// # Errors
    ///
    /// Returns [`ProviderError::Configuration`] when neither `redirect_url`
    /// nor a usable `access_url` is configured.
    pub fn from_deployment(
        oidc: &libredev_config::OidcConfig,
        access_url: Option<&Url>,
    ) -> Result<Self, ProviderError> {
        let redirect_url = match (oidc.redirect_url.as_deref(), access_url) {
            (Some(url), _) => url.to_owned(),
            (None, Some(access)) => {
                let mut url = access.clone();
                url.set_path(CALLBACK_PATH);
                url.to_string()
            }
            (None, None) => {
                return Err(ProviderError::Configuration(
                    "oidc requires oidc.redirect_url or access_url for the callback".to_owned(),
                ));
            }
        };
        if oidc.issuer.is_empty() || oidc.client_id.is_empty() {
            return Err(ProviderError::Configuration(
                "oidc.issuer and oidc.client_id are required".to_owned(),
            ));
        }
        Ok(Self {
            provider: ProviderSettings {
                issuer: oidc.issuer.clone(),
                client_id: oidc.client_id.clone(),
                client_secret: oidc.client_secret.reveal().to_owned(),
                redirect_url,
                scopes: oidc.scopes.clone(),
                prompt: oidc.prompt.clone(),
                offline_access: oidc.offline_access,
            },
            claims: ClaimConfig {
                username_field: oidc.username_field.clone(),
                email_field: oidc.email_field.clone(),
                name_field: oidc.name_field.clone(),
                group_field: oidc.group_field.clone(),
            },
            allowed_email_domains: oidc.allowed_email_domains.clone(),
            auto_provision: oidc.allow_signups,
            ignore_email_verified: oidc.ignore_email_verified,
            use_userinfo: match oidc.use_userinfo {
                libredev_config::OidcUserinfoMode::Never => UserinfoMode::Never,
                libredev_config::OidcUserinfoMode::Auto => UserinfoMode::Auto,
                libredev_config::OidcUserinfoMode::Always => UserinfoMode::Always,
            },
            // A dedicated flow key survives client-secret rotation; unset
            // derives from the secret and invalidates in-flight flows.
            flow_cookie_key: oidc.flow_cookie_key.as_ref().map_or_else(
                || derive_flow_key(oidc.client_secret.reveal().as_bytes()),
                |key| key.reveal().as_bytes().to_vec(),
            ),
        })
    }

    /// Boot-time warnings for weakened security paths (spec 10: the ignore
    /// flag "must print a warning at boot, like Coder's log warning").
    pub fn log_warnings(&self) {
        if self.ignore_email_verified {
            tracing::warn!(
                "oidc-ignore-email-verified is enabled: unverified provider email addresses \
                 will be accepted, allowing account takeover via unverified identity fields"
            );
        }
        if !self.auto_provision {
            tracing::info!(
                "oidc auto-provisioning is disabled: unknown identities will be refused until \
                 an admin binds them"
            );
        }
    }
}

/// Shared OIDC relying-party service: one per process, cloned cheaply.
#[derive(Clone)]
pub struct OidcService {
    inner: Arc<Inner>,
}

struct Inner {
    settings: OidcSettings,
    provider: Arc<dyn OidcProvider>,
    store: StoreHandle,
    identities: Arc<dyn OidcStore>,
    audit: Arc<AuditRecorder>,
    login_limiter: RateLimiter,
    callback_limiter: RateLimiter,
}

impl std::fmt::Debug for OidcService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("OidcService")
    }
}

impl OidcService {
    /// Production constructor: builds the `openidconnect`-backed provider.
    ///
    /// # Errors
    ///
    /// Propagates provider construction failures (see
    /// [`OpenidConnectProvider::new`]).
    pub fn new(
        settings: OidcSettings,
        store: StoreHandle,
        identities: Arc<dyn OidcStore>,
        audit: Arc<AuditRecorder>,
    ) -> Result<Self, ProviderError> {
        let provider = OpenidConnectProvider::new(settings.provider.clone())?;
        Ok(Self::with_provider(
            settings, provider, store, identities, audit,
        ))
    }

    /// Full constructor with an injected provider (tests inject a scripted
    /// mock; the durable wiring uses [`Self::new`]).
    #[must_use]
    pub fn with_provider(
        settings: OidcSettings,
        provider: impl OidcProvider + 'static,
        store: StoreHandle,
        identities: Arc<dyn OidcStore>,
        audit: Arc<AuditRecorder>,
    ) -> Self {
        settings.log_warnings();
        Self {
            inner: Arc::new(Inner {
                settings,
                provider: Arc::new(provider),
                store,
                identities,
                audit,
                login_limiter: RateLimiter::per_minute(OIDC_RATE_LIMIT_PER_MINUTE),
                callback_limiter: RateLimiter::per_minute(OIDC_RATE_LIMIT_PER_MINUTE),
            }),
        }
    }

    #[must_use]
    pub fn settings(&self) -> &OidcSettings {
        &self.inner.settings
    }

    #[must_use]
    pub fn provider(&self) -> &Arc<dyn OidcProvider> {
        &self.inner.provider
    }

    #[must_use]
    pub fn store(&self) -> &StoreHandle {
        &self.inner.store
    }

    #[must_use]
    pub fn identities(&self) -> &Arc<dyn OidcStore> {
        &self.inner.identities
    }

    #[must_use]
    pub fn audit(&self) -> &Arc<AuditRecorder> {
        &self.inner.audit
    }

    /// Rate-limit hook: 10/min/IP for `GET /auth/oidc/login`.
    ///
    /// # Errors
    ///
    /// Rate-limit error once the caller spends its window budget.
    pub fn check_login_rate(&self, key: &str) -> Result<(), Duration> {
        self.inner.login_limiter.check(key)
    }

    /// Rate-limit hook: 10/min/IP for `GET /auth/oidc/callback` (state- and
    /// nonce-guessing throttle, spec 10).
    ///
    /// # Errors
    ///
    /// Rate-limit error once the caller spends its window budget.
    pub fn check_callback_rate(&self, key: &str) -> Result<(), Duration> {
        self.inner.callback_limiter.check(key)
    }
}

pub use handlers::{oidc_routes, oidc_routes_for};
