//! GitHub relying-party sign-in: `GET /api/v1/auth/github/login` and
//! `GET /api/v1/auth/github/callback`, the password-proved
//! `POST /api/v1/users/{user}/github/convert` conversion route, plus the
//! optional device authorization pair `GET|POST /api/v1/auth/github/device`.
//!
//! This is *sign-in* (an identity provider), deliberately distinct from
//! the external-auth lane's repository *linking* surface
//! (`/api/v1/external-auth/*`): separate routes, separate flow cookie,
//! separate `user_identities.method` value, and no shared runtime state.
//!
//! Identities are provisioned under `login_type = Oidc` — the existing
//! federated-login wire value (the `AuthMethod` enum is DB-constrained
//! and this lane adds no migration); audit events and identity rows
//! carry `login_type: "github"` + issuer to distinguish provenance. The
//! deployment MFA policy (`require_mfa = oidc`) therefore gates GitHub
//! logins exactly like OIDC ones.
//!
//! Rate-limit posture (mirrors the OIDC lane's budget): a dedicated
//! 10/min/IP for login, callback, and device begin; 60/min/IP for device
//! polls (a compliant poller at GitHub's default 5 s interval spends
//! 12/min, so honest clients have headroom while one IP cannot run the
//! provider up).

pub mod conversion;
pub mod flow;
pub mod handlers;
pub mod policy;
pub mod provider;
pub mod store;

use std::{sync::Arc, time::Duration};

use url::Url;

use crate::{audit::AuditRecorder, authn::store::StoreHandle, middleware::RateLimiter};

use self::{
    flow::{derive_device_key, derive_flow_key},
    policy::Gate,
    provider::{GithubEndpoints, GithubProvider, ProviderError},
    store::GithubIdentityStore,
};

/// Spec budget for the login/callback/device-begin endpoints.
pub const GITHUB_RATE_LIMIT_PER_MINUTE: u32 = 10;
/// Device polls are client-paced; the budget bounds per-IP provider load.
pub const DEVICE_POLL_RATE_LIMIT_PER_MINUTE: u32 = 60;

/// Callback path under `/api/v1`, used to derive the static redirect URI.
pub const CALLBACK_PATH: &str = "/api/v1/auth/github/callback";

/// The device-poll seal lives a little longer than GitHub's device code so
/// GitHub's own `expired_token` — not the seal — is the authoritative
/// expiry signal a poller sees at the boundary.
pub const DEVICE_SEAL_GRACE_SECS: i64 = 60;

/// Cap on simultaneously tracked burned device nonces. Entries expire with
/// the seal they came from (≤ 16 minutes), so this only guards against a
/// hostile begin-spam inflating the set; eviction is oldest-expiry-first.
const SPENT_NONCE_CAP: usize = 4096;
/// Bounded replay cache for conversion callbacks. Durable identity conflicts
/// remain the cross-replica guard; this cache makes same-process replay fail
/// before another provider exchange is attempted.
const SPENT_CONVERSION_CAP: usize = 4096;

/// Effective GitHub sign-in deployment settings, mapped from
/// [`libredev_config::GithubSigninConfig`] with every semantic rule
/// enforced (endpoint shape, redirect derivation, access posture).
#[derive(Clone)]
pub struct GithubAuthSettings {
    /// OAuth app client id.
    pub client_id: String,
    /// OAuth app client secret (kept out of every view).
    pub client_secret: String,
    /// Resolved provider endpoints (github.com or GHES).
    pub endpoints: GithubEndpoints,
    /// Static registered redirect URI.
    pub redirect_url: String,
    /// Org/team access posture.
    pub gate: Gate,
    /// Auto-provision unknown identities (`github_signin.allow_signups`).
    pub allow_signups: bool,
    /// Optional GitHub device authorization for headless clients.
    pub device_authorization: bool,
    /// MAC key for the browser flow cookie.
    pub flow_cookie_key: Vec<u8>,
    /// MAC key for the device-poll seals (domain-separated from the
    /// flow key so the two state kinds cannot cross).
    pub device_state_key: Vec<u8>,
}

impl GithubAuthSettings {
    /// Build effective settings from the deployment config section.
    ///
    /// # Errors
    ///
    /// [`ProviderError::Configuration`] for missing client credentials, a
    /// malformed enterprise base URL, an underivable redirect URI, a
    /// malformed team entry, or the fail-closed case: no access posture
    /// (`allow_everyone` unset with both allowlists empty).
    pub fn from_deployment(
        config: &libredev_config::GithubSigninConfig,
        access_url: Option<&Url>,
    ) -> Result<Self, ProviderError> {
        if config.client_id.trim().is_empty() || config.client_secret.reveal().is_empty() {
            return Err(ProviderError::Configuration(
                "github_signin requires client_id and client_secret".to_owned(),
            ));
        }
        let endpoints = match config.enterprise_base_url.as_deref() {
            Some(raw) => GithubEndpoints::from_enterprise_base(raw)?,
            None => GithubEndpoints::github_com(),
        };
        let redirect_url = match (config.redirect_url.as_deref(), access_url) {
            (Some(url), _) => url.to_owned(),
            (None, Some(access)) => {
                let mut url = access.clone();
                url.set_path(CALLBACK_PATH);
                url.to_string()
            }
            (None, None) => {
                return Err(ProviderError::Configuration(
                    "github_signin requires redirect_url or access_url for the callback".to_owned(),
                ));
            }
        };
        let gate = Gate {
            allow_everyone: config.allow_everyone,
            allowed_organizations: config
                .allowed_organizations
                .iter()
                .map(|org| org.trim().to_lowercase())
                .filter(|org| !org.is_empty())
                .collect(),
            allowed_teams: Gate::parse_teams(&config.allowed_teams)
                .map_err(ProviderError::Configuration)?,
        };
        if !gate.allow_everyone && gate.recognized_organizations().is_empty() {
            return Err(ProviderError::Configuration(
                "github_signin allows nobody: set allow_everyone, \
                 allowed_organizations, or allowed_teams"
                    .to_owned(),
            ));
        }
        let flow_cookie_key = config
            .flow_cookie_key
            .as_ref()
            .map(|key| key.reveal().to_string());
        Ok(Self {
            client_id: config.client_id.trim().to_owned(),
            client_secret: config.client_secret.reveal().to_owned(),
            endpoints,
            redirect_url,
            gate,
            allow_signups: config.allow_signups,
            device_authorization: config.device_authorization,
            flow_cookie_key: derive_flow_key(
                config.client_secret.reveal().as_bytes(),
                flow_cookie_key.as_deref(),
            ),
            device_state_key: derive_device_key(
                config.client_secret.reveal().as_bytes(),
                flow_cookie_key.as_deref(),
            ),
        })
    }

    /// Scopes effective for this deployment's posture (org lookups only
    /// when the gate needs them).
    #[must_use]
    pub fn scopes(&self) -> Vec<String> {
        provider::scopes_for(self.gate.requires_org_lookup())
    }

    /// Boot-time posture warnings for weakened security paths.
    pub fn log_warnings(&self) {
        if self.gate.allow_everyone {
            tracing::warn!(
                "github_signin.allow_everyone is enabled: any GitHub account with a verified \
                 primary email can create an account (subject to allow_signups)"
            );
        }
        if !self.allow_signups {
            tracing::info!(
                "github_signin auto-provisioning is disabled: unknown identities will be \
                 refused until an admin binds them"
            );
        }
    }
}

impl std::fmt::Debug for GithubAuthSettings {
    /// The client secret and both derived MAC keys never enter a debug
    /// view (spec 18 redaction posture for secret material).
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GithubAuthSettings")
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("endpoints", &self.endpoints)
            .field("redirect_url", &self.redirect_url)
            .field("gate", &self.gate)
            .field("allow_signups", &self.allow_signups)
            .field("device_authorization", &self.device_authorization)
            .finish_non_exhaustive()
    }
}

/// Shared GitHub sign-in service: one per process, cloned cheaply.
#[derive(Clone)]
pub struct GithubAuthService {
    inner: Arc<Inner>,
}

struct Inner {
    settings: GithubAuthSettings,
    provider: Arc<dyn GithubProvider>,
    store: StoreHandle,
    identities: Arc<dyn GithubIdentityStore>,
    audit: Arc<AuditRecorder>,
    /// Optional OIDC group-sync policy reused for verified GitHub conversion
    /// claims. Ordinary GitHub sign-in never consumes this policy.
    reconciliation: Option<crate::oidc::OidcSettings>,
    login_limiter: RateLimiter,
    callback_limiter: RateLimiter,
    device_begin_limiter: RateLimiter,
    device_poll_limiter: RateLimiter,
    /// Device-seal nonces already burned (nonce → seal expiry as Unix
    /// seconds). A burned nonce can never mint another session even if
    /// its (`device_code`, state) pair is replayed.
    spent_device_nonces: std::sync::Mutex<std::collections::HashMap<String, i64>>,
    /// Conversion state is burned before the authorization-code exchange so
    /// even a refused or interrupted callback cannot be replayed here.
    spent_conversion_states: std::sync::Mutex<std::collections::HashMap<String, i64>>,
}

impl std::fmt::Debug for GithubAuthService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("GithubAuthService")
    }
}

impl GithubAuthService {
    /// Production constructor: builds the `reqwest`-backed provider.
    ///
    /// # Errors
    ///
    /// Propagates provider construction failures (see
    /// [`provider::HttpGithubProvider::new`]).
    pub fn new(
        settings: GithubAuthSettings,
        store: StoreHandle,
        identities: Arc<dyn GithubIdentityStore>,
        audit: Arc<AuditRecorder>,
    ) -> Result<Self, ProviderError> {
        let provider = provider::HttpGithubProvider::new(
            settings.endpoints.clone(),
            settings.client_id.clone(),
            settings.client_secret.clone(),
            settings.redirect_url.clone(),
        )?;
        Ok(Self::with_provider(
            settings, provider, store, identities, audit,
        ))
    }

    /// Full constructor with an injected provider (tests script the
    /// trait; the durable wiring uses [`Self::new`]).
    #[must_use]
    pub fn with_provider(
        settings: GithubAuthSettings,
        provider: impl GithubProvider + 'static,
        store: StoreHandle,
        identities: Arc<dyn GithubIdentityStore>,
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
                reconciliation: None,
                login_limiter: RateLimiter::per_minute(GITHUB_RATE_LIMIT_PER_MINUTE),
                callback_limiter: RateLimiter::per_minute(GITHUB_RATE_LIMIT_PER_MINUTE),
                device_begin_limiter: RateLimiter::per_minute(GITHUB_RATE_LIMIT_PER_MINUTE),
                device_poll_limiter: RateLimiter::per_minute(DEVICE_POLL_RATE_LIMIT_PER_MINUTE),
                spent_device_nonces: std::sync::Mutex::new(std::collections::HashMap::new()),
                spent_conversion_states: std::sync::Mutex::new(std::collections::HashMap::new()),
            }),
        }
    }

    #[must_use]
    pub fn settings(&self) -> &GithubAuthSettings {
        &self.inner.settings
    }

    #[must_use]
    pub fn provider(&self) -> &Arc<dyn GithubProvider> {
        &self.inner.provider
    }

    #[must_use]
    pub fn store(&self) -> &StoreHandle {
        &self.inner.store
    }

    #[must_use]
    pub fn identities(&self) -> &Arc<dyn GithubIdentityStore> {
        &self.inner.identities
    }

    #[must_use]
    pub fn audit(&self) -> &Arc<AuditRecorder> {
        &self.inner.audit
    }

    /// Attach the existing OIDC reconciliation policy for conversion only.
    /// The builder is called on a freshly constructed service, before clones
    /// are shared with routes.
    #[must_use]
    pub fn with_reconciliation(mut self, settings: crate::oidc::OidcSettings) -> Self {
        let inner = Arc::get_mut(&mut self.inner).expect("fresh GitHub service");
        inner.reconciliation = Some(settings);
        self
    }

    #[must_use]
    pub fn reconciliation(&self) -> Option<&crate::oidc::OidcSettings> {
        self.inner.reconciliation.as_ref()
    }

    /// Organization scope is needed only when conversion will reconcile
    /// verified GitHub memberships. Ordinary login keeps its configured scopes.
    #[must_use]
    pub fn conversion_scopes(&self) -> Vec<String> {
        if self
            .reconciliation()
            .is_some_and(|settings| settings.group_sync.enabled)
        {
            provider::scopes_for(true)
        } else {
            self.settings().scopes()
        }
    }

    /// Atomically consume one conversion state in this process. The durable
    /// per-user lock and identity uniqueness constraints remain authoritative
    /// across replicas.
    ///
    /// # Errors
    ///
    /// Not fallible; `false` means this state was already consumed.
    #[must_use = "a false return means the conversion was replayed"]
    pub fn burn_conversion_state(&self, state: &str, seal_exp: i64) -> bool {
        let mut spent = self
            .inner
            .spent_conversion_states
            .lock()
            .expect("spent conversion lock");
        let now = chrono::Utc::now().timestamp();
        spent.retain(|_, exp| *exp > now);
        if spent.contains_key(state) {
            return false;
        }
        if spent.len() >= SPENT_CONVERSION_CAP
            && let Some(oldest) = spent
                .iter()
                .min_by_key(|(_, exp)| *exp)
                .map(|(state, _)| state.clone())
        {
            spent.remove(&oldest);
        }
        spent.insert(state.to_owned(), seal_exp);
        true
    }

    /// Burn a device-seal nonce. Returns `false` when the nonce was
    /// already burned (a replayed redeem) — the first caller wins.
    #[must_use = "a false return means the redemption was a replay"]
    pub fn burn_device_nonce(&self, nonce: &str, seal_exp: i64) -> bool {
        let mut spent = self
            .inner
            .spent_device_nonces
            .lock()
            .expect("spent nonce lock");
        let now = chrono::Utc::now().timestamp();
        spent.retain(|_, exp| *exp > now);
        if spent.contains_key(nonce) {
            return false;
        }
        if spent.len() >= SPENT_NONCE_CAP {
            // Drop the oldest-expiring entry to stay bounded; evicted
            // nonces are by construction the ones nearest their own
            // expiry anyway.
            if let Some(oldest) = spent
                .iter()
                .min_by_key(|(_, exp)| *exp)
                .map(|(nonce, _)| nonce.clone())
            {
                spent.remove(&oldest);
            }
        }
        spent.insert(nonce.to_owned(), seal_exp);
        true
    }

    /// 10/min/IP for `GET /auth/github/login`.
    ///
    /// # Errors
    ///
    /// Rate-limit error once the caller spends its window budget.
    pub fn check_login_rate(&self, key: &str) -> Result<(), Duration> {
        self.inner.login_limiter.check(key)
    }

    /// 10/min/IP for `GET /auth/github/callback`.
    ///
    /// # Errors
    ///
    /// Rate-limit error once the caller spends its window budget.
    pub fn check_callback_rate(&self, key: &str) -> Result<(), Duration> {
        self.inner.callback_limiter.check(key)
    }

    /// 10/min/IP for the device-begin endpoint (each begin charges
    /// GitHub one device-authorization request).
    ///
    /// # Errors
    ///
    /// Rate-limit error once the caller spends its window budget.
    pub fn check_device_begin_rate(&self, key: &str) -> Result<(), Duration> {
        self.inner.device_begin_limiter.check(key)
    }

    /// 60/min/IP for device polls.
    ///
    /// # Errors
    ///
    /// Rate-limit error once the caller spends its window budget.
    pub fn check_device_poll_rate(&self, key: &str) -> Result<(), Duration> {
        self.inner.device_poll_limiter.check(key)
    }
}

pub use handlers::{github_routes, github_routes_for, sign_in_enabled};

#[cfg(test)]
mod settings_tests {
    use super::store::{GithubIdentityStore, InMemoryGithubStore};
    use super::*;
    use crate::{
        audit::{AuditRecorder, store::InMemoryStore},
        authn::{InMemoryAuthStore, store::StoreHandle},
    };
    use libredev_config::{GithubSigninConfig, SecretString};

    fn access_url() -> Url {
        Url::parse("https://libredev.test/").expect("url")
    }

    fn base_config() -> GithubSigninConfig {
        GithubSigninConfig {
            client_id: "client-id".to_owned(),
            client_secret: SecretString::new("client-secret"),
            ..GithubSigninConfig::default()
        }
    }

    #[test]
    fn derives_github_com_settings() {
        let mut config = base_config();
        config.allow_everyone = true;
        let settings =
            GithubAuthSettings::from_deployment(&config, Some(&access_url())).expect("settings");
        assert_eq!(
            settings.redirect_url,
            "https://libredev.test/api/v1/auth/github/callback"
        );
        assert_eq!(settings.endpoints.issuer(), "https://api.github.com");
        assert_eq!(settings.scopes(), provider::scopes_for(false));
        assert_ne!(settings.flow_cookie_key, settings.device_state_key);
    }

    #[test]
    fn org_gate_adds_the_org_scope() {
        let mut config = base_config();
        config.allowed_organizations = vec!["Acme".to_owned()];
        config.allowed_teams = vec!["Acme/Devs".to_owned()];
        let settings =
            GithubAuthSettings::from_deployment(&config, Some(&access_url())).expect("settings");
        assert_eq!(settings.scopes(), provider::scopes_for(true));
        assert_eq!(settings.gate.allowed_teams[0].0, "acme");
    }

    #[test]
    fn conversion_reconciliation_adds_org_scope_only_for_conversion() {
        let mut config = base_config();
        config.allow_everyone = true;
        let settings =
            GithubAuthSettings::from_deployment(&config, Some(&access_url())).expect("settings");
        let memory = Arc::new(InMemoryAuthStore::new());
        let store: StoreHandle = memory.clone();
        let identities: Arc<dyn GithubIdentityStore> =
            Arc::new(InMemoryGithubStore::linked(memory));
        let audit = Arc::new(AuditRecorder::new(Arc::new(InMemoryStore::new())));
        let service = GithubAuthService::new(settings, store, identities, audit).expect("service");
        assert!(!service.conversion_scopes().contains(&"read:org".to_owned()));

        let mut oidc = libredev_config::OidcConfig {
            issuer: "https://idp.example.com".to_owned(),
            client_id: "oidc-client".to_owned(),
            client_secret: SecretString::new("oidc-secret"),
            ..libredev_config::OidcConfig::default()
        };
        oidc.group_sync.enabled = true;
        let reconciliation = crate::oidc::OidcSettings::from_deployment(&oidc, Some(&access_url()))
            .expect("reconciliation settings");
        let service = service.with_reconciliation(reconciliation);
        assert!(service.conversion_scopes().contains(&"read:org".to_owned()));
        assert_eq!(service.settings().scopes(), provider::scopes_for(false));
    }

    #[test]
    fn fails_closed_without_an_access_posture() {
        let error = GithubAuthSettings::from_deployment(&base_config(), Some(&access_url()))
            .expect_err("no posture must fail");
        assert!(matches!(error, ProviderError::Configuration(_)));
        // A malformed team entry also fails at boot, not at first login.
        let mut config = base_config();
        config.allowed_teams = vec!["teams-without-slash".to_owned()];
        assert!(GithubAuthSettings::from_deployment(&config, Some(&access_url())).is_err());
        // Missing credentials.
        let mut config = base_config();
        config.client_id = String::new();
        config.allow_everyone = true;
        assert!(GithubAuthSettings::from_deployment(&config, Some(&access_url())).is_err());
        // No redirect derivation source.
        let mut config = base_config();
        config.allow_everyone = true;
        assert!(GithubAuthSettings::from_deployment(&config, None).is_err());
    }
}
