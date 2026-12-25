//! OIDC relying party: `GET /api/v1/auth/oidc/login`,
//! `GET /api/v1/auth/oidc/callback`, and the password-proved
//! `POST /api/v1/users/{user}/oidc/convert` account-linking route (spec 10
//! "OIDC RP flow").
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
pub mod conversion;
pub mod flow;
pub mod handlers;
pub mod idpsync_settings;
pub mod issuer_migration;
pub mod pki;
pub mod provider;
pub mod reconcile;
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
    /// Group allowlist (`oidc.allowed_groups`). Empty = allow all; non-empty
    /// requires at least one of the user's groups to match (exact path or
    /// final path segment, e.g. `syskids` matches `/syskids`).
    pub allowed_groups: Vec<String>,
    /// Group-to-role bindings (`oidc.group_mapping`), parsed from
    /// comma/space-separated `GROUP=ROLE` entries. Consulted at
    /// provisioning; the first-user rule still outranks it.
    pub group_mapping: Vec<(String, crate::authn::store::Role)>,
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
    /// Returning-user claim reconciliation (`oidc.group_sync.*`). Parsed
    /// once at boot; disabled by default.
    pub group_sync: reconcile::GroupSyncSettings,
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
            allowed_groups: oidc.allowed_groups.clone(),
            group_mapping: parse_group_mapping(oidc.group_mapping.as_deref())?,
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
            group_sync: reconcile::GroupSyncSettings::from_config(&oidc.group_sync)?,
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
        if self.group_sync.enabled && self.group_sync.suspend_unassigned {
            tracing::warn!(
                "oidc group sync will suspend returning users whose claims match no binding; \
                 verify mappings before an outage locks people out"
            );
        }
    }

    /// Does `groups` satisfy the group gate (`oidc.allowed_groups`)? An
    /// empty allowlist allows everyone; otherwise at least one membership
    /// must match an entry exactly or by final path segment.
    #[must_use]
    pub fn group_access_allowed(&self, groups: &[String]) -> bool {
        self.allowed_groups.is_empty()
            || self
                .allowed_groups
                .iter()
                .any(|want| group_matches(groups, want))
    }

    /// The role `groups` binds to (`oidc.group_mapping`), if any entry
    /// matches. First match wins, in configuration order.
    #[must_use]
    pub fn role_for_groups(&self, groups: &[String]) -> Option<crate::authn::store::Role> {
        self.group_mapping
            .iter()
            .find(|(want, _)| group_matches(groups, want))
            .map(|(_, role)| *role)
    }
}

/// A configured group name matches a presented group either exactly or as
/// the final slash-separated path segment (`syskids` matches `/syskids`),
/// mirroring how Keycloak's Group Membership mapper emits full paths.
fn group_matches(groups: &[String], want: &str) -> bool {
    let want = want.trim();
    groups.iter().any(|group| {
        let group = group.trim();
        group == want || group.rsplit('/').next() == Some(want)
    })
}

/// Parse `oidc.group_mapping`: comma/space-separated `GROUP=ROLE` pairs,
/// ROLE one of `owner` (alias `admin`) or `member`. Fails closed at boot
/// on malformed entries rather than silently dropping a binding.
fn parse_group_mapping(
    raw: Option<&str>,
) -> Result<Vec<(String, crate::authn::store::Role)>, ProviderError> {
    use crate::authn::store::Role;
    let Some(raw) = raw.filter(|raw| !raw.trim().is_empty()) else {
        return Ok(Vec::new());
    };
    raw.split([',', ' '])
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let (group, role) = entry.split_once('=').ok_or_else(|| {
                ProviderError::Configuration(format!(
                    "oidc.group_mapping entry '{entry}' is not GROUP=ROLE"
                ))
            })?;
            let role = match role.trim().to_ascii_lowercase().as_str() {
                "owner" | "admin" => Role::Owner,
                "member" => Role::Member,
                other => {
                    return Err(ProviderError::Configuration(format!(
                        "oidc.group_mapping entry '{entry}' has unknown role '{other}'"
                    )));
                }
            };
            let group = group.trim();
            if group.is_empty() {
                return Err(ProviderError::Configuration(format!(
                    "oidc.group_mapping entry '{entry}' has an empty group"
                )));
            }
            Ok((group.to_owned(), role))
        })
        .collect()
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

    /// Production constructor for `private_key_jwt` client authentication
    /// (RFC 7523): the provider mints a signed assertion per token request
    /// instead of sending a secret. The boot sequence resolves the PEM
    /// config through [`pki::resolve_client_credential`] and passes the
    /// parsed key here — see `reports/oidc-pki-jwt-client-assertions.md`
    /// for the queued config-registration handoff (the assertion mode also
    /// requires an explicit `oidc.flow_cookie_key`, since with no client
    /// secret there is no secret to derive the legacy key from).
    ///
    /// # Errors
    ///
    /// Propagates provider construction failures (see
    /// [`OpenidConnectProvider::new_with_client_assertion`]).
    pub fn new_with_client_assertions(
        settings: OidcSettings,
        assertion_key: Arc<pki::ClientAssertionKey>,
        store: StoreHandle,
        identities: Arc<dyn OidcStore>,
        audit: Arc<AuditRecorder>,
    ) -> Result<Self, ProviderError> {
        let provider =
            OpenidConnectProvider::new_with_client_assertion(settings.provider.clone(), assertion_key)?;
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

#[cfg(test)]
mod group_binding_tests {
    use super::*;

    #[test]
    fn parses_mapping_and_rejects_malformed() {
        let parsed = parse_group_mapping(Some("syskids=owner, interns=member , /ops/admin=admin"))
            .expect("valid mapping");
        assert_eq!(parsed.len(), 3);
        assert_eq!(
            parsed[0],
            ("syskids".to_owned(), crate::authn::store::Role::Owner)
        );
        assert_eq!(parsed[2].0, "/ops/admin");
        assert!(parse_group_mapping(Some("syskids")).is_err());
        assert!(parse_group_mapping(Some("syskids=bogus")).is_err());
        assert!(parse_group_mapping(Some("=owner")).is_err());
        assert_eq!(parse_group_mapping(None).unwrap(), Vec::new());
    }

    #[test]
    fn group_matching_handles_keycloak_paths() {
        let groups = vec!["/syskids".to_owned(), "/students/cs".to_owned()];
        assert!(group_matches(&groups, "syskids"));
        assert!(group_matches(&groups, "/syskids"));
        assert!(group_matches(&groups, "cs"));
        assert!(!group_matches(&groups, "staff"));
    }
}
