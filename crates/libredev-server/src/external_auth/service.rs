//! External-auth use cases: linking, status, refresh, and scoped token release.

use std::{collections::BTreeMap, sync::Arc};

use base64::Engine as _;
use chrono::{Duration, Utc};
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use url::Url;
use uuid::Uuid;

use libredev_config::ExternalAuthConfig;
use libredev_crypto::envelope::Keyring;
use libredev_proto::provisioner::v1 as pb;
use libredev_types::{
    AccessTokenResponse, DeleteExternalAuthResponse, ExternalAuthAppInstallation, ExternalAuthLink,
    ExternalAuthRequirement, ExternalAuthStatus, ExternalAuthUser, ListExternalAuthResponse,
    TemplateVersionExternalAuth,
};

use crate::secrets::SecretText;

use super::{
    ExternalAuthError,
    device::{
        DeviceFlowStore, DeviceTransport, HttpDeviceTransport, InMemoryDeviceFlowStore,
        PgDeviceFlowStore,
    },
    installations::{HttpInstallationsTransport, InstallationsTransport},
    oauth::{HttpOAuthTransport, OAuthGrant, OAuthTransport},
    provider::{Provider, callback_return_path, sanitize_return_path, validate_provider_id},
    store::{ExternalAuthStore, NewOAuthState, NewOAuthTokens, PgExternalAuthStore, StoredLink},
};

const STATE_TTL: Duration = Duration::minutes(10);
const REFRESH_LEASE_TTL: Duration = Duration::seconds(30);
const REFRESH_WINDOW: Duration = Duration::seconds(60);

/// Cheap-to-clone service shared by HTTP handlers and the provisioner host.
#[derive(Clone)]
pub struct ExternalAuthService {
    pub(super) providers: Arc<BTreeMap<String, Provider>>,
    pub(super) store: Arc<dyn ExternalAuthStore>,
    oauth: Arc<dyn OAuthTransport>,
    /// RFC 8628 device-flow sessions (user-bound) and the provider device
    /// endpoints. Used by the device lanes in [`device`](super::device).
    pub(super) device_flows: Arc<dyn DeviceFlowStore>,
    pub(super) device_transport: Arc<dyn DeviceTransport>,
    /// Bounded app-installation discovery for app-installable providers.
    /// Used by the status enrichment in [`installations`](super::installations).
    installations: Arc<dyn InstallationsTransport>,
}

impl std::fmt::Debug for ExternalAuthService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExternalAuthService")
            .field("provider_ids", &self.providers.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl ExternalAuthService {
    /// Production construction over PostgreSQL and the SSRF-safe HTTP transport.
    ///
    /// # Errors
    /// Returns a secret-free configuration error for duplicate IDs, invalid
    /// endpoints/regexes, unsupported provider types, or cross-origin callbacks.
    pub fn new(
        configs: &[ExternalAuthConfig],
        pool: PgPool,
        keyring: Arc<Keyring>,
        access_url: Option<Url>,
    ) -> Result<Self, ExternalAuthError> {
        let device_pool = pool.clone();
        let store = Arc::new(PgExternalAuthStore::new(pool, keyring));
        let service = Self::with_store(configs, store, Arc::new(HttpOAuthTransport), access_url)?;
        Ok(service.with_device(
            Arc::new(PgDeviceFlowStore::new(device_pool)),
            Arc::new(HttpDeviceTransport),
        ))
    }

    pub(crate) fn with_store(
        configs: &[ExternalAuthConfig],
        store: Arc<dyn ExternalAuthStore>,
        oauth: Arc<dyn OAuthTransport>,
        access_url: Option<Url>,
    ) -> Result<Self, ExternalAuthError> {
        let mut providers = BTreeMap::new();
        for config in configs {
            let provider = Provider::new(config, access_url.as_ref())?;
            if providers.insert(provider.id.clone(), provider).is_some() {
                return Err(ExternalAuthError::Configuration(format!(
                    "duplicate external auth provider ID {:?}",
                    config.id
                )));
            }
        }
        Ok(Self {
            providers: Arc::new(providers),
            store,
            oauth,
            // Device lanes default to an in-memory session store; production
            // swaps in the PostgreSQL-backed store and the SSRF-safe device
            // transport through [`Self::with_device`].
            device_flows: Arc::new(InMemoryDeviceFlowStore::default()),
            device_transport: Arc::new(HttpDeviceTransport),
            // Installation discovery defaults to the SSRF-pinned HTTP
            // transport; tests swap it through [`Self::with_installations`].
            installations: Arc::new(HttpInstallationsTransport),
        })
    }

    #[must_use]
    pub(crate) fn with_device(
        mut self,
        device_flows: Arc<dyn DeviceFlowStore>,
        device_transport: Arc<dyn DeviceTransport>,
    ) -> Self {
        self.device_flows = device_flows;
        self.device_transport = device_transport;
        self
    }

    #[must_use]
    pub(crate) fn with_installations(
        mut self,
        installations: Arc<dyn InstallationsTransport>,
    ) -> Self {
        self.installations = installations;
        self
    }

    pub(super) fn provider(&self, provider_id: &str) -> Result<&Provider, ExternalAuthError> {
        self.providers
            .get(provider_id)
            .ok_or(ExternalAuthError::NotFound)
    }

    /// Configured providers and every link owned by `user_id`, including stale
    /// links that remain unlinkable after provider removal.
    pub async fn list(&self, user_id: Uuid) -> Result<ListExternalAuthResponse, ExternalAuthError> {
        let stored = self.store.list_links(user_id).await?;
        let mut links = Vec::with_capacity(stored.len());
        for link in stored {
            let configured = self.providers.contains_key(&link.provider_id);
            let (authenticated, validate_error, expires_at, has_refresh_token) = if configured {
                match self.valid_link(user_id, &link.provider_id).await {
                    Ok((valid, _)) => (
                        true,
                        String::new(),
                        valid.expires_at,
                        valid.has_refresh_token(),
                    ),
                    Err(error) => (
                        false,
                        error.to_string(),
                        link.expires_at,
                        link.has_refresh_token(),
                    ),
                }
            } else {
                (
                    false,
                    "This provider is no longer configured. Unlink it or ask an administrator to restore it.".to_owned(),
                    link.expires_at,
                    link.has_refresh_token(),
                )
            };
            links.push(ExternalAuthLink {
                provider_id: link.provider_id,
                created_at: link.created_at,
                updated_at: link.updated_at,
                has_refresh_token,
                expires_at,
                authenticated,
                validate_error,
                provider_username: link.provider_username,
            });
        }
        Ok(ListExternalAuthResponse {
            providers: self.providers.values().map(Provider::metadata).collect(),
            links,
        })
    }

    /// Detailed status for one provider. Missing links are a normal empty state,
    /// not an error. For app-installable providers the view is additionally
    /// enriched with the bounded installation page from
    /// [`installations`](super::installations); discovery failures degrade to
    /// a static `installations_error` and never fail the status read.
    pub async fn status(
        &self,
        user_id: Uuid,
        provider_id: &str,
    ) -> Result<ExternalAuthStatus, ExternalAuthError> {
        let provider = self.provider(provider_id)?;
        let Some(link) = self.store.link(user_id, provider_id).await? else {
            return Ok(ExternalAuthStatus {
                authenticated: false,
                display_name: provider.display_name.clone(),
                user: None,
                expires_at: None,
                has_refresh_token: false,
                validate_error: String::new(),
                app_installable: provider.app_installable,
                app_install_url: install_url_text(provider),
                installations: Vec::new(),
                installations_truncated: false,
                installations_error: String::new(),
            });
        };
        match self.valid_link(user_id, provider_id).await {
            Ok((valid, access)) => match self.oauth.validate(provider, access.expose()).await {
                Ok(user) => {
                    let (installations, installations_truncated, installations_error) =
                        self.installation_view(provider, access.expose()).await;
                    Ok(ExternalAuthStatus {
                        authenticated: true,
                        display_name: provider.display_name.clone(),
                        user: Some(user),
                        expires_at: valid.expires_at,
                        has_refresh_token: valid.has_refresh_token(),
                        validate_error: String::new(),
                        app_installable: provider.app_installable,
                        app_install_url: install_url_text(provider),
                        installations,
                        installations_truncated,
                        installations_error,
                    })
                }
                Err(error) => Ok(ExternalAuthStatus {
                    authenticated: false,
                    display_name: provider.display_name.clone(),
                    user: None,
                    expires_at: valid.expires_at,
                    has_refresh_token: valid.has_refresh_token(),
                    validate_error: error.to_string(),
                    app_installable: provider.app_installable,
                    app_install_url: install_url_text(provider),
                    installations: Vec::new(),
                    installations_truncated: false,
                    // A failed validation already explains the stale state;
                    // no discovery ran, so the install link still shows.
                    installations_error: String::new(),
                }),
            },
            Err(error) => Ok(ExternalAuthStatus {
                authenticated: false,
                display_name: provider.display_name.clone(),
                user: (!link.provider_username.is_empty()).then(|| ExternalAuthUser {
                    login: link.provider_username.clone(),
                    ..ExternalAuthUser::default()
                }),
                expires_at: link.expires_at,
                has_refresh_token: link.has_refresh_token(),
                validate_error: error.to_string(),
                app_installable: provider.app_installable,
                app_install_url: install_url_text(provider),
                installations: Vec::new(),
                installations_truncated: false,
                installations_error: String::new(),
            }),
        }
    }

    /// Best-effort installation page for a freshly validated link. Errors
    /// collapse to the bounded, credential-free [`ExternalAuthError`] text;
    /// the user token is handed to the transport and appears nowhere else.
    async fn installation_view(
        &self,
        provider: &Provider,
        access_token: &str,
    ) -> (Vec<ExternalAuthAppInstallation>, bool, String) {
        if !provider.app_installable {
            return (Vec::new(), false, String::new());
        }
        if provider.app_installations_url().is_none() {
            return (
                Vec::new(),
                false,
                "This provider does not expose installation discovery.".to_owned(),
            );
        }
        match self
            .installations
            .list_installations(provider, access_token)
            .await
        {
            Ok(page) => (
                page.installations
                    .iter()
                    .map(ExternalAuthAppInstallation::from)
                    .collect(),
                page.truncated,
                String::new(),
            ),
            Err(error) => (Vec::new(), false, error.to_string()),
        }
    }

    /// Start an authorization-code flow with 256-bit state and, when supported,
    /// a fresh S256 PKCE verifier. Only a state digest is persisted.
    pub async fn begin(
        &self,
        user_id: Uuid,
        provider_id: &str,
        return_path: Option<&str>,
    ) -> Result<Url, ExternalAuthError> {
        let provider = self.provider(provider_id)?;
        let redirect_path = sanitize_return_path(return_path)?;
        let state = random_base64url()?;
        let verifier = provider.pkce_s256.then(random_base64url).transpose()?;
        let challenge = verifier.as_ref().map(|verifier| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(Sha256::digest(verifier.expose().as_bytes()))
        });
        self.store
            .create_state(NewOAuthState {
                user_id,
                provider_id: provider_id.to_owned(),
                state_hash: Sha256::digest(state.expose().as_bytes()).to_vec(),
                verifier,
                redirect_path,
                expires_at: Utc::now() + STATE_TTL,
            })
            .await?;
        provider.authorize_url(state.expose(), challenge.as_deref())
    }

    /// Consume state exactly once and exchange the code. The returned location
    /// is always a sanitized local path; codes, state, and tokens never appear.
    pub async fn complete(
        &self,
        user_id: Uuid,
        provider_id: &str,
        code: Option<&str>,
        state: Option<&str>,
        provider_error: Option<&str>,
    ) -> Result<String, ExternalAuthError> {
        let provider = self.provider(provider_id)?;
        let state = state.filter(|state| !state.is_empty()).ok_or_else(|| {
            ExternalAuthError::Unauthorized(
                "OAuth state is missing. Return to settings and start the connection again."
                    .to_owned(),
            )
        })?;
        let stored = self
            .store
            .consume_state(&Sha256::digest(state.as_bytes()), user_id, provider_id)
            .await?
            .ok_or_else(|| {
                ExternalAuthError::Unauthorized(
                    "OAuth state is invalid, expired, or already used. Start the connection again."
                        .to_owned(),
                )
            })?;
        if provider_error.is_some() {
            return callback_return_path(&stored.redirect_path, provider_id, "denied");
        }
        let code = code.filter(|code| !code.is_empty()).ok_or_else(|| {
            ExternalAuthError::Validation(
                "The provider callback did not include a code.".to_owned(),
            )
        })?;
        let verifier = stored.open_verifier()?;
        let grant = match self
            .oauth
            .exchange(provider, code, verifier.as_ref().map(SecretText::expose))
            .await
        {
            Ok(grant) => grant,
            Err(_) => return callback_return_path(&stored.redirect_path, provider_id, "error"),
        };
        // Validation is best-effort during linking. The exchange is authoritative
        // for creating the link; settings performs a fresh validation on read.
        let user = self
            .oauth
            .validate(provider, grant.access_token.expose())
            .await
            .ok();
        self.save_grant(user_id, provider_id, grant, user.as_ref())
            .await?;
        callback_return_path(&stored.redirect_path, provider_id, "linked")
    }

    async fn save_grant(
        &self,
        user_id: Uuid,
        provider_id: &str,
        grant: OAuthGrant,
        user: Option<&ExternalAuthUser>,
    ) -> Result<StoredLink, ExternalAuthError> {
        self.store
            .save_link(NewOAuthTokens {
                user_id,
                provider_id: provider_id.to_owned(),
                access_token: grant.access_token,
                refresh_token: grant.refresh_token,
                expires_at: grant.expires_at,
                provider_username: user.map_or_else(String::new, |user| user.login.clone()),
            })
            .await
    }

    /// Delete only the caller's link. Upstream revocation is best-effort and its
    /// response body is never propagated.
    pub async fn unlink(
        &self,
        user_id: Uuid,
        provider_id: &str,
    ) -> Result<DeleteExternalAuthResponse, ExternalAuthError> {
        validate_provider_id(provider_id)?;
        let deleted = self
            .store
            .delete_link(user_id, provider_id)
            .await?
            .ok_or(ExternalAuthError::NotFound)?;
        let token_revoked = match self.providers.get(provider_id) {
            Some(provider) => match deleted.open_access() {
                Ok(token) => self.oauth.revoke(provider, token.expose()).await,
                Err(_) => false,
            },
            None => false,
        };
        Ok(DeleteExternalAuthResponse { token_revoked })
    }

    /// Release a token only for the authenticated owner and an authorized Git
    /// origin. Host validation happens before link lookup to avoid an oracle.
    pub async fn access_token(
        &self,
        user_id: Uuid,
        provider_id: &str,
        git_url: &str,
    ) -> Result<AccessTokenResponse, ExternalAuthError> {
        let provider = self.provider(provider_id)?;
        provider.authorize_git_url(git_url)?;
        let (link, access) = self.valid_link(user_id, provider_id).await?;
        self.oauth
            .validate(provider, access.expose())
            .await
            .map_err(|_| {
                ExternalAuthError::Unauthorized(
                    "This Git connection is no longer valid. Reconnect it in settings.".to_owned(),
                )
            })?;
        Ok(AccessTokenResponse {
            access_token: access.expose().to_owned(),
            expires_at: link.expires_at,
        })
    }

    /// Requirement status for an exact immutable template version.
    pub async fn template_status(
        &self,
        user_id: Uuid,
        version_id: Uuid,
    ) -> Result<Vec<TemplateVersionExternalAuth>, ExternalAuthError> {
        let requirements = self.store.requirements(version_id).await?;
        let mut output = Vec::with_capacity(requirements.len());
        for requirement in requirements {
            validate_provider_id(&requirement.id)?;
            let Some(provider) = self.providers.get(&requirement.id) else {
                output.push(TemplateVersionExternalAuth {
                    id: requirement.id.clone(),
                    provider_type: "unknown".to_owned(),
                    display_name: requirement.id.clone(),
                    display_icon: String::new(),
                    authenticate_url: String::new(),
                    authenticated: false,
                    optional: requirement.optional,
                    configured: false,
                    expires_at: None,
                    validate_error: "This provider is not configured. Ask the template author or an administrator to configure it.".to_owned(),
                });
                continue;
            };
            let (authenticated, expires_at, validate_error) =
                match self.valid_link(user_id, &requirement.id).await {
                    Ok((link, _)) => (true, link.expires_at, String::new()),
                    Err(error) => (false, None, error.to_string()),
                };
            output.push(TemplateVersionExternalAuth {
                id: requirement.id.clone(),
                provider_type: provider.kind.as_str().to_owned(),
                display_name: provider.display_name.clone(),
                display_icon: provider.display_icon.clone(),
                authenticate_url: format!("/api/v1/external-auth/{}/authorize", requirement.id),
                authenticated,
                optional: requirement.optional,
                configured: true,
                expires_at,
                validate_error,
            });
        }
        Ok(output)
    }

    /// Fail closed before workspace creation until every required provider is
    /// configured and linked with a usable token.
    pub async fn preflight(
        &self,
        user_id: Uuid,
        version_id: Uuid,
    ) -> Result<(), ExternalAuthError> {
        let status = self.template_status(user_id, version_id).await?;
        let missing: Vec<_> = status
            .iter()
            .filter(|provider| {
                !provider.optional && (!provider.configured || !provider.authenticated)
            })
            .map(|provider| provider.id.as_str())
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        Err(ExternalAuthError::Conflict(format!(
            "Connect the required Git provider{} {} before creating this workspace, then continue.",
            if missing.len() == 1 { "" } else { "s" },
            missing.join(", ")
        )))
    }

    /// Resolve tokens for claim-time injection. Requirements come from the
    /// stored immutable job payload, and `user_id` is always the workspace owner,
    /// never the daemon or the user who happened to trigger a build.
    pub(crate) async fn tokens_for_requirements(
        &self,
        user_id: Uuid,
        requirements: &[ExternalAuthRequirement],
    ) -> Result<Vec<pb::ExternalAuthProvider>, ExternalAuthError> {
        let mut tokens = Vec::new();
        let mut missing = Vec::new();
        for requirement in requirements {
            validate_provider_id(&requirement.id)?;
            let result = match self.providers.get(&requirement.id) {
                Some(_) => self.valid_link(user_id, &requirement.id).await,
                None => Err(ExternalAuthError::NotFound),
            };
            match result {
                Ok((_, access)) => tokens.push(pb::ExternalAuthProvider {
                    id: requirement.id.clone(),
                    access_token: access.expose().to_owned(),
                }),
                Err(_) if requirement.optional => {}
                Err(_) => missing.push(requirement.id.clone()),
            }
        }
        if missing.is_empty() {
            Ok(tokens)
        } else {
            Err(ExternalAuthError::Conflict(format!(
                "Required Git authentication is missing or expired for: {}. Reconnect the provider and retry the build.",
                missing.join(", ")
            )))
        }
    }

    /// Resolve every link token for a template version's declared
    /// requirements. Used by claim/workspace-creation lanes that hold only
    /// the immutable version id.
    pub async fn tokens_for_version(
        &self,
        user_id: Uuid,
        version_id: Uuid,
    ) -> Result<Vec<pb::ExternalAuthProvider>, ExternalAuthError> {
        let requirements = self.store.requirements(version_id).await?;
        self.tokens_for_requirements(user_id, &requirements).await
    }

    /// Return a usable access token, refreshing at the expiry boundary when
    /// possible. A database lease serializes rotation across replicas.
    async fn valid_link(
        &self,
        user_id: Uuid,
        provider_id: &str,
    ) -> Result<(StoredLink, SecretText), ExternalAuthError> {
        let link = self
            .store
            .link(user_id, provider_id)
            .await?
            .ok_or_else(|| {
                ExternalAuthError::Unauthorized(
                    "Connect this Git provider in settings before continuing.".to_owned(),
                )
            })?;
        if !expires_soon(link.expires_at) {
            let access = link.open_access()?;
            return Ok((link, access));
        }
        let provider = self.provider(provider_id)?;
        if provider.no_refresh {
            return Err(ExternalAuthError::Unauthorized(
                "This Git token expired and refreshing is disabled. Reconnect the provider."
                    .to_owned(),
            ));
        }
        if !link.has_refresh_token() {
            return Err(ExternalAuthError::Unauthorized(
                "This Git token expired. Reconnect the provider.".to_owned(),
            ));
        }

        let lease_id = Uuid::now_v7();
        let Some(leased) = self
            .store
            .acquire_refresh_lease(user_id, provider_id, lease_id, REFRESH_LEASE_TTL)
            .await?
        else {
            // Another replica may have completed rotation. Re-read once and use
            // its new access token only if it is already valid.
            let current = self.store.link(user_id, provider_id).await?;
            if let Some(current) = current
                && !expires_soon(current.expires_at)
            {
                let access = current.open_access()?;
                return Ok((current, access));
            }
            return Err(ExternalAuthError::Unavailable(
                "This Git token is being refreshed. Try again shortly.".to_owned(),
            ));
        };

        // The lease winner re-checks expiry because a previous holder may have
        // refreshed between our first read and lease acquisition.
        if !expires_soon(leased.expires_at) {
            let access = leased.open_access()?;
            let _ = self
                .store
                .release_refresh_lease(user_id, provider_id, lease_id)
                .await;
            return Ok((leased, access));
        }
        let refresh = match leased.open_refresh()? {
            Some(refresh) => refresh,
            None => {
                let _ = self
                    .store
                    .release_refresh_lease(user_id, provider_id, lease_id)
                    .await;
                return Err(ExternalAuthError::Unauthorized(
                    "This Git token expired. Reconnect the provider.".to_owned(),
                ));
            }
        };
        match self.oauth.refresh(provider, refresh.expose()).await {
            Ok(grant) => {
                let material = NewOAuthTokens {
                    user_id,
                    provider_id: provider_id.to_owned(),
                    access_token: grant.access_token,
                    // Providers may omit refresh_token on refresh; retain the
                    // existing secret in that case rather than dropping it.
                    refresh_token: grant.refresh_token.or(Some(refresh)),
                    expires_at: grant.expires_at,
                    provider_username: leased.provider_username.clone(),
                };
                if !self
                    .store
                    .update_refreshed_link(user_id, provider_id, lease_id, material)
                    .await?
                {
                    return Err(ExternalAuthError::Unavailable(
                        "This Git connection changed while refreshing. Try again.".to_owned(),
                    ));
                }
                let updated = self
                    .store
                    .link(user_id, provider_id)
                    .await?
                    .ok_or(ExternalAuthError::Internal)?;
                let access = updated.open_access()?;
                Ok((updated, access))
            }
            Err(error) => {
                if matches!(error, ExternalAuthError::Unauthorized(_)) {
                    let _ = self
                        .store
                        .clear_refresh(user_id, provider_id, lease_id)
                        .await;
                } else {
                    let _ = self
                        .store
                        .release_refresh_lease(user_id, provider_id, lease_id)
                        .await;
                }
                Err(error)
            }
        }
    }
}

fn expires_soon(expires_at: Option<chrono::DateTime<Utc>>) -> bool {
    expires_at.is_some_and(|expiry| expiry <= Utc::now() + REFRESH_WINDOW)
}

/// The validated installation landing page as display text (empty when the
/// provider has no installable model). The URL was parsed under the endpoint
/// host policy, so it is safe to render as a plain link.
fn install_url_text(provider: &Provider) -> String {
    provider
        .app_install_url
        .as_ref()
        .map_or_else(String::new, |url| url.as_str().to_owned())
}

fn random_base64url() -> Result<SecretText, ExternalAuthError> {
    let bytes = libredev_crypto::rng::random::<32>().map_err(|_| ExternalAuthError::Internal)?;
    Ok(SecretText::new(
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes),
    ))
}
