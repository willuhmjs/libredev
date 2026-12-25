//! `GET /api/v1/auth/oidc/login`, `GET /api/v1/auth/oidc/callback`,
//! `GET /api/v1/users/me/oidc-claims`,
//! `GET /api/v1/debug/users/{user}/oidc-claims`, and
//! `POST /api/v1/users/{user}/oidc/convert` (spec 10 "OIDC RP flow" plus
//! password-proved account linking and deployment-read claim inspection).
//!
//! Login mints the one-shot flow state, seals it into the single
//! `__Host-libredev_oidc_flow` cookie, and answers `302` with the provider
//! authorization URL. Callback runs the spec-ordered steps: rate limit,
//! sealed-flow validation, provider-error short-circuit, code exchange,
//! `id_token` verification (the `openidconnect` crate), optional `UserInfo`
//! merge, claim mapping with the fail-closed email policy, identity lookup
//! or provisioning, session issuance, audits. Every exit path (success and
//! failure) clears the flow cookie; sessions and both endpoints carry
//! `Cache-Control: no-store`.

use std::sync::Arc;

use axum::{
    Json, Router,
    body::Body,
    extract::{Extension, Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{Next, from_fn},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

use crate::{
    ApiError, AppState,
    audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType, AuditUser},
    authn::{
        AuthContext, AuthService, cookies,
        store::{Amr, AuthMethod, Role, TokenKind, UserStatus},
    },
    authorization::{Action, Authorizer, Resource, resources},
    mfa::{PENDING_MFA_TTL_SECS, PrimaryOutcome},
    middleware::{ClientIp, request_id::RequestIdExt},
};

use super::{
    OidcService, UserinfoMode,
    claims::{self, ClaimError},
    conversion as conversion_flow,
    flow::{self, FlowState},
    provider::{AuthorizeRequest, ProviderError, TokenSet},
    reconcile,
    store::{IdpTokens, InMemoryOidcStore, OidcStore, ProvisionError},
};

/// Callback query shape. Everything is optional because the provider error
/// case, the missing-`code` case, and route probing all land here and each
/// must answer its spec-mandated envelope, not a deserialization rejection.
/// Unknown parameters (`iss`, `session_state`, ...) are accepted and
/// ignored.
#[derive(Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

impl std::fmt::Debug for CallbackQuery {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CallbackQuery")
            .field("code", &self.code.as_ref().map(|_| "<redacted>"))
            .field("state", &self.state.as_ref().map(|_| "<redacted>"))
            .field("error", &self.error)
            .field("error_description", &self.error_description)
            .finish()
    }
}

/// Login query: optional path-only `redirect` target (sanitized; a host is
/// never accepted, spec 10).
#[derive(Debug, Deserialize)]
pub struct LoginQuery {
    pub redirect: Option<String>,
    /// Optional signed-conversion state returned by the account-security
    /// initiation route. It becomes the OIDC `state` value for this flow.
    pub convert: Option<String>,
}

/// The OIDC browser login/callback routes are unauthenticated; conversion
/// initiation and the owner claims route require a session through
/// `AuthContext`. The 10/min/IP budget is enforced in the browser handlers.
/// `auth` supplies the credential store and the first-owner claim lock shared
/// with `/bootstrap`.
pub fn oidc_routes(service: Arc<OidcService>, auth: AuthService) -> Router<AppState> {
    Router::new()
        .route("/auth/oidc/login", get(login))
        .route("/auth/oidc/callback", get(callback))
        .route("/users/me/oidc-claims", get(personal_oidc_claims))
        .route("/users/{user}/oidc/convert", post(conversion_flow::convert))
        .layer(AddExtensionLayer::new(service))
        .layer(AddExtensionLayer::new(auth))
        .layer(from_fn(no_store))
}

/// Select the boot service's exact shared ring before considering a
/// state-only fallback assembly. The root-presence guard is intentional: an
/// ephemeral boot has a process-random SecretsService ring for its existing
/// local secrets, but OIDC and rewrap must retain their no-keyring behavior.
fn identity_keyring(
    state: &AppState,
) -> Result<
    Option<Arc<libredev_crypto::envelope::Keyring>>,
    crate::secrets::EnvelopeKeyringError,
> {
    crate::secrets::keyring::validate_deployment_envelope_keyring(&state.config)?;
    if state.config.secret_key.is_some()
        && let Some(secrets) = state.secrets.as_ref()
    {
        return Ok(Some(secrets.keyring()));
    }
    super::store::envelope_keyring(&state.config)
}

/// Build the identity store shared by the owner and administrator reads.
/// PostgreSQL is used whenever a pool is attached; memory-only deployments
/// get one store linked to the same credential store as the OIDC service.
#[must_use]
pub(crate) fn identity_store(state: &AppState, auth: &AuthService) -> Arc<dyn OidcStore> {
    match &state.db {
        Some(pool) => match identity_keyring(state) {
            Ok(Some(keyring)) => Arc::new(super::store::PgOidcStore::with_keyring(
                pool.clone(),
                keyring,
            )),
            // No root key (ephemeral development mode): the store warns and
            // transports tokens as plaintext passthrough.
            Ok(None) => Arc::new(super::store::PgOidcStore::new(pool.clone())),
            Err(error) => Arc::new(super::store::PgOidcStore::invalid(
                pool.clone(),
                error.to_string(),
            )),
        },
        None => Arc::new(InMemoryOidcStore::linked(auth.store().clone())),
    }
}

/// OIDC routes wired against the application's stores: `user_identities`
/// through PostgreSQL when a pool is connected (token columns envelope-
/// encrypted under the deployment keyring; see [`super::store`]), otherwise
/// an in-memory identity store linked to the deployment's credential store.
/// Returns `None` (mount nothing, so the browser paths answer the 404
/// envelope) when OIDC is unconfigured or its effective settings are invalid;
/// configuration failures are logged, never fatal at boot. The administrator
/// read is registered separately and remains available without a provider.
#[must_use]
pub fn oidc_routes_for(state: &AppState, auth: &AuthService) -> Option<Router<AppState>> {
    oidc_routes_for_with_identities(state, auth, identity_store(state, auth))
}

/// Build the conditional browser/owner routes with an explicitly shared
/// identity store. The router assembly uses this so the debug administrator
/// read and the owner read cannot accidentally observe different memory stores.
#[must_use]
pub(crate) fn oidc_routes_for_with_identities(
    state: &AppState,
    auth: &AuthService,
    identities: Arc<dyn OidcStore>,
) -> Option<Router<AppState>> {
    let oidc = state.config.oidc.as_ref()?;
    let settings =
        match super::OidcSettings::from_deployment(oidc, state.config.access_url.as_ref()) {
            Ok(settings) => settings,
            Err(error) => {
                tracing::error!(error = %error, "oidc configuration invalid; routes not mounted");
                return None;
            }
        };
    // PKI client-credential registration
    // (`reports/oidc-pki-jwt-client-assertions.md`): `config.validate()` has
    // already refused contradictory/missing credential pairs; here boot reads
    // the PEM files once and routes through the single matrix in
    // `pki::resolve_client_credential`. PEM bytes move only into
    // `ClientAssertionKey` (redacted `Debug`/`Display`); they are never
    // logged, and every `PkiError` surfaced below is static operator prose.
    let assertion_mode = oidc.client_key_file.is_some();
    if assertion_mode
        && oidc
            .flow_cookie_key
            .as_ref()
            .is_none_or(|key| key.reveal().is_empty())
    {
        // `flow::derive_flow_key` falls back to an ephemeral key for an empty
        // secret, so an assertion deployment without an explicit flow key
        // would sign flow cookies with per-process randomness (broken across
        // restarts and replicas). Config validation refuses this pairing;
        // this guard covers state-only assemblies that skip validation.
        tracing::error!(
            "oidc assertion mode requires an explicit oidc.flow_cookie_key; routes not mounted"
        );
        return None;
    }
    let read_pem = |path: &std::path::Path| -> Option<Vec<u8>> {
        match std::fs::read(path) {
            Ok(bytes) => Some(bytes),
            Err(error) => {
                tracing::error!(
                    error = %error,
                    "oidc client credential file could not be read; routes not mounted"
                );
                None
            }
        }
    };
    let credential = if assertion_mode {
        let Some(key_pem) =
            oidc.client_key_file.as_deref().and_then(read_pem)
        else {
            return None;
        };
        let certificate_pem = match oidc.client_cert_file.as_deref() {
            Some(path) => match std::fs::read(path) {
                Ok(bytes) => Some(bytes),
                Err(error) => {
                    tracing::error!(
                        error = %error,
                        "oidc client credential file could not be read; routes not mounted"
                    );
                    return None;
                }
            },
            None => None,
        };
        let params = super::pki::AssertionParams {
            subject: oidc.assertion_subject.clone(),
            kid: oidc.assertion_kid.clone(),
            thumbprint: match oidc.assertion_x5t.as_deref() {
                None | Some("") | Some("none") => super::pki::X5tMode::None,
                Some("sha1") => super::pki::X5tMode::Sha1,
                Some("sha256") => super::pki::X5tMode::Sha256,
                Some(other) => {
                    tracing::error!(
                        configured = other,
                        "oidc.assertion_x5t must be none, sha1, or sha256; routes not mounted"
                    );
                    return None;
                }
            },
            lifetime_secs: oidc
                .assertion_lifetime_secs
                .unwrap_or(super::pki::ASSERTION_LIFETIME_DEFAULT_SECS),
        };
        match super::pki::resolve_client_credential(
            oidc.client_secret.reveal(),
            Some(&key_pem),
            certificate_pem.as_deref(),
            params,
        ) {
            Ok(credential) => credential,
            Err(error) => {
                tracing::error!(
                    error = %error,
                    "oidc client assertion key invalid; routes not mounted"
                );
                return None;
            }
        }
    } else {
        super::pki::ResolvedCredential::ClientSecret
    };
    let service = match credential {
        super::pki::ResolvedCredential::ClientAssertion(key) => {
            OidcService::new_with_client_assertions(
                settings,
                key,
                auth.store().clone(),
                identities,
                state.audit.clone(),
            )
        }
        super::pki::ResolvedCredential::ClientSecret => OidcService::new(
            settings,
            auth.store().clone(),
            identities,
            state.audit.clone(),
        ),
    };
    let service = match service {
        Ok(service) => Arc::new(service),
        Err(error) => {
            tracing::error!(error = %error, "oidc service could not be built; routes not mounted");
            return None;
        }
    };
    Some(oidc_routes(service, auth.clone()))
}

/// `GET /users/me/oidc-claims`: the authenticated owner's merged claims.
/// Both the narrow credential scope and the owner-scoped personal RBAC floor
/// are required. The store projection selects only `claims`; redaction runs
/// on the owned response value and never writes back to reconciliation data.
async fn personal_oidc_claims(
    State(state): State<AppState>,
    Extension(service): Extension<Arc<OidcService>>,
    auth: AuthContext,
) -> Result<Json<libredev_types::oidc_claims::OidcClaimsResponse>, ApiError> {
    auth.require_scope("read_personal")?;
    let authz = Authorizer::from_context(&state, &auth).await?;
    authz.require(
        Action::ReadPersonal,
        &Resource::new(resources::USER)
            .with_id(auth.user.id)
            .with_owner(auth.user.id)
            .in_any_org(),
    )?;

    let stored = service
        .identities()
        .identity_claims_by_user(auth.user.id)
        .await?
        .ok_or_else(|| {
            ApiError::from(libredev_common::Error::validation(
                "OIDC claims are available only for accounts with a linked OIDC identity.",
            ))
        })?;
    redacted_claims_response(stored).map(Json)
}

/// Site-scoped resource used by the existing debug health/profile reads.
/// Keeping the spelling local avoids adding a new authorization resource or
/// scope to the public vocabulary for this read-only inspection route.
const DEPLOYMENT_RESOURCE: &str = "deployment";

/// `GET /debug/users/{user}/oidc-claims`: deployment-read administrators can
/// inspect another live account's merged claims. Authentication and the
/// deployment `Read` decision happen before target lookup, so anonymous and
/// non-administrator callers cannot use the response to discover accounts.
/// The response uses the exact same recursive redaction projection as the
/// owner route; the claims store remains read-only and token columns are not
/// selected.
pub(crate) async fn administrative_oidc_claims(
    authorizer: Authorizer,
    auth_service: AuthService,
    Extension(identities): Extension<Arc<dyn OidcStore>>,
    Path(raw): Path<String>,
) -> Result<Json<libredev_types::oidc_claims::OidcClaimsResponse>, ApiError> {
    authorizer.require(Action::Read, &Resource::new(DEPLOYMENT_RESOURCE))?;

    let raw = raw.trim();
    let target = if let Ok(id) = Uuid::parse_str(raw) {
        auth_service.store().find_user_by_id(id).await?
    } else {
        auth_service.store().find_user_by_username(raw).await?
    };
    let target = target.ok_or_else(|| {
        ApiError::from(libredev_common::Error::not_found())
    })?;

    let stored = identities
        .identity_claims_by_user(target.id)
        .await?
        .ok_or_else(|| {
            ApiError::from(libredev_common::Error::validation(
                "OIDC claims are available only for accounts with a linked OIDC identity.",
            ))
        })?;
    redacted_claims_response(stored).map(Json)
}

fn redacted_claims_response(
    mut stored: serde_json::Value,
) -> Result<libredev_types::oidc_claims::OidcClaimsResponse, ApiError> {
    if !stored.is_object() {
        return Err(ApiError::from(libredev_common::Error::internal(
            "The stored OIDC claims could not be read.",
        )));
    }
    libredev_common::redact::redact_json(&mut stored);
    match stored {
        serde_json::Value::Object(claims) => {
            Ok(libredev_types::oidc_claims::OidcClaimsResponse::new(claims))
        }
        _ => Err(ApiError::from(libredev_common::Error::internal(
            "The stored OIDC claims could not be read.",
        ))),
    }
}

async fn login(
    Extension(service): Extension<Arc<OidcService>>,
    ClientIp(ip): ClientIp,
    RequestIdExt(request_id): RequestIdExt,
    Query(query): Query<LoginQuery>,
) -> Result<Response, ApiError> {
    service
        .check_login_rate(&ip.to_string())
        .map_err(|retry| rate_limited("Too many login attempts.", retry))?;
    let redirect = flow::sanitize_redirect(query.redirect.as_deref().unwrap_or("/"));
    let mut flow = FlowState::new(&redirect, Utc::now()).map_err(|error| {
        ApiError::from(
            libredev_common::Error::internal("Could not start the login flow.").with_detail(error),
        )
    })?;
    if let Some(convert) = query.convert.as_deref() {
        if !conversion_flow::is_conversion_state(convert) {
            return Err(ApiError::from(libredev_common::Error::validation(
                "The account-linking state is invalid; start again.",
            )));
        }
        // Keep nonce and PKCE random, but use the signed conversion's random
        // state as the provider CSRF value so the callback can bind them.
        flow.state = convert.to_owned();
    }
    let location = service
        .provider()
        .authorize_url(&AuthorizeRequest { flow: &flow })
        .await
        .map_err(provider_error)?;
    let value =
        flow::encode_flow_cookie(&service.settings().flow_cookie_key, &flow).map_err(|error| {
            ApiError::from(
                libredev_common::Error::internal("Could not start the login flow.")
                    .with_detail(error),
            )
        })?;
    tracing::info!(%ip, %request_id, "oidc login redirect issued");
    let mut response = found_redirect(location.as_str());
    append_cookie(&mut response, &flow::flow_cookie(&value))?;
    Ok(response)
}

async fn callback(
    service: Extension<Arc<OidcService>>,
    State(state): State<AppState>,
    auth: AuthService,
    ClientIp(ip): ClientIp,
    RequestIdExt(request_id): RequestIdExt,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Response {
    let service = Arc::clone(&service.0);
    let conversion_callback =
        conversion_flow::has_conversion_prefix(query.state.as_deref().unwrap_or(""))
            || flow::read_flow_cookie(&headers)
                .and_then(|value| {
                    flow::decode_flow_cookie(
                        &service.settings().flow_cookie_key,
                        &value,
                        Utc::now(),
                    )
                    .ok()
                })
                .is_some_and(|decoded| conversion_flow::has_conversion_prefix(&decoded.state));
    let outcome =
        complete_callback(&service, &state, &auth, &ip.to_string(), &headers, query).await;
    let mut response = match outcome {
        Ok(response) => response,
        Err(error) => {
            if error.status().is_server_error() {
                tracing::warn!(%ip, %request_id, code = error.code(), "oidc callback failed");
            }
            error.into_response()
        }
    };
    // The flow state is single-use on every outcome (spec 10 "OIDC RP
    // flow"): clear it whether the login succeeded or was refused.
    let mut cookies_to_clear = vec![flow::clear_flow_cookie()];
    if conversion_callback {
        cookies_to_clear.push(conversion_flow::clear_conversion_cookie());
    }
    for cookie in cookies_to_clear {
        if let Err(error) = append_cookie(&mut response, &cookie) {
            return error.into_response();
        }
    }
    response
}

/// The ordered callback steps; the wrapper clears the flow cookie.
async fn complete_callback(
    service: &OidcService,
    state: &AppState,
    auth: &AuthService,
    ip: &str,
    headers: &HeaderMap,
    query: CallbackQuery,
) -> Result<Response, ApiError> {
    service
        .check_callback_rate(ip)
        .map_err(|retry| rate_limited("Too many callback attempts.", retry))?;

    // Steps 1/2: sealed, single-use flow state. Missing, tampered, or
    // expired is an authentication failure, never a redirect to login
    // (spec 10: the callback is a top-level navigation; a redirect loop
    // would hide the state).
    let flow = flow::read_flow_cookie(headers)
        .and_then(|value| {
            flow::decode_flow_cookie(&service.settings().flow_cookie_key, &value, Utc::now()).ok()
        })
        .ok_or_else(|| {
            ApiError::from(libredev_common::Error::unauthorized(
                "Login flow expired or invalid; start the sign-in again.",
            ))
        })?;
    if !flow.state_matches(query.state.as_deref().unwrap_or("")) {
        return Err(ApiError::from(libredev_common::Error::unauthorized(
            "Login flow state did not match; start the sign-in again.",
        )));
    }

    // A conversion state is authorized only by its own short-lived signed
    // cookie. Validate it before exchanging the authorization code; the
    // verified claims are checked against this target again below.
    let conversion = if conversion_flow::has_conversion_prefix(&flow.state) {
        Some(
            conversion_flow::read_state(
                &service.settings().flow_cookie_key,
                headers,
                Utc::now(),
                &flow.state,
                service.provider().issuer(),
                &service.settings().provider.redirect_url,
            )
            .map_err(|_| {
                ApiError::from(libredev_common::Error::unauthorized(
                    "The account-linking flow expired or is invalid; start again.",
                ))
            })?,
        )
    } else {
        None
    };

    // Step 3: provider errors short-circuit the exchange with a 400 naming
    // the error parameter (spec 10 "Provider error responses").
    if let Some(error) = query.error.as_deref() {
        let description = query.error_description.as_deref().unwrap_or("none");
        tracing::warn!(error, description, %ip, "oidc provider reported an authorization error");
        return Err(ApiError::from(libredev_common::Error::validation(format!(
            "The identity provider refused the sign-in: {error}"
        ))));
    }
    let code = query.code.as_deref().ok_or_else(|| {
        ApiError::from(libredev_common::Error::validation(
            "Callback was missing the authorization code.",
        ))
    })?;

    // Step 4/5: exchange and verify the `id_token` (signature, issuer,
    // audience + azp rule, nonce, expiry, iat skew all run inside the
    // `openidconnect` provider; see provider.rs).
    let tokens = service
        .provider()
        .exchange(code, &flow.verifier, &flow.nonce)
        .await
        .map_err(provider_error)?;

    // Step 6: optional UserInfo merge. The id_token is truth; userinfo only
    // fills absent fields (spec 10 "Never let userinfo override an
    // id_token field").
    let claims = merge_userinfo(service, &tokens).await?;

    // Step 7: claim mapping and the fail-closed email policy.
    let settings = service.settings();
    let mapped = claims::extract_claims(
        &claims,
        &settings.claims,
        &settings.allowed_email_domains,
        settings.ignore_email_verified,
    )
    .map_err(claim_error)?;

    // Group gate (`oidc.allowed_groups`): applies to returning and new
    // accounts alike, after claim mapping and before any provisioning.
    // Empty config = allow all.
    if !settings.group_access_allowed(&mapped.groups) {
        tracing::info!(
            %ip,
            groups = ?mapped.groups,
            allowed = ?settings.allowed_groups,
            group_field = ?settings.claims.group_field,
            "oidc login refused: no permitted group membership"
        );
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "Your account is not a member of a group permitted to sign in.",
        )));
    }

    // Step 8: identity lookup, provisioning, or refusal.
    let identities = service.identities();
    let store = auth.store();
    let issuer = service.provider().issuer();
    let existing = identities
        .find_identity(issuer, &mapped.subject)
        .await
        .map_err(ApiError::from)?;
    let mut provisioned = false;
    let user = if let Some(conversion) = conversion.as_ref() {
        // A conversion is a first-time link, never a fallback for an already
        // linked subject. This also makes a replayed callback fail closed.
        if existing.is_some() {
            return Err(ApiError::from(libredev_common::Error::forbidden(
                "That identity is already linked; start a new sign-in instead.",
            )));
        }
        let mut user = store
            .find_user_by_email(&mapped.email)
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| {
                ApiError::from(libredev_common::Error::validation(
                    "The OIDC email does not match the account being linked.",
                ))
            })?;
        let email_matches = user.email.eq_ignore_ascii_case(&mapped.email)
            && conversion.email.eq_ignore_ascii_case(&mapped.email);
        if user.id != conversion.user_id || !email_matches {
            return Err(ApiError::from(libredev_common::Error::forbidden(
                "The OIDC identity does not belong to the account being linked.",
            )));
        }
        if user.login_type != AuthMethod::Password || user.hashed_password.is_empty() {
            return Err(ApiError::from(libredev_common::Error::forbidden(
                "This account does not have password authentication available for conversion.",
            )));
        }
        match user.status {
            UserStatus::Suspended => {
                return Err(ApiError::from(libredev_common::Error::forbidden(
                    "That account cannot sign in with single sign-on.",
                )));
            }
            UserStatus::Dormant | UserStatus::Active => {}
        }
        // Check the user-side link as well as the subject-side lookup. The
        // store repeats both checks atomically to close concurrent races.
        if identities
            .find_identity_by_user(user.id)
            .await
            .map_err(ApiError::from)?
            .is_some()
        {
            return Err(ApiError::from(libredev_common::Error::conflict(
                "That account is already linked to an identity.",
            )));
        }
        identities
            .bind_identity(
                user.id,
                issuer,
                &mapped.subject,
                &idp_tokens(&tokens),
                &claims,
            )
            .await
            .map_err(|error| match error {
                crate::authn::store::StoreError::Conflict(_) => ApiError::from(
                    libredev_common::Error::conflict("That identity or account is already linked."),
                ),
                other @ crate::authn::store::StoreError::Internal(_) => ApiError::from(other),
            })?;
        if user.status == UserStatus::Dormant {
            store
                .reactivate_user(user.id)
                .await
                .map_err(ApiError::from)?;
            user.status = UserStatus::Active;
        }
        user
    } else if let Some(identity) = existing {
        let user = store
            .find_user_by_id(identity.user_id)
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| {
                ApiError::from(libredev_common::Error::forbidden(
                    "That account cannot sign in with single sign-on.",
                ))
            })?;
        if user.login_type == AuthMethod::None {
            return Err(ApiError::from(libredev_common::Error::forbidden(
                "That account cannot sign in with single sign-on.",
            )));
        }
        match user.status {
            UserStatus::Suspended => {
                return Err(ApiError::from(libredev_common::Error::forbidden(
                    "That account cannot sign in with single sign-on.",
                )));
            }
            UserStatus::Dormant => store
                .reactivate_user(user.id)
                .await
                .map_err(ApiError::from)?,
            UserStatus::Active => {}
        }
        // Refresh stored claims/tokens on every successful login
        // (spec 10). Failures are logged, not fatal: the identity and
        // session are already verified.
        if let Err(error) = identities
            .refresh_identity(issuer, &mapped.subject, &idp_tokens(&tokens), &claims)
            .await
        {
            tracing::warn!(%ip, error = %error, "oidc identity refresh write failed");
        }
        user
    } else {
        // NO email-fallback linking (spec 10): binding by claim email
        // lets a victim-issued token hijack an existing account. An
        // unlinked local account with the same email is refused with a
        // hint at the admin bind path instead.
        if store
            .find_user_by_email(&mapped.email)
            .await
            .map_err(ApiError::from)?
            .is_some()
        {
            tracing::info!(%ip, "oidc login refused: email matches an unlinked account");
            return Err(ApiError::from(libredev_common::Error::forbidden(
                "That email belongs to an account without a linked identity; \
                 an administrator must connect them, or the user can link from account security settings.",
            )));
        }
        provisioned = true;
        provision(service, auth, &mapped, &claims, &tokens).await?
    };

    if user.login_type == AuthMethod::None {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "That account cannot sign in with single sign-on.",
        )));
    }

    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();

    if let Some(conversion) = conversion.as_ref() {
        let initiator = store
            .find_user_by_id(conversion.initiator_id)
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| user.clone());
        record_conversion_audit(
            state,
            ip,
            user_agent,
            &user,
            &initiator,
            conversion,
            issuer,
            &mapped.subject,
        )
        .await;
        // Conversion is a credential change: invalidate old interactive
        // sessions before issuing the new OIDC session (or pending-MFA
        // credential), without revoking unrelated PATs or daemon tokens.
        let sessions = store
            .list_tokens_for_user(user.id)
            .await
            .map_err(ApiError::from)?;
        for session in sessions
            .into_iter()
            .filter(|token| token.kind == TokenKind::Session && token.revoked_at.is_none())
        {
            store
                .revoke_token(&session.id)
                .await
                .map_err(ApiError::from)?;
        }
    }

    // Step 8.5: claim reconciliation (spec 10 group sync) plus the
    // provisioning default-organization membership. Runs after identity
    // resolution/refresh and before any credential or MFA handoff is minted.
    // A sync failure rolls the whole plan back and is logged, not fatal: the
    // next login retries the diff, and refusing service outright on a
    // transient store failure is worse than one stale grant. Suspension is
    // different — it commits, and this request must not then issue a session
    // for the account it just deprovisioned.
    if settings.group_sync.enabled || provisioned || conversion.is_some() {
        if let Some(db) = &state.db {
            match reconcile::sync_user(
                db,
                settings,
                store,
                &state.audit,
                &user,
                &claims,
                &mapped.groups,
                provisioned,
                &ip.to_string(),
                user_agent,
            )
            .await
            {
                Ok(outcome) => {
                    if outcome.plan.suspend {
                        tracing::info!(
                            %ip,
                            user_id = %user.id,
                            "oidc group sync suspended the account; refusing sign-in"
                        );
                        return Err(ApiError::from(libredev_common::Error::forbidden(
                            "That account cannot sign in with single sign-on.",
                        )));
                    }
                    if !outcome.skipped.is_empty() {
                        tracing::warn!(
                            %ip,
                            skipped = ?outcome.skipped,
                            "oidc group sync skipped unmapped targets"
                        );
                    }
                }
                Err(error) => {
                    tracing::warn!(
                        %ip,
                        user_id = %user.id,
                        error = %error,
                        "oidc group sync failed; login continues with existing grants"
                    );
                }
            }
        } else if settings.group_sync.enabled {
            tracing::warn!("oidc group sync is enabled but no database is attached; skipping");
        }
    }

    // Step 9: apply the same deployment MFA policy as password login before
    // minting any credential. A pending OIDC primary receives only the
    // five-minute MFA cookie and a browser handoff to the existing MFA screen.
    let pending_mfa = match state.mfa.as_ref() {
        Some(mfa) => mfa.primary_outcome(&user, AuthMethod::Oidc).await? == PrimaryOutcome::Pending,
        None => false,
    };

    if pending_mfa {
        let pending = auth
            .issue_session(&user, AuthMethod::Oidc, Amr::empty(), true)
            .await?;
        record_login_audit(
            state,
            ip,
            user_agent,
            &user,
            &mapped,
            issuer,
            provisioned,
            true,
        )
        .await;
        let mut response = found_redirect(&pending_mfa_location(&flow.redirect));
        // An older full session must not survive a new login that is still
        // waiting for its second factor.
        append_cookie(&mut response, &cookies::clear_session_cookie())?;
        append_cookie(
            &mut response,
            &cookies::mfa_cookie(&pending.token, PENDING_MFA_TTL_SECS),
        )?;
        if let Some(csrf) = pending.csrf_token.as_deref() {
            append_cookie(
                &mut response,
                &cookies::csrf_cookie_with_ttl(csrf, PENDING_MFA_TTL_SECS),
            )?;
        } else {
            append_cookie(&mut response, &cookies::clear_csrf_cookie())?;
        }
        return Ok(response);
    }

    let session = auth
        .issue_session(&user, AuthMethod::Oidc, Amr::empty(), false)
        .await?;
    record_login_audit(
        state,
        ip,
        user_agent,
        &user,
        &mapped,
        issuer,
        provisioned,
        false,
    )
    .await;

    let mut response = found_redirect(&flow.redirect);
    append_cookie(&mut response, &cookies::session_cookie(&session.token))?;
    append_cookie(&mut response, &cookies::clear_mfa_cookie())?;
    if let Some(csrf) = session.csrf_token.as_deref() {
        append_cookie(&mut response, &cookies::csrf_cookie(csrf))?;
    }
    Ok(response)
}

/// Provision a fresh account for a verified identity (spec 10 order:
/// first-user-owner, auto-provision flag, collision-suffixed username).
/// Runs under the same first-owner lock as `/bootstrap`, and
/// [`OidcStore::provision_user`] keeps the insert itself atomic.
async fn provision(
    service: &OidcService,
    auth: &AuthService,
    mapped: &claims::MappedClaims,
    merged_claims: &serde_json::Value,
    tokens: &TokenSet,
) -> Result<crate::authn::store::UserRecord, ApiError> {
    let settings = service.settings();
    let _guard = auth.inner.bootstrap_lock.lock().await;
    let is_first = auth.store().count_users().await.map_err(ApiError::from)? == 0;
    if !is_first && !settings.auto_provision {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "User signups are disabled; an administrator must create the account first.",
        )));
    }
    // First-user-owner outranks everything (a misconfigured mapping must
    // never lock the instance out); a mapped group grants its role at
    // provisioning; unmapped newcomers stay members.
    let role = if is_first {
        Role::Owner
    } else {
        settings
            .role_for_groups(&mapped.groups)
            .unwrap_or(Role::Member)
    };
    let suffixes = claims::random_suffixes(claims::MAX_USERNAME_ATTEMPTS).map_err(|detail| {
        ApiError::from(
            libredev_common::Error::internal("Could not generate a username.").with_detail(detail),
        )
    })?;
    let issuer = service.provider().issuer();
    for username in claims::candidate_usernames(&mapped.username, suffixes.into_iter()) {
        match service
            .identities()
            .provision_user(
                &mapped.email,
                &username,
                role,
                issuer,
                &mapped.subject,
                &idp_tokens(tokens),
                merged_claims,
            )
            .await
        {
            Ok(user) => return Ok(user),
            Err(ProvisionError::UsernameTaken) => {}
            Err(ProvisionError::EmailTaken) => {
                return Err(ApiError::from(libredev_common::Error::forbidden(
                    "That email belongs to an account without a linked identity; \
                     an administrator must connect them, or the user can link from account security settings.",
                )));
            }
            Err(ProvisionError::Failed(error)) => return Err(ApiError::from(error)),
        }
    }
    Err(ApiError::from(libredev_common::Error::conflict(
        "Could not derive a unique username from the profile; contact an administrator.",
    )))
}

/// Merge `UserInfo` claims per `use_userinfo` mode. `Auto` fetches only
/// when a configured claim field is absent from the (verified) `id_token`
/// and treats fetch failures as non-fatal; `Always` fails the login if the
/// fetch fails, because the operator declared the fields required.
async fn merge_userinfo(
    service: &OidcService,
    tokens: &TokenSet,
) -> Result<serde_json::Value, ApiError> {
    let settings = service.settings();
    let wants_userinfo = match settings.use_userinfo {
        UserinfoMode::Never => false,
        UserinfoMode::Auto => {
            let missing_email = claims::claim_path(
                &tokens.id_token_claims,
                settings.claims.email_field.as_deref().unwrap_or("email"),
            )
            .is_none();
            let missing_username = settings
                .claims
                .username_field
                .as_deref()
                .is_some_and(|field| claims::claim_path(&tokens.id_token_claims, field).is_none());
            let missing_name =
                settings.claims.name_field.as_deref().is_some_and(|field| {
                    claims::claim_path(&tokens.id_token_claims, field).is_none()
                });
            let missing_groups =
                settings.claims.group_field.as_deref().is_some_and(|field| {
                    claims::claim_path(&tokens.id_token_claims, field).is_none()
                });
            missing_email || missing_username || missing_name || missing_groups
        }
        UserinfoMode::Always => true,
    };
    if !wants_userinfo {
        return Ok(tokens.id_token_claims.clone());
    }
    let Some(access_token) = tokens.access_token.as_deref() else {
        if settings.use_userinfo == UserinfoMode::Always {
            return Err(ApiError::from(libredev_common::Error::unavailable(
                "The identity provider returned no access token for the userinfo lookup.",
            )));
        }
        return Ok(tokens.id_token_claims.clone());
    };
    match service.provider().userinfo(access_token).await {
        Ok(info) => Ok(claims::merge_claims(&tokens.id_token_claims, Some(&info))),
        Err(error) if settings.use_userinfo == UserinfoMode::Always => Err(provider_error(error)),
        Err(error) => {
            tracing::warn!(error = %error, "oidc userinfo lookup failed; using id_token claims");
            Ok(tokens.id_token_claims.clone())
        }
    }
}

/// Record the security-sensitive link after the atomic bind. The initiation
/// event is written by the conversion route; this event records the verified
/// callback result without ever logging the state, password, or identity
/// provider tokens.
#[allow(clippy::too_many_arguments)]
async fn record_conversion_audit(
    state: &AppState,
    ip: &str,
    user_agent: &str,
    user: &crate::authn::store::UserRecord,
    initiator: &crate::authn::store::UserRecord,
    conversion: &conversion_flow::ConversionState,
    issuer: &str,
    external_id: &str,
) {
    let actor = AuditUser {
        id: initiator.id,
        username: initiator.username.clone(),
        name: initiator.username.clone(),
        avatar_url: String::new(),
        email: initiator.email.clone(),
        status: format!("{:?}", initiator.status).to_lowercase(),
    };
    let event = AuditEvent::background(
        AuditAction::Write,
        AuditResource::new(AuditResourceType::User, user.id.to_string())
            .with_target(user.username.clone()),
    )
    .with_ip(ip)
    .with_user_agent(user_agent)
    .with_actor(actor)
    .with_additional(json!({
        "oidc_conversion": "completed",
        "issuer": issuer,
        "external_id": external_id,
        "initiator_id": conversion.initiator_id,
        "admin_initiated": conversion.admin_initiated,
    }));
    if let Err(error) = state.audit.record(&event).await {
        tracing::warn!(error = %error, "oidc conversion audit record failed");
    }
}

/// Audit the successful login, plus a `register` event when the login
/// created the account (spec 10 audit bullets).
async fn record_login_audit(
    state: &AppState,
    ip: &str,
    user_agent: &str,
    user: &crate::authn::store::UserRecord,
    mapped: &claims::MappedClaims,
    issuer: &str,
    provisioned: bool,
    pending_mfa: bool,
) {
    let actor = AuditUser {
        id: user.id,
        username: user.username.clone(),
        name: user.username.clone(),
        avatar_url: String::new(),
        email: user.email.clone(),
        status: format!("{:?}", user.status).to_lowercase(),
    };
    if provisioned {
        let event = AuditEvent::background(
            AuditAction::Register,
            AuditResource::new(AuditResourceType::User, user.id.to_string())
                .with_target(user.username.clone()),
        )
        .with_ip(ip)
        .with_user_agent(user_agent)
        .with_actor(actor.clone())
        .with_additional(json!({"login_type": "oidc", "issuer": issuer}));
        if let Err(error) = state.audit.record(&event).await {
            tracing::warn!(error = %error, "oidc register audit record failed");
        }
    }
    let event = AuditEvent::background(
        AuditAction::Login,
        AuditResource::new(AuditResourceType::User, user.id.to_string())
            .with_target(user.username.clone()),
    )
    .with_ip(ip)
    .with_user_agent(user_agent)
    .with_actor(actor)
    .with_additional(json!({
        "login_type": "oidc",
        "issuer": issuer,
        "email": mapped.email,
        "mfa_pending": pending_mfa,
    }));
    if let Err(error) = state.audit.record(&event).await {
        tracing::warn!(error = %error, "oidc login audit record failed");
    }
}

fn idp_tokens(tokens: &TokenSet) -> IdpTokens {
    IdpTokens {
        access_token: tokens.access_token.clone(),
        refresh_token: tokens.refresh_token.clone(),
        expiry: tokens.refresh_expires_at,
    }
}

fn append_cookie(response: &mut Response, cookie: &str) -> Result<(), ApiError> {
    let value = HeaderValue::from_str(cookie).map_err(|error| {
        ApiError::from(
            libredev_common::Error::internal("Could not set the session cookie.")
                .with_detail(error),
        )
    })?;
    response.headers_mut().append(header::SET_COOKIE, value);
    Ok(())
}

/// Build the same-site pending-MFA handoff while preserving the sanitized
/// post-login destination. Form encoding keeps the redirect as one query value.
fn pending_mfa_location(redirect: &str) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("redirect_uri", redirect)
        .finish();
    format!("/auth/mfa?{query}")
}

/// A `302 Found` carrying `Location`, as the module contract specifies:
/// axum 0.8 only ships 303/307/308 helpers, so the OIDC browser handoff
/// builds the status line directly.
fn found_redirect(location: &str) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::FOUND;
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
}

/// `Cache-Control: no-store` on OIDC browser and claims responses: the
/// authorization redirect embeds one-time state, the callback rides on an
/// authorization code, and claims can contain sensitive identity data.
pub(crate) async fn no_store(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn rate_limited(message: &str, retry_after: std::time::Duration) -> ApiError {
    ApiError::from(libredev_common::Error::rate_limited(
        message,
        Some(retry_after),
    ))
}

/// Provider failures map onto the spec-17 envelope: verification failures
/// are a bad-login 400, everything else (metadata, transport, exchange) is
/// a 503 with the technical cause kept in `detail` only.
fn provider_error(error: ProviderError) -> ApiError {
    match error {
        ProviderError::Verification(detail) => ApiError::from(
            libredev_common::Error::validation(
                "The identity provider response could not be verified.",
            )
            .with_detail(detail),
        ),
        other => ApiError::from(
            libredev_common::Error::unavailable("The identity provider could not be reached.")
                .with_detail(other),
        ),
    }
}

/// Claim policy refusals are 403 (the token verified; the profile was
/// refused), with the stable `ClaimError` prose as the message.
fn claim_error(error: ClaimError) -> ApiError {
    ApiError::from(libredev_common::Error::forbidden(error.to_string()))
}

/// Serializable view kept for the future admin "linked identities" panel;
/// the callback does not return a body (it redirects).
#[derive(Debug, Serialize)]
pub struct LinkedIdentityView {
    pub issuer: String,
    pub external_id: String,
    pub linked_at: chrono::DateTime<Utc>,
}

#[cfg(test)]
mod versioned_keyring_tests {
    use libredev_config::{
        Deployment, EnvelopeKeyringConfig, SecretKey, VersionedSecretKey,
    };
    use libredev_crypto::envelope::Keyring;
    use sqlx::PgPool;

    use super::*;
    use crate::secrets::{
        DeliveryPolicy, FilePathPolicy, SecretsBudgets, SecretsService,
        deployment_envelope_keyring,
    };

    fn key(byte: u8) -> SecretKey {
        SecretKey::parse(&format!("{byte:02x}").repeat(32)).expect("32-byte test key")
    }

    fn rotated_config() -> EnvelopeKeyringConfig {
        EnvelopeKeyringConfig::new(
            VersionedSecretKey::new(2, key(0x22)),
            vec![VersionedSecretKey::new(1, key(0x11))],
        )
    }

    fn service(pool: PgPool, keyring: Arc<Keyring>) -> Arc<SecretsService> {
        Arc::new(SecretsService::new_shared(
            pool,
            keyring,
            SecretsBudgets::default(),
            DeliveryPolicy {
                file_path: FilePathPolicy::Allowed,
            },
        ))
    }

    #[tokio::test]
    async fn oidc_selects_the_exact_boot_secrets_ring() {
        tokio::task::yield_now().await;
        let config = Deployment {
            secret_key: Some(key(0x11)),
            envelope_keyring: rotated_config(),
            ..Deployment::default()
        };
        let shared = deployment_envelope_keyring(&config)
            .expect("shared assembly")
            .expect("durable ring");
        let pool = PgPool::connect_lazy("postgres://invalid.invalid/unused")
            .expect("lazy shared-ring test pool");
        let mut state = AppState::new(config);
        state.secrets = Some(service(pool, Arc::clone(&shared)));

        let selected = identity_keyring(&state)
            .expect("valid shared selection")
            .expect("durable OIDC ring");
        assert!(
            Arc::ptr_eq(&shared, &selected),
            "OIDC must reuse the service Arc rather than reconstructing a ring"
        );
        assert_eq!(selected.active_version(), 2);
    }

    #[tokio::test]
    async fn ephemeral_service_ring_is_not_leaked_into_oidc() {
        tokio::task::yield_now().await;
        let pool = PgPool::connect_lazy("postgres://invalid.invalid/unused")
            .expect("lazy ephemeral test pool");
        let process_random = Arc::new(Keyring::new(1, [0x99; 32]));
        let mut state = AppState::new(Deployment::default());
        state.secrets = Some(service(pool, process_random));

        assert!(
            identity_keyring(&state)
                .expect("ephemeral selection")
                .is_none(),
            "the random local secrets fallback must not enable OIDC/rewrap"
        );
    }

    #[tokio::test]
    async fn invalid_explicit_versions_cannot_bypass_validation_via_service_state() {
        tokio::task::yield_now().await;
        let config = Deployment {
            secret_key: Some(key(0x11)),
            envelope_keyring: EnvelopeKeyringConfig::new(
                VersionedSecretKey::new(2, key(0x22)),
                vec![VersionedSecretKey::new(2, key(0x22))],
            ),
            ..Deployment::default()
        };
        let pool = PgPool::connect_lazy("postgres://invalid.invalid/unused")
            .expect("lazy invalid-config test pool");
        let mut state = AppState::new(config);
        state.secrets = Some(service(pool, Arc::new(Keyring::new(1, [0x11; 32]))));

        assert!(matches!(
            identity_keyring(&state),
            Err(crate::secrets::EnvelopeKeyringError::Config(
                libredev_config::EnvelopeKeyringError::DuplicateVersion(2)
            ))
        ));
    }
}
