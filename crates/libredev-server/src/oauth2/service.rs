//! `OAuth2` provider orchestration (spec 10).
//!
//! Turns HTTP parameters into store operations: client CRUD with additive
//! secret inventories (one-time plaintext per mint, metadata listings,
//! per-credential retirement), the authorization-code flow with PKCE(S256),
//! token issuance against `api_keys` (kind `oauth_app`), refresh rotation
//! with family reuse revocation, RFC 7009 revocation, and the discovery
//! document. All presented secrets are verified through the shared
//! [`TokenHasher`] (spec 35 section 3.1); plaintext exists only inside
//! the responses that must return it (client create, rotation, token issue).
//!
//! ## Subject authorization (consent/grant funnel)
//!
//! [`OAuth2Provider::authorize_subject`] is the ONE subject-authorization
//! helper guarding every consent/grant operation (`/oauth2/authorize`
//! approval, `/oauth2/consent` details, the `DELETE /oauth2/token(s)`
//! purge, and the `GET/DELETE /oauth2/grants*` management surface). It
//! evaluates the action (`Read` for details/listing, `Create`/`Delete` for
//! approval/revocation) against the subject-owner-scoped
//! `oauth2_app_code_token` resource — roles ∩ credential scope, through a
//! lane-local owner floor the authorization core never attaches to other
//! lanes — and, before any code reaches [`ProviderStore::store_code`],
//! compares the requested scopes with the credential's own scope list.
//! Empty, narrowed, or resource-allow-listed ("unprovable") restricted
//! credentials are rejected outright: a credential that cannot carry the
//! scopes itself may never mint OAuth grants that carry them.

use base64::Engine as _;
use chrono::{Duration, Utc};
use std::future::Future;
use uuid::Uuid;

use crate::authn::AuthContext;
use crate::authn::AuthService;
use crate::authn::service::IssuedSession;
use crate::authn::store::UserRecord;
use crate::authn::store::{Role, SCOPE_ALL, canonical_scope};
use crate::authn::tokens::{self, TokenHasher};
use crate::authorization::resolve::Authz;
use crate::authorization::{Action, Grant, Level, Resource, evaluate};

use super::error::OAuth2Error;
use super::store::{
    ClientSecretRow, CodeExchangeParams, IssuedValidity, OAuth2Client, ProviderStore,
    RefreshRotationParams, StoreError,
};

/// Authorization-code lifetime (spec 10: short-lived, single use).
pub const CODE_TTL: Duration = Duration::minutes(10);
/// Access-token lifetime in seconds (1 hour).
pub const ACCESS_TTL_SECS: i64 = 3_600;
/// Refresh-token lifetime (30 days, session refresh default).
pub const REFRESH_TTL: Duration = Duration::days(30);
/// Maximum number of attempt-local plaintext mints for one token request.
/// Every retry follows a fully rolled-back store attempt; reuse, binding, and
/// ordinary credential failures are never retried.
pub(crate) const SUCCESSOR_MINT_ATTEMPTS: usize = 3;
/// Grant types this provider implements (spec 10).
pub const GRANT_TYPES: &[&str] = &["authorization_code", "refresh_token"];
/// The redirect-based flow: registration requires redirect URIs, and it
/// is the only source of a first refresh token.
pub const GRANT_AUTHORIZATION_CODE: &str = "authorization_code";
/// Rotation-only grant. A client registered for it must also be
/// registered for `authorization_code` (there is no other way to obtain
/// the first refresh token on this provider).
pub const GRANT_REFRESH_TOKEN: &str = "refresh_token";

/// Validates a client's registered `grant_types` against what this
/// provider can actually honor (audit P2: every flow must enforce the
/// grant set, so the stored set must be sane at registration/update
/// time). Rules:
///
/// - empty ⇒ the provider default (`authorization_code`), returned as
///   such;
/// - duplicates are rejected (an exact-grant check would silently
///   disagree with list membership across code paths);
/// - `refresh_token` requires `authorization_code`: on this provider a
///   refresh token is only ever minted by the code flow, so a
///   refresh-only registration is an unfulfillable promise;
/// - `authorization_code` requires redirect URIs (there is nowhere to
///   send the user otherwise);
/// - unknown grant types are rejected — accepting them would advertise
///   flows the token endpoint answers with `unsupported_grant_type`.
pub fn validate_grant_metadata(
    grant_types: &[String],
    has_redirect_uris: bool,
) -> Result<Vec<String>, OAuth2Error> {
    if grant_types.is_empty() {
        return Ok(vec![GRANT_AUTHORIZATION_CODE.to_owned()]);
    }
    let mut seen = std::collections::HashSet::new();
    for grant in grant_types {
        if !GRANT_TYPES.contains(&grant.as_str()) {
            return Err(OAuth2Error::invalid_request(format!(
                "unsupported grant_type: {grant}"
            )));
        }
        if !seen.insert(grant.as_str()) {
            return Err(OAuth2Error::invalid_request(format!(
                "duplicate grant_type: {grant}"
            )));
        }
    }
    if seen.contains(GRANT_REFRESH_TOKEN) && !seen.contains(GRANT_AUTHORIZATION_CODE) {
        return Err(OAuth2Error::invalid_request(
            "grant_type refresh_token requires authorization_code \
             (the code flow is the only source of a refresh token)"
                .to_owned(),
        ));
    }
    if seen.contains(GRANT_AUTHORIZATION_CODE) && !has_redirect_uris {
        return Err(OAuth2Error::invalid_request(
            "grant_type authorization_code requires redirect_uris".to_owned(),
        ));
    }
    Ok(grant_types.to_vec())
}

/// The exact grant a stored client must carry for one flow. A missing or
/// drifted registration answer `unauthorized_client` (RFC 6749 §5.2),
/// never a silent pass.
fn require_grant(client: &OAuth2Client, grant: &str) -> Result<(), OAuth2Error> {
    if client.grant_types.iter().any(|g| g == grant) {
        Ok(())
    } else {
        Err(OAuth2Error::unauthorized_client(format!(
            "the client is not registered for the {grant} grant"
        )))
    }
}

/// RFC 9728 OAuth 2.0 Protected Resource Metadata for this deployment.
/// The resource server and this provider are the same binary, so
/// `authorization_servers` names the provider's issuer (spec 22 §3.6) and
/// `scopes_supported` is the platform's bearer-token scope catalog —
/// exactly the scope names the resource server accepts (audit P2: the
/// metadata route must tell clients the truth about this resource).
#[must_use]
pub fn protected_resource_metadata(resource: &str, issuer: &str) -> serde_json::Value {
    serde_json::json!({
        "resource": resource,
        "authorization_servers": [issuer],
        "scopes_supported": crate::authn::MINTABLE_SCOPES,
        "bearer_methods_supported": ["header"],
        "resource_name": "LibreDev",
    })
}

/// Wire-format prefixes. Client secrets and refresh tokens are provider
/// credentials with their own §3.1 rows, not `ldv_` access tokens from
/// the spec 22 registry; the module docs and the final report flag this
/// divergence for the spec owner.
const CLIENT_SECRET_PREFIX: &str = "lcs";
const REFRESH_PREFIX: &str = "lrt";
const CODE_PREFIX_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const ALPHANUMERIC: &[u8; 62] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// A freshly minted client secret. The plaintext is returned exactly once
/// (create/rotation response); the row id addresses it on the inventory
/// and retirement surfaces afterwards.
pub struct IssuedClientSecret {
    /// Plaintext secret (`lcs_<secret>`), never stored or logged.
    pub secret: String,
    /// Inventory row id — the `app_secret_id` future grants are stamped
    /// with and the handle the per-credential retirement route takes.
    pub id: Uuid,
}

/// Successful token-endpoint outcome.
#[derive(serde::Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub scope: String,
}

/// Plaintext exists only inside one bounded attempt. It is dropped on every
/// error path and moves into `TokenResponse` only after commit and a final
/// freshness check.
struct MintedSuccessor {
    api_key_id: String,
    access_token: String,
    refresh_token: Option<String>,
}

impl MintedSuccessor {
    fn mint(include_refresh: bool) -> Result<Self, OAuth2Error> {
        let (api_key_id, _secret, access_token) =
            tokens::mint("at").map_err(|_| server_error("token minting"))?;
        let refresh_token = if include_refresh {
            Some(format!(
                "{REFRESH_PREFIX}_{}_{}",
                random_from_alphabet::<12>(CODE_PREFIX_ALPHABET)?,
                random_base64url_string()?
            ))
        } else {
            None
        };
        Ok(Self {
            api_key_id,
            access_token,
            refresh_token,
        })
    }
}

enum IssuanceError {
    Store(StoreError),
    OAuth(OAuth2Error),
}

fn retryable_successor_error(error: &StoreError) -> bool {
    matches!(
        error,
        StoreError::StaleAccessSequence
            | StoreError::StaleRefreshSequence
            | StoreError::SuccessorExpired
    )
}

fn retryable_issuance_error(error: &IssuanceError) -> bool {
    match error {
        IssuanceError::Store(error) => retryable_successor_error(error),
        IssuanceError::OAuth(_) => false,
    }
}

/// Run an explicit bounded fresh-mint path. The attempt closure must create
/// new plaintext and let the store recompute every digest and validity window;
/// returning the final retryable error lets the caller answer without any
/// plaintext. Non-retryable outcomes (especially `RefreshReuse`) return
/// immediately.
async fn bounded_fresh_retry<T, E, F, Fut>(
    mut attempt: F,
    retryable: fn(&E) -> bool,
) -> Result<T, E>
where
    F: FnMut(usize) -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    let mut attempt_number = 1;
    loop {
        match attempt(attempt_number).await {
            Err(error)
                if retryable(&error) && attempt_number < SUCCESSOR_MINT_ATTEMPTS =>
            {
                attempt_number += 1;
            }
            result => return result,
        }
    }
}

fn token_response(
    minted: MintedSuccessor,
    scopes: Vec<String>,
    validity: IssuedValidity,
) -> Result<TokenResponse, OAuth2Error> {
    // This is deliberately AFTER commit and deliberately NOT retried: the
    // predecessor may already be consumed. Never emit plaintext for a
    // credential that reached exact expiry while the response was constructed.
    if !validity.is_fresh_at(Utc::now()) {
        return Err(server_error("token issuance"));
    }
    Ok(TokenResponse {
        access_token: minted.access_token,
        token_type: "Bearer",
        expires_in: ACCESS_TTL_SECS,
        refresh_token: minted.refresh_token,
        scope: scopes.join(" "),
    })
}

/// Validate-then-consent payload returned to the dedicated browser consent
/// UI before it `POSTs` an approval or denial.
#[derive(serde::Serialize)]
pub struct ConsentRequest {
    pub client_id: String,
    pub client_name: String,
    pub client_type: String,
    pub requested_scopes: Vec<String>,
    pub redirect_uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

/// A validated authorization request ready for approval or denial.
pub struct PendingAuthorization {
    pub client: OAuth2Client,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub state: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
}

pub struct OAuth2Provider {
    store: ProviderStore,
    auth: AuthService,
    hasher: TokenHasher,
}

impl OAuth2Provider {
    /// Builds the provider over the deployment pool and mounted auth
    /// service. The pool may be `None` before connect; handlers answer
    /// 503 then.
    #[must_use]
    pub fn new(db: sqlx::postgres::PgPool, auth: AuthService) -> Self {
        let hasher = auth.tokens().clone();
        Self {
            store: ProviderStore::new(db),
            auth,
            hasher,
        }
    }

    #[must_use]
    pub fn store(&self) -> &ProviderStore {
        &self.store
    }

    /// Issuer base URL: configured `access_url`, else the request's
    /// `Origin` (tests and reverse-proxies without absolute config).
    #[must_use]
    pub fn issuer(access_url: Option<&str>, origin: Option<&str>) -> String {
        let base = access_url.or(origin).unwrap_or("");
        base.trim_end_matches('/').to_owned()
    }

    // ------------------------------------------------------------------
    // Client management (/api/v1/oauth2/clients)
    // ------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub async fn create_client(
        &self,
        organization_id: Uuid,
        name: &str,
        icon: &str,
        client_type: &str,
        redirect_uris: &[String],
        scopes: &[String],
        created_by: Option<Uuid>,
    ) -> Result<(OAuth2Client, Option<IssuedClientSecret>), OAuth2Error> {
        if client_type != "confidential" && client_type != "public" {
            return Err(OAuth2Error::invalid_request(
                "client_type must be confidential or public.",
            ));
        }
        // Management creates carry the provider default grant set; the
        // same registration rules apply (the default flow is
        // redirect-based, so it needs redirect URIs).
        let grant_types =
            validate_grant_metadata(&default_grant_types(), !redirect_uris.is_empty())?;
        let public_id = format!("client_{}", random_alphanumeric::<12>()?);
        let client = self
            .store
            .create_client(
                organization_id,
                &public_id,
                name,
                icon,
                client_type,
                redirect_uris,
                &grant_types,
                scopes,
                created_by,
            )
            .await
            .map_err(|error| storage_error("create client", error))?;
        // Public clients authenticate by identity + PKCE and never
        // carry a secret.
        let secret = if client_type == "confidential" {
            Some(self.issue_secret(client.id, None).await?)
        } else {
            None
        };
        Ok((client, secret))
    }

    /// RFC 7591 dynamic registration insert. Metadata arrives on the
    /// wire instead of through an authenticated management call, so no
    /// creator identity exists (`created_by` stays NULL, the same shape
    /// pre-0009 rows carry). The requested grant types run through
    /// [`validate_grant_metadata`] before anything is stored.
    #[allow(clippy::too_many_arguments)]
    pub async fn register_client(
        &self,
        organization_id: Uuid,
        client_name: &str,
        client_type: &str,
        redirect_uris: &[String],
        grant_types: &[String],
        scopes: &[String],
    ) -> Result<(OAuth2Client, Option<IssuedClientSecret>), OAuth2Error> {
        if client_type != "confidential" && client_type != "public" {
            return Err(OAuth2Error::invalid_request(
                "client_type must be confidential or public.",
            ));
        }
        let default_grants;
        let grants = validate_grant_metadata(
            if grant_types.is_empty() {
                default_grants = default_grant_types();
                &default_grants
            } else {
                grant_types
            },
            !redirect_uris.is_empty(),
        )
        // Registration metadata failures answer the RFC 7591 code
        // (the handler pre-validates the obvious ones; this is the
        // shared-rules backstop).
        .map_err(|error| OAuth2Error {
            code: "invalid_client_metadata",
            ..error
        })?;
        let public_id = format!("client_{}", random_alphanumeric::<12>()?);
        let client = self
            .store
            .create_client(
                organization_id,
                &public_id,
                client_name,
                "",
                client_type,
                redirect_uris,
                &grants,
                scopes,
                None,
            )
            .await
            .map_err(|error| storage_error("register client", error))?;
        let secret = if client_type == "confidential" {
            Some(self.issue_secret(client.id, None).await?)
        } else {
            None
        };
        Ok((client, secret))
    }

    /// Mints and STORES one additional credential for the client (create
    /// and rotation share this path). Issuance is ADDITIVE: existing
    /// secret rows survive, so rotation hands out the replacement first
    /// and the operator retires the predecessor explicitly (grace window).
    /// Returns the plaintext (once) plus the inventory row id.
    pub async fn issue_secret(
        &self,
        client_pk: Uuid,
        expires_at: Option<chrono::DateTime<Utc>>,
    ) -> Result<IssuedClientSecret, OAuth2Error> {
        let secret_segment = random_base64url_string()?;
        let secret = format!("{CLIENT_SECRET_PREFIX}_{secret_segment}");
        let hashed = self
            .hasher
            .hash_secret_bytes(&secret_segment)
            .map_err(|_| server_error("secret hashing"))?;
        let display = masked_display(&secret);
        let id = self
            .store
            .issue_client_secret(
                client_pk,
                CLIENT_SECRET_PREFIX.as_bytes(),
                &hashed,
                &display,
                expires_at,
            )
            .await
            .map_err(|error| storage_error("store client secret", error))?;
        Ok(IssuedClientSecret { secret, id })
    }

    /// A client's credential inventory: metadata-only rows (id, masked
    /// display, created/last-used/expiry), newest first. Never a hash or
    /// a usable secret, so listings and logs stay plaintext-free.
    ///
    /// # Errors
    /// Unknown/soft-deleted client answers the management 404; storage
    /// failure maps to the RFC `server_error` shape.
    pub async fn list_secrets(
        &self,
        organization_id: Uuid,
        client_id: &str,
    ) -> Result<Vec<ClientSecretRow>, OAuth2Error> {
        let client = self.get_client(organization_id, client_id).await?;
        self.store
            .list_client_secrets(client.id)
            .await
            .map_err(|error| storage_error("list client secrets", error))
    }

    /// Retires ONE client credential and revokes exactly the live grants
    /// issued through it (the `app_secret_id` lineage), leaving the
    /// client's other credentials and their grants untouched. This is the
    /// explicit half of rotation-with-grace: mint the replacement first,
    /// retire the predecessor once integrators have moved.
    ///
    /// # Errors
    /// Unknown/soft-deleted client answers the management 404; an unknown
    /// `secret_id` (or one owned by another client) answers an
    /// existence-neutral 404 as well; storage failure maps to
    /// the RFC `server_error` shape.
    pub async fn retire_secret(
        &self,
        organization_id: Uuid,
        client_id: &str,
        secret_id: Uuid,
    ) -> Result<(), OAuth2Error> {
        let client = self.get_client(organization_id, client_id).await?;
        let removed = self
            .store
            .delete_client_secret(client.id, secret_id)
            .await
            .map_err(|error| storage_error("retire client secret", error))?;
        if !removed {
            return Err(OAuth2Error::new(
                axum::http::StatusCode::NOT_FOUND,
                "not_found",
                "Unknown client secret.",
            ));
        }
        Ok(())
    }

    pub async fn get_client(
        &self,
        organization_id: Uuid,
        client_id: &str,
    ) -> Result<OAuth2Client, OAuth2Error> {
        let mut client = self
            .store
            .client_by_public_id(organization_id, client_id)
            .await
            .map_err(|error| match error {
                // The management surface answers 404 on a missing or
                // soft-deleted client (the data plane's uniform 400
                // posture does not apply to authenticated CRUD reads).
                StoreError::ClientNotFound => OAuth2Error::new(
                    axum::http::StatusCode::NOT_FOUND,
                    "not_found",
                    "Unknown client.",
                ),
                other => client_not_found(other),
            })?;
        // The single-client read must agree with the list endpoint's
        // `has_secret` flag.
        let with_secret = self
            .store
            .client_ids_with_secret(std::slice::from_ref(&client.id))
            .await
            .map_err(|error| storage_error("check client secret", error))?;
        client.has_secret = with_secret.contains(&client.id);
        Ok(client)
    }

    pub async fn list_clients(
        &self,
        organization_id: Uuid,
    ) -> Result<Vec<OAuth2Client>, OAuth2Error> {
        self.store
            .list_clients(organization_id)
            .await
            .map_err(|error| storage_error("list clients", error))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_client(
        &self,
        organization_id: Uuid,
        client_id: &str,
        name: &str,
        icon: &str,
        redirect_uris: &[String],
        grant_types: &[String],
        scopes: &[String],
    ) -> Result<OAuth2Client, OAuth2Error> {
        // The same registration rules protect updates: a PUT that would
        // leave the client with an unfulfillable grant set (refresh-only,
        // unknown/duplicate types, code grant without redirect URIs) is
        // rejected before anything is written.
        let grants = validate_grant_metadata(grant_types, !redirect_uris.is_empty())?;
        self.store
            .update_client(
                organization_id,
                client_id,
                name,
                icon,
                redirect_uris,
                &grants,
                scopes,
            )
            .await
            .map_err(client_not_found)
    }

    pub async fn delete_client(
        &self,
        organization_id: Uuid,
        client_id: &str,
    ) -> Result<(), OAuth2Error> {
        self.store
            .delete_client(organization_id, client_id)
            .await
            .map_err(client_not_found)
    }

    // ------------------------------------------------------------------
    // Client authentication (token and revoke endpoints)
    // ------------------------------------------------------------------

    /// Authenticates the caller of a provider endpoint. Confidential
    /// clients present HTTP Basic; public clients authenticate by
    /// identity alone and are constrained by PKCE at exchange. Unknown
    /// or wrong-secret callers all receive the same `invalid_client`.
    ///
    /// Any UNEXPIRED credential of the client verifies (additive
    /// rotation), and the winning row's `last_used_at` is refreshed.
    /// When the caller needs the credential lineage — the token flows
    /// stamp issued grants so retiring THAT credential revokes exactly
    /// those grants — use [`Self::authenticate_client_with_secret`].
    pub async fn authenticate_client(
        &self,
        client_id: &str,
        secret: Option<&str>,
    ) -> Result<OAuth2Client, OAuth2Error> {
        self.authenticate_client_with_secret(client_id, secret)
            .await
            .map(|(client, _)| client)
    }

    /// [`Self::authenticate_client`] plus the row id of the secret that
    /// authenticated (`None` for public clients) — the `app_secret_id`
    /// lineage stamped onto everything this call lets the client issue.
    pub async fn authenticate_client_with_secret(
        &self,
        client_id: &str,
        secret: Option<&str>,
    ) -> Result<(OAuth2Client, Option<Uuid>), OAuth2Error> {
        let Ok(client) = self.store.client_by_public_id_any_org(client_id).await else {
            // Burn a hash so unknown clients cost the same as wrong ones.
            let _ = self
                .hasher
                .hash_secret_bytes("libredev-oauth2-timing-equalizer");
            return Err(OAuth2Error::invalid_client("Unknown client."));
        };
        match client.client_type.as_str() {
            "public" => Ok((client, None)),
            "confidential" => {
                let Some(secret) = secret else {
                    // Burn a hash so missing and wrong secrets cost alike.
                    let _ = self
                        .hasher
                        .hash_secret_bytes("libredev-oauth2-timing-equalizer");
                    return Err(OAuth2Error::invalid_client("Invalid client credentials."));
                };
                match self
                    .store
                    .verify_client_secret(client.id, secret, &self.hasher)
                    .await
                {
                    Ok(Some(secret_id)) => Ok((client, Some(secret_id))),
                    Ok(None) | Err(StoreError::NoClientSecret | StoreError::InvalidSecret) => {
                        Err(OAuth2Error::invalid_client("Invalid client credentials."))
                    }
                    Err(other) => Err(storage_error("verify client", other)),
                }
            }
            other => Err(OAuth2Error::invalid_client(format!(
                "Unknown client type {other}."
            ))),
        }
    }

    // ------------------------------------------------------------------
    // Subject authorization (the ONE consent/grant funnel)
    // ------------------------------------------------------------------

    /// Authorize one consent/grant operation for `subject` through the
    /// single subject-authorization helper. Every route that reads or
    /// mutates a subject's authorization state runs this BEFORE doing the
    /// operation — most importantly before [`ProviderStore::store_code`]
    /// ever persists an approval:
    ///
    /// 1. **Engine vote.** `action` is evaluated against
    ///    [`OAUTH2_APP_CODE_TOKEN`] scoped to `subject` as owner, through
    ///    the lane-local owner floor ([`oauth2_grant_owner_floor`]): the
    ///    subject acts on their OWN grant rows with `Read`
    ///    (consent details, grant listing) or `Create`/`Delete`
    ///    (approval, revocation); anyone else needs an ordinary role
    ///    grant (e.g. the site wildcard for cross-subject listing).
    ///    The resolved actor carries `auth.authorization_scope()`, so
    ///    the engine intersects roles with the credential exactly like
    ///    the request guard does — an empty scope list reaches nothing,
    ///    a `read`-only credential never reaches `Create`/`Delete`, and a
    ///    resource-allow-listed credential cannot answer the unaddressed
    ///    owner-scoped question at all (fail closed, "unprovable").
    /// 2. **Requested-scope comparison.** For a restricted credential
    ///    the requested OAuth scopes must be provably inside the
    ///    credential's own scope list (see
    ///    [`restricted_credential_carries_scopes`]): approving a consent
    ///    may never mint tokens carrying scopes the presenting
    ///    credential itself does not hold.
    ///
    /// Denials answer the RFC tree (`access_denied` / `insufficient_scope`,
    /// both 403, no detail beyond the coarse reason); callers on the
    /// management tree map them to the envelope with `api_from_rfc`.
    ///
    /// # Errors
    /// `403` on any denial; `5xx` RFC `server_error` when the grant
    /// lookup itself fails (a lookup failure never means "allow").
    pub async fn authorize_subject(
        &self,
        auth: &AuthContext,
        action: Action,
        subject: Uuid,
        requested_scopes: &[String],
    ) -> Result<(), OAuth2Error> {
        let mut resolved = Authz::new(self.store.pool().clone())
            .resolve_user(auth.user.id, auth.user.role == Role::Owner)
            .await
            .map_err(|error| {
                OAuth2Error::new(
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    &format!("Authorization lookup failed: {}", error),
                )
            })?;
        // Roles and the credential are independent constraints: the
        // request scope rides the actor so every evaluation below is
        // roles ∩ scope (spec 03), exactly like `Authorizer::from_context`.
        resolved.actor.scope = auth.authorization_scope();
        resolved.grants.extend(oauth2_grant_owner_floor());
        let resource = Resource::new(OAUTH2_APP_CODE_TOKEN).with_owner(subject);
        if evaluate(&resolved.actor, &resolved.grants, action, &resource).is_deny() {
            // Coarse denial: which grant refused stays in the engine's
            // structured logs, never on the wire.
            tracing::debug!(
                actor = %auth.user.id,
                %subject,
                action = action.as_str(),
                resource_type = OAUTH2_APP_CODE_TOKEN,
                "oauth2 subject authorization denied"
            );
            return Err(OAuth2Error::access_denied(
                "The calling credential may not perform this grant operation.",
            ));
        }
        if auth.authorization_scope().is_some()
            && !restricted_credential_carries_scopes(
                &auth.token.plain_scopes(),
                !auth.token.allowed_resources().is_empty(),
                requested_scopes,
            )
        {
            return Err(OAuth2Error::new(
                axum::http::StatusCode::FORBIDDEN,
                "insufficient_scope",
                "The calling credential does not carry the requested scopes.",
            ));
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Authorization endpoint
    // ------------------------------------------------------------------

    /// Validates an authorization request without consuming anything.
    /// Failures here are answered with RFC JSON (module docs explain the
    /// deviation from redirect-carried errors); only denial after this
    /// point redirects.
    pub async fn validate_authorization(
        &self,
        client_id: &str,
        redirect_uri: Option<&str>,
        response_type: &str,
        scope: Option<&str>,
        code_challenge: Option<&str>,
        code_challenge_method: Option<&str>,
    ) -> Result<PendingAuthorization, OAuth2Error> {
        if response_type != "code" {
            return Err(OAuth2Error::unsupported_response_type(
                "Only response_type=code is supported.",
            ));
        }
        let client = self
            .store
            .client_by_public_id_any_org(client_id)
            .await
            .map_err(|_| OAuth2Error::invalid_request("Unknown client_id."))?;
        // Per-flow grant enforcement: the authorize endpoint belongs to
        // the authorization_code flow, so a client not registered for it
        // never gets a code (audit P2 — the stored grant set must gate
        // each flow independently, not just "either grant").
        require_grant(&client, GRANT_AUTHORIZATION_CODE)?;
        let Some(redirect_uri) = redirect_uri else {
            return Err(OAuth2Error::invalid_request("redirect_uri is required."));
        };
        if !client.redirect_uris.iter().any(|uri| uri == redirect_uri) {
            return Err(OAuth2Error::invalid_request(
                "redirect_uri does not match a registered URI.",
            ));
        }
        let method = code_challenge_method.unwrap_or("S256");
        if client.client_type == "public" && code_challenge.is_none() {
            return Err(OAuth2Error::invalid_request(
                "Public clients must use PKCE (code_challenge required).",
            ));
        }
        if code_challenge.is_some() && method != "S256" {
            return Err(OAuth2Error::invalid_request(
                "Only code_challenge_method=S256 is supported.",
            ));
        }
        let requested: Vec<String> =
            scope.map_or_default(|scope| scope.split_whitespace().map(str::to_owned).collect());
        // The 0004 scope column is NOT NULL, so a grant always names at
        // least one scope: requested scopes, else the client's catalog.
        let scopes = if !requested.is_empty() {
            requested
        } else if !client.scopes.is_empty() {
            client.scopes.clone()
        } else {
            return Err(OAuth2Error::invalid_scope(
                "scope is required for this client.",
            ));
        };
        if !client.scopes.is_empty()
            && let Some(unknown) = scopes
                .iter()
                .find(|scope| !client.scopes.iter().any(|granted| granted == *scope))
        {
            return Err(OAuth2Error::invalid_scope(format!(
                "Scope {unknown} is not granted to this client."
            )));
        }
        Ok(PendingAuthorization {
            client,
            redirect_uri: redirect_uri.to_owned(),
            scopes,
            state: None,
            code_challenge: code_challenge.map(str::to_owned),
            code_challenge_method: code_challenge_method.map(str::to_owned),
        })
    }

    /// Consent payload for the GET authorize prompt.
    ///
    /// # Errors
    /// Returns RFC `invalid_request` / `invalid_scope` on bad parameters.
    #[allow(clippy::too_many_arguments)] // RFC 6749 authorization-request parameter surface
    pub async fn consent_request(
        &self,
        client_id: &str,
        redirect_uri: Option<&str>,
        response_type: &str,
        scope: Option<&str>,
        code_challenge: Option<&str>,
        code_challenge_method: Option<&str>,
        state: Option<&str>,
    ) -> Result<ConsentRequest, OAuth2Error> {
        let pending = self
            .validate_authorization(
                client_id,
                redirect_uri,
                response_type,
                scope,
                code_challenge,
                code_challenge_method,
            )
            .await?;
        Ok(ConsentRequest {
            client_id: pending.client.client_id.clone(),
            client_name: pending.client.name.clone(),
            client_type: pending.client.client_type.clone(),
            requested_scopes: pending.scopes.clone(),
            redirect_uri: pending.redirect_uri.clone(),
            state: state.map(str::to_owned),
        })
    }

    /// Approves a validated authorization request and mints the code.
    /// Returns `(code, redirect_uri, state)`; the handler builds the
    /// 302 with `code` and `state` query parameters.
    #[allow(clippy::too_many_arguments)]
    pub async fn approve(
        &self,
        subject: &UserRecord,
        client_id: &str,
        redirect_uri: Option<&str>,
        response_type: &str,
        scope: Option<&str>,
        code_challenge: Option<&str>,
        code_challenge_method: Option<&str>,
        state: Option<&str>,
    ) -> Result<(String, String, Option<String>), OAuth2Error> {
        let mut pending = self
            .validate_authorization(
                client_id,
                redirect_uri,
                response_type,
                scope,
                code_challenge,
                code_challenge_method,
            )
            .await?;
        pending.state = state.map(str::to_owned);
        let code = format!(
            "{}_{}",
            random_from_alphabet::<12>(CODE_PREFIX_ALPHABET)?,
            random_base64url_string()?
        );
        self.store
            .store_code(
                &code,
                pending.client.id,
                subject.id,
                &pending.redirect_uri,
                &pending.scopes,
                pending.code_challenge.as_deref(),
                pending.code_challenge_method.as_deref(),
                CODE_TTL,
                &self.hasher,
            )
            .await
            .map_err(|error| storage_error("store code", error))?;
        Ok((code, pending.redirect_uri, pending.state))
    }

    /// Builds the query suffix for a denial redirect:
    /// `error=access_denied&state=...&error_description=...` appended to
    /// the validated `redirect_uri`. Only called once the `redirect_uri` is
    /// trusted (post-validation).
    #[must_use]
    pub fn denial_target(redirect_uri: &str, state: Option<&str>) -> String {
        let mut url = String::from(redirect_uri);
        url.push('?');
        url.push_str("error=access_denied&error_description=consent+denied");
        if let Some(state) = state {
            url.push_str("&state=");
            url.push_str(&form_urlencoded_percent_encode(state));
        }
        url
    }

    // ------------------------------------------------------------------
    // Token endpoint
    // ------------------------------------------------------------------

    /// `grant_type=authorization_code`. The client must be registered
    /// for the flow; the store then runs client/redirect/PKCE validation
    /// and consume-plus-issue in one transaction, so every rejection —
    /// wrong client, wrong redirect, bad verifier — leaves the code live
    /// for the legitimate redemption. `app_secret_id` is the client
    /// credential row that authenticated the exchange (from
    /// [`Self::authenticate_client_with_secret`]; `None` for public
    /// clients): the issued grant is stamped with it, so retiring THAT
    /// credential revokes exactly the grants issued through it.
    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_code(
        &self,
        client: &OAuth2Client,
        code: &str,
        redirect_uri: Option<&str>,
        code_verifier: Option<&str>,
        app_secret_id: Option<Uuid>,
    ) -> Result<TokenResponse, OAuth2Error> {
        require_grant(client, GRANT_AUTHORIZATION_CODE)?;
        let include_refresh = client
            .grant_types
            .iter()
            .any(|grant| grant == GRANT_REFRESH_TOKEN);
        let family_id = Uuid::now_v7();
        let attempted = bounded_fresh_retry(
            move |_| async move {
                // Fresh plaintext on EVERY attempt; the previous attempt's
                // plaintext and digests are never reused after a stale result.
                let minted = MintedSuccessor::mint(include_refresh)
                    .map_err(IssuanceError::OAuth)?;
                let params = CodeExchangeParams {
                    code,
                    client_pk: client.id,
                    client_public_id: &client.client_id,
                    redirect_uri,
                    code_verifier,
                    api_key_id: &minted.api_key_id,
                    access_token: &minted.access_token,
                    access_secs: ACCESS_TTL_SECS,
                    family_id,
                    refresh_token: minted.refresh_token.as_deref(),
                    refresh_ttl: minted.refresh_token.as_ref().map(|_| REFRESH_TTL),
                    app_secret_id,
                };
                let outcome = self
                    .store
                    .exchange_code(&params, &self.hasher)
                    .await
                    .map_err(IssuanceError::Store)?;
                Ok((minted, outcome))
            },
            retryable_issuance_error,
        )
        .await;
        match attempted {
            Ok((minted, outcome)) => {
                token_response(minted, outcome.scopes, outcome.validity)
            }
            Err(IssuanceError::OAuth(error)) => Err(error),
            Err(IssuanceError::Store(error)) if retryable_successor_error(&error) => {
                Err(server_error("token issuance"))
            }
            Err(IssuanceError::Store(error)) => Err(exchange_error(error)),
        }
    }

    /// `grant_type=refresh_token`: the client must be registered for the
    /// grant; the store then runs the client-binding check and the
    /// consume-plus-successor-issue rotation in one transaction. On
    /// replay the rotation rolls back and the whole family is revoked
    /// (spec 10; OAuth 2.0 Security BCP) — the caller still only learns
    /// `invalid_grant`. The successor inherits the credential lineage:
    /// `app_secret_id` is the secret that authenticated this rotation,
    /// falling back to the consumed row's stamp inside the store, so a
    /// successor never outruns its predecessor's revocation boundary.
    pub async fn refresh(
        &self,
        client: &OAuth2Client,
        refresh_token: &str,
        app_secret_id: Option<Uuid>,
    ) -> Result<TokenResponse, OAuth2Error> {
        require_grant(client, GRANT_REFRESH_TOKEN)?;
        let attempted = bounded_fresh_retry(
            move |_| async move {
                let minted = MintedSuccessor::mint(true).map_err(IssuanceError::OAuth)?;
                let params = RefreshRotationParams {
                    refresh_token,
                    client_pk: client.id,
                    client_public_id: &client.client_id,
                    api_key_id: &minted.api_key_id,
                    access_token: &minted.access_token,
                    access_secs: ACCESS_TTL_SECS,
                    successor_refresh_token: minted.refresh_token.as_deref(),
                    refresh_ttl: Some(REFRESH_TTL),
                    app_secret_id,
                };
                let outcome = self
                    .store
                    .rotate_refresh(&params, &self.hasher)
                    .await
                    .map_err(IssuanceError::Store)?;
                Ok((minted, outcome))
            },
            retryable_issuance_error,
        )
        .await;
        match attempted {
            Ok((minted, outcome)) => {
                token_response(minted, outcome.scopes, outcome.validity)
            }
            Err(IssuanceError::Store(StoreError::RefreshReuse)) => {
                // Reuse is never a retryable stale-artifact failure. Preserve
                // family revocation and the uniform non-leaking answer.
                if let Ok(Some(family)) = self.reuse_family(refresh_token).await {
                    let _ = self.store.revoke_family(family).await;
                }
                Err(OAuth2Error::invalid_grant(
                    "Refresh token reuse detected; the token family was revoked.",
                ))
            }
            Err(IssuanceError::OAuth(error)) => Err(error),
            Err(IssuanceError::Store(error)) if retryable_successor_error(&error) => {
                Err(server_error("token issuance"))
            }
            Err(IssuanceError::Store(error)) => Err(refresh_error(error)),
        }
    }

    async fn reuse_family(&self, refresh_token: &str) -> Result<Option<Uuid>, StoreError> {
        let Some((prefix, _)) = super::store::split_wire_secret(refresh_token) else {
            return Ok(None);
        };
        self.store.family_by_refresh_prefix(prefix).await
    }

    // ------------------------------------------------------------------
    // Revocation (RFC 7009), per-app removal, and user purge (spec 10)
    // ------------------------------------------------------------------

    /// RFC 7009: always Ok(()) for well-formed requests, whether or not
    /// the token existed; a confidential client may only revoke tokens it
    /// was issued, and mismatch is answered silently.
    pub async fn revoke(&self, client: &OAuth2Client, token: &str) -> Result<(), OAuth2Error> {
        if let Some((prefix, _)) = super::store::split_wire_secret(token)
            && let Ok(Some(family)) = self.store.family_by_refresh_prefix(prefix).await
        {
            if let Ok(Some(owner)) = self.store.client_by_grant_family(family).await
                && owner == client.id
            {
                let _ = self.store.revoke_family(family).await;
            }
            return Ok(());
        }
        // Access token: `ldv_at_<id>_<secret>` addresses the grant by
        // its api key id segment.
        if let Some((prefix, _)) = super::store::split_wire_secret(token)
            && let Some(id) = prefix.strip_prefix(b"ldv_at_")
        {
            let key_id = String::from_utf8_lossy(id).into_owned();
            if let Ok(Some(family)) = self.store.family_by_api_key_id(&key_id).await
                && let Ok(Some(owner)) = self.store.client_by_grant_family(family).await
                && owner == client.id
            {
                let _ = self.store.revoke_family(family).await;
            }
        } else if let Some(family) = self
            .store
            .family_by_api_key_id(token)
            .await
            .map_err(nonfatal)?
            && let Ok(Some(owner)) = self.store.client_by_grant_family(family).await
            && owner == client.id
        {
            let _ = self.store.revoke_family(family).await;
        }
        Ok(())
    }

    /// Spec 10 all-apps user purge (`DELETE /oauth2/token`; the plural
    /// `DELETE /oauth2/tokens` stays mounted as a scheduled removal, see
    /// the router comment in [`super::handlers`]). Revokes every grant the
    /// subject holds through the provider plus their outstanding codes.
    ///
    /// Per-application removal (the common case from the authorized-
    /// applications UI) is [`Self::revoke_user_app`]; it never touches
    /// other applications' grants for the same subject.
    ///
    /// # Errors
    /// Propagates storage failure as a 5xx envelope on the API tree.
    pub async fn revoke_user_tokens(&self, user_id: Uuid) -> Result<u64, OAuth2Error> {
        self.store
            .revoke_user_tokens(user_id)
            .await
            .map(|summary| summary.grants)
            .map_err(|error| storage_error("revoke user tokens", error))
    }

    /// Per-application revocation for one subject: removes only that
    /// application's codes, grant rows, and backing api keys. `client_id`
    /// is required (the caller has already bounded the caller to their own
    /// subject); an unknown/soft-deleted client answers through the
    /// uniform client-not-found posture.
    ///
    /// # Errors
    /// `ClientNotFound` for an unknown/soft-deleted `client_id`; a storage
    /// failure maps to the RFC `server_error` shape.
    pub async fn revoke_user_app(
        &self,
        user_id: Uuid,
        client_id: &str,
    ) -> Result<super::store::RevokedSummary, OAuth2Error> {
        self.store
            .revoke_user_grants_for_client(user_id, client_id)
            .await
            .map_err(|error| match error {
                StoreError::ClientNotFound => OAuth2Error::new(
                    axum::http::StatusCode::NOT_FOUND,
                    "not_found",
                    "Unknown client.",
                ),
                other => storage_error("revoke application grants", other),
            })
    }

    /// Per-user authorized-application listing: one projection per
    /// application the subject has live grants on (see
    /// [`ProviderStore::list_grants_for_user`]). Read-only; RBAC (self vs
    /// fleet owner) is enforced at the handler.
    ///
    /// # Errors
    /// Propagates storage failure as a 5xx envelope on the API tree.
    pub async fn list_user_apps(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<super::store::GrantView>, OAuth2Error> {
        self.store
            .list_grants_for_user(user_id)
            .await
            .map_err(|error| storage_error("list authorized applications", error))
    }

    // ------------------------------------------------------------------
    // Discovery (GET /.well-known/oauth-authorization-server)
    // ------------------------------------------------------------------

    /// RFC 8414 authorization-server metadata for the spec-fixed root
    /// path (spec 02 "`OAuth2` provider" row). The RFC-required keys come
    /// first; the provider policy fields after them are libredev
    /// extensions the reference implementation also documents.
    ///
    /// `registration_endpoint` is advertised only while dynamic
    /// registration is enabled, so discovery never points a client at an
    /// endpoint that answers `403`. Everything a client needs to keep
    /// exchanging tokens — token endpoint, grant types, auth methods,
    /// revocation — is advertised unconditionally: turning off new
    /// registrations must not break existing clients.
    #[must_use]
    pub fn discovery(&self, issuer: &str, registration_enabled: bool) -> serde_json::Value {
        let mut document = serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/oauth2/authorize"),
            "token_endpoint": format!("{issuer}/oauth2/token"),
            "revocation_endpoint": format!("{issuer}/oauth2/revoke"),
            "response_types_supported": ["code"],
            "grant_types_supported": GRANT_TYPES,
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
            "scopes_supported": [],
            "authorization_code_ttl_seconds": CODE_TTL.num_seconds(),
            "access_token_ttl_seconds": ACCESS_TTL_SECS,
            "refresh_token_ttl_seconds": REFRESH_TTL.num_seconds(),
            "refresh_token_rotation": "rotate",
            "refresh_token_reuse_detection": "revoke_family",
        });
        if registration_enabled {
            document["registration_endpoint"] =
                serde_json::Value::String(format!("{issuer}/oauth2/register"));
        }
        document
    }

    // ------------------------------------------------------------------
    // Subject session (authorize consent -> first-party session)
    // ------------------------------------------------------------------

    /// Optional: materialize the consenting subject as a session token
    /// so the app can call the API in the same redirect hop.
    ///
    /// # Errors
    /// Maps store failures to the RFC `server_error` shape.
    pub async fn issue_subject_session(
        &self,
        user: &UserRecord,
    ) -> Result<IssuedSession, OAuth2Error> {
        self.auth
            .issue_session(
                user,
                crate::authn::store::AuthMethod::Token,
                crate::authn::store::Amr::PWD,
                false,
            )
            .await
            .map_err(|_| server_error("session issuance"))
    }
}

/// Engine resource type for a subject's `OAuth2` consent/grant state
/// (codes, grants, and their backing credentials). Checks always attach
/// the owning subject, so the lane-local owner floor below fires only
/// for the owner's own rows; cross-subject questions keep their ordinary
/// role RBAC. Declared here (not in the authorization core): the core is
/// not this lane's file, and the engine accepts any resource type string.
pub const OAUTH2_APP_CODE_TOKEN: &str = "oauth2_app_code_token";

/// The lane-local owner floor: a User-level wildcard on
/// [`OAUTH2_APP_CODE_TOKEN`]. Engine semantics keep it narrow by
/// construction — User-level grants fire only when the resource names
/// the actor as its OWNER, so the floor never reaches a peer's rows —
/// and the attached credential scope still intersects every allow
/// (mirrors `coder_agents_owner_floor`; the core resolver never attaches
/// this to other lanes' resolutions).
fn oauth2_grant_owner_floor() -> Vec<Grant> {
    vec![Grant::allow(Level::User, OAUTH2_APP_CODE_TOKEN, "*", None)]
}

/// The pure requested-scope comparison behind
/// [`OAuth2Provider::authorize_subject`]'s second step. Only called for
/// RESTRICTED credentials (an unrestricted browser session or a
/// `libredev:all` PAT with no allow-list has nothing to prove — the
/// engine step already covers it):
///
/// - a credential with a concrete `resource:<uuid>` allow-list is
///   UNPROVABLE and never passes: the consent mints brand-new rows that
///   cannot pre-exist in the list, so the pinned credential cannot
///   demonstrate authority over what it would create (same fail-closed
///   rule as the coder-agents/templates creation safeguards);
/// - an EMPTY scope list is a restriction that carries nothing and is
///   rejected outright — approving would escalate an inert credential
///   into long-lived OAuth tokens;
/// - `libredev:all` covers every requested scope (aliases canonicalized
///   through [`canonical_scope`] so a legacy spelling still proves the
///   wildcard);
/// - otherwise EVERY requested scope must be one the credential itself
///   holds. A narrowed subset is rejected: approving is delegation, not
///   escalation, and a `read`-only credential may not mint tokens that
///   also write.
#[must_use]
pub(crate) fn restricted_credential_carries_scopes(
    token_scopes: &[String],
    allow_listed: bool,
    requested: &[String],
) -> bool {
    if allow_listed || token_scopes.is_empty() {
        return false;
    }
    let held: Vec<&str> = token_scopes
        .iter()
        .map(|scope| canonical_scope(scope))
        .collect();
    held.iter().any(|scope| *scope == SCOPE_ALL)
        || requested
            .iter()
            .all(|scope| held.contains(&canonical_scope(scope)))
}

fn default_grant_types() -> Vec<String> {
    GRANT_TYPES
        .iter()
        .map(|grant| (*grant).to_owned())
        .collect()
}

fn masked_display(secret: &str) -> String {
    let tail = secret
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<String>();
    format!("{CLIENT_SECRET_PREFIX}_****{tail}")
}

pub(crate) fn verify_pkce_s256(challenge: &str, verifier: &str) -> bool {
    use sha2::{Digest as _, Sha256};
    let digest = Sha256::digest(verifier.as_bytes());
    let expected = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    constant_time_eq(expected.as_bytes(), challenge.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq as _;
    a.ct_eq(b).into()
}

/// Random string from a 62-char alphabet (public identifiers and
/// wire prefixes; the CHECK on `oauth2_clients.client_id` is
/// `[0-9A-Za-z]{12}`).
fn random_alphanumeric<const N: usize>() -> Result<String, OAuth2Error> {
    random_from_alphabet::<N>(ALPHANUMERIC)
}

fn random_from_alphabet<const N: usize>(alphabet: &[u8]) -> Result<String, OAuth2Error> {
    let mut bytes = [0u8; N];
    tokens::rand_bytes(&mut bytes).map_err(|_| server_error("randomness"))?;
    Ok(bytes
        .iter()
        .map(|byte| alphabet[usize::from(*byte) % alphabet.len()] as char)
        .collect())
}

fn random_base64url_string() -> Result<String, OAuth2Error> {
    // 32 input bytes, not 43: the generic is the RANDOM SOURCE LENGTH, and
    // 32 bytes encode to the canonical 43-character secret the token
    // hasher's strict base64url decode requires (`decode_secret`).
    tokens::random_base64url::<32>().map_err(|_| server_error("randomness"))
}

fn form_urlencoded_percent_encode(value: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char);
            }
            other => {
                let _ = write!(out, "%{other:02X}");
            }
        }
    }
    out
}

fn server_error(what: &str) -> OAuth2Error {
    OAuth2Error::new(
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "server_error",
        &format!("Internal {what} failure."),
    )
}

fn storage_error(what: &str, error: StoreError) -> OAuth2Error {
    match error {
        StoreError::ClientNotFound => OAuth2Error::invalid_request("Unknown client_id."),
        _other => {
            let _ = what;
            OAuth2Error::new(
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Internal storage failure.",
            )
        }
    }
}

fn client_not_found(error: StoreError) -> OAuth2Error {
    match error {
        StoreError::ClientNotFound => OAuth2Error::invalid_request("Unknown client_id."),
        other => storage_error("client lookup", other),
    }
}

fn nonfatal(error: StoreError) -> OAuth2Error {
    storage_error("token lookup", error)
}

/// Maps an atomic-exchange failure to its RFC answer. Credential-shaped
/// failures (unknown/consumed/expired/hash-mismatch) collapse to one
/// `invalid_grant` so probing cannot distinguish them; the binding
/// failures keep their specific (already non-leaking) descriptions, and
/// a storage failure after validation says `server_error` — the code was
/// rolled back untouched either way.
fn exchange_error(error: StoreError) -> OAuth2Error {
    match error {
        StoreError::InvalidCode => {
            OAuth2Error::invalid_grant("Authorization code invalid or expired.")
        }
        StoreError::GrantClientMismatch => {
            OAuth2Error::invalid_grant("Authorization code was not issued to this client.")
        }
        StoreError::RedirectMismatch => {
            OAuth2Error::invalid_grant("redirect_uri does not match the authorization request.")
        }
        StoreError::PkceRequired => OAuth2Error::invalid_request("code_verifier is required."),
        StoreError::PkceFailed => OAuth2Error::invalid_grant("PKCE verification failed."),
        StoreError::PkceNotRequested => {
            OAuth2Error::invalid_request("The code was issued without PKCE.")
        }
        other => storage_error("code exchange", other),
    }
}

/// Maps an atomic-rotation failure to its RFC answer. Reuse and client
/// mismatch both answer the uniform `invalid_grant` posture (mismatch
/// deliberately mirrors the code-flow wording; reuse is handled by the
/// caller before this mapper sees it).
fn refresh_error(error: StoreError) -> OAuth2Error {
    match error {
        StoreError::InvalidRefresh | StoreError::RefreshReuse => {
            OAuth2Error::invalid_grant("Refresh token invalid or expired.")
        }
        StoreError::GrantClientMismatch => {
            OAuth2Error::invalid_grant("Refresh token was not issued to this client.")
        }
        other => storage_error("refresh rotation", other),
    }
}

#[cfg(test)]
mod subject_authorization_tests {
    use super::*;

    fn scopes(items: &[&str]) -> Vec<String> {
        items.iter().map(|scope| (*scope).to_owned()).collect()
    }

    #[test]
    fn empty_restricted_credential_carries_nothing() {
        // The empty restriction approves nothing: minting a grant would
        // escalate an inert credential into long-lived tokens.
        assert!(!restricted_credential_carries_scopes(&[], false, &[]));
        assert!(!restricted_credential_carries_scopes(
            &[],
            false,
            &scopes(&["read"])
        ));
    }

    #[test]
    fn narrowed_credential_is_rejected_whole_not_part() {
        let held = scopes(&["read"]);
        assert!(restricted_credential_carries_scopes(
            &held,
            false,
            &scopes(&["read"])
        ));
        assert!(!restricted_credential_carries_scopes(
            &held,
            false,
            &scopes(&["read", "update"])
        ));
        assert!(!restricted_credential_carries_scopes(
            &held,
            false,
            &scopes(&["update"])
        ));
    }

    #[test]
    fn wildcard_and_canonical_aliases_prove_every_scope() {
        assert!(restricted_credential_carries_scopes(
            &scopes(&["libredev:all"]),
            false,
            &scopes(&["read", "workspace:update"])
        ));
        // Legacy spellings canonicalize onto the same wildcard name.
        let legacy = scopes(&[canonical_scope(SCOPE_ALL)]);
        assert!(restricted_credential_carries_scopes(
            &legacy,
            false,
            &scopes(&["anything"])
        ));
    }

    #[test]
    fn resource_allow_listed_credentials_are_unprovable() {
        // Even a `libredev:all` + allow-list credential cannot prove
        // authority over rows the list cannot name yet: fail closed.
        assert!(!restricted_credential_carries_scopes(
            &scopes(&["libredev:all", "read"]),
            true,
            &scopes(&["read"])
        ));
        assert!(!restricted_credential_carries_scopes(
            &scopes(&["read"]),
            true,
            &[]
        ));
    }

    #[test]
    fn read_only_floor_shape_matches_the_lane_contract() {
        // The floor is a single User-level wildcard on the lane's
        // resource type: engine User-level grants fire on owner-matched
        // resources only, which is what keeps this owner-scoped.
        let floor = oauth2_grant_owner_floor();
        assert_eq!(floor.len(), 1);
        assert_eq!(floor[0].level, Level::User);
        assert_eq!(floor[0].resource_type, OAUTH2_APP_CODE_TOKEN);
        assert_eq!(floor[0].action, "*");
        assert_eq!(floor[0].org, None);
    }

    #[test]
    fn owner_floor_denies_a_foreign_actor_through_the_engine() {
        // Pure engine shape (no DB): the floor allows the owner and only
        // the owner; a scope-less foreign actor denies by default.
        let owner = Uuid::new_v4();
        let other = Uuid::new_v4();
        let floor = oauth2_grant_owner_floor();
        let own = Resource::new(OAUTH2_APP_CODE_TOKEN).with_owner(owner);
        let foreign = Resource::new(OAUTH2_APP_CODE_TOKEN).with_owner(other);
        let mut actor = crate::authorization::Actor::user(owner);
        // Roles alone: the floor votes for the owner's own rows.
        assert!(evaluate(&actor, &floor, Action::Create, &own).is_allow());
        assert!(evaluate(&actor, &floor, Action::Delete, &own).is_allow());
        assert!(evaluate(&actor, &floor, Action::Read, &foreign).is_deny());
        // A read-only credential scope intersects the same vote down to
        // reads: the same row that allows Create unrestricted denies it.
        actor.scope = Some(crate::authorization::Scope {
            name: "pat:read".to_owned(),
            allow: vec![("*".to_owned(), "read".to_owned())],
            resources: Vec::new(),
            any_resource: true,
        });
        assert!(evaluate(&actor, &floor, Action::Read, &own).is_allow());
        assert!(evaluate(&actor, &floor, Action::Create, &own).is_deny());
        assert!(evaluate(&actor, &floor, Action::Delete, &own).is_deny());
        // An empty scope list reaches nothing; an allow-list cannot
        // answer the unaddressed owner-scoped question (unprovable).
        actor.scope = Some(crate::authorization::Scope {
            name: "pat:empty".to_owned(),
            allow: Vec::new(),
            resources: Vec::new(),
            any_resource: true,
        });
        assert!(evaluate(&actor, &floor, Action::Read, &own).is_deny());
        actor.scope = Some(crate::authorization::Scope {
            name: "pat:pinned".to_owned(),
            allow: vec![("*".to_owned(), "read".to_owned())],
            resources: vec![Uuid::new_v4()],
            any_resource: false,
        });
        assert!(evaluate(&actor, &floor, Action::Read, &own).is_deny());
    }
}

#[cfg(test)]
mod successor_freshness_tests {
    use super::*;

    #[tokio::test]
    async fn stale_artifacts_retry_with_fresh_material_within_the_bound() {
        let mut attempts = 0;
        let result = bounded_fresh_retry(
            |attempt| {
                attempts += 1;
                async move {
                    match attempt {
                        1 => Err(StoreError::StaleAccessSequence),
                        2 => Err(StoreError::StaleRefreshSequence),
                        _ => Ok("fresh attempt plaintext"),
                    }
                }
            },
            retryable_successor_error,
        )
        .await;

        assert_eq!(
            result.expect("third fresh attempt succeeds"),
            "fresh attempt plaintext"
        );
        assert_eq!(attempts, SUCCESSOR_MINT_ATTEMPTS);
    }

    #[tokio::test]
    async fn repeated_stale_artifacts_exhaust_the_bound_without_success_material() {
        let mut attempts = 0;
        let result: Result<&str, StoreError> = bounded_fresh_retry(
            |_| {
                attempts += 1;
                async { Err(StoreError::SuccessorExpired) }
            },
            retryable_successor_error,
        )
        .await;

        assert!(matches!(result, Err(StoreError::SuccessorExpired)));
        assert_eq!(attempts, SUCCESSOR_MINT_ATTEMPTS);
    }

    #[tokio::test]
    async fn refresh_reuse_is_never_retried_as_a_stale_artifact() {
        let mut attempts = 0;
        let result: Result<&str, StoreError> = bounded_fresh_retry(
            |_| {
                attempts += 1;
                async { Err(StoreError::RefreshReuse) }
            },
            retryable_successor_error,
        )
        .await;

        assert!(matches!(result, Err(StoreError::RefreshReuse)));
        assert_eq!(attempts, 1);
    }
}
