//! `OAuth2` provider orchestration (spec 10).
//!
//! Turns HTTP parameters into store operations: client CRUD with
//! one-time secrets, the authorization-code flow with PKCE(S256), token
//! issuance against `api_keys` (kind `oauth_app`), refresh rotation with
//! family reuse revocation, RFC 7009 revocation, and the discovery
//! document. All presented secrets are verified through the shared
//! [`TokenHasher`] (spec 35 section 3.1); plaintext exists only inside
//! the responses that must return it (client create, token issue).

use base64::Engine as _;
use chrono::{Duration, Utc};
use uuid::Uuid;

use crate::authn::AuthService;
use crate::authn::service::IssuedSession;
use crate::authn::store::UserRecord;
use crate::authn::tokens::{self, TokenHasher};

use super::error::OAuth2Error;
use super::store::{OAuth2Client, ProviderStore, StoreError};

/// Authorization-code lifetime (spec 10: short-lived, single use).
pub const CODE_TTL: Duration = Duration::minutes(10);
/// Access-token lifetime in seconds (1 hour).
pub const ACCESS_TTL_SECS: i64 = 3_600;
/// Refresh-token lifetime (30 days, session refresh default).
pub const REFRESH_TTL: Duration = Duration::days(30);
/// Grant types this provider implements (spec 10).
pub const GRANT_TYPES: &[&str] = &["authorization_code", "refresh_token"];

/// Wire-format prefixes. Client secrets and refresh tokens are provider
/// credentials with their own §3.1 rows, not `ldv_` access tokens from
/// the spec 22 registry; the module docs and the final report flag this
/// divergence for the spec owner.
const CLIENT_SECRET_PREFIX: &str = "lcs";
const REFRESH_PREFIX: &str = "lrt";
const CODE_PREFIX_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const ALPHANUMERIC: &[u8; 62] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// A freshly minted client secret; returned exactly once from create.
pub struct IssuedClientSecret {
    /// Plaintext secret (`lcs_<secret>`), never stored or logged.
    pub secret: String,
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

/// Validate-then-consent payload returned by GET authorize (the browser
/// UI confirms these values before `POSTing` approval).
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
        let public_id = format!("client_{}", random_alphanumeric::<12>()?);
        let grant_types = default_grant_types();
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
    /// pre-0009 rows carry) and the caller's requested grant types are
    /// stored verbatim (the handler validates them against
    /// [`GRANT_TYPES`] first).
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
                grant_types,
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

    /// Mints and stores a replacement secret for the client (create and
    /// rotate share this path). Old secret rows are removed.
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
        self.store
            .issue_client_secret(
                client_pk,
                CLIENT_SECRET_PREFIX.as_bytes(),
                &hashed,
                &display,
                expires_at,
            )
            .await
            .map_err(|error| storage_error("store client secret", error))?;
        Ok(IssuedClientSecret { secret })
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
        for grant in grant_types {
            if !GRANT_TYPES.contains(&grant.as_str()) {
                return Err(OAuth2Error::invalid_request(format!(
                    "unsupported grant_type {grant}"
                )));
            }
        }
        self.store
            .update_client(
                organization_id,
                client_id,
                name,
                icon,
                redirect_uris,
                grant_types,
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
    pub async fn authenticate_client(
        &self,
        client_id: &str,
        secret: Option<&str>,
    ) -> Result<OAuth2Client, OAuth2Error> {
        let Ok(client) = self.store.client_by_public_id_any_org(client_id).await else {
            // Burn a hash so unknown clients cost the same as wrong ones.
            let _ = self
                .hasher
                .hash_secret_bytes("libredev-oauth2-timing-equalizer");
            return Err(OAuth2Error::invalid_client("Unknown client."));
        };
        match client.client_type.as_str() {
            "public" => Ok(client),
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
                    Ok(true) => Ok(client),
                    Ok(false) | Err(StoreError::NoClientSecret | StoreError::InvalidSecret) => {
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

    /// `grant_type=authorization_code`. Verifies redirect binding, PKCE
    /// S256, single use, and client binding, then issues the pair.
    pub async fn exchange_code(
        &self,
        client: &OAuth2Client,
        code: &str,
        redirect_uri: Option<&str>,
        code_verifier: Option<&str>,
    ) -> Result<TokenResponse, OAuth2Error> {
        let redeemed = self
            .store
            .redeem_code(code, &self.hasher)
            .await
            .map_err(|_| OAuth2Error::invalid_grant("Authorization code invalid or expired."))?;
        if redeemed.client_pk != client.id {
            return Err(OAuth2Error::invalid_grant(
                "Authorization code was not issued to this client.",
            ));
        }
        if let Some(stored) = &redeemed.redirect_uri
            && redirect_uri != Some(stored.as_str())
        {
            return Err(OAuth2Error::invalid_grant(
                "redirect_uri does not match the authorization request.",
            ));
        }
        if let Some(challenge) = &redeemed.code_challenge {
            let verifier = code_verifier
                .ok_or_else(|| OAuth2Error::invalid_request("code_verifier is required."))?;
            if !verify_pkce_s256(challenge, verifier) {
                return Err(OAuth2Error::invalid_grant("PKCE verification failed."));
            }
        } else if code_verifier.is_some() {
            return Err(OAuth2Error::invalid_request(
                "The code was issued without PKCE.",
            ));
        }
        self.issue_tokens(client, redeemed.user_id, redeemed.scopes, Uuid::now_v7())
            .await
    }

    /// `grant_type=refresh_token`: consume, rotate, and on reuse revoke
    /// the whole family (spec 10; OAuth 2.0 Security BCP).
    pub async fn refresh(
        &self,
        client: &OAuth2Client,
        refresh_token: &str,
    ) -> Result<TokenResponse, OAuth2Error> {
        let grant = match self.store.redeem_refresh(refresh_token, &self.hasher).await {
            Ok(grant) => grant,
            Err(StoreError::RefreshReuse) => {
                // Best-effort family revoke; the caller always learns
                // only invalid_grant.
                if let Ok(Some(family)) = self.reuse_family(refresh_token).await {
                    let _ = self.store.revoke_family(family).await;
                }
                return Err(OAuth2Error::invalid_grant(
                    "Refresh token reuse detected; the token family was revoked.",
                ));
            }
            Err(_) => {
                return Err(OAuth2Error::invalid_grant(
                    "Refresh token invalid or expired.",
                ));
            }
        };
        if grant.client_pk != client.id {
            return Err(OAuth2Error::invalid_grant(
                "Refresh token was not issued to this client.",
            ));
        }
        let family = grant.family_id.unwrap_or_else(Uuid::now_v7);
        self.issue_tokens(client, grant.user_id, grant.scopes, family)
            .await
    }

    async fn reuse_family(&self, refresh_token: &str) -> Result<Option<Uuid>, StoreError> {
        let Some((prefix, _)) = super::store::split_wire_secret(refresh_token) else {
            return Ok(None);
        };
        self.store.family_by_refresh_prefix(prefix).await
    }

    async fn issue_tokens(
        &self,
        client: &OAuth2Client,
        user_id: Uuid,
        scopes: Vec<String>,
        family_id: Uuid,
    ) -> Result<TokenResponse, OAuth2Error> {
        if !client
            .grant_types
            .iter()
            .any(|grant| grant == "authorization_code" || grant == "refresh_token")
        {
            return Err(OAuth2Error::unauthorized_client(
                "Client is not registered for these grant types.",
            ));
        }
        let (id, _secret, access_token) =
            tokens::mint("at").map_err(|_| server_error("token minting"))?;
        let refresh_token = format!(
            "{REFRESH_PREFIX}_{}_{}",
            random_from_alphabet::<12>(CODE_PREFIX_ALPHABET)?,
            random_base64url_string()?
        );
        let now = Utc::now();
        self.store
            .issue_grant(
                client.id,
                &client.client_id,
                user_id,
                &id,
                &access_token,
                &scopes,
                ACCESS_TTL_SECS,
                family_id,
                Some(&refresh_token),
                Some(now + REFRESH_TTL),
                &self.hasher,
            )
            .await
            .map_err(|error| storage_error("issue grant", error))?;
        Ok(TokenResponse {
            access_token,
            token_type: "Bearer",
            expires_in: ACCESS_TTL_SECS,
            refresh_token: Some(refresh_token),
            scope: scopes.join(" "),
        })
    }

    // ------------------------------------------------------------------
    // Revocation (RFC 7009) and user purge (spec 10)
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

    /// Spec 10 user token purge (`DELETE /oauth2/token`; the plural
    /// `DELETE /oauth2/tokens` stays mounted as a scheduled removal, see
    /// the router comment in [`super::handlers`]).
    ///
    /// # Errors
    /// Propagates storage failure as a 5xx envelope on the API tree.
    pub async fn revoke_user_tokens(&self, user_id: Uuid) -> Result<u64, OAuth2Error> {
        self.store
            .revoke_user_tokens(user_id)
            .await
            .map_err(|error| storage_error("revoke user tokens", error))
    }

    // ------------------------------------------------------------------
    // Discovery (GET /.well-known/oauth-authorization-server)
    // ------------------------------------------------------------------

    /// RFC 8414 authorization-server metadata for the spec-fixed root
    /// path (spec 02 "`OAuth2` provider" row). The RFC-required keys come
    /// first; the provider policy fields after them are libredev
    /// extensions the reference implementation also documents.
    #[must_use]
    pub fn discovery(&self, issuer: &str) -> serde_json::Value {
        serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/oauth2/authorize"),
            "token_endpoint": format!("{issuer}/oauth2/token"),
            "registration_endpoint": format!("{issuer}/oauth2/register"),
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
        })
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

fn verify_pkce_s256(challenge: &str, verifier: &str) -> bool {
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
