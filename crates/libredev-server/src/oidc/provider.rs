//! Provider boundary for the OIDC authorization-code flow.
//!
//! Spec 10: "Crate: `openidconnect` ... Do not hand-roll verification." The
//! default implementation [`OpenidConnectProvider`] delegates signature,
//! issuer, audience, and nonce verification to that crate (dependency added
//! via HANDOFF: `openidconnect = { version = "4", default-features = false,
//! features = ["reqwest", "clock", "messenger"] }` — see the final report; the
//! `messenger` feature is *not* required, minimal set is `["reqwest"]`).
//!
//! Handlers depend only on the [`OidcProvider`] trait so the callback error
//! matrix is testable with a scripted mock; verification semantics themselves
//! are the crate's, not ours.

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::OnceCell;
use url::Url;

use openidconnect::core::{
    CoreAuthDisplay, CoreAuthPrompt, CoreAuthenticationFlow, CoreErrorResponseType,
    CoreGenderClaim, CoreJsonWebKey, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm,
    CoreProviderMetadata, CoreRevocableToken, CoreRevocationErrorResponse,
    CoreTokenIntrospectionResponse, CoreTokenType,
};
use openidconnect::{
    AdditionalClaims, AuthorizationCode, Client, ClientId, ClientSecret, CsrfToken,
    EmptyExtraTokenFields, EndpointMaybeSet, EndpointNotSet, EndpointSet, IdTokenFields, Nonce,
    OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, RefreshToken, Scope,
    StandardErrorResponse, StandardTokenResponse, TokenResponse, UserInfoClaims,
};

use crate::oidc::{flow::FlowState, pki};

/// Non-standard claims returned by the provider (Keycloak's `groups`, for
/// example). `CoreClient` hard-codes `EmptyAdditionalClaims`, whose flattened
/// serde representation discards these fields before we can map them.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct ExtraClaims(HashMap<String, Value>);

impl AdditionalClaims for ExtraClaims {}

type AppIdTokenFields = IdTokenFields<
    ExtraClaims,
    EmptyExtraTokenFields,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm,
>;
type AppTokenResponse = StandardTokenResponse<AppIdTokenFields, CoreTokenType>;

/// The client shape produced by `from_provider_metadata`: the authorize
/// endpoint is proven set; token and user info are discovery-dependent. This
/// mirrors `CoreClient`, but retains additional claims instead of erasing them.
type DiscoveredClient = Client<
    ExtraClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    AppTokenResponse,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

/// Maximum accepted clock skew between this server and the `IdP`, seconds
/// (spec 10: "skew ≤ 60 s"). Applied to `iat` freshness; `exp` is enforced
/// strictly by the `openidconnect` crate.
pub const MAX_CLOCK_SKEW_SECS: i64 = 60;

/// Per-call inputs for building the `IdP` authorization URL.
#[derive(Debug, Clone)]
pub struct AuthorizeRequest<'a> {
    /// Flow state whose `state`, `nonce`, and PKCE verifier to embed.
    pub flow: &'a FlowState,
}

/// Token material returned after a verified exchange.
#[derive(Debug, Clone)]
pub struct TokenSet {
    /// Verified `id_token` claims as a JSON document (the crate rejects
    /// bad signature/issuer/audience/nonce/expiry before this is returned).
    pub id_token_claims: Value,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub refresh_expires_at: Option<DateTime<Utc>>,
}

/// Provider failure classes; handlers map these onto the spec-17 envelope.
/// Equality supports mapping-layer tests (`reconcile` asserts exact
/// configuration rejections); the payload is string-only, so deriving is
/// lossless.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProviderError {
    #[error("oidc provider is misconfigured: {0}")]
    Configuration(String),
    #[error("oidc provider metadata could not be discovered: {0}")]
    Discovery(String),
    #[error("oidc provider request failed: {0}")]
    Transport(String),
    #[error("authorization code exchange failed: {0}")]
    Exchange(String),
    #[error("id_token failed verification: {0}")]
    Verification(String),
    #[error("oidc client assertion could not be minted: {0}")]
    Assertion(String),
}

/// Everything the flow needs from an identity provider.
#[async_trait]
#[allow(clippy::missing_errors_doc)] // error semantics per variant above
pub trait OidcProvider: Send + Sync {
    /// The configured issuer; identity binding key material.
    fn issuer(&self) -> &str;

    /// Build the `IdP` authorization URL embedding state, nonce, and the S256
    /// PKCE challenge derived from the flow cookie's verifier.
    async fn authorize_url(&self, request: &AuthorizeRequest<'_>) -> Result<Url, ProviderError>;

    /// Exchange the authorization code (with the stored PKCE verifier) and
    /// verify the returned `id_token` against `nonce`, issuer, and audience.
    async fn exchange(
        &self,
        code: &str,
        pkce_verifier: &str,
        nonce: &str,
    ) -> Result<TokenSet, ProviderError>;

    /// Refresh the session tokens with a stored refresh token (the seam for
    /// `offline_access` re-authentication). Provider-agnostic: implementations
    /// without refresh support fail honestly; [`OpenidConnectProvider`]
    /// performs the RFC 6749 §6 grant and injects a client assertion when
    /// the deployment is configured for `private_key_jwt`.
    ///
    /// The returned [`TokenSet::id_token_claims`] is `Value::Null` when the
    /// provider omits the `id_token` from the refresh response.
    async fn refresh(&self, _refresh_token: &str) -> Result<TokenSet, ProviderError> {
        Err(ProviderError::Configuration(
            "refresh-token exchange is not implemented by this provider".to_owned(),
        ))
    }

    /// Fetch userinfo claims with the exchanged access token. Failures here
    /// are non-fatal at call sites configured for `--oidc-use-userinfo=auto`.
    async fn userinfo(&self, access_token: &str) -> Result<Value, ProviderError>;
}

/// Static wiring for [`OpenidConnectProvider`].
#[derive(Debug, Clone)]
pub struct ProviderSettings {
    pub issuer: String,
    pub client_id: String,
    /// `client_secret` post/basic credential. Empty (and never displayed)
    /// when the provider was built with [`ClientAuth::ClientAssertion`];
    /// the two credentials are mutually exclusive — the boot sequence
    /// resolves them through [`pki::resolve_client_credential`].
    pub client_secret: String,
    /// Statically derived redirect URI (never dynamic; spec 10 drops Coder's
    /// host allowlist).
    pub redirect_url: String,
    pub scopes: Vec<String>,
    /// Optional `prompt` parameter (configurable, spec 10 step 1).
    pub prompt: Option<String>,
    /// Request the `offline_access` scope for refresh tokens.
    pub offline_access: bool,
}

/// How this deployment authenticates to the provider's token endpoint.
/// Selected once at boot; [`OpenidConnectProvider`] carries it into every
/// token-endpoint call. `Debug` never renders credential material.
#[derive(Clone)]
pub enum ClientAuth {
    /// The established `client_secret` flow (HTTP Basic per the
    /// `openidconnect` crate default). Unchanged behavior.
    ClientSecret,
    /// RFC 7521/7523 `private_key_jwt`: each token request carries a freshly
    /// minted RS256 assertion (`client_assertion_type=…jwt-bearer` plus
    /// `client_assertion`) and no secret of any kind.
    ClientAssertion(Arc<pki::ClientAssertionKey>),
}

impl std::fmt::Debug for ClientAuth {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ClientSecret => formatter.write_str("ClientAuth::ClientSecret(<redacted>)"),
            Self::ClientAssertion(key) => {
                formatter
                    .debug_struct("ClientAuth::ClientAssertion")
                    .field("key", key)
                    .finish()
            }
        }
    }
}


/// `openidconnect`-backed provider (the production implementation).
///
/// Outbound calls never share a long-lived HTTP client: each fetch builds a
/// single-use client pinned to freshly validated addresses (see
/// `pinned_http`), so every dial connects only to the IPs the SSRF policy
/// just checked and a later DNS change cannot steer it.
pub struct OpenidConnectProvider {
    settings: Arc<ProviderSettings>,
    client: OnceCell<DiscoveredClient>,
    auth: ClientAuth,
}

impl std::fmt::Debug for OpenidConnectProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenidConnectProvider")
            .field("issuer", &self.settings.issuer)
            .field("client_id", &self.settings.client_id)
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl OpenidConnectProvider {
    /// Build the provider on the existing `client_secret` flow. Discovery is
    /// lazy (first use) and cached for the process lifetime; the per-fetch
    /// HTTP clients need no construction.
    ///
    /// # Errors
    ///
    /// The `Result` is retained for call-site compatibility; construction
    /// itself cannot currently fail.
    pub fn new(settings: ProviderSettings) -> Result<Self, ProviderError> {
        Ok(Self {
            settings: Arc::new(settings),
            client: OnceCell::new(),
            auth: ClientAuth::ClientSecret,
        })
    }

    /// Build the provider for `private_key_jwt` (RFC 7523) client
    /// authentication: every token request (code exchange and refresh)
    /// carries a fresh assertion minted by `assertion_key` and no secret is
    /// ever sent, so `settings.client_secret` must be empty. The exact
    /// config→constructor registration (PEM fields, boot wiring) is the
    /// queued config-integration handoff; see
    /// `reports/oidc-pki-jwt-client-assertions.md`.
    ///
    /// # Errors
    ///
    /// [`ProviderError::Configuration`] when a client secret is still
    /// configured: the two credentials are mutually exclusive and pairing
    /// them would leak the assertion-mode deployment back into secret
    /// authentication (Basic header on every token POST).
    pub fn new_with_client_assertion(
        settings: ProviderSettings,
        assertion_key: Arc<pki::ClientAssertionKey>,
    ) -> Result<Self, ProviderError> {
        if !settings.client_secret.trim().is_empty() {
            return Err(ProviderError::Configuration(
                pki::PkiError::SecretAndAssertionConflict.to_string(),
            ));
        }
        Ok(Self {
            settings: Arc::new(settings),
            client: OnceCell::new(),
            auth: ClientAuth::ClientAssertion(assertion_key),
        })
    }

    async fn client(&self) -> Result<&DiscoveredClient, ProviderError> {
        self.client
            .get_or_try_init(|| async {
                let issuer = openidconnect::IssuerUrl::new(self.settings.issuer.clone())
                    .map_err(|error| ProviderError::Configuration(error.to_string()))?;
                // F-SSRF-1 (spec 18 item 6): resolve the configured issuer
                // once, refuse kill-path ranges, and pin the discovery dial
                // to the validated addresses (the well-known document is
                // same-origin, so it shares the pin). The issuer is admin
                // config, not user input, so private ranges pass (self
                // -hosted deployments legitimately dial internal IdPs);
                // link-local, unspecified, and multicast always refuse.
                let issuer_url = Url::parse(issuer.as_str())
                    .map_err(|error| ProviderError::Configuration(error.to_string()))?;
                let http = pinned_http(&issuer_url)
                    .await
                    .map_err(ProviderError::Discovery)?;
                let metadata = CoreProviderMetadata::discover_async(issuer, &http)
                    .await
                    .map_err(|error| ProviderError::Discovery(error.to_string()))?;
                // A discovery response steers this process's next dials, so
                // every server-dialed endpoint passes the same address policy
                // up front; the token and userinfo dials additionally resolve
                // and pin at call time (see `pinned_http` and `exchange`), so
                // neither a connect-time rebind nor a later zone change can
                // steer them to a blocked address.
                let mut endpoints = vec![metadata.jwks_uri().as_str().to_owned()];
                endpoints.extend(metadata.token_endpoint().map(ToString::to_string));
                endpoints.extend(metadata.userinfo_endpoint().map(ToString::to_string));
                for endpoint in &endpoints {
                    let url = Url::parse(endpoint)
                        .map_err(|error| ProviderError::Discovery(error.to_string()))?;
                    crate::net::assert_public_url(&url, true)
                        .await
                        .map_err(ProviderError::Discovery)?;
                }
                let redirect = RedirectUrl::new(self.settings.redirect_url.clone())
                    .map_err(|error| ProviderError::Configuration(error.to_string()))?;
                // In assertion mode the crate gets no secret: the `oauth2`
                // layer then authenticates token calls purely via the
                // injected RFC 7523 parameters (never Basic, never a posted
                // `client_secret`).
                let secret = match &self.auth {
                    ClientAuth::ClientSecret => {
                        Some(ClientSecret::new(self.settings.client_secret.clone()))
                    }
                    ClientAuth::ClientAssertion(_) => None,
                };
                let client = Client::from_provider_metadata(
                    metadata,
                    ClientId::new(self.settings.client_id.clone()),
                    secret,
                )
                .set_redirect_uri(redirect);
                Ok(client)
            })
            .await
    }

    fn scopes(&self) -> Vec<Scope> {
        let mut scopes: Vec<Scope> = self
            .settings
            .scopes
            .iter()
            .map(|scope| Scope::new(scope.clone()))
            .collect();
        if self.settings.offline_access
            && !scopes
                .iter()
                .any(|scope| scope.as_str() == "offline_access")
        {
            scopes.push(Scope::new("offline_access".to_owned()));
        }
        scopes
    }
}

/// Single-use HTTP client for one `IdP` fetch, resolve-once-then-pin (spec
/// 18 item 6, DNS-rebinding guard): [`crate::net::validated_dial`] resolves
/// the host once and applies the address policy, and the result is installed
/// as the client's DNS override so the connect path dials only those
/// validated addresses and cannot observe a later, rebound answer.
/// Literal-IP URLs dial the literal directly (no DNS involved) and are
/// passed through after the same policy check.
///
/// Redirects stay disabled: a pinned client can never be steered to a second
/// host by a 3xx answer, so there is no redirect hop that would need its own
/// re-validation. Enabling redirects later would require re-running
/// validation and pinning per hop first.
///
/// The issuer and discovered endpoints are admin configuration, not user
/// input, so `allow_private_networks` stays `true` here (self-hosted
/// deployments legitimately dial internal `IdPs`); always-blocked ranges
/// refuse regardless.
///
/// # Errors
///
/// Returns the validation reason (same surface as
/// [`crate::net::assert_public_url`]) or a client-build failure.
async fn pinned_http(url: &Url) -> Result<openidconnect::reqwest::Client, String> {
    let dial = crate::net::validated_dial(url, true).await?;
    let mut builder = openidconnect::reqwest::ClientBuilder::new()
        .redirect(openidconnect::reqwest::redirect::Policy::none());
    if let Some(host) = dial.host() {
        builder = builder.resolve_to_addrs(host, dial.addresses());
    }
    builder.build().map_err(|error| error.to_string())
}

/// Verify the `id_token` (when present) and assemble the [`TokenSet`] from
/// a token-endpoint response. Shared by authorization-code exchange (nonce
/// required) and refresh (nonce not applicable: signature, issuer, audience,
/// `exp`, and `iat` skew still apply; `id_token_claims` becomes `Null` when
/// the provider omits the token).
fn token_set_from(
    client: &DiscoveredClient,
    response: &AppTokenResponse,
    nonce: Option<&Nonce>,
    client_id: &str,
) -> Result<TokenSet, ProviderError> {
    let id_token_claims = match response.id_token() {
        Some(id_token) => {
            let verifier = client
                .id_token_verifier()
                // Additional audiences are never trusted (OIDC Core 3.1.3.7).
                .set_other_audience_verifier_fn(|_| false)
                // Bounded clock skew on `iat`; `exp` is checked by the crate.
                .set_issue_time_verifier_fn(|issue_time: DateTime<Utc>| {
                    let skew = Utc::now().signed_duration_since(issue_time);
                    if skew > ChronoDuration::seconds(MAX_CLOCK_SKEW_SECS) {
                        return Err("id_token iat is too old for the accepted skew".to_owned());
                    }
                    if issue_time > Utc::now() + ChronoDuration::seconds(MAX_CLOCK_SKEW_SECS) {
                        return Err("id_token iat is too far in the future".to_owned());
                    }
                    Ok(())
                });
            let claims = match nonce {
                Some(nonce) => id_token.claims(&verifier, nonce),
                None => id_token.claims(&verifier, |_presented: Option<&Nonce>| Ok(())),
            }
            .map_err(|error| ProviderError::Verification(error.to_string()))?;
            // `azp` rules (spec 10): with a multi-valued audience the token
            // must name this client as the authorized party.
            if claims.audiences().len() > 1
                && claims
                    .authorized_party()
                    .is_none_or(|party| party.as_str() != client_id)
            {
                return Err(ProviderError::Verification(
                    "multi-audience id_token without a matching azp".to_owned(),
                ));
            }
            serde_json::to_value(claims)
                .map_err(|error| ProviderError::Verification(error.to_string()))?
        }
        None if nonce.is_some() => {
            return Err(ProviderError::Verification(
                "no id_token in response".to_owned(),
            ));
        }
        None => Value::Null,
    };
    let refresh_expires_at = response
        .expires_in()
        .and_then(|secs| i64::try_from(secs.as_secs()).ok())
        .map(|secs| Utc::now() + ChronoDuration::seconds(secs));
    Ok(TokenSet {
        id_token_claims,
        access_token: Some(response.access_token().secret().to_owned()),
        refresh_token: response
            .refresh_token()
            .map(|token| token.secret().to_owned()),
        refresh_expires_at,
    })
}

#[async_trait]
impl OidcProvider for OpenidConnectProvider {
    fn issuer(&self) -> &str {
        &self.settings.issuer
    }

    async fn authorize_url(&self, request: &AuthorizeRequest<'_>) -> Result<Url, ProviderError> {
        let client = self.client().await?;
        let state = request.flow.state.clone();
        let nonce = request.flow.nonce.clone();
        let verifier = request.flow.verifier.clone();
        let mut request = client.authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            move || CsrfToken::new(state.clone()),
            move || Nonce::new(nonce.clone()),
        );
        for scope in self.scopes() {
            request = request.add_scope(scope);
        }
        // S256 always (spec 10): derive the challenge from the flow cookie's
        // verifier so the stored verifier matches exactly; providers that
        // cannot do S256 simply reject the request at authorize time.
        let challenge =
            PkceCodeChallenge::from_code_verifier_sha256(&PkceCodeVerifier::new(verifier));
        request = request.set_pkce_challenge(challenge);
        if let Some(prompt) = &self.settings.prompt {
            request = request.add_extra_param("prompt".to_owned(), prompt.clone());
        }
        let (url, _, _) = request.url();
        Ok(url)
    }

    async fn exchange(
        &self,
        code: &str,
        pkce_verifier: &str,
        nonce: &str,
    ) -> Result<TokenSet, ProviderError> {
        let client = self.client().await?;
        // Re-resolve and pin at dial time: the token endpoint's DNS may have
        // changed (or been rebound) since discovery validated it.
        let token_endpoint = client.token_uri().ok_or_else(|| {
            ProviderError::Exchange("discovered metadata has no token endpoint".to_owned())
        })?;
        let token_url = Url::parse(token_endpoint.as_str())
            .map_err(|error| ProviderError::Exchange(error.to_string()))?;
        let http = pinned_http(&token_url)
            .await
            .map_err(ProviderError::Exchange)?;
        let request = client
            .exchange_code(AuthorizationCode::new(code.to_owned()))
            .map_err(|error| ProviderError::Exchange(error.to_string()))?
            .set_pkce_verifier(PkceCodeVerifier::new(pkce_verifier.to_owned()));
        // RFC 7523 seam: assertion mode replaces the secret with a fresh
        // signed assertion whose audience is the discovered token endpoint.
        let request = match &self.auth {
            ClientAuth::ClientSecret => request,
            ClientAuth::ClientAssertion(key) => {
                let assertion = key
                    .mint(&self.settings.client_id, token_endpoint.as_str())
                    .map_err(|error| ProviderError::Assertion(error.to_string()))?;
                request
                    .add_extra_param(
                        "client_assertion_type".to_owned(),
                        pki::CLIENT_ASSERTION_TYPE_JWT_BEARER.to_owned(),
                    )
                    .add_extra_param("client_assertion".to_owned(), assertion.as_str().to_owned())
            }
        };
        let response = request
            .request_async(&http)
            .await
            .map_err(|error| ProviderError::Exchange(error.to_string()))?;
        token_set_from(
            client,
            &response,
            Some(&Nonce::new(nonce.to_owned())),
            &self.settings.client_id,
        )
    }

    async fn refresh(&self, refresh_token: &str) -> Result<TokenSet, ProviderError> {
        let client = self.client().await?;
        // Same dial-time pinning discipline as `exchange` (spec 18 item 6).
        let token_endpoint = client.token_uri().ok_or_else(|| {
            ProviderError::Exchange("discovered metadata has no token endpoint".to_owned())
        })?;
        let token_url = Url::parse(token_endpoint.as_str())
            .map_err(|error| ProviderError::Exchange(error.to_string()))?;
        let http = pinned_http(&token_url)
            .await
            .map_err(ProviderError::Exchange)?;
        let request = client
            .exchange_refresh_token(&RefreshToken::new(refresh_token.to_owned()))
            .map_err(|error| ProviderError::Exchange(error.to_string()))?;
        let request = match &self.auth {
            ClientAuth::ClientSecret => request,
            ClientAuth::ClientAssertion(key) => {
                // A refresh gets its own assertion: single-use `jti`, fresh
                // expiry window, same token-endpoint audience.
                let assertion = key
                    .mint(&self.settings.client_id, token_endpoint.as_str())
                    .map_err(|error| ProviderError::Assertion(error.to_string()))?;
                request
                    .add_extra_param(
                        "client_assertion_type".to_owned(),
                        pki::CLIENT_ASSERTION_TYPE_JWT_BEARER.to_owned(),
                    )
                    .add_extra_param("client_assertion".to_owned(), assertion.as_str().to_owned())
            }
        };
        let response = request
            .request_async(&http)
            .await
            .map_err(|error| ProviderError::Exchange(error.to_string()))?;
        // A refresh response has no flow nonce to bind to; the crate still
        // enforces signature, issuer, audience, and `exp` (plus our `iat`
        // skew), and any re-emitted nonce is accepted as-is.
        token_set_from(client, &response, None, &self.settings.client_id)
    }

    async fn userinfo(&self, access_token: &str) -> Result<Value, ProviderError> {
        let client = self.client().await?;
        // Re-resolve and pin at dial time (see `exchange` for the rationale).
        let userinfo_endpoint = client.user_info_url().ok_or_else(|| {
            ProviderError::Transport("discovered metadata has no userinfo endpoint".to_owned())
        })?;
        let userinfo_url = Url::parse(userinfo_endpoint.as_str())
            .map_err(|error| ProviderError::Transport(error.to_string()))?;
        let http = pinned_http(&userinfo_url)
            .await
            .map_err(ProviderError::Transport)?;
        let token = openidconnect::AccessToken::new(access_token.to_owned());
        let claims: UserInfoClaims<ExtraClaims, CoreGenderClaim> = client
            .user_info(token, None)
            .map_err(|error| ProviderError::Transport(error.to_string()))?
            .request_async(&http)
            .await
            .map_err(|error| ProviderError::Transport(error.to_string()))?;
        serde_json::to_value(claims).map_err(|error| ProviderError::Transport(error.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openidconnect::IdTokenClaims;
    use serde_json::json;

    #[test]
    fn non_standard_claims_survive_id_token_and_userinfo_mapping() {
        let id_token =
            serde_json::from_value::<IdTokenClaims<ExtraClaims, CoreGenderClaim>>(json!({
                "iss": "https://idp.invalid",
                "sub": "subject-1",
                "aud": "libredev",
                "exp": 4_102_444_800_i64,
                "iat": 1_768_000_000_i64,
                "groups": ["syskids", "systems"]
            }))
            .expect("id token claims");
        let id_token = serde_json::to_value(id_token).expect("serialize id token claims");
        assert_eq!(id_token["groups"], json!(["syskids", "systems"]));

        let userinfo = UserInfoClaims::<ExtraClaims, CoreGenderClaim>::from_json::<std::io::Error>(
            br#"{"sub":"subject-1","groups":["syskids","systems"]}"#,
            None,
        )
        .expect("userinfo claims");
        let userinfo = serde_json::to_value(userinfo).expect("serialize userinfo claims");
        assert_eq!(userinfo["groups"], json!(["syskids", "systems"]));
    }
}
