use axum::{
    extract::{FromRequestParts, OptionalFromRequestParts, OriginalUri},
    http::{HeaderName, request::Parts},
};
use chrono::{Duration as ChronoDuration, Utc};

use crate::{
    ApiError, AppState,
    middleware::{
        ClientIp,
        csrf::{CSRF_HEADER, SESSION_COOKIE, TOKEN_ECHO_HEADER, constant_time_eq},
    },
};

use super::{
    AuthService,
    store::{AuthMethod, TokenKind, TokenRecord, UserRecord, UserStatus},
    tokens,
};

pub const QUERY_TOKEN_ROUTES: &[&str] = &["/api/v1/mesh/coordinate", "/api/v1/relay/ws"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialTransport {
    Bearer,
    Header,
    Cookie,
    Query,
}

#[derive(Clone)]
pub struct AuthContext {
    pub user: UserRecord,
    pub token: TokenRecord,
    pub transport: CredentialTransport,
}

impl std::fmt::Debug for AuthContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthContext")
            .field("user", &self.user)
            .field("token", &self.token)
            .field("transport", &self.transport)
            .finish()
    }
}

impl AuthContext {
    /// # Errors
    ///
    /// Returns `FORBIDDEN` when the credential lacks the requested scope.
    pub fn require_scope(&self, scope: &str) -> Result<(), ApiError> {
        if self
            .token
            .scopes
            .iter()
            .any(|candidate| candidate == "libredev:all" || candidate == scope)
        {
            Ok(())
        } else {
            Err(ApiError::from(libredev_common::Error::forbidden(
                "Token scope does not permit this operation.",
            )))
        }
    }

    /// Whether the request authenticated with the browser session cookie.
    /// Cookie credentials are the browser dashboard plane: browsers attach
    /// the session cookie automatically to same-origin HTTP and WebSocket
    /// traffic, while CLIs, IDE integrations, and scripts authenticate with
    /// bearer tokens, the token echo header, or a query token. The
    /// browser-only connection policy (see [`crate::connection_policy`])
    /// treats anything that is not a cookie session as a non-browser
    /// connection.
    #[must_use]
    pub fn is_browser_session(&self) -> bool {
        self.transport == CredentialTransport::Cookie
    }

    /// The credential's derived authorization-engine
    /// [`crate::authorization::model::Scope`], or `None` when the
    /// credential is fully unrestricted (see
    /// [`super::store::TokenRecord::authorization_scope`]: plain scopes
    /// AND the resource allow-list both intersect today; only
    /// `libredev:all` without an allow-list rides free). Every
    /// request-scoped authorization funnel attaches this to the actor so
    /// the engine intersects role authority with the token scope
    /// (spec 03: final decision is roles ∩ scope). Machine principals
    /// (login type `None`) always carry the derived scope.
    #[must_use]
    pub fn authorization_scope(&self) -> Option<crate::authorization::model::Scope> {
        if self.user.login_type == AuthMethod::None {
            return Some(self.token.service_account_authorization_scope());
        }
        self.token.authorization_scope()
    }
}

impl FromRequestParts<AppState> for AuthService {
    type Rejection = ApiError;

    #[allow(clippy::unused_async_trait_impl)]
    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<Self>().cloned().ok_or_else(|| {
            ApiError::from(libredev_common::Error::internal(
                "Authentication service is not mounted.",
            ))
        })
    }
}

impl FromRequestParts<AppState> for AuthContext {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        // Sync the owner-role workspace-execution posture into grant
        // resolution. The configuration is a per-process constant, so this
        // is an idempotent no-op after the first request and stays truthful
        // across restarts and replicas sharing one config.
        crate::authorization::resolve::set_owner_role_workspace_execution_disabled(
            state.config.disable_owner_role_workspace_execution,
        );
        let service = AuthService::from_request_parts(parts, state).await?;
        require_session(&service, parts).await
    }
}

/// `Option<AuthContext>` (axum 0.8 requires the opt-in trait): any failed
/// session resolution means "not signed in" for optional-auth surfaces
/// (consent screens redirect instead of rejecting).
impl OptionalFromRequestParts<AppState> for AuthContext {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Option<Self>, Self::Rejection> {
        Ok(
            <Self as FromRequestParts<AppState>>::from_request_parts(parts, state)
                .await
                .ok(),
        )
    }
}

/// Authenticates one request and applies revocation, expiry, CSRF, scope, and
/// session-slide checks. The verification cache never bypasses store lookups.
///
/// # Errors
///
/// Returns an authentication or CSRF error when the credential is not valid.
pub async fn require_session(
    service: &AuthService,
    parts: &Parts,
) -> Result<AuthContext, ApiError> {
    let (raw, transport) = credential(parts)?;
    let parsed = tokens::parse(&raw).map_err(|_| unauthorized())?;
    let mut record = service
        .store()
        .find_token_by_id(parsed.id)
        .await?
        .ok_or_else(unauthorized)?;
    if record.kind.token_type() != parsed.kind
        || record.revoked_at.is_some()
        || record.pending_mfa
        || record.expires_at <= Utc::now()
        || record
            .absolute_expires_at
            .is_some_and(|expiry| expiry <= Utc::now())
        || (transport == CredentialTransport::Query && record.kind == TokenKind::OauthApp)
    {
        return Err(unauthorized());
    }
    let user = service
        .store()
        .find_user_by_id(record.user_id)
        .await?
        .ok_or_else(unauthorized)?;
    if user.status == UserStatus::Suspended {
        return Err(unauthorized());
    }
    // Machine principals have no interactive session or OAuth grant. Their
    // only accepted credential is a personal API token, even if an old or
    // hand-crafted session row somehow exists.
    if user.login_type == AuthMethod::None && record.kind != TokenKind::Pat {
        return Err(unauthorized());
    }

    if !service.cached_verification(&raw, &record.id) {
        // The durable store verifies through its own ring so a hit against a
        // retired-but-not-retired-out sequence is rewritten (spec 35
        // section 3.3); every other store uses the service hasher.
        let verified = match service
            .store()
            .as_any()
            .downcast_ref::<crate::authn::pg_store::PgAuthStore>()
        {
            Some(store) => store.verify_token_secret(&record, parsed.secret).await,
            None => service
                .tokens()
                .verify(parsed.secret, &record.hashed_secret),
        };
        if !verified {
            return Err(unauthorized());
        }
        service.cache_verification(&raw, record.id.clone());
    }

    if transport == CredentialTransport::Cookie && crate::router::is_state_changing(&parts.method) {
        validate_cookie_csrf(parts, &record, &raw)?;
    }

    let now = Utc::now();
    let mut new_expiry = None;
    if record.kind == TokenKind::Session {
        let threshold = ChronoDuration::seconds(record.lifetime_secs.saturating_sub(3600).max(1));
        if record.expires_at - now <= threshold {
            let proposed = now + ChronoDuration::seconds(record.lifetime_secs);
            new_expiry = Some(
                record
                    .absolute_expires_at
                    .map_or(proposed, |absolute| proposed.min(absolute)),
            );
        }
    }
    let update_last_used = record
        .last_used_at
        .is_none_or(|last| now.signed_duration_since(last) >= ChronoDuration::hours(1));
    if update_last_used || new_expiry.is_some() {
        let ip = parts
            .extensions
            .get::<ClientIp>()
            .map(|ClientIp(ip)| ip.to_string());
        service
            .store()
            .touch_token(
                &record.id,
                update_last_used.then_some(now),
                ip.clone(),
                new_expiry,
            )
            .await?;
        if update_last_used {
            record.last_used_at = Some(now);
            record.last_used_ip = ip;
            // Dormancy-lane activity touch: a credential that keeps being
            // used keeps its owner's account visibly active (dormancy
            // sweeper's cutoff source). Rides the same once-per-hour
            // throttle. Detached and best-effort: activity tracking must
            // never block or fail an authenticated request.
            let store = service.store().clone();
            let user_id = user.id;
            tokio::spawn(async move {
                if let Err(error) = store.mark_user_seen(user_id, now).await {
                    tracing::debug!(%user_id, %error, "failed to update user last_seen_at");
                }
            });
        }
        if let Some(expiry) = new_expiry {
            record.expires_at = expiry;
        }
    }

    Ok(AuthContext {
        user,
        token: record,
        transport,
    })
}

fn validate_cookie_csrf(parts: &Parts, record: &TokenRecord, raw: &str) -> Result<(), ApiError> {
    if parts
        .headers
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok())
        == Some("cross-site")
    {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "Cross-site request blocked.",
        )));
    }
    if parts
        .headers
        .get(HeaderName::from_static(TOKEN_ECHO_HEADER))
        .and_then(|value| value.to_str().ok())
        .is_some_and(|echo| constant_time_eq(echo.as_bytes(), raw.as_bytes()))
    {
        return Ok(());
    }
    let provided = parts
        .headers
        .get(HeaderName::from_static(CSRF_HEADER))
        .and_then(|value| value.to_str().ok());
    let expected = record.csrf_token.as_deref();
    if provided.zip(expected).is_some_and(|(provided, expected)| {
        constant_time_eq(provided.as_bytes(), expected.as_bytes())
    }) {
        Ok(())
    } else {
        Err(ApiError::from(libredev_common::Error::forbidden(
            "Missing or invalid CSRF token.",
        )))
    }
}

fn credential(parts: &Parts) -> Result<(String, CredentialTransport), ApiError> {
    let mut presented = Vec::new();
    if let Some(value) = parts
        .headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(bearer_value)
    {
        presented.push((value.to_owned(), CredentialTransport::Bearer));
    }
    if let Some(value) = header(parts, TOKEN_ECHO_HEADER) {
        presented.push((value, CredentialTransport::Header));
    }
    if let Some(value) = cookie(parts, SESSION_COOKIE) {
        presented.push((value, CredentialTransport::Cookie));
    }
    let uri = parts
        .extensions
        .get::<OriginalUri>()
        .map_or(&parts.uri, |original| &original.0);
    if QUERY_TOKEN_ROUTES.contains(&uri.path())
        && let Some(value) = query_value(uri.query(), "libredev_session_token")
    {
        presented.push((value, CredentialTransport::Query));
    }
    let Some((first, transport)) = presented.first().cloned() else {
        return Err(unauthorized());
    };
    if presented
        .iter()
        .any(|(candidate, _)| !constant_time_eq(candidate.as_bytes(), first.as_bytes()))
    {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "Conflicting authentication credentials.",
        )));
    }
    Ok((first, transport))
}

fn bearer_value(value: &str) -> Option<&str> {
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then_some(token)
}

fn header(parts: &Parts, name: &'static str) -> Option<String> {
    parts
        .headers
        .get(HeaderName::from_static(name))
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

fn cookie(parts: &Parts, name: &str) -> Option<String> {
    parts
        .headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .map(str::trim)
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_owned())
}

fn query_value(query: Option<&str>, name: &str) -> Option<String> {
    query?
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_owned())
}

fn unauthorized() -> ApiError {
    ApiError::from(libredev_common::Error::unauthorized(
        "Authentication required.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_allowlist_is_anchored() {
        assert!(QUERY_TOKEN_ROUTES.contains(&"/api/v1/relay/ws"));
        assert!(!QUERY_TOKEN_ROUTES.contains(&"/api/v1/relay/ws/extra"));
        assert!(!QUERY_TOKEN_ROUTES.contains(&"/prefix/api/v1/relay/ws"));
    }
}
