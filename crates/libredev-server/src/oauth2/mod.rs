//! `LibreDev` `OAuth2` Provider (spec 10 server side).
//!
//! Implements the provider endpoints of spec 10 against the oauth2
//! tables from migration 0004 plus the provider columns from 0009:
//!
//! - `POST/GET/PATCH/DELETE /api/v1/oauth2/clients`: app-client CRUD
//!   for organization owners and `oauth2_app:manage` holders. Client
//!   secrets are generated on create and returned exactly once.
//! - `POST /oauth2/authorize`: authorization-code endpoint with
//!   consent and PKCE (S256 only, spec 10).
//! - `POST /oauth2/token`: `authorization_code` and `refresh_token`
//!   grants with refresh rotation and reuse revocation (family). The
//!   path is the spec-02 spec-fixed singular (audit G4).
//! - `POST /oauth2/revoke`: RFC 7009, always 200.
//! - `POST /oauth2/register`: RFC 7591 dynamic client registration,
//!   public but gated on the `allow_dynamic_registration` deployment
//!   switch (see [`settings`]; off by default, and the clients created
//!   through it land in the deployment's default organization).
//! - `DELETE /oauth2/token`: removes the caller's provider tokens for ONE
//!   application — `client_id` is required and bounds the removal to that
//!   app's codes/grants/backing api keys (spec 10's
//!   DELETE /api/v1/oauth2/tokens; mounted under the provider path so the
//!   CSRF-guarded session route matches the other provider endpoints; see
//!   HANDOFFS). The plural `DELETE /oauth2/tokens` stays mounted as a
//!   scheduled removal: the catalog drops the duplicate in favor of
//!   `/oauth2/revoke`, and a behavior deletion is scheduled, not silently
//!   kept. The explicit all-apps purge and the per-user authorized-
//!   application listing live on the management tree
//!   ([`oauth2_grants_router`]: `GET/DELETE /api/v1/oauth2/grants`,
//!   `DELETE /api/v1/oauth2/grants/{client_id}`).
//! - `GET /.well-known/oauth-authorization-server`: the RFC 8414
//!   discovery document (grant types, PKCE methods, token expiry,
//!   rotation policy), spec-fixed at the root; it supersedes the
//!   former `GET /api/v1/oauth2/providers/config` stand-in, which was
//!   removed rather than kept alongside (audit G4). It advertises
//!   `registration_endpoint` only while dynamic registration is enabled;
//!   token exchange for existing clients never depends on that switch.
//!
//! ## Provider settings (enable + dynamic registration)
//!
//! Both switches default to off and live in the `settings` KV
//! ([`settings`]). The protocol tree, the management tree, and the
//! discovery document all hide behind a `404` while the provider is
//! disabled; `POST /oauth2/register` additionally answers `403` while
//! dynamic registration is disabled. The admin surface
//! (`GET/PUT /api/v1/oauth2/settings`) is the only `oauth2` path that
//! stays mounted regardless, so the switches can always be flipped.
//!
//! Design decisions the reviewer should know:
//!
//! - **Protocol errors are RFC 6749 §5.2 shape, never the generic
//!   `{error:{code,...}}` envelope** (spec 17: `OAuth2` trees never use
//!   the envelope). Pre-authorization failures on `authorize` also
//!   answer RFC JSON rather than the redirect-with-query-errors the
//!   RFC allows, so the API stays JSON-only. Only user denial (and
//!   other failures after the client/redirect are trusted) redirect
//!   with `?error=access_denied&state=...`.
//! - **Access tokens are `api_keys` rows of kind `oauth_app`**
//!   (`ldv_at_<id>_<secret>`). The durable-auth middleware accepts
//!   them once `PgAuthStore` lands (spec 35); `TokenKind::OauthApp`
//!   already forbids the query-string transport, so tokens cannot
//!   leak through URLs. The grant row stores the token's id segment in
//!   `oauth2_tokens.api_key_id`, matching whatever the auth store
//!   resolves `ldv_at_<id>_<secret>` against (see HANDOFFS).
//! - **Client secrets and refresh tokens deliberately do not carry
//!   the `ldv_` token prefix.** The spec 22 registry defines exactly
//!   one wire format (`ldv_<type>_...`) for user-facing access tokens,
//!   and client secrets/refresh tokens are not that: secrets are
//!   client credentials verified by §3.1 hash against a stored
//!   prefix, refresh tokens are browser-facing grants with their own
//!   rotation state. They are opaque random strings (`lcs_` and
//!   `lrt_`) whose hash rows carry the lookup prefix, which is the
//!   same §3.1 scheme applied to a different secret class. This is
//!   flagged loudly in the final report for the spec owner.
//! - Tokens are issued with `Cache-Control: no-store`; the provider
//!   endpoints run behind `csrf_guard` for session-authed browser
//!   calls, exactly like `/api/v1/auth/*`.
//!
//! ## Wiring (HANDOFFS; this module is not mounted yet)
//!
//! - `lib.rs`: add `pub mod oauth2;`
//! - `router.rs`: nest `oauth2_provider_router(state, state.auth.clone())`
//!   under `/oauth2`, merge `oauth2_wellknown_router(state, ...)` at the listener
//!   root (the `/.well-known` document is spec-fixed outside `/api/v1`),
//!   and merge `oauth2_api_router()` plus `oauth2_grants_router()` into
//!   `api_router_with_auth()`, all behind `csrf_guard`.
//! - Auth middleware: accept kind `oauth_app` bearer tokens via
//!   `PgAuthStore` (spec 35 durable-auth lane); the kind and the
//!   query-transport prohibition already exist in
//!   `authn::tokens::TokenKind`.

mod error;
mod handlers;
mod service;
mod settings;
mod store;

pub use handlers::{
    oauth2_api_router, oauth2_grants_router, oauth2_provider_router, oauth2_wellknown_router,
};
pub use service::OAuth2Provider;
pub use settings::{OAuth2ProviderSettings, oauth2_settings_router};
