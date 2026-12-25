//! Typed client for the account and personal-administration surface.
//!
//! One lane-owned module so `endpoints.rs` stays untouched. All request
//! and response DTOs live in `libredev-types::account` (single wire
//! definition); this module only owns the route wiring. The self-service
//! half of the surface is deliberately owner-scoped: appearance, the
//! profile merge, and the password change address `/users/me/…` literals,
//! so no caller-supplied user id can reach another account. The
//! administration half addresses users the way the server resolves them
//! (id string or username) through the `{user}` path parameter.
//!
//! Recovery rides the `authn/handlers.rs` trio: the OTP pair
//! (`POST /auth/otp/request`, `POST /auth/otp/change-password`) answers
//! `204` on success and never distinguishes an unknown email from a
//! stored passcode, and the redemption is single-use — a wrong, expired,
//! or replayed passcode answers the same `401` envelope. The policy
//! probe (`POST /auth/password/validate`) is always `200 {"valid": …}`.
//! The redeem/probe DTO `Debug`s redact the passcode and every password.
//!
//! Account conversion (GitHub and OIDC) is a browser handoff: the
//! user-targeted initiators require the cookie jar (bearer-only clients
//! are refused before I/O, because the server's self-service path
//! requires an active signed-in session), validate the returned
//! `login_url` is same-origin, fetch it expecting the `303`, and hand
//! the external provider URL back — the provider authorization and
//! callback stay with the browser. The OIDC conversion cookie is set for
//! the browser jar and consumed at the provider callback, so the SDK jar
//! does not model it; the GitHub conversion cookie is captured by the
//! core jar like every other browser-flow cookie.
//!
//! The appearance surface is additive as of the accessibility extension,
//! reconciled with the appearance lane (`reports/appearance-accessibility-lane.md`):
//! `theme_mode` (`single`/`sync`), the independent `theme_light` /
//! `theme_dark` palette slots (six ids, slot defaults `light`/`dark`),
//! and the tri-state `terminal_font_size` — omitted preserves, an
//! integer sets (8..=32 px, 13px while unset), and the builder-produced
//! explicit `null` clears back to the true unset default. `theme_option`
//! is preserved untouched for existing clients and the sparse-merge
//! semantics are otherwise unchanged: omitted slots never travel, and
//! string fields reject explicit `null`.
//!
//! `PUT /users/me/password` answers `204` and revokes every session for
//! the caller — after a successful call existing bearer tokens are dead,
//! so callers should re-authenticate before the next request. The Git SSH
//! routes expose only the public half of the keypair; the private material
//! has no wire type in these crates and is delivered to agents on an
//! agent-authenticated route the SDK never models.

use crate::types::account::{
    AdminPasswordReset, AppearanceSettings, AppearanceUpdate, GitSshPublicKey, OwnPasswordChange,
    PasswordValidationRequest, PasswordValidationResult, RecoveryOtpRedeem, RecoveryOtpRequest,
    SelfProfileUpdate, SiteRoleCatalog, SiteRolesUpdate, UserOrganizationMemberships,
    UserProfileUpdate,
};
use crate::types::User;
use crate::{Client, Error, GithubConversionHandoff, Result};

pub use crate::types::account::{
    APPEARANCE_PALETTES, SiteRole, SiteRoleGrant, TERMINAL_FONTS, TERMINAL_FONT_SIZE_DEFAULT,
    TERMINAL_FONT_SIZE_MAX, TERMINAL_FONT_SIZE_MIN, THEME_MODES, THEME_OPTIONS,
    terminal_font_size_in_range,
};

/// A provider-agnostic alias for the same-origin portion of any account
/// conversion handoff (GitHub or OIDC); the fields are provider-neutral.
pub type AccountConversionHandoff = GithubConversionHandoff;

impl Client {
    /// Replace selected profile fields on the caller's own account
    /// (`PATCH /users/me`). Omitted fields keep their stored value; an
    /// all-omitted body is a server-side validation error.
    pub async fn update_self_profile(&self, update: &SelfProfileUpdate) -> Result<User> {
        self.patch("/users/me", update).await
    }

    /// Change the caller's own password (`PUT /users/me/password`) by
    /// proving the current one. Answers `204`; the server revokes every
    /// session for the account, so this call logs the caller out
    /// everywhere (re-authenticate before further requests).
    pub async fn change_own_password(&self, change: &OwnPasswordChange) -> Result<()> {
        self.unit(
            reqwest::Method::PUT,
            "/users/me/password".to_owned(),
            None::<serde_json::Value>,
            Some(serde_json::to_value(change).expect("password change body serializes")),
        )
        .await
    }

    /// Administration profile write (`PUT /users/{user}/profile`): full
    /// name and avatar for the target user (id string or username).
    pub async fn update_user_profile(
        &self,
        user: &str,
        update: &UserProfileUpdate,
    ) -> Result<User> {
        self.put(&format!("/users/{user}/profile"), update).await
    }

    /// Administration password write (`PUT /users/{user}/password`).
    /// [`AdminPasswordReset::reset`] omits `old_password` entirely, which
    /// is the reset path; the policy check still applies.
    pub async fn reset_user_password(
        &self,
        user: &str,
        reset: &AdminPasswordReset,
    ) -> Result<User> {
        self.put(&format!("/users/{user}/password"), reset).await
    }

    /// Assignable site-scope role catalog (`GET /users/roles`): live
    /// site roles with their grant statements.
    pub async fn list_site_roles(&self) -> Result<SiteRoleCatalog> {
        self.get("/users/roles", None::<serde_json::Value>).await
    }

    /// Replace the target user's whole site-scope role set
    /// (`PUT /users/{user}/roles`). An empty list revokes every site role.
    pub async fn replace_user_site_roles(
        &self,
        user: &str,
        roles: &SiteRolesUpdate,
    ) -> Result<User> {
        self.put(&format!("/users/{user}/roles"), roles).await
    }

    /// Every live organization the target user belongs to
    /// (`GET /users/{user}/organizations`).
    pub async fn user_organizations(
        &self,
        user: &str,
    ) -> Result<UserOrganizationMemberships> {
        self.get(&format!("/users/{user}/organizations"), None::<serde_json::Value>)
            .await
    }

    /// The caller's appearance state (`GET /users/me/appearance`). This
    /// surface has no caller-supplied user id by design. Responses from
    /// builds that predate the accessibility extension decode with the
    /// additive defaults (`theme_mode: single`, backfill palettes, unset
    /// font size).
    pub async fn appearance(&self) -> Result<AppearanceSettings> {
        self.get("/users/me/appearance", None::<serde_json::Value>)
            .await
    }

    /// Merge-update the caller's appearance (`PUT /users/me/appearance`).
    /// Only the named fields change; the response is the full new state.
    /// Vocabulary: `theme_option` from [`THEME_OPTIONS`], `theme_mode`
    /// from [`THEME_MODES`], the `theme_light`/`theme_dark` slots from
    /// [`APPEARANCE_PALETTES`], and `terminal_font_size` tri-state —
    /// omitted preserves the stored value, a size inside
    /// [`TERMINAL_FONT_SIZE_MIN`]..=[`TERMINAL_FONT_SIZE_MAX`] sets it,
    /// and [`AppearanceUpdate::clear_terminal_font_size`] sends the
    /// explicit `null` that clears back to the unset
    /// [`TERMINAL_FONT_SIZE_DEFAULT`] of 13px (the only explicit-`null`
    /// form the route accepts; string fields reject `null`). Anything
    /// outside the closed vocabularies is refused with a validation
    /// envelope naming the field — including a `theme_mode` switch to
    /// `sync` whose post-merge state would leave a slot unset (the
    /// envelope names `theme_light`/`theme_dark`).
    pub async fn update_appearance(&self, update: &AppearanceUpdate) -> Result<AppearanceSettings> {
        self.put("/users/me/appearance", update).await
    }

    /// Public half of the target user's Git SSH keypair
    /// (`GET /users/{user}/gitsshkey`). The private half is never part of
    /// this type or route.
    pub async fn git_ssh_public_key(&self, user: &str) -> Result<GitSshPublicKey> {
        self.get(&format!("/users/{user}/gitsshkey"), None::<serde_json::Value>)
            .await
    }

    /// Rotate the target user's Git SSH keypair
    /// (`PUT /users/{user}/gitsshkey`). The request carries no body and
    /// the response is the new public key only; agents pick up the new
    /// sealed private half on their next fetch.
    pub async fn rotate_git_ssh_public_key(&self, user: &str) -> Result<GitSshPublicKey> {
        self.json(
            reqwest::Method::PUT,
            format!("/users/{user}/gitsshkey"),
            None::<serde_json::Value>,
            None,
        )
        .await
    }

    /// Request a password-recovery one-time passcode
    /// (`POST /auth/otp/request`, `204`). The answer is deliberately
    /// silent about account existence — an unknown email also receives
    /// `204` (a passcode is stored only for an existing, login-capable
    /// account), and repeat requests are rate-limited server-side.
    pub async fn request_recovery_otp(&self, request: &RecoveryOtpRequest) -> Result<()> {
        self.post_unit("/auth/otp/request", request).await
    }

    /// Redeem a recovery passcode with a new password
    /// (`POST /auth/otp/change-password`, `204`). Redemption is
    /// single-use: a wrong, expired, or already-consumed passcode answers
    /// the same `401 UNAUTHENTICATED` envelope, so a replay reads exactly
    /// like a wrong code. A new password below the entropy floor answers
    /// `VALIDATION_FAILED` BEFORE the passcode is consumed, so correcting
    /// the password and retrying still works within the passcode TTL.
    pub async fn redeem_recovery_otp(&self, redeem: &RecoveryOtpRedeem) -> Result<()> {
        self.post_unit("/auth/otp/change-password", redeem).await
    }

    /// Password policy probe (`POST /auth/password/validate`): always
    /// answers `200 {"valid": …}` — the probe never authenticates and
    /// never touches an account, so `valid: false` is not an error.
    pub async fn validate_password(
        &self,
        request: &PasswordValidationRequest,
    ) -> Result<PasswordValidationResult> {
        self.post("/auth/password/validate", request).await
    }

    /// Begin GitHub account conversion for a specific target
    /// (`POST /users/{user}/github/convert`) and return the external
    /// authorization URL without following it — the same browser-handoff
    /// posture as `Client::begin_github_conversion`, which addresses
    /// `/users/me` and stays the self-service entry point.
    ///
    /// `Some(("me", Some(password)))` is the self-service path (the
    /// server requires an active signed-in session, so a bearer PAT
    /// receives `403`); owner-initiated recovery addresses the target by
    /// id or username with `password: None` (the server ignores any
    /// password on that path) and needs owner/recovery RBAC. Either way
    /// a cookie jar is mandatory — the conversion rides session cookies
    /// and the follow-up login is a browser flow, so bearer-only clients
    /// are refused before any I/O.
    ///
    /// # Errors
    ///
    /// Returns `Unsupported` for non-browser credentials, transport/API
    /// errors, or a `login_url` that is not a same-origin GitHub login.
    pub async fn begin_github_conversion_for(
        &self,
        user: &str,
        password: Option<&str>,
        redirect: Option<&str>,
    ) -> Result<GithubConversionHandoff> {
        self.begin_conversion(
            &format!("/users/{user}/github/convert"),
            "POST /users/{user}/github/convert + GitHub browser callback",
            password,
            redirect,
        )
        .await
    }

    /// OIDC twin of [`Self::begin_github_conversion_for`]
    /// (`POST /users/{user}/oidc/convert`). The returned `login_url`
    /// carries the conversion state (and the original `redirect` when
    /// given); this SDK validates it is same-origin, fetches the `303`,
    /// and returns the provider authorization URL. The OIDC conversion
    /// cookie set on the initiate response belongs to the browser jar
    /// and is consumed at the provider callback — the login redirect
    /// itself needs only the same-session cookie this jar carries.
    ///
    /// # Errors
    ///
    /// Returns `Unsupported` for non-browser credentials, transport/API
    /// errors, or a `login_url` that is not a same-origin OIDC login.
    pub async fn begin_oidc_conversion_for(
        &self,
        user: &str,
        password: Option<&str>,
        redirect: Option<&str>,
    ) -> Result<AccountConversionHandoff> {
        self.begin_conversion(
            &format!("/users/{user}/oidc/convert"),
            "POST /users/{user}/oidc/convert + OIDC browser callback",
            password,
            redirect,
        )
        .await
    }

    /// Shared conversion handshake: refuse non-browser credentials, send
    /// the `{password?, redirect?}` body with omitted slots absent (the
    /// request DTO is `deny_unknown_fields` server-side), then follow the
    /// same-origin login redirect without leaving the API surface.
    async fn begin_conversion(
        &self,
        path: &str,
        endpoint: &'static str,
        password: Option<&str>,
        redirect: Option<&str>,
    ) -> Result<GithubConversionHandoff> {
        if self.bearer_auth || self.cookies.is_none() {
            return Err(Error::Unsupported {
                endpoint,
                reason: "account conversion requires a browser cookie jar; bearer-only CLI clients are refused",
            });
        }
        let mut body = serde_json::Map::new();
        if let Some(password) = password {
            body.insert("password".to_owned(), serde_json::json!(password));
        }
        if let Some(redirect) = redirect {
            body.insert("redirect".to_owned(), serde_json::json!(redirect));
        }
        let initiation: crate::GithubConversionInitiation = self
            .json(
                reqwest::Method::POST,
                path.to_owned(),
                None::<serde_json::Value>,
                Some(serde_json::Value::Object(body)),
            )
            .await?;
        let login_path = if path.ends_with("/oidc/convert") {
            "/auth/oidc/login?"
        } else {
            "/auth/github/login?"
        };
        let provider = if path.ends_with("/oidc/convert") {
            "OIDC"
        } else {
            "GitHub"
        };
        let response = self
            .conversion_login_redirect(&initiation.login_url, login_path, provider)
            .await?;
        let authorization_url = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                Error::InvalidHandoff(format!("{provider} login did not return a Location header"))
            })?
            .to_owned();
        Ok(GithubConversionHandoff {
            state: initiation.state,
            expires_at: initiation.expires_at,
            login_url: initiation.login_url,
            user_id: initiation.user_id,
            admin_initiated: initiation.admin_initiated,
            authorization_url,
        })
    }

    /// Same-origin-validated provider login redirect: the `login_url`
    /// must be an API-prefixed `<provider>` login path, is fetched with
    /// the jar's cookies, and must answer `303` without the client ever
    /// following the external redirect itself.
    async fn conversion_login_redirect(
        &self,
        login_url: &str,
        expected_path: &str,
        provider: &str,
    ) -> Result<reqwest::Response> {
        let path = login_url
            .strip_prefix(crate::API_PREFIX)
            .filter(|path| path.starts_with(expected_path))
            .ok_or_else(|| {
                Error::InvalidHandoff(format!(
                    "{provider} login_url is not a same-origin login path"
                ))
            })?;
        let url = format!("{}{}{path}", self.base_url(), crate::API_PREFIX);
        let (cookie_header, csrf_header) =
            self.credential_headers_for_url(&reqwest::Method::GET, &url);
        // Same trust policy as every other dial of this client (custom CA
        // bundles included): the probe must not build a second,
        // default-roots-only trust decision.
        let http = self.probe_client()?;
        let mut request = http.get(url);
        if let Some(value) = cookie_header
            && let Ok(value) = reqwest::header::HeaderValue::from_str(&value)
        {
            request = request.header(reqwest::header::COOKIE, value);
        }
        if let Some(value) = csrf_header
            && let Ok(value) = reqwest::header::HeaderValue::from_str(&value)
        {
            request = request.header(crate::CSRF_HEADER_NAME, value);
        }
        let response = request.send().await?;
        if response.status() == reqwest::StatusCode::FOUND {
            self.capture_cookies(&response);
            Ok(response)
        } else {
            self.finalize(response).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, body_string, method, path},
    };

    const TS: &str = "2026-01-01T00:00:00Z";
    const USER: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7";
    const ORG: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";

    fn client(server: &MockServer) -> Client {
        Client::new(server.uri(), "test-token")
    }

    fn user_json() -> Value {
        json!({
            "id": USER,
            "username": "ada",
            "name": "Ada L",
            "avatar_url": "",
            "email": "ada@example.com",
            "created_at": TS,
            "updated_at": TS,
            "last_seen_at": null,
            "status": "active",
            "login_type": "password",
            "is_service_account": false,
            "organization_ids": [ORG],
            "roles": [{"name": "member", "display_name": "Member", "organization_id": null}],
        })
    }

    fn git_key_json() -> Value {
        json!({
            "user_id": USER,
            "public_key": "ssh-ed25519 AAAAC3Nz test",
            "created_at": TS,
            "updated_at": TS,
        })
    }

    fn respond_with(reply: Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(reply)
    }

    #[tokio::test]
    async fn self_profile_merge_sends_only_named_fields() {
        let server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path("/api/v1/users/me"))
            .and(body_json(json!({"name": "Ada L", "avatar_url": ""})))
            .respond_with(respond_with(user_json()))
            .mount(&server)
            .await;
        let user = client(&server)
            .update_self_profile(
                &SelfProfileUpdate::new()
                    .with_name("Ada L")
                    .with_avatar_url(String::new()),
            )
            .await
            .expect("merge applied");
        assert_eq!(user.username, "ada");
        assert_eq!(user.last_seen_at, None);
    }

    #[tokio::test]
    async fn password_change_sends_proving_body_and_accepts_204_logout() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/api/v1/users/me/password"))
            .and(body_json(
                json!({"old_password": "sekret-old", "new_password": "sekret-new"}),
            ))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        client(&server)
            .change_own_password(&OwnPasswordChange::new("sekret-old", "sekret-new"))
            .await
            .expect("204 counts as success");
        // Debug never leaks the secrets even before the request leaves.
        let debug = format!(
            "{:?}",
            OwnPasswordChange::new("sekret-old", "sekret-new")
        );
        assert!(!debug.contains("sekret-"), "{debug}");
    }

    #[tokio::test]
    async fn admin_password_reset_omits_old_password_entirely() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path(format!("/api/v1/users/{USER}/password")))
            .and(body_json(json!({"password": "sekret-new"})))
            .respond_with(respond_with(user_json()))
            .mount(&server)
            .await;
        let user = client(&server)
            .reset_user_password(USER, &AdminPasswordReset::reset("sekret-new"))
            .await
            .expect("reset applied");
        assert_eq!(user.email, "ada@example.com");
    }

    #[tokio::test]
    async fn profile_write_addresses_user_by_username() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/api/v1/users/ada/profile"))
            .and(body_json(json!({"name": "Ada Lovelace"})))
            .respond_with(respond_with(user_json()))
            .mount(&server)
            .await;
        client(&server)
            .update_user_profile(
                "ada",
                &UserProfileUpdate {
                    name: Some("Ada Lovelace".to_owned()),
                    avatar_url: None,
                },
            )
            .await
            .expect("profile write");
    }

    #[tokio::test]
    async fn site_role_catalog_decodes_the_grant_statements() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/users/roles"))
            .respond_with(respond_with(json!({"roles": [{
                "id": ORG,
                "name": "owner",
                "display_name": "Owner",
                "organization_id": null,
                "is_system": true,
                "grants": [{"level": "site", "effect": "allow", "resource_type": "*", "action": "*"}],
            }]})))
            .mount(&server)
            .await;
        let catalog = client(&server)
            .list_site_roles()
            .await
            .expect("site role catalog");
        assert_eq!(catalog.roles[0].name, "owner");
        assert!(catalog.roles[0].is_system);
        assert_eq!(catalog.roles[0].grants[0].level, "site");
    }

    #[tokio::test]
    async fn site_role_replacement_sends_the_whole_set_including_empty() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path(format!("/api/v1/users/{USER}/roles")))
            .and(body_json(json!({"roles": []})))
            .respond_with(respond_with(user_json()))
            .mount(&server)
            .await;
        client(&server)
            .replace_user_site_roles(USER, &SiteRolesUpdate::default())
            .await
            .expect("roles revoked");
    }

    #[tokio::test]
    async fn user_organizations_decodes_the_membership_envelope() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/users/{USER}/organizations")))
            .respond_with(respond_with(json!({"organizations": [{
                "id": ORG,
                "name": "acme",
                "display_name": "Acme",
                "description": "",
                "icon": "",
                "is_default": true,
                "default_member_roles": ["member"],
                "created_at": TS,
                "updated_at": TS,
            }]})))
            .mount(&server)
            .await;
        let memberships = client(&server)
            .user_organizations(USER)
            .await
            .expect("memberships");
        assert_eq!(memberships.organizations[0].name, "acme");
        assert!(memberships.organizations[0].is_default);
    }

    #[tokio::test]
    async fn appearance_read_and_merge_update_stay_owner_scoped() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/users/me/appearance"))
            .respond_with(respond_with(
                json!({"theme_option": "system", "terminal_font": "jetbrains-mono"}),
            ))
            .mount(&server)
            .await;
        // PUT merge: only the named key travels, the answer is full state.
        Mock::given(method("PUT"))
            .and(path("/api/v1/users/me/appearance"))
            .and(body_json(json!({"theme_option": "dark"})))
            .respond_with(respond_with(
                json!({"theme_option": "dark", "terminal_font": "jetbrains-mono"}),
            ))
            .mount(&server)
            .await;
        let appearance = client(&server)
            .appearance()
            .await
            .expect("current appearance");
        assert_eq!(appearance.theme_option, "system");
        let updated = client(&server)
            .update_appearance(&AppearanceUpdate::new().with_theme_option("dark"))
            .await
            .expect("merge update");
        assert_eq!(updated.theme_option, "dark");
        assert_eq!(updated.terminal_font, "jetbrains-mono");
    }

    #[tokio::test]
    async fn bad_appearance_choice_surfaces_the_named_validation() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/api/v1/users/me/appearance"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "message": "Invalid request.",
                "code": "VALIDATION_FAILED",
                "request_id": "req-1",
                "validations": [{"field": "theme_option", "detail": "must be one of: system, light, dark"}],
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .update_appearance(&AppearanceUpdate::new().with_theme_option("hotdog-stand"))
            .await
            .expect_err("unknown vocabulary is refused");
        let crate::Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 400);
        assert_eq!(error.validations[0].field, "theme_option");
    }

    #[tokio::test]
    async fn git_ssh_key_read_and_bodyless_rotation_carry_public_material_only() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/users/{USER}/gitsshkey")))
            .respond_with(respond_with(git_key_json()))
            .mount(&server)
            .await;
        // Rotation answers without any private-key material.
        Mock::given(method("PUT"))
            .and(path(format!("/api/v1/users/{USER}/gitsshkey")))
            .respond_with(respond_with(json!({
                "user_id": USER,
                "public_key": "ssh-ed25519 AAAAnew",
                "created_at": TS,
                "updated_at": TS,
                "private_key": "MUST-NEVER-BE-READ",
            })))
            .mount(&server)
            .await;
        let key = client(&server)
            .git_ssh_public_key(USER)
            .await
            .expect("public key");
        assert!(key.public_key.starts_with("ssh-ed25519 "));
        let rotated = client(&server)
            .rotate_git_ssh_public_key(USER)
            .await
            .expect("rotated public key");
        assert_eq!(rotated.public_key, "ssh-ed25519 AAAAnew");
        // Even a rogue response body cannot smuggle private material into
        // the decoded type or its Debug rendering.
        let debug = format!("{rotated:?}");
        assert!(!debug.contains("MUST-NEVER-BE-READ"), "{debug}");
    }

    #[tokio::test]
    async fn rotation_sends_no_request_body() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path(format!("/api/v1/users/{USER}/gitsshkey")))
            .and(body_string(""))
            .respond_with(respond_with(git_key_json()))
            .mount(&server)
            .await;
        client(&server)
            .rotate_git_ssh_public_key(USER)
            .await
            .expect("bodyless rotation");
    }
}

#[cfg(test)]
mod recovery_wire_tests {
    use super::*;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, method, path},
    };

    #[tokio::test]
    async fn otp_request_answers_204_for_known_and_unknown_emails_alike() {
        let server = MockServer::start().await;
        // The route is unauthenticated (a locked-out user has no session),
        // so the client rides `anonymous`.
        for email in ["ada@example.com", "ghost@example.com"] {
            Mock::given(method("POST"))
                .and(path("/api/v1/auth/otp/request"))
                .and(body_json(json!({"email": email})))
                .respond_with(ResponseTemplate::new(204))
                .mount(&server)
                .await;
        }
        let client = Client::anonymous(server.uri());
        client
            .request_recovery_otp(&RecoveryOtpRequest::new("ada@example.com"))
            .await
            .expect("existing account gets 204");
        client
            .request_recovery_otp(&RecoveryOtpRequest::new("ghost@example.com"))
            .await
            .expect("unknown account gets the SAME silent 204");
    }

    #[tokio::test]
    async fn redeem_sends_the_exact_triple_and_accepts_204() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/auth/otp/change-password"))
            .and(body_json(json!({
                "email": "ada@example.com",
                "otp": "482913",
                "password": "correct horse battery staple",
            })))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Client::anonymous(server.uri())
            .redeem_recovery_otp(&RecoveryOtpRedeem::new(
                "ada@example.com",
                "482913",
                "correct horse battery staple",
            ))
            .await
            .expect("204 redemption");
        // The DTO Debug keeps the passcode and password out of logs even
        // though the wire body carries them verbatim.
        let debug = format!(
            "{:?}",
            RecoveryOtpRedeem::new("ada@example.com", "482913", "correct horse battery staple")
        );
        assert!(debug.contains("ada@example.com"), "{debug}");
        assert!(!debug.contains("482913"), "{debug}");
        assert!(!debug.contains("correct horse"), "{debug}");
    }

    #[tokio::test]
    async fn wrong_expired_and_replayed_passcodes_answer_the_identical_envelope() {
        let server = MockServer::start().await;
        // The server cannot distinguish these cases; neither can the SDK:
        // one envelope shape for every invalid redemption.
        Mock::given(method("POST"))
            .and(path("/api/v1/auth/otp/change-password"))
            .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                "message": "Incorrect email or one-time passcode.",
                "code": "UNAUTHENTICATED",
                "request_id": "req-1",
            })))
            .mount(&server)
            .await;
        let client = Client::anonymous(server.uri());
        let mut shapes = Vec::new();
        for otp in ["000000", "482913"] {
            let error = client
                .redeem_recovery_otp(&RecoveryOtpRedeem::new("ada@example.com", otp, "brand-new-password"))
                .await
                .expect_err("invalid passcode");
            let crate::Error::Api { status, error } = error else {
                panic!("expected the decoded api envelope, got {error:?}");
            };
            assert_eq!(status, 401);
            assert_eq!(error.code, crate::ErrorCode::Unauthenticated);
            shapes.push(error.message);
        }
        assert_eq!(shapes[0], shapes[1], "a replay reads exactly like a wrong code");
    }

    #[tokio::test]
    async fn weak_new_password_is_a_named_validation_failure() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/auth/otp/change-password"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "message": "Invalid request.",
                "code": "VALIDATION_FAILED",
                "request_id": "req-2",
                "validations": [{"field": "password", "detail": "password does not meet the entropy requirement"}],
            })))
            .mount(&server)
            .await;
        let error = Client::anonymous(server.uri())
            .redeem_recovery_otp(&RecoveryOtpRedeem::new("ada@example.com", "482913", "hunter2"))
            .await
            .expect_err("entropy floor");
        let crate::Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 400);
        assert_eq!(error.validations[0].field, "password");
        // The passcode survives this failure (consumption happens after
        // validation), so the documented retry-after-fix flow is valid.
    }

    #[tokio::test]
    async fn policy_probe_returns_both_verdicts_as_plain_200() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/auth/password/validate"))
            .and(body_json(json!({"password": "hunter2"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"valid": false})))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/v1/auth/password/validate"))
            .and(body_json(json!({"password": "correct horse battery staple"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"valid": true})))
            .mount(&server)
            .await;
        let client = Client::anonymous(server.uri());
        let weak = client
            .validate_password(&PasswordValidationRequest::new("hunter2"))
            .await
            .expect("verdicts are 200, not errors");
        assert!(!weak.valid);
        let strong = client
            .validate_password(&PasswordValidationRequest::new("correct horse battery staple"))
            .await
            .expect("verdicts are 200, not errors");
        assert!(strong.valid);
        // The probe request Debug never renders the candidate secret.
        assert!(!format!("{:?}", PasswordValidationRequest::new("hunter2")).contains("hunter2"));
    }
}

#[cfg(test)]
mod conversion_handoff_tests {
    use super::*;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, method, path, query_param},
    };

    const TARGET: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7";

    fn browser_client(server: &MockServer) -> Client {
        Client::with_cookies(server.uri(), "session-value", "csrf-value")
    }

    fn initiation(login_url: &str, admin_initiated: bool) -> ResponseTemplate {
        ResponseTemplate::new(201)
            .set_body_json(json!({
                "state": "conv-state-1",
                "expires_at": "2026-01-01T00:10:00Z",
                "login_url": login_url,
                "user_id": TARGET,
                "admin_initiated": admin_initiated,
            }))
            .append_header(
                "set-cookie",
                "__Host-libredev_github_convert=flow-value; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Lax",
            )
    }

    #[tokio::test]
    async fn bearer_and_cookieless_clients_are_refused_before_any_io() {
        let server = MockServer::start().await;
        let error = Client::new(server.uri(), "pat")
            .begin_github_conversion_for("me", Some("password"), None)
            .await
            .expect_err("bearer-only is refused");
        assert!(matches!(error, crate::Error::Unsupported { .. }), "{error:?}");
        let error = Client::anonymous(server.uri())
            .begin_oidc_conversion_for("ada", None, None)
            .await
            .expect_err("cookieless is refused");
        assert!(matches!(error, crate::Error::Unsupported { .. }), "{error:?}");
        assert!(
            server
                .received_requests()
                .await
                .expect("recorded")
                .is_empty(),
            "refusal happens without touching the network"
        );
    }

    #[tokio::test]
    async fn self_service_github_conversion_sends_password_and_redirect() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/users/me/github/convert"))
            .and(body_json(json!({"password": "current-pw", "redirect": "/workspaces"})))
            .respond_with(initiation("/api/v1/auth/github/login?convert=conv-state-1", false))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/auth/github/login"))
            .and(query_param("convert", "conv-state-1"))
            .respond_with(
                ResponseTemplate::new(303)
                    .append_header("location", "https://github.com/login/oauth/authorize?state=1"),
            )
            .mount(&server)
            .await;
        let handoff = browser_client(&server)
            .begin_github_conversion_for("me", Some("current-pw"), Some("/workspaces"))
            .await
            .expect("handoff");
        assert_eq!(handoff.state, "conv-state-1");
        assert_eq!(handoff.user_id, TARGET);
        assert!(!handoff.admin_initiated);
        assert_eq!(
            handoff.authorization_url,
            "https://github.com/login/oauth/authorize?state=1"
        );
    }

    #[tokio::test]
    async fn owner_recovery_addresses_the_target_with_an_empty_body() {
        let server = MockServer::start().await;
        // Owner-recovery: target user, no password (ignored server-side),
        // no redirect — the body is exactly `{}`.
        Mock::given(method("POST"))
            .and(path(format!("/api/v1/users/{TARGET}/github/convert")))
            .and(body_json(json!({})))
            .respond_with(initiation("/api/v1/auth/github/login?convert=conv-state-1", true))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/auth/github/login"))
            .respond_with(
                ResponseTemplate::new(303)
                    .append_header("location", "https://github.com/login/oauth/authorize?state=2"),
            )
            .mount(&server)
            .await;
        let handoff = browser_client(&server)
            .begin_github_conversion_for(TARGET, None, None)
            .await
            .expect("owner handoff");
        assert!(handoff.admin_initiated, "owner path reports admin initiation");
    }

    #[tokio::test]
    async fn oidc_conversion_validates_the_same_origin_login_and_returns_the_idp_url() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/api/v1/users/{TARGET}/oidc/convert")))
            .and(body_json(json!({"redirect": "/workspaces"})))
            .respond_with(initiation(
                "/api/v1/auth/oidc/login?convert=conv-state-1&redirect=%2Fworkspaces",
                true,
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/auth/oidc/login"))
            .and(query_param("convert", "conv-state-1"))
            .respond_with(
                ResponseTemplate::new(303)
                    .append_header("location", "https://idp.example/authorize?state=3"),
            )
            .mount(&server)
            .await;
        let handoff = browser_client(&server)
            .begin_oidc_conversion_for(TARGET, None, Some("/workspaces"))
            .await
            .expect("OIDC handoff");
        assert_eq!(handoff.authorization_url, "https://idp.example/authorize?state=3");
        assert!(handoff.login_url.starts_with("/api/v1/auth/oidc/login?"));
    }

    #[tokio::test]
    async fn a_cross_origin_login_url_is_refused_as_an_invalid_handoff() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/users/me/oidc/convert"))
            .respond_with(initiation(
                "https://attacker.example/api/v1/auth/oidc/login?convert=x",
                false,
            ))
            .mount(&server)
            .await;
        let error = browser_client(&server)
            .begin_oidc_conversion_for("me", Some("pw"), None)
            .await
            .expect_err("external login_url never gets fetched");
        assert!(
            matches!(error, crate::Error::InvalidHandoff(_)),
            "got {error:?}"
        );
    }

    #[tokio::test]
    async fn the_legacy_me_path_still_works_unchanged() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/users/me/github/convert"))
            .and(body_json(json!({"password": "pw", "redirect": "/"})))
            .respond_with(initiation("/api/v1/auth/github/login?convert=conv-state-1", false))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/auth/github/login"))
            .respond_with(
                ResponseTemplate::new(303)
                    .append_header("location", "https://github.com/login/oauth/authorize?state=4"),
            )
            .mount(&server)
            .await;
        let handoff = browser_client(&server)
            .begin_github_conversion("pw", "/")
            .await
            .expect("existing self-service entry point");
        assert_eq!(handoff.state, "conv-state-1");
    }
}

#[cfg(test)]
mod appearance_extension_wire_tests {
    use super::*;
    use serde_json::{json, Value};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, method, path},
    };

    fn client(server: &MockServer) -> Client {
        Client::new(server.uri(), "test-token")
    }

    fn state(theme_mode: &str, light: &str, dark: &str, size: Value) -> Value {
        json!({
            "theme_option": "system",
            "terminal_font": "jetbrains-mono",
            "theme_mode": theme_mode,
            "theme_light": light,
            "theme_dark": dark,
            "terminal_font_size": size,
        })
    }

    fn respond_with(reply: Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(reply)
    }

    #[tokio::test]
    async fn sync_mode_with_independent_slots_roundtrips() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/users/me/appearance"))
            .respond_with(respond_with(state("sync", "solarized-light", "high-contrast-dark", json!(18))))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/api/v1/users/me/appearance"))
            .and(body_json(json!({"theme_mode": "sync", "theme_light": "solarized-light"})))
            .respond_with(respond_with(state("sync", "solarized-light", "dark", Value::Null)))
            .mount(&server)
            .await;
        let settings = client(&server).appearance().await.expect("extended state");
        assert_eq!(settings.theme_mode, "sync");
        assert_eq!(settings.theme_light, "solarized-light");
        assert_eq!(settings.theme_dark, "high-contrast-dark");
        assert_eq!(settings.effective_terminal_font_size(), 18);
        let updated = client(&server)
            .update_appearance(
                &AppearanceUpdate::new()
                    .with_theme_mode("sync")
                    .with_theme_light("solarized-light"),
            )
            .await
            .expect("mode+slot merge");
        assert_eq!(updated.theme_mode, "sync");
        assert_eq!(updated.theme_light, "solarized-light");
        assert_eq!(updated.theme_dark, "dark", "the untouched slot keeps its value");
    }

    #[tokio::test]
    async fn pre_extension_server_answers_decode_with_additive_defaults() {
        let server = MockServer::start().await;
        // A server build without the accessibility extension: the two
        // legacy keys alone still decode.
        Mock::given(method("GET"))
            .and(path("/api/v1/users/me/appearance"))
            .respond_with(respond_with(
                json!({"theme_option": "light", "terminal_font": "fira-code"}),
            ))
            .mount(&server)
            .await;
        let settings = client(&server).appearance().await.expect("legacy body");
        assert_eq!(settings.theme_mode, "single");
        assert_eq!(settings.theme_light, "light");
        assert_eq!(settings.theme_dark, "dark");
        assert_eq!(settings.terminal_font_size, None);
        assert_eq!(
            settings.effective_terminal_font_size(),
            TERMINAL_FONT_SIZE_DEFAULT
        );
    }

    #[tokio::test]
    async fn every_palette_identifier_can_address_either_slot() {
        let server = MockServer::start().await;
        for palette in APPEARANCE_PALETTES {
            Mock::given(method("PUT"))
                .and(path("/api/v1/users/me/appearance"))
                .and(body_json(json!({"theme_light": palette})))
                .respond_with(respond_with(state("single", palette, "dark", Value::Null)))
                .mount(&server)
                .await;
            Mock::given(method("PUT"))
                .and(path("/api/v1/users/me/appearance"))
                .and(body_json(json!({"theme_dark": palette})))
                .respond_with(respond_with(state("single", "light", palette, Value::Null)))
                .mount(&server)
                .await;
        }
        let client = client(&server);
        for palette in APPEARANCE_PALETTES {
            let light = client
                .update_appearance(&AppearanceUpdate::new().with_theme_light(palette))
                .await
                .unwrap_or_else(|error| panic!("light slot {palette}: {error}"));
            assert_eq!(light.theme_light, palette);
            let dark = client
                .update_appearance(&AppearanceUpdate::new().with_theme_dark(palette))
                .await
                .unwrap_or_else(|error| panic!("dark slot {palette}: {error}"));
            assert_eq!(dark.theme_dark, palette);
        }
    }

    #[tokio::test]
    async fn font_size_bounds_travel_verbatim_and_the_server_names_rejections() {
        let server = MockServer::start().await;
        // The in-range extremes are accepted and echo back.
        for size in [TERMINAL_FONT_SIZE_MIN, TERMINAL_FONT_SIZE_MAX] {
            Mock::given(method("PUT"))
                .and(path("/api/v1/users/me/appearance"))
                .and(body_json(json!({"terminal_font_size": size})))
                .respond_with(respond_with(state("single", "light", "dark", json!(size))))
                .mount(&server)
                .await;
        }
        // The explicit-null clear (the appearance lane's tri-state) is
        // accepted and answers the unset view.
        Mock::given(method("PUT"))
            .and(path("/api/v1/users/me/appearance"))
            .and(body_json(json!({"terminal_font_size": null})))
            .respond_with(respond_with(state("single", "light", "dark", Value::Null)))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/api/v1/users/me/appearance"))
            .and(body_json(json!({"terminal_font_size": 40})))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "message": "Invalid request.",
                "code": "VALIDATION_FAILED",
                "request_id": "req-9",
                "validations": [{"field": "terminal_font_size", "detail": "must be between 8 and 32 pixels"}],
            })))
            .mount(&server)
            .await;
        let client = client(&server);
        for size in [TERMINAL_FONT_SIZE_MIN, TERMINAL_FONT_SIZE_MAX] {
            let updated = client
                .update_appearance(&AppearanceUpdate::new().with_terminal_font_size(size))
                .await
                .unwrap_or_else(|error| panic!("bound {size}: {error}"));
            assert_eq!(updated.effective_terminal_font_size(), size);
        }
        // Clear: the only SDK path to the explicit null returns the
        // account to the true unset/13px state.
        let cleared = client
            .update_appearance(&AppearanceUpdate::new().clear_terminal_font_size())
            .await
            .expect("explicit-null clear");
        assert_eq!(cleared.terminal_font_size, None);
        assert_eq!(cleared.effective_terminal_font_size(), 13);
        let error = client
            .update_appearance(&AppearanceUpdate::new().with_terminal_font_size(40))
            .await
            .expect_err("out-of-range size is refused");
        let crate::Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 400);
        assert_eq!(error.validations[0].field, "terminal_font_size");
        assert!(
            error.validations[0].detail.contains("8 and 32 pixels"),
            "{:?}",
            error.validations[0].detail
        );
        // The client-side pre-flight agrees with the server bounds.
        assert!(terminal_font_size_in_range(TERMINAL_FONT_SIZE_MIN));
        assert!(terminal_font_size_in_range(TERMINAL_FONT_SIZE_MAX));
        assert!(!terminal_font_size_in_range(TERMINAL_FONT_SIZE_MIN - 1));
        assert!(!terminal_font_size_in_range(TERMINAL_FONT_SIZE_MAX + 1));
    }

    #[tokio::test]
    async fn switching_to_sync_with_an_unset_slot_names_the_slot() {
        let server = MockServer::start().await;
        // The server validates the sync-slot requirement against the
        // post-merge state: a row whose slot is stored NULL and not named
        // in the same request is refused, naming the missing slot.
        Mock::given(method("PUT"))
            .and(path("/api/v1/users/me/appearance"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "message": "Invalid request.",
                "code": "VALIDATION_FAILED",
                "request_id": "req-10",
                "validations": [{"field": "theme_light", "detail": "the light slot must be set while sync mode is in effect"}],
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .update_appearance(&AppearanceUpdate::new().with_theme_mode("sync"))
            .await
            .expect_err("slot-less sync switch is refused");
        let crate::Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 400);
        assert_eq!(error.validations[0].field, "theme_light");
    }

    #[tokio::test]
    async fn sparse_updates_never_send_untouched_slots_and_unset_stays_13px() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/api/v1/users/me/appearance"))
            .and(body_json(json!({"terminal_font": "fira-code"})))
            .respond_with(respond_with(json!({
                "theme_option": "system",
                "terminal_font": "fira-code",
                "theme_mode": "single",
                "theme_light": "light",
                "theme_dark": "dark",
            })))
            .mount(&server)
            .await;
        let updated = client(&server)
            .update_appearance(&AppearanceUpdate::new().with_terminal_font("fira-code"))
            .await
            .expect("font-only merge");
        // The absent `terminal_font_size` key decodes as unset — the
        // stored value (or nothing) is untouched and the client renders
        // the 13px default.
        assert_eq!(updated.terminal_font_size, None);
        assert_eq!(updated.effective_terminal_font_size(), 13);
    }

    #[tokio::test]
    async fn appearance_projections_never_carry_secrets() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/users/me/appearance"))
            .respond_with(respond_with(json!({
                "theme_option": "system",
                "terminal_font": "jetbrains-mono",
                "theme_mode": "single",
                "theme_light": "light",
                "theme_dark": "dark",
                "terminal_font_size": null,
                "session_token": "MUST-NOT-BE-RETAINED",
            })))
            .mount(&server)
            .await;
        let settings = client(&server).appearance().await.expect("rogue keys dropped");
        let rendered = format!("{settings:?}");
        assert!(!rendered.contains("MUST-NOT-BE-RETAINED"), "{rendered}");
    }
}
