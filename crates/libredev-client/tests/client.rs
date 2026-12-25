//! Wiremock tests: URL building, auth header, pagination params, and
//! spec 17 envelope decoding.

use libredev_client::types::{self as types, ApiError, ErrorCode};
use libredev_client::{Client, Cursor, Error, ListWorkspacesQuery};
use serde_json::json;
use wiremock::matchers::{body_json, header, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55").expect("id")
}

#[tokio::test]
async fn login_posts_credentials_under_api_prefix() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/auth/session"))
        .and(body_json(
            json!({"email": "dev@example.com", "password": "hunter2"}),
        ))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"session_token": "ldv_at_secret"})),
        )
        .mount(&server)
        .await;

    let client = Client::anonymous(server.uri());
    let response = client
        .login(&types::LoginRequest {
            email: "dev@example.com".into(),
            password: "hunter2".into(),
            otp: None,
        })
        .await
        .expect("login");
    assert_eq!(response.session_token, "ldv_at_secret");
    assert_eq!(response.mfa_required, None);
    let requests = recorded_requests(&server).await;
    assert_eq!(requests.len(), 1);
    assert_eq!(request_header(&requests[0], "authorization"), None);
    assert_eq!(request_header(&requests[0], "cookie"), None);
    assert_eq!(request_header(&requests[0], "x-csrf-token"), None);
}

#[tokio::test]
async fn pending_mfa_login_deserializes_without_a_session_token() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/auth/session"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"mfa_required": true})))
        .mount(&server)
        .await;

    let response = Client::anonymous(server.uri())
        .login(&types::LoginRequest {
            email: "dev@example.com".into(),
            password: "hunter2".into(),
            otp: None,
        })
        .await
        .expect("pending login");
    assert_eq!(response.session_token, "");
    assert_eq!(response.mfa_required, Some(true));
}

#[tokio::test]
async fn sends_bearer_token() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me"))
        .and(header("authorization", "Bearer ldv_at_test123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": id(), "username": "dev", "name": "Dev", "avatar_url": "", "email": "d@e.io",
            "created_at": "2026-12-18T09:30:00Z", "updated_at": "2026-12-18T09:30:00Z",
            "last_seen_at": null, "status": "active", "login_type": "password",
            "is_service_account": false, "organization_ids": [], "roles": []
        })))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "ldv_at_test123");
    let me = client.me().await.expect("me");
    assert_eq!(me.username, "dev");
    assert_eq!(me.status, types::UserStatus::Active);
}

#[tokio::test]
async fn scope_catalog_is_a_public_get_decoded_into_typed_entries() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/auth/scopes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "scopes": [
                {"name": "read", "description": "Read-side verb."},
                {"name": "workspace:create", "description": "Create workspaces."}
            ]
        })))
        .mount(&server)
        .await;

    // Anonymous client: discovery needs no credential, and the request must
    // carry no auth material at all.
    let catalog = Client::anonymous(server.uri())
        .scope_catalog()
        .await
        .expect("scope catalog");
    assert_eq!(catalog.scopes.len(), 2);
    assert_eq!(catalog.scopes[0].name, "read");
    assert_eq!(catalog.scopes[0].description, "Read-side verb.");
    assert_eq!(catalog.scopes[1].name, "workspace:create");
    let requests = recorded_requests(&server).await;
    assert_eq!(requests.len(), 1);
    assert_eq!(request_header(&requests[0], "authorization"), None);

    // Round-trips back to the exact wire shape (stable contract).
    assert_eq!(
        serde_json::to_value(&catalog).expect("serialize"),
        json!({
            "scopes": [
                {"name": "read", "description": "Read-side verb."},
                {"name": "workspace:create", "description": "Create workspaces."}
            ]
        })
    );
}

#[tokio::test]
async fn pagination_params_are_sent() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .and(query_param("limit", "10"))
        .and(query_param("after", "018f6d7f"))
        .and(query_param("owner", "dev"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"items": [], "next_cursor": null})),
        )
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let query = ListWorkspacesQuery {
        cursor: Cursor {
            limit: Some(10),
            after: Some("018f6d7f".into()),
        },
        owner: Some("dev".into()),
        name: None,
        favorites: None,
        has_external_agent: None,
    };
    let page = client.workspaces(&query).await.expect("page");
    assert_eq!(page.items.len(), 0);
    assert_eq!(
        serde_json::to_string(&page).expect("s"),
        r#"{"items":[],"next_cursor":null}"#
    );
}

#[tokio::test]
async fn error_envelope_is_decoded() {
    let server = MockServer::start().await;
    let envelope = json!({
        "message": "Failed to create a workspace.",
        "detail": "name already in use",
        "validations": [{"field": "name", "detail": "already taken"}],
        "code": "CONFLICT",
        "request_id": "01JREQ"
    });
    Mock::given(method("POST"))
        .and(path("/api/v1/workspaces"))
        .respond_with(ResponseTemplate::new(409).set_body_json(envelope))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let err = client
        .create_workspace(&types::CreateWorkspaceRequest {
            name: "dev".into(),
            template_id: id(),
            template_version_id: None,
            preset_id: None,
            parameters: vec![],
            variable_values: None,
            autostart_schedule: None,
            ttl_ms: None,
            secrets: vec![],
        })
        .await
        .expect_err("conflict");
    let Error::Api { status, error } = err else {
        panic!("expected api error, got {err:?}");
    };
    assert_eq!(status, 409);
    assert_eq!(error.code, ErrorCode::Conflict);
    assert_eq!(error.request_id, "01JREQ");
    assert_eq!(error.validations.len(), 1);
}

#[tokio::test]
async fn not_found_uses_fixed_message_and_code() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/builds/{id}", id = id())))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "message": ApiError::NOT_FOUND_MESSAGE,
            "code": "NOT_FOUND",
            "request_id": "01JREQ"
        })))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let err = client.build(id()).await.expect_err("404");
    let Error::Api { status, error } = err else {
        panic!("expected api error: {err:?}")
    };
    assert_eq!(status, 404);
    assert_eq!(error.message, ApiError::NOT_FOUND_MESSAGE);
    assert_eq!(error.code, ErrorCode::NotFound);
}

#[tokio::test]
async fn non_json_failure_becomes_status_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/buildinfo"))
        .respond_with(ResponseTemplate::new(502).set_body_string("bad gateway"))
        .mount(&server)
        .await;

    let client = Client::anonymous(server.uri());
    let err = client.build_info().await.expect_err("502");
    let Error::Status { status, body } = err else {
        panic!("expected status error: {err:?}")
    };
    assert_eq!(status, 502);
    assert_eq!(body, "bad gateway");
}

#[tokio::test]
async fn non_json_error_body_truncates_at_a_multibyte_boundary() {
    let server = MockServer::start().await;
    let prefix = "a".repeat(1023);
    Mock::given(method("GET"))
        .and(path("/api/v1/buildinfo"))
        .respond_with(ResponseTemplate::new(502).set_body_string(format!("{prefix}étail")))
        .mount(&server)
        .await;

    let err = Client::anonymous(server.uri())
        .build_info()
        .await
        .expect_err("502");
    let Error::Status { status, body } = err else {
        panic!("expected status error: {err:?}")
    };
    assert_eq!(status, 502);
    assert_eq!(body, prefix);
    assert_eq!(body.len(), 1023);
    assert!(body.is_char_boundary(body.len()));
}

#[tokio::test]
async fn unknown_error_code_degrades_gracefully() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/buildinfo"))
        .respond_with(ResponseTemplate::new(503).set_body_json(json!({
            "message": "maintenance", "code": "MAINTENANCE", "request_id": "r1"
        })))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let err = client.build_info().await.expect_err("503");
    let Error::Api { error, .. } = err else {
        panic!("expected api error: {err:?}")
    };
    assert_eq!(error.code, ErrorCode::Unknown);
}

#[tokio::test]
async fn cookie_login_stores_credentials_and_adds_csrf_only_to_mutations() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/auth/session"))
        .and(body_json(json!({"email": "dev@example.com", "password": "hunter2"})))
        .respond_with(
            ResponseTemplate::new(201)
                .set_body_json(json!({"session_token": "ldv_at_session"}))
                .append_header(
                    "set-cookie",
                    "__Host-libredev_session_token=ldv_at_session; Path=/; Max-Age=31536000; Secure; SameSite=Lax; HttpOnly",
                )
                .append_header(
                    "set-cookie",
                    "libredev_csrf=csrf-one; Path=/; Max-Age=31536000; Secure; SameSite=Lax",
                ),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me/tokens"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/users/me/tokens"))
        .and(body_json(json!({
            "name": "automation",
            "lifetime_ms": 3_600_000,
            "scopes": ["read"],
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "token": "ldv_pat_new_secret",
        })))
        .mount(&server)
        .await;

    let client = Client::cookie_jar(server.uri());
    client
        .login(&types::LoginRequest {
            email: "dev@example.com".into(),
            password: "hunter2".into(),
            otp: None,
        })
        .await
        .expect("login");
    let tokens = client.list_tokens().await.expect("list tokens");
    assert_eq!(tokens, []);
    let created = client
        .create_token(&types::CreateTokenRequest {
            name: Some("automation".into()),
            lifetime_ms: Some(3_600_000),
            scopes: vec!["read".into()],
            allowed_resources: vec![],
        })
        .await
        .expect("create token");
    assert_eq!(created.token, "ldv_pat_new_secret");

    let requests = recorded_requests(&server).await;
    assert_eq!(requests.len(), 3);
    assert_eq!(request_header(&requests[0], "cookie"), None);
    assert_eq!(request_header(&requests[0], "x-csrf-token"), None);
    assert_eq!(
        request_header(&requests[1], "cookie"),
        Some("__Host-libredev_session_token=ldv_at_session; libredev_csrf=csrf-one")
    );
    assert_eq!(request_header(&requests[1], "x-csrf-token"), None);
    assert_eq!(requests[1].url.query(), None);
    assert_eq!(
        request_header(&requests[2], "cookie"),
        Some("__Host-libredev_session_token=ldv_at_session; libredev_csrf=csrf-one")
    );
    assert_eq!(
        request_header(&requests[2], "x-csrf-token"),
        Some("csrf-one")
    );
    assert_eq!(request_header(&requests[2], "authorization"), None);
}

#[tokio::test]
async fn cookie_updates_and_clears_are_applied_to_later_requests() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/users/{}/status/suspend", id())))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(user_json())
                .append_header(
                    "set-cookie",
                    "__Host-libredev_session_token=session-new; Path=/; Max-Age=3600",
                )
                .append_header("set-cookie", "libredev_csrf=csrf-new; Path=/; Max-Age=3600"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/users/{}", id())))
        .respond_with(ResponseTemplate::new(200).set_body_json(user_json()))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/v1/auth/session"))
        .respond_with(
            ResponseTemplate::new(204)
                .append_header(
                    "set-cookie",
                    "__Host-libredev_session_token=; Path=/; Max-Age=3600",
                )
                .append_header("set-cookie", "libredev_csrf=stale; Path=/; Max-Age=0"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/auth/methods"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "password": true,
            "oidc": false,
            "mfa": false,
            "device_flow": false,
        })))
        .mount(&server)
        .await;

    let client = Client::with_cookies(server.uri(), "session-old", "csrf-old");
    client
        .set_user_status(id(), types::UserStatus::Suspended)
        .await
        .expect("update status");
    client.user(id()).await.expect("read user");
    client.logout().await.expect("logout");
    client.auth_methods().await.expect("methods");

    let requests = recorded_requests(&server).await;
    assert_eq!(requests.len(), 4);
    assert_eq!(
        request_header(&requests[0], "cookie"),
        Some("__Host-libredev_session_token=session-old; libredev_csrf=csrf-old")
    );
    assert_eq!(
        request_header(&requests[0], "x-csrf-token"),
        Some("csrf-old")
    );
    assert_eq!(
        request_header(&requests[1], "cookie"),
        Some("__Host-libredev_session_token=session-new; libredev_csrf=csrf-new")
    );
    assert_eq!(request_header(&requests[1], "x-csrf-token"), None);
    assert_eq!(
        request_header(&requests[2], "x-csrf-token"),
        Some("csrf-new")
    );
    assert_eq!(request_header(&requests[3], "cookie"), None);
    assert_eq!(request_header(&requests[3], "x-csrf-token"), None);
}

#[tokio::test]
async fn bearer_mutations_keep_bearer_auth_without_cookie_or_csrf_headers() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/users/me/tokens"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "token": "ldv_pat_bearer",
        })))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "ldv_pat_parent");
    client
        .create_token(&types::CreateTokenRequest {
            name: None,
            lifetime_ms: None,
            scopes: vec![],
            allowed_resources: vec![],
        })
        .await
        .expect("create token");
    let requests = recorded_requests(&server).await;
    assert_eq!(requests.len(), 1);
    assert_eq!(
        request_header(&requests[0], "authorization"),
        Some("Bearer ldv_pat_parent")
    );
    assert_eq!(request_header(&requests[0], "cookie"), None);
    assert_eq!(request_header(&requests[0], "x-csrf-token"), None);
}

#[tokio::test]
async fn token_ids_are_opaque_and_expire_accepts_no_content() {
    let server = MockServer::start().await;
    let token_id = "a1B2c3D4e5F6";
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/tokens/{token_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(token_json(token_id)))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("/api/v1/tokens/{token_id}")))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/tokens/{token_id}/expire")))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let token = client.token(token_id).await.expect("get token");
    assert_eq!(token.id, token_id);
    assert_eq!(token.kind, types::TokenKind::Pat);
    client.delete_token(token_id).await.expect("delete token");
    client.expire_token(token_id).await.expect("expire token");
}

#[tokio::test]
async fn create_build_sends_the_complete_wire_request() {
    let server = MockServer::start().await;
    let workspace_id = id();
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{workspace_id}/builds")))
        .and(body_json(json!({
            "transition": "delete",
            "template_version_id": id(),
            "rich_parameter_values": [{"name": "region", "value": "us-east"}],
            "dry_run": false,
            "state": "AAEC/w==",
            "orphan": true,
        })))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "message": "invalid build",
            "code": "CONFLICT",
            "request_id": "r-build",
        })))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let error = client
        .create_build(
            workspace_id,
            &types::CreateBuildRequest {
                transition: types::Transition::Delete,
                template_version_id: Some(id()),
                rich_parameter_values: vec![types::BuildParameter {
                    name: "region".into(),
                    value: "us-east".into(),
                }],
                variable_values: None,
                preset_id: None,
                dry_run: false,
                state: Some("AAEC/w==".into()),
                orphan: true,
                secrets: vec![],
            },
        )
        .await
        .expect_err("conflict");
    assert!(matches!(error, Error::Api { status: 409, .. }));
}

#[tokio::test]
async fn template_version_reads_the_flat_version_path() {
    let server = MockServer::start().await;
    let version_id = id();
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/versions/{version_id}")))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "message": ApiError::NOT_FOUND_MESSAGE,
            "code": "NOT_FOUND",
            "request_id": "r-version",
        })))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let error = client.template_version(version_id).await.expect_err("404");
    assert!(matches!(error, Error::Api { status: 404, .. }));
    let requests = recorded_requests(&server).await;
    assert_eq!(requests.len(), 1, "one flat-path request");
    assert_eq!(
        requests[0].url.path(),
        format!("/api/v1/versions/{version_id}"),
        "canonical flat read, not the nested listing tree"
    );
}

#[tokio::test]
async fn cookie_max_age_precedence_and_expires_clearing_reach_real_requests() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/auth/session"))
        .respond_with(
            ResponseTemplate::new(201)
                .set_body_json(json!({"session_token": "live"}))
                .append_header(
                    "set-cookie",
                    "__Host-libredev_session_token=live; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Secure",
                )
                .append_header(
                    "set-cookie",
                    "libredev_csrf=expired; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Secure",
                ),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/users/me/tokens"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "token": "ldv_pat_new_secret",
        })))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/v1/auth/session"))
        .respond_with(
            ResponseTemplate::new(204)
                .append_header(
                    "set-cookie",
                    "__Host-libredev_session_token=stale; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Secure",
                )
                .append_header(
                    "set-cookie",
                    "libredev_csrf=replacement; Max-Age=3600; Secure",
                ),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/auth/methods"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "password": true,
            "oidc": false,
            "mfa": false,
            "device_flow": false,
        })))
        .mount(&server)
        .await;

    let client = Client::cookie_jar(server.uri());
    client
        .login(&types::LoginRequest {
            email: "dev@example.com".into(),
            password: "hunter2".into(),
            otp: None,
        })
        .await
        .expect("login");
    client
        .create_token(&types::CreateTokenRequest {
            name: Some("automation".into()),
            lifetime_ms: Some(1_000),
            scopes: vec!["read".into()],
            allowed_resources: vec![],
        })
        .await
        .expect("create token");
    client.logout().await.expect("logout");
    client.auth_methods().await.expect("methods");

    let requests = recorded_requests(&server).await;
    assert_eq!(requests.len(), 4);
    assert_eq!(
        request_header(&requests[1], "cookie"),
        Some("__Host-libredev_session_token=live"),
        "positive Max-Age must take precedence over Expires"
    );
    assert_eq!(request_header(&requests[1], "x-csrf-token"), None);
    assert_eq!(
        request_header(&requests[2], "cookie"),
        Some("__Host-libredev_session_token=live")
    );
    assert_eq!(request_header(&requests[2], "x-csrf-token"), None);
    assert_eq!(
        request_header(&requests[3], "cookie"),
        Some("libredev_csrf=replacement"),
        "past Expires must clear the old session and replacement must remain"
    );
}

#[tokio::test]
async fn secure_cookies_require_https_except_for_loopback_transport() {
    let (server, non_loopback, loopback) = non_loopback_and_loopback_urls().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/auth/session"))
        .respond_with(
            ResponseTemplate::new(201)
                .set_body_json(json!({"session_token": "session"}))
                .append_header(
                    "set-cookie",
                    "__Host-libredev_session_token=session; Max-Age=3600; Secure",
                )
                .append_header("set-cookie", "libredev_csrf=csrf; Max-Age=3600; Secure"),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/users/me/tokens"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "token": "ldv_pat_new_secret",
        })))
        .mount(&server)
        .await;

    for base_url in [&non_loopback, &loopback] {
        let client = Client::cookie_jar(base_url);
        client
            .login(&types::LoginRequest {
                email: "dev@example.com".into(),
                password: "hunter2".into(),
                otp: None,
            })
            .await
            .expect("login");
        client
            .create_token(&types::CreateTokenRequest {
                name: None,
                lifetime_ms: None,
                scopes: vec![],
                allowed_resources: vec![],
            })
            .await
            .expect("create token");
    }

    let requests = recorded_requests(&server).await;
    assert_eq!(requests.len(), 4);
    assert_eq!(request_header(&requests[1], "cookie"), None);
    assert_eq!(request_header(&requests[1], "x-csrf-token"), None);
    assert_eq!(
        request_header(&requests[3], "cookie"),
        Some("__Host-libredev_session_token=session; libredev_csrf=csrf")
    );
    assert_eq!(request_header(&requests[3], "x-csrf-token"), Some("csrf"));
}

#[test]
fn cookie_secrets_are_redacted_from_debug_output() {
    let client = Client::with_cookies(
        "http://127.0.0.1:3001",
        "session-secret-value",
        "csrf-secret-value",
    );
    let debug = format!("{client:?}");
    assert!(!debug.contains("session-secret-value"));
    assert!(!debug.contains("csrf-secret-value"));
}

#[test]
fn bearer_token_is_redacted_from_debug_output() {
    let client = Client::new("http://127.0.0.1:3001", "bearer-secret-value");
    let debug = format!("{client:?}");
    assert!(!debug.contains("bearer-secret-value"));
    assert!(!debug.contains("Authorization"));
}

fn user_json() -> serde_json::Value {
    json!({
        "id": id(), "username": "dev", "name": "Dev", "avatar_url": "", "email": "d@e.io",
        "created_at": "2026-12-18T09:30:00Z", "updated_at": "2026-12-18T09:30:00Z",
        "last_seen_at": null, "status": "active", "login_type": "password",
        "is_service_account": false, "organization_ids": [], "roles": []
    })
}

fn token_json(token_id: &str) -> serde_json::Value {
    json!({
        "id": token_id,
        "user_id": id(),
        "name": "automation",
        "kind": "pat",
        "scopes": ["read"],
        "created_at": "2026-12-18T09:30:00Z",
        "expires_at": "2026-12-25T09:30:00Z",
        "last_used_at": null,
        "revoked_at": null,
    })
}

async fn non_loopback_and_loopback_urls() -> (MockServer, String, String) {
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind address probe");
    // Connecting a UDP socket selects the local egress address without sending packets.
    probe.connect("192.0.2.1:80").expect("select local address");
    let address = probe.local_addr().expect("local address").ip();
    assert!(!address.is_loopback() && !address.is_unspecified());

    let listener = std::net::TcpListener::bind("0.0.0.0:0").expect("bind mock server");
    let port = listener.local_addr().expect("server address").port();
    let server = MockServer::builder().listener(listener).start().await;
    (
        server,
        format!("http://{address}:{port}"),
        format!("http://127.0.0.1:{port}"),
    )
}

async fn recorded_requests(server: &MockServer) -> Vec<wiremock::Request> {
    server
        .received_requests()
        .await
        .expect("wiremock request recording")
}

fn request_header<'a>(request: &'a wiremock::Request, name: &str) -> Option<&'a str> {
    request
        .headers
        .get(name)
        .and_then(|value| value.to_str().ok())
}

fn job_json(id: &str, status: &str) -> serde_json::Value {
    json!({
        "id": id,
        "organization_id": "018f6d7f-0000-7f2e-8a71-8f4d0e7b1a55",
        "initiator_id": "018f6d7f-0000-7f2e-8a71-8f4d0e7b1a00",
        "kind": "workspace_build",
        "status": status,
        "error": null,
        "error_code": null,
        "created_at": "2026-01-01T00:00:00Z",
        "started_at": null,
        "completed_at": null,
        "canceled_at": null,
        "file_id": "00000000-0000-0000-0000-000000000000",
        "tags": {},
        "queue_position": 0,
        "queue_size": 0,
        "input": {},
        "available_worker_ids": [],
        "logs_overflowed": false
    })
}

#[tokio::test]
async fn provisioner_jobs_sends_filters_and_decodes_the_page() {
    let server = MockServer::start().await;
    let first = id();
    let second = types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a99").expect("id");
    let initiator = types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b0000").expect("id");
    Mock::given(method("GET"))
        .and(path("/api/v1/provisioner-jobs"))
        .and(query_param("kind", "workspace_build"))
        .and(query_param("status", "pending,running"))
        .and(query_param("ids", format!("{first},{second}")))
        .and(query_param("tags", "region=eu,tier=gold"))
        .and(query_param("initiator", initiator.to_string()))
        .and(query_param("organization_id", first.to_string()))
        .and(query_param("limit", "10"))
        .and(query_param("after", "42"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [job_json("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55", "pending")],
            "next_cursor": "41"
        })))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let page = client
        .provisioner_jobs(&libredev_client::ProvisionerJobsQuery {
            kind: vec!["workspace_build".into()],
            // Multi-values ride as one comma-separated parameter, in order.
            status: vec!["pending".into(), "running".into()],
            ids: vec![first, second],
            tags: std::collections::BTreeMap::from([
                ("region".to_owned(), "eu".to_owned()),
                ("tier".to_owned(), "gold".to_owned()),
            ]),
            initiator: Some(initiator),
            organization_id: Some(first),
            limit: Some(10),
            after: Some("42".into()),
        })
        .await
        .expect("job page");
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].status, types::JobStatus::Pending);
    assert_eq!(page.items[0].kind, types::JobKind::WorkspaceBuild);
    assert_eq!(page.next_cursor.as_deref(), Some("41"));
}

#[tokio::test]
async fn provisioner_jobs_omits_unset_filters() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/provisioner-jobs"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"items": [], "next_cursor": null})),
        )
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let page = client
        .provisioner_jobs(&libredev_client::ProvisionerJobsQuery::default())
        .await
        .expect("empty page");
    assert_eq!(page.items, []);
    let requests = recorded_requests(&server).await;
    let query = requests[0].url.query().unwrap_or_default();
    assert!(
        !query.contains("kind")
            && !query.contains("status")
            && !query.contains("ids")
            && !query.contains("tags")
            && !query.contains("initiator")
            && !query.contains("after"),
        "unset filters must not appear: {query}"
    );
}

#[tokio::test]
async fn provisioner_job_detail_uses_the_id_path() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(
            "/api/v1/provisioner-jobs/018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(job_json("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55", "running")),
        )
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let job = client.provisioner_job(id()).await.expect("job detail");
    assert_eq!(job.id, id());
    assert_eq!(job.status, types::JobStatus::Running);
}

#[tokio::test]
async fn cancel_provisioner_job_posts_and_decodes_the_updated_job() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/api/v1/provisioner-jobs/018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55/cancel",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(job_json(
            "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "canceling",
        )))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let job = client
        .cancel_provisioner_job(id())
        .await
        .expect("canceled job");
    assert_eq!(job.status, types::JobStatus::Canceling);
}

#[tokio::test]
async fn cancel_provisioner_job_surfaces_terminal_conflict() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/api/v1/provisioner-jobs/018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55/cancel",
        ))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "message": "The job has already completed.",
            "detail": null,
            "validations": [],
            "code": "CONFLICT",
            "request_id": "01JCANCEL"
        })))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let err = client
        .cancel_provisioner_job(id())
        .await
        .expect_err("terminal conflict");
    let Error::Api { status, error } = err else {
        panic!("expected api error, got {err:?}");
    };
    assert_eq!(status, 409);
    assert_eq!(error.code, ErrorCode::Conflict);
}

#[tokio::test]
async fn delete_template_force_reaches_the_query_flag() {
    let server = MockServer::start().await;
    let template_id = id();
    Mock::given(method("DELETE"))
        .and(path(format!("/api/v1/templates/{template_id}")))
        .and(wiremock::matchers::query_param("force", "true"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    client
        .delete_template_with_force(template_id, true)
        .await
        .expect("forced delete accepted");
    let requests = recorded_requests(&server).await;
    assert_eq!(requests.len(), 1, "one forced delete request");
}

#[tokio::test]
async fn delete_template_without_force_surfaces_the_workspace_conflict() {
    let server = MockServer::start().await;
    let template_id = id();
    Mock::given(method("DELETE"))
        .and(path(format!("/api/v1/templates/{template_id}")))
        .and(wiremock::matchers::query_param_is_missing("force"))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "message": "template base has 2 active workspaces (alpha, beta); delete them first or repeat with force",
            "code": "CONFLICT",
            "request_id": "r-del"
        })))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let err = client
        .delete_template_with_force(template_id, false)
        .await
        .expect_err("workspace conflict");
    let Error::Api { status, error } = err else {
        panic!("expected api error, got {err:?}");
    };
    assert_eq!(status, 409);
    assert_eq!(error.code, ErrorCode::Conflict);
    assert!(
        error.message.contains("active workspaces"),
        "{:?}",
        error.message
    );
}

#[tokio::test]
async fn set_template_version_archived_patches_the_nested_path() {
    let server = MockServer::start().await;
    let (template_id, version_id) = (id(), id());
    Mock::given(method("PATCH"))
        .and(path(format!(
            "/api/v1/templates/{template_id}/versions/{version_id}"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": version_id.to_string(),
            "template_id": template_id.to_string(),
            "organization_id": id().to_string(),
            "name": "v2",
            "message": "",
            "readme": "",
            "source_file_id": null,
            "import_job_id": id().to_string(),
            "archived": true,
            "job_status": "succeeded",
            "workspace_count": 0,
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z"
        })))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let version = client
        .set_template_version_archived(template_id, version_id, true)
        .await
        .expect("archive reply");
    assert!(version.archived);
    assert_eq!(version.id, version_id);
    assert_eq!(version.job_status, "succeeded");
    let requests = recorded_requests(&server).await;
    assert_eq!(requests.len(), 1, "one nested archive PATCH");
    let sent: serde_json::Value =
        serde_json::from_slice(&requests[0].body).expect("request body json");
    assert_eq!(sent, json!({ "archived": true }));
}

fn workspace_fixture(owner_username: &str) -> serde_json::Value {
    json!({
        "id": id().to_string(),
        "name": "app",
        "organization_id": id().to_string(),
        "owner": {
            "id": id().to_string(),
            "username": owner_username,
            "name": owner_username,
            "avatar_url": ""
        },
        "template_id": id().to_string(),
        "template_name": "docker",
        "last_used_at": "2026-01-01T00:00:00Z",
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
        "favorite": false,
        "automatic_updates": "never",
        "lock_updates": false,
        "outdated": false,
        "status": "pending",
        "health": { "healthy": true, "failing_agents": [] },
        "shared_with": []
    })
}

fn delegated_create_request() -> types::CreateWorkspaceRequest {
    types::CreateWorkspaceRequest {
        name: "app".into(),
        template_id: id(),
        template_version_id: None,
        preset_id: None,
        parameters: vec![],
        variable_values: None,
        autostart_schedule: None,
        ttl_ms: None,
        secrets: vec![],
    }
}

#[tokio::test]
async fn create_workspace_for_user_posts_to_the_owner_scoped_route() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/users/target/workspaces"))
        .and(body_json(
            json!({"name": "app", "template_id": id().to_string(), "parameters": []}),
        ))
        .respond_with(ResponseTemplate::new(201).set_body_json(workspace_fixture("target")))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let workspace = client
        .create_workspace_for_user("target", &delegated_create_request())
        .await
        .expect("delegated create");
    assert_eq!(workspace.name, "app");
    assert_eq!(workspace.owner.username, "target");
    let requests = recorded_requests(&server).await;
    assert_eq!(requests.len(), 1, "one owner-scoped create POST");
}

#[tokio::test]
async fn available_workspace_owners_hits_the_template_route() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates/docker/available-owners"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "owners": [
                {
                    "id": id().to_string(),
                    "username": "ada",
                    "name": "Ada",
                    "avatar_url": ""
                }
            ]
        })))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let owners = client
        .available_workspace_owners("docker")
        .await
        .expect("owner listing");
    assert_eq!(owners.owners.len(), 1);
    assert_eq!(owners.owners[0].username, "ada");
}

#[tokio::test]
async fn available_workspace_owners_in_organization_sends_the_organization_query() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates/dev/available-owners"))
        .and(query_param("organization", "acme"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "owners": [
                {
                    "id": id().to_string(),
                    "username": "ada",
                    "name": "Ada",
                    "avatar_url": ""
                }
            ]
        })))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let owners = client
        .available_workspace_owners_in_organization("dev", "acme")
        .await
        .expect("organization-qualified owner listing");
    assert_eq!(owners.owners.len(), 1);
    assert_eq!(owners.owners[0].username, "ada");
    let requests = recorded_requests(&server).await;
    assert_eq!(requests.len(), 1, "one qualified owner-discovery GET");
}

#[tokio::test]
async fn available_workspace_owners_compatibility_omits_the_organization_query() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates/dev/available-owners"))
        .and(query_param_is_missing("organization"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "owners": [] })))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let owners = client
        .available_workspace_owners("dev")
        .await
        .expect("compatibility owner listing");
    assert!(owners.owners.is_empty());
}

#[tokio::test]
async fn ambiguous_unscoped_owners_surface_the_validation_envelope() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates/dev/available-owners"))
        .and(query_param_is_missing("organization"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "message": "The template name is ambiguous across organizations.",
            "code": "VALIDATION_FAILED",
            "request_id": "01JREQ",
            "validations": [
                { "field": "organization", "detail": "pass the organization query parameter" }
            ]
        })))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let error = client
        .available_workspace_owners("dev")
        .await
        .expect_err("ambiguous unscoped names are refused, not guessed");
    match error {
        Error::Api { status, error } => {
            assert_eq!(status, 400);
            assert_eq!(error.code, ErrorCode::ValidationFailed);
            assert_eq!(error.validations[0].field, "organization");
        }
        other => panic!("expected the validation envelope, got {other:?}"),
    }
}
