//! Wiremock tests: URL building, auth header, pagination params, and
//! spec 17 envelope decoding.

use libredev_client::types::{self as types, ApiError, ErrorCode};
use libredev_client::{Client, Cursor, Error, ListWorkspacesQuery};
use serde_json::json;
use wiremock::matchers::{body_json, header, method, path, query_param};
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
            autostart_schedule: None,
            ttl_ms: None,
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
async fn unknown_error_code_degrades_gracefully() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/edges"))
        .respond_with(ResponseTemplate::new(503).set_body_json(json!({
            "message": "maintenance", "code": "MAINTENANCE", "request_id": "r1"
        })))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let err = client.edges().await.expect_err("503");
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
        .and(path("/api/v1/token-policy"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"max_token_lifetime_ms": 123}))
                .append_header(
                    "set-cookie",
                    "__Host-libredev_session_token=session-new; Path=/; Max-Age=3600",
                )
                .append_header("set-cookie", "libredev_csrf=csrf-new; Path=/; Max-Age=3600"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/token-policy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "max_token_lifetime_ms": 123,
        })))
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
        .set_token_policy(&types::TokenConfig {
            max_token_lifetime_ms: 123,
        })
        .await
        .expect("update policy");
    client.token_policy().await.expect("read policy");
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
                preset_id: None,
                dry_run: false,
                state: Some("AAEC/w==".into()),
                orphan: true,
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
