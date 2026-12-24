//! Wire-level contracts for the dotfiles client methods. All requests stay
//! on a local wiremock server; no live system is contacted. These pin the
//! exact paths, methods, bodies, and snake_case field names the completed
//! site client (`site/src/lib/api/dotfiles.ts`) and the server route
//! (`crates/libredev-server/src/users/dotfiles.rs`) share.

use libredev_client::types::dotfiles::{DotfilesSettings, DotfilesStatus, UpdateDotfilesRequest};
use libredev_client::{Client, Error};
use serde_json::json;
use wiremock::matchers::{body_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ROUTE: &str = "/api/v1/users/me/dotfiles";

fn projection() -> serde_json::Value {
    json!({
        "repository": "https://example.invalid/dotfiles.git",
        "branch": "main",
        "status": "success",
        "last_success_at": "2026-12-23T10:00:00Z",
        "last_failure_at": "2026-12-22T09:00:00Z",
        "last_error": null,
        "conflicts": [{
            "source": "/home/coder/.dotfiles/.vimrc",
            "destination": "/home/coder/.vimrc",
            "backup": "/home/coder/.vimrc.bak.1"
        }],
        "install_script": null,
        "instructions": ["Review the conflict at /home/coder/.vimrc."]
    })
}

#[tokio::test]
async fn get_reads_the_owner_projection_over_the_exact_route() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(ROUTE))
        .and(header("authorization", "Bearer ldv_at_dotfiles"))
        .respond_with(ResponseTemplate::new(200).set_body_json(projection()))
        .expect(1)
        .mount(&server)
        .await;

    let settings = Client::new(server.uri(), "ldv_at_dotfiles")
        .dotfiles()
        .await
        .expect("owner read");
    assert_eq!(settings, serde_json::from_value::<DotfilesSettings>(projection()).expect("dto"));
    assert_eq!(settings.status, DotfilesStatus::Success);
    // History survives a later success (mirrors the CLI state file).
    assert!(settings.last_success_at.is_some() && settings.last_failure_at.is_some());
    assert_eq!(settings.conflicts[0].backup, "/home/coder/.vimrc.bak.1");
    server.verify().await;
}

#[tokio::test]
async fn put_sends_the_site_body_and_never_touches_lifecycle_fields() {
    let server = MockServer::start().await;
    // Exactly the body the site page sends on save (`branch: null` when its
    // input is empty): configuration keys only.
    Mock::given(method("PUT"))
        .and(path(ROUTE))
        .and(body_json(json!({
            "repository": "https://example.invalid/dotfiles.git",
            "branch": null
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(projection()))
        .expect(1)
        .mount(&server)
        .await;

    let settings = Client::new(server.uri(), "token")
        .update_dotfiles(&UpdateDotfilesRequest {
            repository: "https://example.invalid/dotfiles.git".to_owned(),
            branch: None,
        })
        .await
        .expect("configuration save");
    assert_eq!(settings.repository, "https://example.invalid/dotfiles.git");
    server.verify().await;
}

#[tokio::test]
async fn validation_and_scope_denials_decode_as_the_pinned_envelopes() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path(ROUTE))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "message": "Invalid request body.",
            "code": "VALIDATION_FAILED",
            "request_id": "01JDOTFILES400",
            "validations": [
                { "field": "repository", "detail": "contains whitespace or shell metacharacters" }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(ROUTE))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "message": "Token scope does not permit this operation.",
            "code": "FORBIDDEN",
            "request_id": "01JDOTFILES403"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "token");
    let rejected = client
        .update_dotfiles(&UpdateDotfilesRequest {
            repository: "https://example.invalid/r.git;touch".to_owned(),
            branch: None,
        })
        .await
        .expect_err("an unsafe URL must be refused");
    let Error::Api { status, error } = rejected else {
        panic!("expected API error");
    };
    assert_eq!(status, 400);
    assert_eq!(error.code, libredev_client::types::ErrorCode::ValidationFailed);
    assert_eq!(error.validations[0].field, "repository");

    let refused = client.dotfiles().await.expect_err("a scope-less PAT must be refused");
    let Error::Api { status, error } = refused else {
        panic!("expected API error");
    };
    assert_eq!(status, 403);
    assert_eq!(error.code, libredev_client::types::ErrorCode::Forbidden);
    server.verify().await;
}

#[tokio::test]
async fn put_keeps_cookie_csrf_behavior() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path(ROUTE))
        .and(header(
            "cookie",
            "__Host-libredev_session_token=session; libredev_csrf=csrf",
        ))
        .and(header("x-csrf-token", "csrf"))
        .respond_with(ResponseTemplate::new(200).set_body_json(projection()))
        .expect(1)
        .mount(&server)
        .await;

    Client::with_cookies(server.uri(), "session", "csrf")
        .update_dotfiles(&UpdateDotfilesRequest {
            repository: "https://example.invalid/dotfiles.git".to_owned(),
            branch: Some("main".to_owned()),
        })
        .await
        .expect("cookie-authenticated save");
    server.verify().await;
}
