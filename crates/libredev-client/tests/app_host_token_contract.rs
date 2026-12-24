//! Wire-level contract for `POST /apps/host-token`.

use libredev_client::{Client, Error, types};
use serde_json::json;
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const HOST: &str = "5500--main--dev--alice.apps.example.test";
const SIGNIN_TOKEN: &str = "app-signin-secret-marker";

fn id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55").expect("id")
}

#[tokio::test]
async fn app_host_token_sends_exact_host_only_and_signin_bodies() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/apps/host-token"))
        .and(body_json(json!({ "host": HOST })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "host_token": "host-token-without-signin"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/apps/host-token"))
        .and(body_json(
            json!({ "host": HOST, "signin_token": SIGNIN_TOKEN }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "host_token": "host-token-with-signin"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let without_signin = client
        .app_host_token(HOST, None)
        .await
        .expect("host-only token");
    assert_eq!(without_signin.host_token, "host-token-without-signin");
    let with_signin = client
        .app_host_token(HOST, Some(SIGNIN_TOKEN))
        .await
        .expect("token with signin");
    assert_eq!(with_signin.host_token, "host-token-with-signin");

    let requests = server.received_requests().await.expect("request recording");
    assert_eq!(requests.len(), 2);
    let bodies: Vec<serde_json::Value> = requests
        .iter()
        .map(|request| serde_json::from_slice(&request.body).expect("request JSON"))
        .collect();
    assert_eq!(
        bodies,
        vec![
            json!({ "host": HOST }),
            json!({ "host": HOST, "signin_token": SIGNIN_TOKEN }),
        ]
    );
    for body in bodies {
        let object = body.as_object().expect("request object");
        assert!(!object.contains_key("workspace_id"));
        assert!(!object.contains_key("agent_id"));
        assert!(!object.contains_key("slug"));
    }
    server.verify().await;
}

#[tokio::test]
async fn app_host_token_decodes_the_error_envelope() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/apps/host-token"))
        .and(body_json(
            json!({ "host": HOST, "signin_token": SIGNIN_TOKEN }),
        ))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "message": "The app sign-in token is no longer valid.",
            "validations": [{
                "field": "signin_token",
                "detail": "expired or already used"
            }],
            "code": "FORBIDDEN",
            "request_id": "01JHOST"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let error = Client::new(server.uri(), "t")
        .app_host_token(HOST, Some(SIGNIN_TOKEN))
        .await
        .expect_err("invalid signin token");
    let Error::Api { status, error } = error else {
        panic!("expected api error, got {error:?}");
    };
    assert_eq!(status, 403);
    assert_eq!(error.code, types::ErrorCode::Forbidden);
    assert_eq!(error.request_id, "01JHOST");
    assert_eq!(error.validations[0].field, "signin_token");
    server.verify().await;
}

#[tokio::test]
async fn legacy_coordinates_are_refused_without_network_io() {
    let server = MockServer::start().await;
    let error = Client::new(server.uri(), "t")
        .app_host_token_legacy(id(), Some(id()), Some("dev"))
        .await
        .expect_err("legacy coordinates cannot identify a host");
    match error {
        Error::Unsupported { endpoint, reason } => {
            assert_eq!(endpoint, "POST /apps/host-token");
            assert!(reason.contains("region and target-type"));
        }
        other => panic!("expected unsupported error, got {other:?}"),
    }
    assert!(
        server
            .received_requests()
            .await
            .expect("request recording")
            .is_empty(),
        "the legacy form must not send a known-invalid request"
    );
}
