//! Contract tests for the user/org/group, authorization, session, prefix,
//! and credential-isolation surfaces. Wiremock pins the CLI's HTTP shape;
//! the final test drives the real server routers in process instead.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use axum::Router;
use libredev_cli::Env;
use libredev_cli::session::SessionStore;
use libredev_server::AppState;
use libredev_server::authn::store::{Amr, AuthMethod, Role};
use libredev_server::authn::{AuthService, AuthStore as _, InMemoryAuthStore};
use libredev_server::router;
use serde_json::json;
use url::Url;
use wiremock::matchers::{body_json, header, method, path, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ORG_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f301";
const USER_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f304";
const GROUP_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f305";

async fn run(argv: &[&str], env: &Env) -> (i32, String, String) {
    let mut full = vec!["libredev".to_string()];
    full.extend(argv.iter().map(|argument| (*argument).to_string()));
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = libredev_cli::execute(full, env, &mut out, &mut err).await;
    (
        code,
        String::from_utf8(out).expect("stdout is UTF-8"),
        String::from_utf8(err).expect("stderr is UTF-8"),
    )
}

fn remote_env(server: &MockServer, config_dir: &Path) -> Env {
    Env::default()
        .with("LIBREDEV_URL", server.uri())
        .with("LIBREDEV_SESSION_TOKEN", "test-token")
        .with("LIBREDEV_CONFIG_DIR", config_dir.to_str().unwrap())
}

#[tokio::test]
async fn user_status_and_name_resolution_accept_the_users_envelope() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users"))
        .and(query_param_is_missing("after"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "users": [{"id": USER_ID, "username": "bob"}]
        })))
        .expect(2)
        .mount(&server)
        .await;
    for status in ["suspend", "activate"] {
        Mock::given(method("PUT"))
            .and(path(format!("/api/v1/users/{USER_ID}/status/{status}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": USER_ID,
                "username": "bob"
            })))
            .expect(1)
            .mount(&server)
            .await;
    }

    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    for command in ["suspend", "activate"] {
        let (code, _out, err) = run(&["users", command, "bob"], &env).await;
        assert_eq!(code, 0, "{command} stderr: {err}");
    }
    server.verify().await;
}

#[tokio::test]
async fn organization_and_group_resolution_accept_domain_envelopes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/organizations"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "organizations": [{"id": ORG_ID, "name": "acme"}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/organizations/{ORG_ID}/groups")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "groups": [{"id": GROUP_ID, "name": "platform"}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Membership management reads the mounted `{users: [...]}` envelope
    // before rewriting the whole set.
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/groups/{GROUP_ID}/members")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"users": []})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "users": [{"id": USER_ID, "username": "bob"}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/groups/{GROUP_ID}/members")))
        .and(body_json(json!({"users": [USER_ID]})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "users": [{"id": USER_ID, "username": "bob"}]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path()).with("LIBREDEV_ORGANIZATION", "acme");
    let (code, _out, err) = run(
        &["groups", "members", "add", "platform", "--user", "bob"],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn url_prefix_is_preserved_for_control_plane_requests() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/deploy/api/v1/users/me"))
        .and(header("authorization", "Bearer explicit-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "username": "alice"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let env = Env::default()
        .with("LIBREDEV_URL", format!("{}/deploy", server.uri()))
        .with("LIBREDEV_SESSION_TOKEN", "explicit-token")
        .with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());
    let (code, out, err) = run(&["whoami"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("username: alice"), "stdout: {out}");
    server.verify().await;
}

#[tokio::test]
async fn stored_bearer_is_isolated_until_explicit_reauthentication() {
    let origin = MockServer::start().await;
    let destination = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let store = SessionStore::new(dir.path());
    store.save_url(&Url::parse(&origin.uri()).unwrap()).unwrap();
    store.save_token("stored-secret").unwrap();
    let env = Env::default().with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());

    let destination_url = destination.uri();
    let (code, _out, err) = run(&["--url", &destination_url, "whoami"], &env).await;
    assert_eq!(code, 1);
    assert!(
        err.contains("stored session token") && err.contains("not sent"),
        "stderr: {err}"
    );
    assert!(
        destination.received_requests().await.unwrap().is_empty(),
        "the stored bearer must not reach a different URL"
    );
    assert!(origin.received_requests().await.unwrap().is_empty());

    // A positional login to another URL is an explicit reauthentication
    // flow, not permission to probe it with the old stored bearer.
    let (code, _out, _err) = run(&["--no-open", "login", &destination_url], &env).await;
    assert_ne!(code, 0, "a non-interactive login must not invent a token");
    assert!(
        destination.received_requests().await.unwrap().is_empty(),
        "login must not reuse the old bearer for the new URL"
    );

    Mock::given(method("GET"))
        .and(path("/api/v1/users/me"))
        .and(header("authorization", "Bearer explicit-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "username": "alice"
        })))
        .expect(1)
        .mount(&destination)
        .await;
    let (code, out, err) = run(
        &[
            "--url",
            &destination_url,
            "--token",
            "explicit-token",
            "whoami",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("username: alice"), "stdout: {out}");
    destination.verify().await;
}

#[tokio::test]
async fn config_ssh_refuses_multiline_header_commands_without_writing_config() {
    let dir = tempfile::tempdir().unwrap();
    let ssh_path = dir.path().join("config");
    let original = "Host keep-me\n\tUser dev\n";
    std::fs::write(&ssh_path, original).unwrap();
    let (code, out, err) = run(
        &[
            "--header-command",
            "printf 'x-dynamic: one\ntwo'",
            "config-ssh",
            "--ssh-config-file",
            ssh_path.to_str().unwrap(),
            "--libredev-binary-path",
            "/usr/local/bin/libredev",
        ],
        &Env::default(),
    )
    .await;
    assert_eq!(code, 1);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(
        err.contains("newline") && err.contains("--header-command"),
        "stderr: {err}"
    );
    assert_eq!(std::fs::read_to_string(ssh_path).unwrap(), original);
}

struct RouterFixture {
    addr: SocketAddr,
    token: String,
    server: tokio::task::JoinHandle<()>,
}

async fn start_router() -> RouterFixture {
    let config = libredev_config::Deployment::default();
    let store = Arc::new(InMemoryAuthStore::new());
    let user = store
        .create_user(
            "router@example.com",
            "router",
            "not-a-password-hash",
            Role::Owner,
        )
        .await
        .expect("create router user");
    let service = AuthService::with_store(store, &config);
    let session = service
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue router session");
    let state = AppState::new(config);
    let api = router::api_router_with_auth(&state, service.clone());
    let app = Router::new()
        // A prefix deployment is the transport case the CLI must preserve.
        .nest("/deploy/api/v1", api)
        .layer(axum::Extension(service))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind router listener");
    let addr = listener.local_addr().expect("router listener addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    RouterFixture {
        addr,
        token: session.token,
        server,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_router_supports_prefixed_authorization_and_logout_revocation() {
    let fixture = start_router().await;
    let dir = tempfile::tempdir().unwrap();
    let env = Env::default()
        .with("LIBREDEV_URL", format!("http://{}/deploy", fixture.addr))
        .with("LIBREDEV_SESSION_TOKEN", &fixture.token)
        .with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());

    let (code, out, err) = run(&["permissions", "check", "read", "workspace"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("allow"), "stdout: {out}");

    let (code, _out, err) = run(&["logout"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");

    // The same bearer is now rejected by the real auth middleware, proving
    // that logout called DELETE /auth/session rather than only deleting a
    // local file.
    let (code, _out, err) = run(&["permissions", "check", "read", "workspace"], &env).await;
    assert_eq!(code, 1, "revoked token unexpectedly succeeded: {err}");
    assert!(err.contains("HTTP 401"), "stderr: {err}");
    fixture.server.abort();
}
