//! Operational region and deployment-configuration read contracts.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use libredev_config::{
    Deployment, ExternalAuthConfig, OidcConfig, SecretKey, SecretString, SmtpConfig,
    TokenHandlerAllowlist,
};
use libredev_mesh::{Coordinator, protocol as pb};
use libredev_server::{
    AppState, ServerOptions,
    authn::{
        AuthService, InMemoryAuthStore,
        store::{Amr, AuthMethod, AuthStore as _, Role},
    },
    health::{MeshProbe, Message, SectionReport, Severity},
    mesh::{MeshService, RELAY_WS_PATH, UnconfiguredRelayTokenMinter},
    router::api_router_with_auth,
    shutdown::NoopRegistry,
};
use tower::ServiceExt as _;

struct Fixture {
    app: Router,
    token: String,
}

async fn fixture(role: Role, config: Deployment) -> Fixture {
    fixture_with_state(role, AppState::new(config)).await
}

async fn fixture_with_state(role: Role, state: AppState) -> Fixture {
    let config = state.config.as_ref().clone();
    let store = Arc::new(InMemoryAuthStore::new());
    let auth = AuthService::with_store(store.clone(), &config);
    let user = store
        .create_user("meta@example.com", "meta", "not-a-password-hash", role)
        .await
        .expect("create user");
    let token = auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue session")
        .token;
    let state = state.with_auth(auth.clone());
    let app = Router::new()
        .nest("/api/v1", api_router_with_auth(&state, auth))
        .with_state(state);
    Fixture { app, token }
}

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    token: Option<&str>,
) -> (StatusCode, String, String) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::empty()).expect("request"))
        .await
        .expect("service call");
    let status = response.status();
    let cache_control = response
        .headers()
        .get(header::CACHE_CONTROL)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let bytes = axum::body::to_bytes(response.into_body(), 512 * 1024)
        .await
        .expect("read body");
    (
        status,
        cache_control,
        String::from_utf8(bytes.to_vec()).expect("utf-8 body"),
    )
}

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap_or_else(|error| panic!("invalid JSON {body:?}: {error}"))
}

fn option<'a>(body: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    body["options"]
        .as_array()
        .expect("options array")
        .iter()
        .find(|option| option["name"].as_str() == Some(name))
        .unwrap_or_else(|| panic!("missing option {name}"))
}

#[tokio::test]
async fn read_routes_require_authentication_and_config_requires_rbac() {
    let member = fixture(Role::Member, Deployment::default()).await;

    for path in ["/api/v1/regions", "/api/v1/deployment/config"] {
        let (status, _, body) = send(&member.app, "GET", path, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {body}");
        assert_eq!(json(&body)["code"], "UNAUTHENTICATED");
    }

    let (status, _, body) = send(
        &member.app,
        "GET",
        "/api/v1/deployment/config",
        Some(&member.token),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");

    // Regions are available to every authenticated user, unlike deployment
    // configuration. The default unwired mesh probe is honestly a warning.
    let (status, cache, body) =
        send(&member.app, "GET", "/api/v1/regions", Some(&member.token)).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(cache, "no-store");
    let body = json(&body);
    assert_eq!(body["regions"].as_array().expect("regions").len(), 1);
    assert_eq!(body["regions"][0]["health"]["status"], "warning");
    assert_eq!(body["regions"][0]["healthy"], false);

    let owner = fixture(Role::Owner, Deployment::default()).await;
    let (status, cache, body) = send(
        &owner.app,
        "GET",
        "/api/v1/deployment/config",
        Some(&owner.token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(cache, "no-store");
    assert_eq!(json(&body)["read_only"], true);

    let (status, _, _) = send(
        &owner.app,
        "POST",
        "/api/v1/deployment/config",
        Some(&owner.token),
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

struct UnhealthyMesh;

#[async_trait::async_trait]
impl MeshProbe for UnhealthyMesh {
    async fn probe(&self) -> SectionReport {
        SectionReport {
            severity: Severity::Error,
            warnings: vec![Message {
                code: "LMESH02",
                message: "embedded relay self-test failed".to_owned(),
            }],
            dismissed: false,
            detail: serde_json::json!({
                "connected_peers": 2,
                "expected_peers": 3,
                "private_detail": "not part of the region projection"
            }),
        }
    }
}

#[tokio::test]
async fn regions_expose_real_health_and_path_and_subdomain_app_coordinates() {
    let mut config = Deployment::default();
    config.access_url = Some(url::Url::parse("https://control.example/").expect("access URL"));
    config.wildcard_access_url =
        Some(url::Url::parse("https://apps.example/").expect("wildcard URL"));
    config.wildcard_domain = Some("apps.example".to_owned());
    config.relay.region_code = Some("lax".to_owned());
    let options = ServerOptions {
        path_apps_enable: true,
        ..ServerOptions::default()
    };
    let state = AppState::with_options(config, options, None, Arc::new(NoopRegistry))
        .with_mesh(Arc::new(UnhealthyMesh));
    let owner = fixture_with_state(Role::Owner, state).await;

    let (status, _, body) = send(&owner.app, "GET", "/api/v1/regions", Some(&owner.token)).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let body = json(&body);
    let region = &body["regions"][0];
    assert_eq!(region["name"], "primary");
    assert_eq!(region["display_name"], "lax");
    assert_eq!(region["healthy"], false);
    assert_eq!(region["path_app_url"], "https://control.example/");
    assert_eq!(region["wildcard_hostname"], "*.apps.example");
    assert_eq!(region["subdomain_app_url"], "https://apps.example/");
    assert_eq!(region["health"]["status"], "error");
    assert_eq!(region["health"]["warnings"][0], "LMESH02");
    assert_eq!(region["health"]["connected_peers"], 2);
    assert_eq!(region["health"]["expected_peers"], 3);
    assert!(!body.to_string().contains("private_detail"));
}

#[tokio::test]
async fn regions_omit_credential_bearing_app_urls() {
    let mut config = Deployment::default();
    config.access_url = Some(
        url::Url::parse("https://path-user:path-password@example.test/")
            .expect("credential-bearing path URL"),
    );
    config.wildcard_access_url = Some(
        url::Url::parse("https://wildcard-user:wildcard-password@apps.example/")
            .expect("credential-bearing wildcard URL"),
    );
    let options = ServerOptions {
        path_apps_enable: true,
        ..ServerOptions::default()
    };
    let owner = fixture_with_state(
        Role::Owner,
        AppState::with_options(config, options, None, Arc::new(NoopRegistry)),
    )
    .await;

    let (status, _, body) = send(&owner.app, "GET", "/api/v1/regions", Some(&owner.token)).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    for marker in [
        "path-user",
        "path-password",
        "wildcard-user",
        "wildcard-password",
    ] {
        assert!(
            !body.contains(marker),
            "region response leaked {marker}: {body}"
        );
    }
    let body = json(&body);
    assert_eq!(body["regions"][0]["path_app_url"], "");
    assert!(body["regions"][0]["subdomain_app_url"].is_null());
}

#[tokio::test]
async fn regions_do_not_invent_health_for_remote_regions() {
    let coordinator = Coordinator::default();
    coordinator
        .set_relay_map(pb::RelayMap {
            regions: vec![pb::RelayRegion {
                region_id: 42,
                name: "remote".to_owned(),
                code: "remote".to_owned(),
                embedded: false,
                nodes: vec![pb::RelayNode {
                    name: "edge-1".to_owned(),
                    host: "relay.example".to_owned(),
                    stun_port: 3478,
                    tcp_port: 0,
                    wss_path: RELAY_WS_PATH.to_owned(),
                    stun_only: false,
                }],
                home_params: None,
            }],
        })
        .await
        .expect("publish relay map");
    let state = AppState::new(Deployment::default()).with_mesh_service(Arc::new(
        MeshService::wired(coordinator, Arc::new(UnconfiguredRelayTokenMinter)),
    ));
    let owner = fixture_with_state(Role::Owner, state).await;

    let (status, _, body) = send(&owner.app, "GET", "/api/v1/regions", Some(&owner.token)).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let body = json(&body);
    let region = &body["regions"][0];
    assert_eq!(region["name"], "remote");
    assert_eq!(region["health"]["status"], "unknown");
    assert_eq!(region["health"]["warnings"][0], "REGION_HEALTH_UNAVAILABLE");
    assert_eq!(region["healthy"], false);
    assert!(region["health"]["connected_peers"].is_null());
    assert_eq!(region["path_app_url"], "");
    assert_eq!(region["wildcard_hostname"], "");
    assert!(region["subdomain_app_url"].is_null());
}

#[tokio::test]
async fn token_handler_allowlist_is_projected_to_config_and_region_reads() {
    let mut config = Deployment::default();
    config.token_handler_allowlist =
        TokenHandlerAllowlist::new(["vscode://coder.coder-remote/open"])
            .expect("valid token handler");
    let member = fixture(Role::Member, config.clone()).await;
    let owner = fixture(Role::Owner, config).await;

    let (status, _, body) = send(
        &member.app,
        "GET",
        "/api/v1/deployment/config",
        Some(&member.token),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");

    let (status, _, body) = send(&member.app, "GET", "/api/v1/regions", Some(&member.token)).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(
        json(&body)["regions"][0]["token_handler_allowlist"][0],
        "vscode://coder.coder-remote/open"
    );

    let (status, _, body) = send(
        &owner.app,
        "GET",
        "/api/v1/deployment/config",
        Some(&owner.token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let body = json(&body);
    assert_eq!(
        body["config"]["token_handler_allowlist"][0],
        "vscode://coder.coder-remote/open"
    );
    assert_eq!(
        option(&body, "token_handler_allowlist")["value"][0],
        "vscode://coder.coder-remote/open"
    );
    assert_eq!(option(&body, "token_handler_allowlist")["redacted"], false);

    let (status, _, body) = send(&owner.app, "GET", "/api/v1/regions", Some(&owner.token)).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let body = json(&body);
    assert_eq!(
        body["regions"][0]["token_handler_allowlist"][0],
        "vscode://coder.coder-remote/open"
    );
}

#[tokio::test]
async fn deployment_config_never_exposes_secrets_or_connection_strings() {
    let root_key = "07".repeat(32);
    let mut config = Deployment::default();
    config.secret_key = Some(SecretKey::parse(&root_key).expect("root key"));
    config.postgres.url = Some(SecretString::new(
        "postgres://db-user:db-password@database.example/libredev",
    ));
    let mut oidc = OidcConfig::default();
    oidc.client_secret = SecretString::new("oidc-client-secret-marker");
    oidc.flow_cookie_key = Some(SecretString::new("oidc-flow-key-marker"));
    config.oidc = Some(oidc);
    config.provisioner.psk = Some(SecretString::new("provisioner-psk-marker"));
    config.initial_setup.setup_token = Some(SecretString::new("setup-token-marker"));
    let mut external_auth = ExternalAuthConfig::default();
    external_auth.client_secret = SecretString::new("external-auth-secret-marker");
    config.external_auth = vec![external_auth];
    let mut smtp = SmtpConfig::default();
    smtp.password = Some(SecretString::new("smtp-password-marker"));
    config.smtp = Some(smtp);
    config.devcontainers_docker_host =
        "tcp://docker-user:docker-password@docker.example:2375".to_owned();
    config.access_url = Some(
        url::Url::parse("https://url-user:url-password@example.test/?token=url-token-marker")
            .expect("credential-bearing URL"),
    );
    config.relay.url = Some(
        url::Url::parse("https://relay-user:relay-password@relay.example")
            .expect("credential-bearing relay URL"),
    );
    let owner = fixture(Role::Owner, config).await;

    let (status, _, body) = send(
        &owner.app,
        "GET",
        "/api/v1/deployment/config",
        Some(&owner.token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    for marker in [
        root_key.as_str(),
        "db-user",
        "db-password",
        "oidc-client-secret-marker",
        "oidc-flow-key-marker",
        "provisioner-psk-marker",
        "setup-token-marker",
        "external-auth-secret-marker",
        "smtp-password-marker",
        "docker-user",
        "docker-password",
        "url-user",
        "url-password",
        "url-token-marker",
        "relay-user",
        "relay-password",
    ] {
        assert!(!body.contains(marker), "response leaked {marker}: {body}");
    }

    let body = json(&body);
    for name in [
        "secret_key",
        "postgres.url",
        "oidc.client_secret",
        "oidc.flow_cookie_key",
        "provisioner.psk",
        "initial_setup.setup_token",
        "external_auth",
        "smtp",
        "devcontainers_docker_host",
        "access_url",
        "relay.url",
    ] {
        assert_eq!(option(&body, name)["redacted"], true, "{name}");
        assert!(option(&body, name)["value"].is_null(), "{name}");
        assert!(body["config"][name].is_null(), "{name}");
    }
    assert_eq!(option(&body, "mesh.enable")["redacted"], false);
    assert_eq!(option(&body, "mesh.enable")["type"], "boolean");
    assert!(
        !option(&body, "mesh.enable")["description"]
            .as_str()
            .expect("description")
            .is_empty()
    );
    assert_eq!(body["config"]["mesh.enable"], true);
}

#[tokio::test]
async fn deployment_stats_and_ssh_routes_enforce_their_distinct_authorization() {
    let member = fixture(Role::Member, Deployment::default()).await;
    for path in ["/api/v1/deployment/stats", "/api/v1/deployment/ssh"] {
        let (status, _, body) = send(&member.app, "GET", path, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {body}");
    }

    let (status, _, body) = send(
        &member.app,
        "GET",
        "/api/v1/deployment/stats",
        Some(&member.token),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");

    // SSH discovery is safe for any authenticated reader; statistics are not.
    let (status, cache, body) = send(
        &member.app,
        "GET",
        "/api/v1/deployment/ssh",
        Some(&member.token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(cache, "no-store");
    let ssh = json(&body);
    assert_eq!(ssh["hostname_prefix"], "libredev-");
    assert_eq!(ssh["hostname_suffix"], "libredev.internal");
    assert_eq!(ssh["ssh_config_options"], serde_json::json!({}));

    let owner = fixture(Role::Owner, Deployment::default()).await;
    let (status, _, body) = send(
        &owner.app,
        "GET",
        "/api/v1/deployment/stats",
        Some(&owner.token),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "body: {body}");
    assert_eq!(json(&body)["code"], "UNAVAILABLE");
}

#[test]
fn ssh_discovery_validation_rejects_unsafe_hostnames_and_options() {
    let invalid_hostname =
        libredev_server::meta::validated_ssh_config("libredev-", "*.example", BTreeMap::new());
    assert!(invalid_hostname.is_err());

    let invalid_option = libredev_server::meta::validated_ssh_config(
        "libredev-",
        "workspaces.example",
        BTreeMap::from([("ProxyCommand".to_owned(), "id".to_owned())]),
    );
    assert!(invalid_option.is_err());

    let safe = libredev_server::meta::validated_ssh_config(
        "libredev-",
        "workspaces.example",
        BTreeMap::from([("ConnectTimeout".to_owned(), "5".to_owned())]),
    )
    .expect("safe SSH settings");
    assert_eq!(safe.hostname_suffix, "workspaces.example");
}
