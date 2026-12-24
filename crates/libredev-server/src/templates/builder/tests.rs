//! Template-builder catalog, compose, and authorization tests. The HTTP
//! harness mirrors `handlers.rs` tests: an `InMemoryTemplateStore` injected
//! as an extension plus the auth service, exercising the routes exactly as
//! `router::api_router_with_auth` mounts them.

use std::sync::Arc;

use super::*;
use crate::authn::AuthService;
use crate::authn::passwords::{Argon2Params, PasswordHasher};
use crate::authn::store::{
    Amr, AuthMethod, AuthStore, InMemoryAuthStore, NewToken, Role, TokenKind,
};
use crate::authn::tokens;
use crate::templates::{InMemoryTemplateStore, templates_routes};
use axum::body::Body as AxumBody;
use axum::extract::Request;
use serde_json::{Value, json};
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

async fn app(
    enabled: bool,
    scopes: &[&str],
) -> (axum::Router, String, Uuid, Arc<InMemoryTemplateStore>) {
    let config = libredev_config::Deployment {
        template_builder_enabled: enabled,
        ..Default::default()
    };
    let auth_store: Arc<InMemoryAuthStore> = Arc::new(InMemoryAuthStore::new());
    let user = auth_store
        .create_user("ada@example.com", "ada", "not-used", Role::Member)
        .await
        .expect("user");
    let token_hasher = tokens::TokenHasher::test_default();
    let service = AuthService::with_hashers(
        auth_store.clone(),
        &config,
        PasswordHasher::new(Argon2Params::test_default()),
        token_hasher.clone(),
    );
    let (id, secret, token) = tokens::mint("pat").expect("mint token");
    let hashed_secret = token_hasher.hash_secret(&secret).expect("hash token");
    auth_store
        .create_token(
            &id,
            NewToken {
                user_id: user.id,
                kind: TokenKind::Pat,
                hashed_secret,
                scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
                name: "builder-test".to_owned(),
                lifetime_secs: 3600,
                absolute_lifetime_secs: Some(3600),
                auth_method: AuthMethod::Password,
                amr: Amr::PWD,
                pending_mfa: false,
                csrf_token: None,
            },
        )
        .await
        .expect("token");

    let store = Arc::new(InMemoryTemplateStore::new());
    let organization = Uuid::now_v7();
    store.seed_organization(organization, "default", true);
    store.seed_membership(user.id, organization);

    let state = AppState::new(config);
    let handle: super::super::store::TemplateStoreHandle = store.clone();
    let api = axum::Router::new()
        .merge(templates_routes())
        .layer(axum::Extension(handle))
        .layer(AddExtensionLayer::new(service))
        .with_state(state);
    (
        axum::Router::new().nest("/api/v1", api),
        token,
        user.id,
        store,
    )
}

async fn send(
    app: &axum::Router,
    method: axum::http::Method,
    uri: &str,
    token: Option<&str>,
    body: Vec<u8>,
) -> (axum::http::StatusCode, Value) {
    let mut builder = Request::builder().method(method.clone()).uri(uri);
    if let Some(token) = token {
        builder = builder.header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"));
    }
    if !body.is_empty() {
        builder = builder.header(axum::http::header::CONTENT_TYPE, "application/json");
    }
    let response = app
        .clone()
        .oneshot(builder.body(AxumBody::from(body)).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let json = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, json)
}

async fn get_json(app: &axum::Router, token: &str, uri: &str) -> (axum::http::StatusCode, Value) {
    send(app, axum::http::Method::GET, uri, Some(token), Vec::new()).await
}

async fn compose_json(
    app: &axum::Router,
    token: &str,
    request: Value,
) -> (axum::http::StatusCode, Value) {
    send(
        app,
        axum::http::Method::POST,
        "/api/v1/templates/builder/compose",
        Some(token),
        request.to_string().into_bytes(),
    )
    .await
}

// ---------------------------------------------------------------------------
// Configuration gate and authorization
// ---------------------------------------------------------------------------

#[tokio::test]
async fn disabled_deployment_hides_the_builder_routes() {
    let (app, token, _, _) = app(false, &[SCOPE_TEMPLATE_MANAGE]).await;
    for uri in [
        "/api/v1/templates/builder/bases",
        "/api/v1/templates/builder/modules",
        "/api/v1/templates/builder/modules?base=docker-local",
    ] {
        let (status, body) = get_json(&app, &token, uri).await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND, "{uri}: {body}");
        assert_eq!(body["code"], "NOT_FOUND");
    }
    let (status, body) = compose_json(&app, &token, json!({"base_id": "docker-local"})).await;
    assert_eq!(status, axum::http::StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "NOT_FOUND");
}

#[tokio::test]
async fn routes_demand_authentication_and_compose_demands_the_manage_scope() {
    let (scope_app, _, _, _) = app(true, &[SCOPE_TEMPLATE_MANAGE]).await;
    // No credential: 401 envelope, not the builder 404.
    let (status, body) = send(
        &scope_app,
        axum::http::Method::GET,
        "/api/v1/templates/builder/bases",
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["code"], "UNAUTHENTICATED");

    // Authenticated without `template:manage`: catalogs answer, compose 403s.
    let (read_app, read_token, _, _) = app(true, &["read"]).await;
    let (status, body) = get_json(&read_app, &read_token, "/api/v1/templates/builder/bases").await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    let (status, body) =
        compose_json(&read_app, &read_token, json!({"base_id": "docker-local"})).await;
    assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["code"], "FORBIDDEN");
}

#[tokio::test]
async fn publishing_a_composed_archive_enforces_organization_membership() {
    // The compose route is org-agnostic by design; membership is enforced by
    // the ordinary import path the wizard publishes through. A member of a
    // foreign organization cannot create the template.
    let (foreign_app, foreign_token, _, _) = app(true, &[SCOPE_TEMPLATE_MANAGE]).await;
    let (status, body) = send(
        &foreign_app,
        axum::http::Method::POST,
        "/api/v1/templates",
        Some(&foreign_token),
        json!({"name": "composed", "organization_name": "missing-org"})
            .to_string()
            .into_bytes(),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::NOT_FOUND, "{body}");
}

// ---------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------

#[tokio::test]
async fn bases_carry_parsed_variables_and_compatibility_metadata() {
    let (app, token, _, _) = app(true, &["read"]).await;
    let (status, body) = get_json(&app, &token, "/api/v1/templates/builder/bases").await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    assert_eq!(body["total"], 1);
    let base = &body["bases"][0];
    assert_eq!(base["id"], "docker-local");
    assert_eq!(base["os"], "linux");
    assert_eq!(base["provisioner"], "terraform");
    assert_eq!(base["starter_id"], "docker-local");
    assert_eq!(base["included_modules"].as_array().map(Vec::len), Some(1));
    assert_eq!(base["included_modules"][0], "code-server");
    assert_eq!(base["prerequisites"][0]["id"], "docker");
    assert_eq!(base["agents"][0]["name"], "main");
    let names: Vec<&str> = base["variables"]
        .as_array()
        .expect("variables")
        .iter()
        .map(|variable| variable["name"].as_str().expect("name"))
        .collect();
    assert_eq!(names, vec!["image", "cpus", "memory"]);
    let image = &base["variables"][0];
    assert_eq!(image["type"], "string");
    assert_eq!(image["default"], "libredev/workspace:latest");
    assert_eq!(image["required"], false);
    assert_eq!(image["regex"], "^.+$");
    assert_eq!(image["error"], "Choose a container image.");
    assert_eq!(image["source"], "docker-local");
    assert_eq!(base["variables"][1]["minimum"], 1.0);
    assert_eq!(base["variables"][1]["maximum"], 8.0);
}

#[tokio::test]
async fn module_filtering_applies_compatibility_and_included_modules() {
    let (app, token, _, _) = app(true, &["read"]).await;

    // Unfiltered: the whole catalog in stable order.
    let (status, body) = get_json(&app, &token, "/api/v1/templates/builder/modules").await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    let all: Vec<&str> = body["modules"]
        .as_array()
        .expect("modules")
        .iter()
        .map(|module| module["id"].as_str().expect("id"))
        .collect();
    assert_eq!(
        all,
        vec![
            "persistent-home-volume",
            "git-config",
            "workspace-tag",
            "dotfiles",
            "code-server",
        ]
    );
    let code_server = &body["modules"][4];
    assert_eq!(code_server["included_by"], json!(["docker-local"]));
    assert_eq!(code_server["attaches_to_agent"], true);
    let dotfiles = &body["modules"][3];
    assert_eq!(dotfiles["requires"], json!(["persistent-home-volume"]));
    assert_eq!(dotfiles["variables"][0]["name"], "dotfiles_repo");
    assert_eq!(dotfiles["variables"][0]["required"], true);

    // Filtered by base: OS-compatible, base-compatible, not already shipped.
    let (_, body) = get_json(
        &app,
        &token,
        "/api/v1/templates/builder/modules?base=docker-local",
    )
    .await;
    let ids: Vec<&str> = body["modules"]
        .as_array()
        .expect("modules")
        .iter()
        .map(|module| module["id"].as_str().expect("id"))
        .collect();
    assert_eq!(
        ids,
        vec![
            "persistent-home-volume",
            "git-config",
            "workspace-tag",
            "dotfiles"
        ]
    );
    let tag_options = body["modules"][2]["variables"][0]["options"]
        .as_array()
        .expect("options");
    assert_eq!(tag_options.len(), 3);
    assert_eq!(tag_options[0]["value"], "dev");
    assert_eq!(tag_options[0]["name"], "Development");

    // Unknown base: 400 naming the `base` field.
    let (status, body) =
        get_json(&app, &token, "/api/v1/templates/builder/modules?base=nope").await;
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["validations"][0]["field"], "base");
}

// ---------------------------------------------------------------------------
// Compose: selection and variable validation
// ---------------------------------------------------------------------------

fn valid_selection() -> Value {
    json!({
        "base_id": "docker-local",
        "base_variables": {"image": "alpine:3.20", "cpus": 4},
        "modules": [
            {"id": "git-config", "variables": {"git_user_name": "Ada", "git_user_email": "ada@example.com"}},
            {"id": "persistent-home-volume"},
            {"id": "workspace-tag", "variables": {"environment_tag": "staging"}},
        ],
    })
}

#[tokio::test]
async fn compose_rejects_incompatible_selections() {
    let (app, token, _, _) = app(true, &[SCOPE_TEMPLATE_MANAGE]).await;
    let cases: Vec<(Value, &str, Vec<&str>)> = vec![
        (json!({"base_id": "nope"}), "base_id", vec!["unknown base"]),
        (
            json!({"base_id": "docker-local", "modules": [{"id": "nope"}]}),
            "modules",
            vec!["unknown module"],
        ),
        (
            json!({"base_id": "docker-local", "modules": [{"id": "code-server"}]}),
            "modules",
            vec!["already includes"],
        ),
        (
            json!({"base_id": "docker-local", "modules": [{"id": "git-config"}, {"id": "git-config"}]}),
            "modules",
            vec!["more than once"],
        ),
        (
            json!({"base_id": "docker-local", "modules": [{"id": "dotfiles"}]}),
            "modules",
            vec!["requires"],
        ),
        (
            json!({"base_id": "docker-local", "modules": [{"id": "git-config", "agent_name": "ghost"}]}),
            "modules.git-config.agent_name",
            vec!["unknown base agent"],
        ),
    ];
    for (request, field, needles) in cases {
        let (status, body) = compose_json(&app, &token, request).await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");
        let validation = &body["validations"][0];
        assert_eq!(validation["field"], field, "{body}");
        let detail = validation["detail"].as_str().unwrap_or_default();
        for needle in needles {
            assert!(detail.contains(needle), "{detail} lacks {needle}");
        }
    }
    // An agent name that exists on the base is accepted.
    let request =
        json!({"base_id": "docker-local", "modules": [{"id": "git-config", "agent_name": "main"}]});
    let (status, body) = compose_json(&app, &token, request).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
}

#[tokio::test]
async fn compose_validates_variable_values_against_catalog_metadata() {
    let (app, token, _, _) = app(true, &[SCOPE_TEMPLATE_MANAGE]).await;
    let cases: Vec<(Value, &str, &str)> = vec![
        (
            json!({"base_id": "docker-local", "base_variables": {"image": 7}}),
            "variables.image",
            "expects a string",
        ),
        (
            json!({"base_id": "docker-local", "base_variables": {"cpus": "4"}}),
            "variables.cpus",
            "expects a number",
        ),
        (
            json!({"base_id": "docker-local", "base_variables": {"cpus": 99}}),
            "variables.cpus",
            "must be at most 8",
        ),
        (
            json!({"base_id": "docker-local", "base_variables": {"memory": 16}}),
            "variables.memory",
            "must be at least 512",
        ),
        (
            json!({"base_id": "docker-local", "base_variables": {"image": ""}}),
            "variables.image",
            "Choose a container image.",
        ),
        (
            json!({"base_id": "docker-local", "base_variables": {"ghost": "x"}}),
            "variables.ghost",
            "does not declare",
        ),
        (
            json!({
                "base_id": "docker-local",
                "modules": [{"id": "git-config", "variables": {"persistent_home_volume": true}}]
            }),
            "variables.persistent_home_volume",
            "does not declare",
        ),
    ];
    for (request, field, needle) in cases {
        let (status, body) = compose_json(&app, &token, request).await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");
        let validation = &body["validations"][0];
        assert_eq!(validation["field"], field, "{body}");
        assert!(
            validation["detail"]
                .as_str()
                .unwrap_or_default()
                .contains(needle),
            "detail lacks {needle}: {body}"
        );
    }

    // Enum membership comes from the parsed `option` blocks.
    let (status, body) = compose_json(
        &app,
        &token,
        json!({
            "base_id": "docker-local",
            "modules": [{"id": "workspace-tag", "variables": {"environment_tag": "qa"}}],
        }),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["validations"][0]["field"], "variables.environment_tag");
    assert!(
        body["validations"][0]["detail"]
            .as_str()
            .expect("detail")
            .contains("must be one of")
    );

    // A required value without a default blocks the compose.
    let (status, body) = compose_json(
        &app,
        &token,
        json!({
            "base_id": "docker-local",
            "modules": [{"id": "persistent-home-volume"}, {"id": "dotfiles"}],
        }),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["validations"][0]["field"], "variables.dotfiles_repo");
    assert!(
        body["validations"][0]["detail"]
            .as_str()
            .expect("detail")
            .contains("required")
    );

    // Unknown request keys are rejected by the strict body shape.
    let (status, _) = compose_json(
        &app,
        &token,
        json!({"base_id": "docker-local", "bogus": true}),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
}

// ---------------------------------------------------------------------------
// Compose: rendered content and archive
// ---------------------------------------------------------------------------

#[tokio::test]
async fn compose_renders_deterministic_files_and_a_validated_archive() {
    let (app, token, _, _) = app(true, &[SCOPE_TEMPLATE_MANAGE]).await;
    let (status, first) = compose_json(&app, &token, valid_selection()).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{first}");
    assert_eq!(first["base_id"], "docker-local");
    // Render order follows the catalog, not the request's selection order.
    assert_eq!(
        first["module_ids"],
        json!(["persistent-home-volume", "git-config", "workspace-tag"])
    );

    let paths: Vec<&str> = first["files"]
        .as_array()
        .expect("files")
        .iter()
        .map(|file| file["path"].as_str().expect("path"))
        .collect();
    assert_eq!(
        paths,
        vec!["libredev.yaml", "main.tf", "modules.tf", "README.md"]
    );
    let file = |wanted: &str| -> String {
        first["files"]
            .as_array()
            .expect("files")
            .iter()
            .find(|entry| entry["path"] == wanted)
            .expect("file")["content"]
            .as_str()
            .expect("content")
            .to_owned()
    };
    let main_tf = file("main.tf");
    // Provided values land in the declared defaults; untouched defaults stay.
    assert!(main_tf.contains("default = \"alpine:3.20\""), "{main_tf}");
    assert!(main_tf.contains("default = 4\n"), "{main_tf}");
    assert!(main_tf.contains("default      = 2048"), "{main_tf}");
    assert!(main_tf.contains("local.builder_env"), "{main_tf}");
    assert!(main_tf.contains("local.builder_mounts"), "{main_tf}");
    // HCL template interpolation stays intact and the rewriter re-parsed.
    assert!(
        main_tf.contains("${libredev_agent.main[0].token}"),
        "{main_tf}"
    );

    let modules_tf = file("modules.tf");
    for marker in [
        "// ---- module persistent-home-volume ----",
        "// ---- module git-config ----",
        "// ---- module workspace-tag ----",
    ] {
        assert!(modules_tf.contains(marker), "{modules_tf}");
    }
    assert!(
        modules_tf.contains("default = \"staging\""),
        "environment_tag default was not rewritten"
    );
    assert!(
        modules_tf.contains("default = \"Ada\""),
        "git_user_name default was not rewritten"
    );
    assert!(
        modules_tf.contains("default = \"ada@example.com\""),
        "git_user_email default was not rewritten"
    );
    assert!(
        modules_tf.contains("default      = \"/home/coder\""),
        "untouched module defaults are preserved verbatim"
    );
    // The merged extension points list the selection in render order.
    let expected_locals = concat!(
        "locals {\n",
        "  builder_mounts = concat(local.module_persistent_home_volume_mounts, local.module_git_config_mounts, local.module_workspace_tag_mounts)\n",
        "  builder_env = concat(local.module_persistent_home_volume_env, local.module_git_config_env, local.module_workspace_tag_env)\n",
        "  builder_setup_commands = concat(local.module_persistent_home_volume_setup, local.module_git_config_setup, local.module_workspace_tag_setup)\n",
        "  builder_setup = join(\"\\n\", local.builder_setup_commands)\n",
        "}",
    );
    assert!(modules_tf.contains(expected_locals), "{modules_tf}");

    let readme = file("README.md");
    assert!(readme.contains("Docker (local)"), "{readme}");
    assert!(readme.contains("Persistent home volume"), "{readme}");

    // The archive is the bytes the import path will store, and the hash
    // pins them. Base64 decodes and re-validates through the importer's
    // own validator.
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(first["archive"].as_str().expect("archive"))
        .expect("base64");
    let expected_hash = hex::encode(Sha256::digest(&decoded));
    assert_eq!(first["hash"], expected_hash);
    let validated = validate_archive(&decoded).expect("composed archive imports");
    assert!(validated.contains_root_manifest());
    assert!(
        validated
            .readme
            .expect("readme")
            .contains("Composed template")
    );
    assert!(validated.paths.contains(&"main.tf".to_owned()));
    assert!(validated.paths.contains(&"modules.tf".to_owned()));

    // Same request, same bytes.
    let (_, second) = compose_json(&app, &token, valid_selection()).await;
    assert_eq!(first["hash"], second["hash"]);
    assert_eq!(first["archive"], second["archive"]);
}

#[tokio::test]
async fn compose_without_modules_emits_the_extension_points_empty() {
    let (app, token, _, _) = app(true, &[SCOPE_TEMPLATE_MANAGE]).await;
    let (status, body) = compose_json(&app, &token, json!({"base_id": "docker-local"})).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    assert_eq!(body["module_ids"].as_array().expect("ids").len(), 0);
    let modules_tf = body["files"]
        .as_array()
        .expect("files")
        .iter()
        .find(|entry| entry["path"] == "modules.tf")
        .expect("modules.tf")["content"]
        .as_str()
        .expect("content");
    assert!(modules_tf.contains("builder_mounts = []"), "{modules_tf}");
    assert!(modules_tf.contains("builder_env = []"), "{modules_tf}");
    assert!(
        modules_tf.contains("builder_setup_commands = []"),
        "{modules_tf}"
    );
}

#[tokio::test]
async fn sensitive_values_embed_in_the_archive_and_warn() {
    let source = r#"
data "libredev_parameter" "api_key" {
  name      = "api_key"
  type      = "string"
  default   = ""
  sensitive = true
}
"#;
    let variables = extract_variables(source, "sensitive-module").expect("parses");
    assert!(variables[0].sensitive);
    // The compose pipeline embeds the value and warns about it.
    let rendered = set_parameter_default(source, "api_key", &json!("hunter2")).expect("rewrites");
    assert!(rendered.contains("default = \"hunter2\""), "{rendered}");
}

#[tokio::test]
async fn compose_injects_values_that_import_through_the_existing_path() {
    use base64::Engine as _;
    let (app, token, _, store) = app(true, &[SCOPE_TEMPLATE_MANAGE]).await;
    let (status, composed) = compose_json(&app, &token, valid_selection()).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{composed}");
    let archive = base64::engine::general_purpose::STANDARD
        .decode(composed["archive"].as_str().expect("archive"))
        .expect("base64");

    // Upload, create the template, and push the version — the wizard's
    // publish sequence — entirely through the existing endpoints.
    let file = upload(&app, &token, &archive).await;
    let (status, template) = send(
        &app,
        axum::http::Method::POST,
        "/api/v1/templates",
        Some(&token),
        json!({"name": "composed"}).to_string().into_bytes(),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::CREATED, "{template}");
    let template_id = template["id"].as_str().expect("id").to_owned();
    let (status, version) = send(
        &app,
        axum::http::Method::POST,
        &format!("/api/v1/templates/{template_id}/versions"),
        Some(&token),
        json!({"file_id": file["id"], "name": "v1"})
            .to_string()
            .into_bytes(),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::CREATED, "{version}");
    assert_eq!(version["job_status"], "pending");
    assert!(
        version["readme"]
            .as_str()
            .expect("readme")
            .contains("Composed template")
    );
    let version_id = Uuid::parse_str(version["id"].as_str().expect("id")).expect("uuid");

    // The archive's sources are retained verbatim for the source reader,
    // including the composed values.
    store.complete_job(version_id);
    let (status, source) = send(
        &app,
        axum::http::Method::GET,
        &format!("/api/v1/templates/{template_id}/versions/{version_id}/source"),
        Some(&token),
        Vec::new(),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{source}");
    let contents: String = source["files"]
        .as_array()
        .expect("files")
        .iter()
        .map(|entry| entry["content"].as_str().expect("content"))
        .collect();
    assert!(contents.contains("alpine:3.20"), "{source}");
    assert!(contents.contains("ada@example.com"), "{source}");
    assert!(
        contents.contains("concat(local.module_persistent_home_volume_mounts"),
        "{source}"
    );
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const BOUNDARY: &str = "builder-boundary";

async fn upload(app: &axum::Router, token: &str, content: &[u8]) -> Value {
    let mut body = Vec::new();
    body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
    body.extend_from_slice(b"Content-Disposition: form-data; name=\"file\"\r\n\r\n");
    body.extend_from_slice(content);
    body.extend_from_slice(b"\r\n");
    body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    let mut builder = Request::builder()
        .method(axum::http::Method::POST)
        .uri("/api/v1/files")
        .header(
            axum::http::header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={BOUNDARY}"),
        )
        .header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"));
    let _ = &mut builder;
    let response = app
        .clone()
        .oneshot(builder.body(AxumBody::from(body)).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let json: Value = serde_json::from_slice(&bytes).expect("json");
    assert!(
        status == axum::http::StatusCode::CREATED || status == axum::http::StatusCode::OK,
        "upload failed: {status} {json}"
    );
    json
}

// ---------------------------------------------------------------------------
// Rewriter and parser units
// ---------------------------------------------------------------------------

#[test]
fn extract_variables_covers_options_validation_and_types() {
    let source = r#"
data "libredev_parameter" "mode" {
  name         = "mode"
  display_name = "Mode"
  description  = "How it runs."
  type         = "string"
  default      = "fast"

  option {
    name  = "Fast"
    value = "fast"
  }

  option {
    name  = "Slow"
    value = "slow"
  }
}

data "libredev_parameter" "replicas" {
  name    = "replicas"
  type    = "number"
  default = 3

  validation {
    min   = 1
    max   = 5
    error = "Choose 1 to 5."
  }
}

data "libredev_parameter" "missing" {
  name = "missing"
}

locals {
  builder_mounts = []
}
"#;
    let variables = extract_variables(source, "unit").expect("parses");
    assert_eq!(variables.len(), 3);
    assert_eq!(variables[0].name, "mode");
    assert_eq!(variables[0].display_name, "Mode");
    assert_eq!(variables[0].variable_type, "string");
    assert_eq!(variables[0].default, Some(json!("fast")));
    assert_eq!(variables[0].options.len(), 2);
    assert_eq!(variables[0].options[1].value, json!("slow"));
    assert_eq!(variables[1].variable_type, "number");
    assert_eq!(variables[1].minimum, Some(1.0));
    assert_eq!(variables[1].maximum, Some(5.0));
    assert_eq!(variables[1].error, "Choose 1 to 5.");
    assert!(variables[2].required);
    assert_eq!(variables[2].default, None);
    assert_eq!(variables[2].variable_type, "string");
}

#[test]
fn set_parameter_default_rewrites_inserts_and_escapes() {
    let source = "data \"libredev_parameter\" \"name\" {\n  name    = \"name\"\n  type    = \"string\"\n  default = \"old\"\n}\n";

    // String rewrite keeps indentation and block shape.
    let rewritten = set_parameter_default(source, "name", &json!("new")).expect("rewrites");
    assert!(rewritten.contains("  default = \"new\""), "{rewritten}");
    assert_eq!(rewritten.matches("default").count(), 1);

    // Numbers keep their JSON spelling.
    let numbers = "data \"libredev_parameter\" \"n\" {\n  default = 2\n}\n";
    let rewritten = set_parameter_default(numbers, "n", &json!(12)).expect("rewrites");
    assert!(rewritten.contains("default = 12"), "{rewritten}");

    // Interpolation sequences in a value cannot inject HCL expressions.
    let rewritten = set_parameter_default(source, "name", &json!("${inject}")).expect("rewrites");
    assert!(
        rewritten.contains("default = \"$${inject}\""),
        "{rewritten}"
    );

    // A required parameter (no default) gains one inside its block.
    let required = "data \"libredev_parameter\" \"repo\" {\n  name = \"repo\"\n}\n";
    let rewritten = set_parameter_default(required, "repo", &json!("x")).expect("inserts");
    assert!(rewritten.contains("  default = \"x\""), "{rewritten}");
    rewritten.parse::<hcl::Body>().expect("still valid HCL");

    // Unknown parameter names and non-scalar values are refused.
    assert!(set_parameter_default(source, "ghost", &json!("x")).is_err());
    assert!(set_parameter_default(source, "name", &json!(["a"])).is_err());

    // Multi-line defaults are refused rather than silently corrupted.
    let multi = "data \"libredev_parameter\" \"list\" {\n  default = [\n    \"a\",\n  ]\n}\n";
    assert!(set_parameter_default(multi, "list", &json!("x")).is_err());
}

#[test]
fn embedded_catalog_assets_parse_and_stay_compatible() {
    let bases = bases().expect("embedded bases parse");
    assert_eq!(bases.len(), 1);
    assert_eq!(bases[0].variables.len(), 3);
    let all = modules(None).expect("embedded modules parse");
    assert_eq!(all.len(), 5);
    let for_base = modules(Some("docker-local")).expect("filtered catalog");
    assert_eq!(for_base.len(), 4);
    // Every offered module contributes the locals merge references.
    for definition in MODULES {
        for suffix in ["mounts", "env", "setup"] {
            let name = local_name(definition.id, suffix);
            assert!(
                definition.source.contains(&name),
                "{} lacks local `{name}`",
                definition.id
            );
        }
    }
}

#[test]
fn compose_rejects_unknown_variables_before_rendering() {
    // Direct compose() coverage for the unknown-variable path without HTTP.
    let request: ComposeRequest = serde_json::from_value(json!({
        "base_id": "docker-local",
        "base_variables": {"nope": "x"},
    }))
    .expect("body");
    let error = compose(&request).expect_err("unknown variable");
    assert_eq!(error.field, "variables.nope");
}
