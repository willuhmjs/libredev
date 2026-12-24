//! Real-Postgres tests for dynamic parameter evaluation: the one-shot
//! `POST …/parameters/evaluate` route (visibility, conditional defaults,
//! owner interpolation, diagnostics, unknown-name refusal, cached-import-plan
//! fallback, HCL `styling` merge), the bidirectional
//! `…/parameters/evaluate-ws` socket (request-id pairing, stale replies,
//! malformed frames), and the enqueue-time provisioning refusal through
//! `POST /workspaces` (invalid values are refused with per-field
//! `validations`, valid ones build).
//!
//! Same harness idiom as `templates_presets_pg.rs`: a fresh migrated
//! database per test, routers over a loopback listener, fixtures through SQL.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_proto::provisioner::v1 as pb;
use libredev_server::AppState;
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::templates::{
    ArchiveFile, SqlTemplateStore, TemplateStoreHandle, build_archive,
};
use prost::Message as _;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

struct Fix {
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    ada_token: String,
    outsider_token: String,
    template_id: Uuid,
    /// Version with `template_version_parameters` rows and a source archive
    /// whose `styling` extension gates `label` on `tier == "gpu"`.
    version_id: Uuid,
    /// Version with no rows; schemas come from the import job's terminal
    /// payload projection (the cached import plan).
    legacy_version_id: Uuid,
}

impl Fix {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            eprintln!("SKIP {tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect(&fresh.url)
            .await
            .expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());

        let config = libredev_config::Deployment::default();
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let (ada_id, ada_token) =
            seed_person(&auth_store, &auth, &pool, "ada", "ada@example.com").await;
        let (outsider_id, outsider_token) =
            seed_person(&auth_store, &auth, &pool, "out", "out@example.com").await;

        let organization_id = Uuid::now_v7();
        let other_org_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'primary'), ($2, 'other')")
            .bind(organization_id)
            .bind(other_org_id)
            .execute(&pool)
            .await
            .expect("seed organizations");
        for (user, org) in [(ada_id, organization_id), (outsider_id, other_org_id)] {
            sqlx::query(
                "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)",
            )
            .bind(user)
            .bind(org)
            .execute(&pool)
            .await
            .expect("seed membership");
        }

        // `dynamic`: the evaluated-form version. Rows declare tier/cpu
        // default, a gpu-gated count, and an owner-interpolated namespace;
        // the source archive's `styling` gates `label` on `tier == "gpu"`.
        let template_id = seed_template(&pool, organization_id, ada_id, "dynamic").await;
        let version_id =
            seed_version(&pool, organization_id, template_id, ada_id, "v1", None).await;
        sqlx::query("UPDATE templates SET active_version_id = $2 WHERE id = $1")
            .bind(template_id)
            .bind(version_id)
            .execute(&pool)
            .await
            .expect("activate v1");
        seed_parameter(
            &pool,
            version_id,
            "tier",
            &json!({
                "type": "string",
                "default": "cpu",
                "x-libredev": {
                    "options": [
                        {"value": "cpu", "name": "CPU"},
                        {"value": "gpu", "name": "GPU"}
                    ]
                }
            }),
            0,
        )
        .await;
        seed_parameter(
            &pool,
            version_id,
            "gpu_count",
            &json!({
                "type": "number",
                "default": "1",
                "minimum": 1.0,
                "x-libredev": {
                    "required": true,
                    "visible_when": {"parameter": "tier", "equals": "gpu"}
                }
            }),
            1,
        )
        .await;
        seed_parameter(
            &pool,
            version_id,
            "namespace",
            &json!({"type": "string", "default": "ws-${owner.username}"}),
            2,
        )
        .await;
        seed_parameter(
            &pool,
            version_id,
            "label",
            &json!({"type": "string", "default": "scratch"}),
            3,
        )
        .await;
        let archive = build_archive(&[ArchiveFile {
            path: "main.tf".to_owned(),
            data: br#"
data "libredev_parameter" "label" {
  name    = "label"
  type    = "string"
  default = "scratch"
  styling = jsonencode({ x-libredev = { visible_when = { parameter = "tier", equals = "gpu" } } })
}
"#
            .to_vec(),
        }]);
        attach_source(&pool, version_id, ada_id, &archive).await;

        // `legacy`: import persisted no rows; the terminal payload still
        // carries the classic rich parameters (the cached import plan).
        let legacy_template_id = seed_template(&pool, organization_id, ada_id, "legacy").await;
        let legacy_version_id =
            seed_version_with_payload(&pool, organization_id, legacy_template_id, ada_id).await;
        let _ = legacy_template_id;

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        let store: TemplateStoreHandle = Arc::new(SqlTemplateStore::new(pool.clone()));
        let app = Router::new()
            .nest(
                "/api/v1",
                libredev_server::workspaces::routes()
                    .merge(libredev_server::templates::templates_routes())
                    .layer(AddExtensionLayer::new(store))
                    .layer(AddExtensionLayer::new(auth))
                    .with_state(state.clone()),
            )
            .with_state(state);
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Some(Self {
            pg,
            fresh,
            pool,
            addr,
            server,
            ada_token,
            outsider_token,
            template_id,
            version_id,
            legacy_version_id,
        })
    }

    async fn finish(self) {
        let Self {
            pg: _pg,
            fresh,
            pool,
            server,
            ..
        } = self;
        server.abort();
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
    }

    async fn evaluate(&self, token: &str, version_id: Uuid, body: Value) -> (StatusCode, Value) {
        let response = reqwest::Client::new()
            .post(format!(
                "http://{}/api/v1/templates/{}/versions/{version_id}/parameters/evaluate",
                self.addr, self.template_id
            ))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .expect("request");
        let status = response.status();
        let value = response.json().await.unwrap_or(Value::Null);
        (status, value)
    }

    async fn create_workspace(&self, parameters: Value) -> (StatusCode, Value) {
        let response = reqwest::Client::new()
            .post(format!("http://{}/api/v1/workspaces", self.addr))
            .bearer_auth(&self.ada_token)
            .json(&json!({
                "name": format!("ws-{}", Uuid::now_v7().simple()),
                "template_id": self.template_id,
                "parameters": parameters,
            }))
            .send()
            .await
            .expect("request");
        let status = response.status();
        let value = response.json().await.unwrap_or(Value::Null);
        (status, value)
    }
}

async fn seed_person(
    auth_store: &Arc<InMemoryAuthStore>,
    auth: &AuthService,
    pool: &PgPool,
    username: &str,
    email: &str,
) -> (Uuid, String) {
    let user = auth_store
        .create_user(email, username, "not-a-password-hash", Role::Member)
        .await
        .expect("create auth user");
    let issued = auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue session");
    sqlx::query(
        "INSERT INTO users (id, username, email, name, status) VALUES ($1, $2, $3, $4, 'active')",
    )
    .bind(user.id)
    .bind(username)
    .bind(email)
    .bind(format!("{username} Example"))
    .execute(pool)
    .await
    .expect("seed user");
    (user.id, issued.token)
}

async fn seed_template(pool: &PgPool, organization_id: Uuid, creator_id: Uuid, name: &str) -> Uuid {
    let template_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO templates (id, organization_id, name, provisioner, created_by)
         VALUES ($1, $2, $3, 'terraform', $4)",
    )
    .bind(template_id)
    .bind(organization_id)
    .bind(name)
    .bind(creator_id)
    .execute(pool)
    .await
    .expect("seed template");
    template_id
}

async fn seed_job(pool: &PgPool, organization_id: Uuid, creator_id: Uuid, payload: &[u8]) -> Uuid {
    let import_job_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO provisioner_jobs
             (id, organization_id, initiator_id, job_type, provisioner, input,
              workspace_tags, completed_at, terminal_payload)
         VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}'::jsonb,
                 '{\"scope\": \"organization\"}'::jsonb, now(), $4)",
    )
    .bind(import_job_id)
    .bind(organization_id)
    .bind(creator_id)
    .bind(payload)
    .execute(pool)
    .await
    .expect("seed import job");
    import_job_id
}

async fn seed_version_row(
    pool: &PgPool,
    organization_id: Uuid,
    template_id: Uuid,
    creator_id: Uuid,
    name: &str,
    import_job_id: Uuid,
) -> Uuid {
    let version_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO template_versions
             (id, template_id, organization_id, name, created_by, import_job_id)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(version_id)
    .bind(template_id)
    .bind(organization_id)
    .bind(name)
    .bind(creator_id)
    .bind(import_job_id)
    .execute(pool)
    .await
    .expect("seed version");
    version_id
}

async fn seed_version(
    pool: &PgPool,
    organization_id: Uuid,
    template_id: Uuid,
    creator_id: Uuid,
    name: &str,
    payload: Option<&[u8]>,
) -> Uuid {
    let import_job_id = seed_job(pool, organization_id, creator_id, payload.unwrap_or(&[])).await;
    seed_version_row(
        pool,
        organization_id,
        template_id,
        creator_id,
        name,
        import_job_id,
    )
    .await
}

/// A version whose import job carries a `CompletedTemplateImport` payload
/// with rich parameters and whose rows table stays empty — the shape older
/// imports left behind.
async fn seed_version_with_payload(
    pool: &PgPool,
    organization_id: Uuid,
    template_id: Uuid,
    creator_id: Uuid,
) -> Uuid {
    let completion = pb::CompletedJob {
        job_id: String::new(),
        r#type: Some(pb::completed_job::Type::TemplateImport(
            pb::CompletedTemplateImport {
                rich_parameters: vec![pb::RichParameter {
                    name: "region".to_owned(),
                    description: "Region".to_owned(),
                    r#type: "string".to_owned(),
                    default_value: "eu-central-1".to_owned(),
                    required: true,
                    sensitive: false,
                    ephemeral: false,
                    validations: Some(pb::Validation {
                        required: true,
                        value_regex: "^[a-z-]+$".to_owned(),
                        error: "lowercase region".to_owned(),
                        ..Default::default()
                    }),
                    options: vec![pb::TemplateVariableOption {
                        name: "EU".to_owned(),
                        description: String::new(),
                        icon: String::new(),
                        value: "eu-central-1".to_owned(),
                    }],
                    form_type: "radio".to_owned(),
                    icon: String::new(),
                }],
                ..Default::default()
            },
        )),
    };
    let version_id = seed_version(
        pool,
        organization_id,
        template_id,
        creator_id,
        "v1",
        Some(&completion.encode_to_vec()),
    )
    .await;
    version_id
}

async fn attach_source(pool: &PgPool, version_id: Uuid, creator_id: Uuid, archive: &[u8]) {
    let source_file_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO files (id, hash, created_by, mimetype, data, kind)
         VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
    )
    .bind(source_file_id)
    .bind(format!("seed-{version_id}"))
    .bind(creator_id)
    .bind(archive.to_vec())
    .execute(pool)
    .await
    .expect("seed source file");
    sqlx::query("UPDATE template_versions SET source_file_id = $2 WHERE id = $1")
        .bind(version_id)
        .bind(source_file_id)
        .execute(pool)
        .await
        .expect("attach source");
}

async fn seed_parameter(pool: &PgPool, version_id: Uuid, name: &str, schema: &Value, order: i32) {
    sqlx::query(
        "INSERT INTO template_version_parameters
             (template_version_id, name, schema, display_order)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(version_id)
    .bind(name)
    .bind(schema)
    .bind(order)
    .execute(pool)
    .await
    .expect("seed parameter");
}

fn evaluated_name(body: &Value, name: &str) -> Value {
    body["parameters"]
        .as_array()
        .and_then(|parameters| {
            parameters
                .iter()
                .find(|parameter| parameter["name"] == json!(name))
                .cloned()
        })
        .unwrap_or(Value::Null)
}

fn error_diagnostic(body: &Value, field: &str) -> Option<String> {
    body["diagnostics"]
        .as_array()?
        .iter()
        .find(|diagnostic| {
            diagnostic["severity"] == json!("error") && diagnostic["field"] == json!(field)
        })
        .map(|diagnostic| diagnostic["code"].as_str().unwrap_or_default().to_owned())
}

#[tokio::test]
async fn evaluate_visibility_interpolation_and_diagnostics() {
    let Some(fix) = Fix::start("eval-form").await else {
        return;
    };

    // Baseline: gpu_count and label (styling-gated) are hidden; the
    // namespace default carries the owner's username.
    let (status, body) = fix
        .evaluate(&fix.ada_token, fix.version_id, json!({"parameters": []}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let names: Vec<&str> = body["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|parameter| parameter["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["tier", "namespace"]);
    assert_eq!(evaluated_name(&body, "namespace")["value"], json!("ws-ada"));
    assert_eq!(evaluated_name(&body, "tier")["value"], json!("cpu"));

    // `tier = gpu` reveals both the numeric count and the HCL-styled label.
    let (status, body) = fix
        .evaluate(
            &fix.ada_token,
            fix.version_id,
            json!({"parameters": [{"name": "tier", "value": "gpu"}]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let names: Vec<&str> = body["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|parameter| parameter["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["tier", "gpu_count", "namespace", "label"]);
    assert_eq!(evaluated_name(&body, "gpu_count")["value"], json!("1"));
    assert!(error_diagnostic(&body, "gpu_count").is_none());

    // A value for a hidden parameter is a field-scoped diagnostic (200 —
    // the form keeps working), while invalid values diagnose their own field.
    let (status, body) = fix
        .evaluate(
            &fix.ada_token,
            fix.version_id,
            json!({"parameters": [
                {"name": "tier", "value": "cpu"},
                {"name": "gpu_count", "value": "4"}
            ]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        error_diagnostic(&body, "gpu_count").as_deref(),
        Some("not_applicable")
    );
    let (status, body) = fix
        .evaluate(
            &fix.ada_token,
            fix.version_id,
            json!({"parameters": [
                {"name": "tier", "value": "fpga"},
                {"name": "gpu_count", "value": "not-a-number"}
            ]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        error_diagnostic(&body, "tier").as_deref(),
        Some("option_invalid")
    );
    assert_eq!(
        error_diagnostic(&body, "gpu_count").as_deref(),
        Some("not_applicable"),
        "fpga hides gpu_count: the hidden-value refusal wins over the parse error"
    );
    let (status, body) = fix
        .evaluate(
            &fix.ada_token,
            fix.version_id,
            json!({"parameters": [
                {"name": "tier", "value": "gpu"},
                {"name": "gpu_count", "value": "not-a-number"}
            ]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        error_diagnostic(&body, "gpu_count").as_deref(),
        Some("invalid_number")
    );

    // Unknown names are the one non-200 outcome: a 400 with validations,
    // mirroring the enqueue contract.
    let (status, body) = fix
        .evaluate(
            &fix.ada_token,
            fix.version_id,
            json!({"parameters": [{"name": "ghost", "value": "1"}]}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], json!("VALIDATION_FAILED"));
    assert_eq!(body["validations"][0]["field"], json!("ghost"));

    // Foreign template: existence-hiding 404 like the sibling reads.
    let (status, _) = fix
        .evaluate(&fix.outsider_token, fix.version_id, json!({}))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Cached import plan: no rows, but the terminal payload projects the
    // classic rich parameter (with its option and default).
    let (status, body) = fix
        .evaluate(&fix.ada_token, fix.legacy_version_id, json!({}))
        .await;
    // The legacy version belongs to a different template; use its own route.
    if status == StatusCode::NOT_FOUND {
        // resolve through its own template id
        let legacy_template: Uuid = sqlx::query_scalar(
            "SELECT t.id FROM templates t
             JOIN template_versions v ON v.template_id = t.id WHERE v.id = $1",
        )
        .bind(fix.legacy_version_id)
        .fetch_one(&fix.pool)
        .await
        .expect("legacy template id");
        let response = reqwest::Client::new()
            .post(format!(
                "http://{}/api/v1/templates/{}/versions/{}/parameters/evaluate",
                fix.addr, legacy_template, fix.legacy_version_id
            ))
            .bearer_auth(&fix.ada_token)
            .json(&json!({"parameters": []}))
            .send()
            .await
            .expect("legacy evaluate");
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = response.json().await.expect("json");
        assert_eq!(
            evaluated_name(&body, "region")["value"],
            json!("eu-central-1")
        );
        assert_eq!(
            evaluated_name(&body, "region")["schema"]["x-libredev"]["options"][0]["name"],
            json!("EU")
        );
    } else {
        panic!("expected 404 for the cross-template evaluate, got {status}: {body}");
    }

    fix.finish().await;
}

/// Builds an upgrade request with the mandatory WebSocket handshake headers
/// (`client_async` sends the request as-is; the server would otherwise
/// reject it as a plain GET).
fn ws_request(uri: &str, token: Option<&str>) -> http::Request<()> {
    use tokio_tungstenite::tungstenite::handshake::client::generate_key;
    let mut builder = http::Request::builder()
        .uri(uri)
        .header(
            http::header::HOST,
            uri.split('/').nth(2).unwrap_or_default(),
        )
        .header(http::header::CONNECTION, "Upgrade")
        .header(http::header::UPGRADE, "websocket")
        .header("sec-websocket-key", generate_key())
        .header("sec-websocket-version", "13");
    if let Some(token) = token {
        builder = builder.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
    }
    builder.body(()).expect("ws request")
}

#[tokio::test]
async fn evaluate_socket_pairs_replies_and_survives_malformed_frames() {
    let Some(fix) = Fix::start("eval-ws").await else {
        return;
    };

    let uri = format!(
        "ws://{}/api/v1/templates/{}/versions/{}/parameters/evaluate-ws",
        fix.addr, fix.template_id, fix.version_id
    );
    let request = ws_request(&uri, Some(&fix.ada_token));
    let tcp = tokio::net::TcpStream::connect(fix.addr)
        .await
        .expect("connect");
    let (mut socket, _response) = tokio_tungstenite::client_async(request, tcp)
        .await
        .expect("ws handshake");

    // An unauthenticated socket is refused with plain HTTP (no 101).
    let anonymous = ws_request(&uri, None);
    let anonymous_tcp = tokio::net::TcpStream::connect(fix.addr)
        .await
        .expect("connect anon");
    let anonymous = tokio_tungstenite::client_async(anonymous, anonymous_tcp).await;
    match anonymous {
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
            assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
        }
        other => panic!("unauthenticated socket must not upgrade, got {other:?}"),
    }

    use futures_util::{SinkExt, StreamExt};
    // Baseline request: gpu_count hidden.
    socket
        .send(tokio_tungstenite::tungstenite::Message::Text(
            json!({"id": "1", "parameters": []}).to_string().into(),
        ))
        .await
        .expect("send 1");
    let reply: Value = loop {
        let frame = socket.next().await.expect("frame").expect("no ws error");
        if let tokio_tungstenite::tungstenite::Message::Text(text) = frame {
            let value: Value = serde_json::from_str(text.as_str()).expect("json");
            if value["id"] == json!("1") {
                break value;
            }
        }
    };
    assert_eq!(reply["ok"], json!(true), "{reply}");
    assert!(
        reply["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .all(|parameter| parameter["name"] != json!("gpu_count")),
        "{reply}"
    );

    // A malformed frame gets an error answer and does not kill the socket;
    // the next well-formed request still pairs by id.
    socket
        .send(tokio_tungstenite::tungstenite::Message::Text(
            "{not json".into(),
        ))
        .await
        .expect("send malformed");
    let malformed: Value = loop {
        let frame = socket.next().await.expect("frame").expect("no ws error");
        if let tokio_tungstenite::tungstenite::Message::Text(text) = frame {
            let value: Value = serde_json::from_str(text.as_str()).expect("json");
            if value.get("error").is_some() {
                break value;
            }
        }
    };
    assert!(malformed["error"].as_str().is_some_and(|m| !m.is_empty()));

    socket
        .send(tokio_tungstenite::tungstenite::Message::Text(
            json!({"id": "2", "parameters": [{"name": "tier", "value": "gpu"}]})
                .to_string()
                .into(),
        ))
        .await
        .expect("send 2");
    let reply: Value = loop {
        let frame = socket.next().await.expect("frame").expect("no ws error");
        if let tokio_tungstenite::tungstenite::Message::Text(text) = frame {
            let value: Value = serde_json::from_str(text.as_str()).expect("json");
            if value["id"] == json!("2") {
                break value;
            }
        }
    };
    assert_eq!(reply["ok"], json!(true), "{reply}");
    assert!(
        reply["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .any(|parameter| parameter["name"] == json!("gpu_count")),
        "{reply}"
    );

    // A validation failure replies as a structured failure carrying the id.
    socket
        .send(tokio_tungstenite::tungstenite::Message::Text(
            json!({"id": "3", "parameters": [{"name": "ghost", "value": "x"}]})
                .to_string()
                .into(),
        ))
        .await
        .expect("send 3");
    let reply: Value = loop {
        let frame = socket.next().await.expect("frame").expect("no ws error");
        if let tokio_tungstenite::tungstenite::Message::Text(text) = frame {
            let value: Value = serde_json::from_str(text.as_str()).expect("json");
            if value["id"] == json!("3") {
                break value;
            }
        }
    };
    assert_eq!(reply["ok"], json!(false), "{reply}");
    assert_eq!(reply["error"]["validations"][0]["field"], json!("ghost"));

    let _ = socket
        .send(tokio_tungstenite::tungstenite::Message::Close(None))
        .await;
    fix.finish().await;
}

#[tokio::test]
async fn provisioning_refuses_invalid_parameters_on_start() {
    let Some(fix) = Fix::start("eval-enqueue").await else {
        return;
    };

    // Non-numeric value for a visible parameter: refused with a field error.
    let (status, body) = fix
        .create_workspace(json!([
            {"name": "tier", "value": "gpu"},
            {"name": "gpu_count", "value": "not-a-number"}
        ]))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], json!("VALIDATION_FAILED"));
    let fields: Vec<&str> = body["validations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["field"].as_str().unwrap())
        .collect();
    assert!(fields.contains(&"gpu_count"), "{body}");

    // A value for a hidden parameter is refused too.
    let (status, body) = fix
        .create_workspace(json!([
            {"name": "gpu_count", "value": "2"}
        ]))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["validations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["field"] == json!("gpu_count")),
        "{body}"
    );

    // Below the declared minimum: refused.
    let (status, body) = fix
        .create_workspace(json!([
            {"name": "tier", "value": "gpu"},
            {"name": "gpu_count", "value": "0"}
        ]))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // Valid overrides: the build enqueues.
    let (status, body) = fix
        .create_workspace(json!([
            {"name": "tier", "value": "gpu"},
            {"name": "gpu_count", "value": "4"}
        ]))
        .await;
    assert!(
        status == StatusCode::CREATED || status == StatusCode::OK,
        "expected acceptance, got {status}: {body}"
    );
    assert!(body.get("id").is_some(), "{body}");

    fix.finish().await;
}
