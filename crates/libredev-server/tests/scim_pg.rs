//! SCIM 2.0 provisioning compliance suite (`src/scim/`), over a real
//! PostgreSQL with the full migration set.
//!
//! Drives the mounted surface exactly as an identity provider would: raw
//! HTTP against `libredev_server::scim::routes()`, header-authenticated,
//! asserting the RFC 7644 envelope shapes, the idempotency ladder,
//! suspension semantics with session revocation, cross-organization
//! isolation, and the durable audit trail (`automatic_subsystem = "scim"`).
//! Test naming: SCIM-NN.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{HeaderName, HeaderValue, Method, StatusCode},
};
use libredev_crypto::envelope::Keyring as EnvelopeKeyring;
use libredev_db::{MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::tokens::TokenHasher;
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::secrets::{DeliveryPolicy, SecretsBudgets, SecretsService};
use libredev_server::shutdown::NoopRegistry;
use libredev_server::{AppState, ServerOptions, scim};
use serde_json::{Value, json};
use sqlx::Row as _;
use sqlx::{PgPool, types::Uuid};
use tower::ServiceExt;

const TOKEN: &str = "scim-suite-shared-token";
const API: &str = "/api/v1/scim/v2";

struct Ctx {
    _pg: TestPg,
    pool: PgPool,
    app: Router,
    store: Arc<InMemoryAuthStore>,
    auth: AuthService,
    default_org: Uuid,
    other_org: Uuid,
}

/// Start Postgres (skipping the test when unavailable), migrate, seed two
/// organizations (one default), and mount the SCIM surface.
async fn start(tag: &str) -> Option<Ctx> {
    start_with(tag, |scim| scim).await
}

/// As [`start`], with a hook to adjust the `[scim]` config before boot.
async fn start_with(
    tag: &str,
    tune: impl FnOnce(libredev_config::ScimConfig) -> libredev_config::ScimConfig,
) -> Option<Ctx> {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("postgres container error")
    else {
        eprintln!("postgres unavailable, skipping scim test");
        return None;
    };
    let fresh = pg.fresh_db(tag).await.expect("fresh database");
    let pool = fresh.pool().await.expect("pool");
    let migrations = bundled_migrations().expect("bundled migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply migrations");

    let default_org = Uuid::new_v4();
    let other_org = Uuid::new_v4();
    seed_org(&pool, default_org, "default", true).await;
    seed_org(&pool, other_org, "partner", false).await;

    let mut config = libredev_config::Deployment::default();
    config.scim = Some(tune(libredev_config::ScimConfig {
        api_key: libredev_config::SecretString::new(TOKEN),
        ..Default::default()
    }));

    let store = Arc::new(InMemoryAuthStore::new());
    let auth = AuthService::with_hashers(
        store.clone(),
        &config,
        PasswordHasher::new(Argon2Params::test_default()),
        TokenHasher::test_default(),
    );
    let mut state = AppState::with_options(
        config,
        ServerOptions::default(),
        Some(pool.clone()),
        Arc::new(NoopRegistry),
    )
    .with_auth(auth.clone());
    state.secrets = Some(Arc::new(SecretsService::new(
        pool.clone(),
        EnvelopeKeyring::new(1, [0x73; 32]),
        SecretsBudgets::default(),
        DeliveryPolicy::default(),
    )));
    let app = Router::new()
        .nest("/api/v1", scim::routes(&state))
        .with_state(state);

    Some(Ctx {
        _pg: pg,
        pool,
        app,
        store,
        auth,
        default_org,
        other_org,
    })
}

async fn seed_org(pool: &PgPool, id: Uuid, name: &str, is_default: bool) {
    sqlx::query(
        "INSERT INTO organizations (id, name, display_name, is_default) VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(name)
    .bind(format!("Org {name}"))
    .bind(is_default)
    .execute(pool)
    .await
    .expect("seed organization");
}

async fn seed_member(
    pool: &PgPool,
    organization: Uuid,
    username: &str,
    email: &str,
    status: &str,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, email, name, hashed_password, status, login_type) \
         VALUES ($1, $2, $3, $4, 'seeded'::bytea, $5::user_status, 'password')",
    )
    .bind(id)
    .bind(username)
    .bind(email)
    .bind(format!("User {username}"))
    .bind(status)
    .execute(pool)
    .await
    .expect("seed user");
    sqlx::query("INSERT INTO organization_members (organization_id, user_id) VALUES ($1, $2)")
        .bind(organization)
        .bind(id)
        .execute(pool)
        .await
        .expect("seed membership");
    id
}

/// The bearer-authenticated SCIM request an identity provider sends.
async fn call(
    app: &Router,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Option<HeaderValue>, Value) {
    call_headers(
        app,
        method,
        path,
        body,
        &[("authorization", &format!("Bearer {TOKEN}"))],
    )
    .await
}

async fn call_raw(
    app: &Router,
    method: Method,
    path: &str,
    body: &str,
) -> (StatusCode, Option<HeaderValue>, Value) {
    call_headers_raw(
        app,
        method,
        path,
        body.to_owned(),
        &[("authorization", &format!("Bearer {TOKEN}"))],
    )
    .await
}

async fn call_headers(
    app: &Router,
    method: Method,
    path: &str,
    body: Option<Value>,
    headers: &[(&str, &str)],
) -> (StatusCode, Option<HeaderValue>, Value) {
    call_headers_raw(
        app,
        method,
        path,
        body.map(|value| value.to_string()).unwrap_or_default(),
        headers,
    )
    .await
}

async fn call_headers_raw(
    app: &Router,
    method: Method,
    path: &str,
    body: String,
    headers: &[(&str, &str)],
) -> (StatusCode, Option<HeaderValue>, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/scim+json");
    for (name, value) in headers {
        builder = builder.header(
            HeaderName::from_bytes(name.as_bytes()).expect("header name"),
            HeaderValue::from_str(value).expect("header value"),
        );
    }
    let request = builder.body(Body::from(body)).expect("request");
    let response = app.clone().oneshot(request).await.expect("service call");
    let status = response.status();
    let content_type = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .cloned();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|error| panic!("SCIM JSON body expected ({error}): {bytes:?}"))
    };
    (status, content_type, value)
}

fn assert_scim_envelope(value: &Value, status: u16, scim_type: Option<&str>) {
    assert_eq!(
        value["schemas"][0],
        json!("urn:ietf:params:scim:api:messages:2.0:Error"),
        "error envelope: {value}"
    );
    assert_eq!(value["status"], json!(status.to_string()), "{value}");
    match scim_type {
        Some(expected) => assert_eq!(value["scimType"], json!(expected), "{value}"),
        None => assert!(value.get("scimType").is_none(), "{value}"),
    }
}

fn scim_headers() -> [(&'static str, &'static str); 1] {
    const BEARER: &str = "Bearer scim-suite-shared-token";
    [("authorization", BEARER)]
}

// ---------------------------------------------------------------------------
// Authentication posture
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scim_01_authentication_failures_are_scim_shaped_401() {
    let Some(ctx) = start("scim-01").await else {
        return;
    };
    for headers in [
        &[][..],
        &[("authorization", "Bearer wrong-token")][..],
        &[("authorization", "Bearer")][..],
        &[("x-scim-token", TOKEN)][..],
    ] {
        let (status, content_type, body) = call_headers(
            &ctx.app,
            Method::GET,
            &format!("{API}/Users"),
            None,
            headers,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{headers:?}: {body}");
        assert_eq!(
            content_type.expect("content type").to_str().expect("ascii"),
            "application/scim+json"
        );
        assert_scim_envelope(&body, 401, None);
    }
}

#[tokio::test]
async fn scim_02_disabled_surface_answers_scim_shaped_404() {
    let Some(ctx) = start("scim-02").await else {
        return;
    };
    // Same database, config without the [scim] section: the router stays
    // mounted but every request answers the actionable disabled 404.
    let state = AppState::with_options(
        libredev_config::Deployment::default(),
        ServerOptions::default(),
        Some(ctx.pool.clone()),
        Arc::new(NoopRegistry),
    );
    let app = Router::new()
        .nest("/api/v1", scim::routes(&state))
        .with_state(state);
    let (status, content_type, body) = call_headers(
        &app,
        Method::GET,
        &format!("{API}/Users"),
        None,
        &scim_headers(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        content_type.expect("content type").to_str().expect("ascii"),
        "application/scim+json"
    );
    assert_scim_envelope(&body, 404, None);
    assert!(
        body["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("scim.api_key")),
        "disabled answer names the knob: {body}"
    );
}

#[tokio::test]
async fn scim_03_custom_auth_header_carries_the_bare_token() {
    let Some(ctx) = start_with("scim-03", |mut scim| {
        scim.auth_header = "X-Scim-Token".to_owned();
        scim
    })
    .await
    else {
        return;
    };
    // The configured header must carry the bare token (no Bearer prefix).
    let (status, _, body) = call_headers(
        &ctx.app,
        Method::GET,
        &format!("{API}/ServiceProviderConfig"),
        None,
        &[("x-scim-token", TOKEN)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The default Authorization header no longer authenticates.
    let (status, _, _) = call(&ctx.app, Method::GET, &format!("{API}/Users"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scim_04_malformed_bodies_answer_invalid_syntax() {
    let Some(ctx) = start("scim-04").await else {
        return;
    };
    let (status, _, body) =
        call_raw(&ctx.app, Method::POST, &format!("{API}/Users"), "{not json").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_scim_envelope(&body, 400, Some("invalidSyntax"));

    let (status, _, body) =
        call_raw(&ctx.app, Method::POST, &format!("{API}/Users"), "[1,2]").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_scim_envelope(&body, 400, Some("invalidSyntax"));

    let (status, _, body) = call_raw(&ctx.app, Method::POST, &format!("{API}/Users"), "").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_scim_envelope(&body, 400, Some("invalidSyntax"));
}

#[tokio::test]
async fn scim_05_attribute_validation_answers_invalid_value() {
    let Some(ctx) = start("scim-05").await else {
        return;
    };
    // No email at all.
    let (status, _, body) = call(
        &ctx.app,
        Method::POST,
        &format!("{API}/Users"),
        Some(json!({"schemas": [core_user()], "userName": "plainuser"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_scim_envelope(&body, 400, Some("invalidValue"));

    // Malformed email.
    let (status, _, body) = call(
        &ctx.app,
        Method::POST,
        &format!("{API}/Users"),
        Some(json!({
            "schemas": [core_user()],
            "userName": "badmail",
            "emails": [{"value": "not-an-email", "primary": true}]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_scim_envelope(&body, 400, Some("invalidValue"));

    // `active` with a non-boolean value.
    let (status, _, body) = call(
        &ctx.app,
        Method::POST,
        &format!("{API}/Users"),
        Some(json!({
            "schemas": [core_user()],
            "userName": "flaguser",
            "emails": [{"value": "flag@example.com", "primary": true}],
            "active": "maybe"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_scim_envelope(&body, 400, Some("invalidValue"));
}

// ---------------------------------------------------------------------------
// Create: 201, idempotency ladder, uniqueness
// ---------------------------------------------------------------------------

fn core_user() -> &'static str {
    "urn:ietf:params:scim:schemas:core:2.0:User"
}

fn create_body(user_name: &str, email: &str, external_id: &str) -> Value {
    json!({
        "schemas": [core_user()],
        "userName": user_name,
        "name": { "formatted": format!("Provisioned {user_name}") },
        "emails": [{ "value": email, "type": "work", "primary": true }],
        "externalId": external_id,
        "active": true
    })
}

#[tokio::test]
async fn scim_06_create_writes_identity_membership_and_audit() {
    let Some(ctx) = start("scim-06").await else {
        return;
    };
    let (status, content_type, body) = call(
        &ctx.app,
        Method::POST,
        &format!("{API}/Users"),
        Some(create_body("ada", "ada@example.com", "okta-1")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        content_type.expect("ct").to_str().expect("ascii"),
        "application/scim+json"
    );
    assert_eq!(body["schemas"][0], json!(core_user()));
    assert_eq!(body["userName"], json!("ada"));
    assert_eq!(body["externalId"], json!("okta-1"));
    assert_eq!(body["active"], json!(true));
    assert_eq!(body["name"]["formatted"], json!("Provisioned ada"));
    assert_eq!(body["emails"][0]["value"], json!("ada@example.com"));
    assert_eq!(
        body["meta"]["location"],
        json!(format!(
            "/api/v1/scim/v2/Users/{}",
            body["id"].as_str().expect("id")
        ))
    );
    let id: Uuid = body["id"].as_str().expect("id").parse().expect("uuid id");

    // The identity lives in `users` (IdP login type), the directory holds
    // the anchor, and the status trail plus audit row committed with it.
    let row = sqlx::query("SELECT status::text AS status, login_type FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&ctx.pool)
        .await
        .expect("user row");
    assert_eq!(row.get::<String, _>("status"), "active");
    assert_eq!(row.get::<String, _>("login_type"), "oidc");
    let member: bool = sqlx::query(
        "SELECT EXISTS (SELECT 1 FROM organization_members WHERE organization_id = $1 AND user_id = $2) AS m",
    )
    .bind(ctx.default_org)
    .bind(id)
    .fetch_one(&ctx.pool)
    .await
    .expect("membership")
    .get("m");
    assert!(member, "joined the directory organization");
    let anchored: String =
        sqlx::query("SELECT external_id FROM scim_user_links WHERE user_id = $1")
            .bind(id)
            .fetch_one(&ctx.pool)
            .await
            .expect("anchor")
            .get("external_id");
    assert_eq!(anchored, "okta-1");
    let audit = audit_rows(&ctx.pool).await;
    assert_eq!(audit.len(), 1, "create committed one audit row");
    assert_eq!(audit[0].get::<String, _>("action"), "create");
    assert_eq!(audit[0].get::<String, _>("resource_type"), "user");
    assert_eq!(audit[0].get::<Uuid, _>("organization_id"), ctx.default_org);

    // GET round-trips the same document.
    let (status, _, fetched) =
        call(&ctx.app, Method::GET, &format!("{API}/Users/{id}"), None).await;
    assert_eq!(status, StatusCode::OK, "{fetched}");
    assert_eq!(fetched["id"], body["id"]);
}

#[tokio::test]
async fn scim_07_create_is_idempotent_on_external_id() {
    let Some(ctx) = start("scim-07").await else {
        return;
    };
    let (_, _, first) = call(
        &ctx.app,
        Method::POST,
        &format!("{API}/Users"),
        Some(create_body("ada", "ada@example.com", "okta-1")),
    )
    .await;
    // Replayed create (same externalId, updated profile, suspended intent)
    // converges on the existing user and answers 200.
    let replay = json!({
        "schemas": [core_user()],
        "userName": "ada",
        "name": { "formatted": "Ada L." },
        "emails": [{ "value": "ada@example.com", "primary": true }],
        "externalId": "okta-1",
        "active": false
    });
    let (status, _, second) = call(
        &ctx.app,
        Method::POST,
        &format!("{API}/Users"),
        Some(replay),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["id"], first["id"], "same user");
    assert_eq!(second["active"], json!(false), "active flag converged");
    let total: i64 = sqlx::query("SELECT count(*) AS n FROM users WHERE username = 'ada'")
        .fetch_one(&ctx.pool)
        .await
        .expect("count")
        .get("n");
    assert_eq!(total, 1, "no second identity was created");
}

#[tokio::test]
async fn scim_08_duplicate_external_id_is_a_uniqueness_conflict() {
    let Some(ctx) = start("scim-08").await else {
        return;
    };
    call(
        &ctx.app,
        Method::POST,
        &format!("{API}/Users"),
        Some(create_body("ada", "ada@example.com", "okta-1")),
    )
    .await;
    // Same externalId but different identity attributes: the anchor belongs
    // to the first user, so this must not silently create or adopt.
    let (status, _, body) = call(
        &ctx.app,
        Method::POST,
        &format!("{API}/Users"),
        Some(create_body("grace", "grace@example.com", "okta-1")),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_scim_envelope(&body, 409, Some("uniqueness"));
}

#[tokio::test]
async fn scim_09_live_username_or_email_collision_conflicts() {
    let Some(ctx) = start("scim-09").await else {
        return;
    };
    seed_member(
        &ctx.pool,
        ctx.default_org,
        "ada",
        "ada@example.com",
        "active",
    )
    .await;
    // Different externalId and email, but the username is taken live.
    let (status, _, body) = call(
        &ctx.app,
        Method::POST,
        &format!("{API}/Users"),
        Some(create_body("ADA", "other@example.com", "okta-2")),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_scim_envelope(&body, 409, Some("uniqueness"));
}

// ---------------------------------------------------------------------------
// Read / cross-organization isolation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scim_10_reads_and_404s_stay_inside_the_directory() {
    let Some(ctx) = start("scim-10").await else {
        return;
    };
    let outsider = seed_member(
        &ctx.pool,
        ctx.other_org,
        "bob",
        "bob@partner.example",
        "active",
    )
    .await;
    let known = seed_member(
        &ctx.pool,
        ctx.default_org,
        "alice",
        "alice@example.com",
        "active",
    )
    .await;

    let (status, _, body) =
        call(&ctx.app, Method::GET, &format!("{API}/Users/{known}"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["userName"], json!("alice"));
    assert!(
        body.get("externalId").is_none(),
        "unlinked user omits externalId"
    );

    // A user in another organization is indistinguishable from unknown.
    let (status, _, body) = call(
        &ctx.app,
        Method::GET,
        &format!("{API}/Users/{outsider}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_scim_envelope(&body, 404, None);

    // Unknown id and non-UUID ids both 404 (never a parse error).
    for id in ["nope-not-a-uuid", "00000000-0000-0000-0000-000000000000"] {
        let (status, _, body) =
            call(&ctx.app, Method::GET, &format!("{API}/Users/{id}"), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{id}: {body}");
        assert_scim_envelope(&body, 404, None);
    }

    // The outsider never appears in the list either.
    let (status, _, page) = call(&ctx.app, Method::GET, &format!("{API}/Users"), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let names: Vec<&str> = page["Resources"]
        .as_array()
        .expect("resources")
        .iter()
        .map(|user| user["userName"].as_str().expect("userName"))
        .collect();
    assert_eq!(names, ["alice"], "directory is organization-scoped");
}

// ---------------------------------------------------------------------------
// List: pagination + filters
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scim_11_pagination_reports_accurate_totals() {
    let Some(ctx) = start("scim-11").await else {
        return;
    };
    for n in 1..=5 {
        seed_member(
            &ctx.pool,
            ctx.default_org,
            &format!("member{n}"),
            &format!("member{n}@example.com"),
            "active",
        )
        .await;
    }
    let (_, _, page) = call(&ctx.app, Method::GET, &format!("{API}/Users?count=2"), None).await;
    assert_eq!(
        page["schemas"][0],
        json!("urn:ietf:params:scim:api:messages:2.0:ListResponse")
    );
    assert_eq!(page["totalResults"], json!(5));
    assert_eq!(page["startIndex"], json!(1));
    assert_eq!(page["itemsPerPage"], json!(2));
    assert_eq!(page["Resources"].as_array().expect("resources").len(), 2);

    // Second page through startIndex.
    let (_, _, page) = call(
        &ctx.app,
        Method::GET,
        &format!("{API}/Users?count=2&startIndex=3"),
        None,
    )
    .await;
    assert_eq!(page["startIndex"], json!(3));
    assert_eq!(page["Resources"].as_array().expect("resources").len(), 2);

    // `count` beyond the provider limit clamps instead of erroring.
    let (_, _, page) = call(
        &ctx.app,
        Method::GET,
        &format!("{API}/Users?count=1000"),
        None,
    )
    .await;
    assert!(page["itemsPerPage"].as_i64().expect("count") <= 200);
    assert_eq!(page["Resources"].as_array().expect("resources").len(), 5);

    // `count=0` returns the total with an empty page.
    let (_, _, page) = call(&ctx.app, Method::GET, &format!("{API}/Users?count=0"), None).await;
    assert_eq!(page["totalResults"], json!(5));
    assert_eq!(page["Resources"].as_array().expect("resources").len(), 0);
    assert_eq!(page["startIndex"], json!(1));
}

#[tokio::test]
async fn scim_12_filters_compile_to_the_directory_subset() {
    let Some(ctx) = start("scim-12").await else {
        return;
    };
    for (name, external) in [("alice", "ext-1"), ("billy", "ext-2"), ("carol", "ext-3")] {
        let (status, _, body) = call(
            &ctx.app,
            Method::POST,
            &format!("{API}/Users"),
            Some(create_body(name, &format!("{name}@example.com"), external)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    // Suspend carol through the surface itself.
    let (_, _, carol) = call(
        &ctx.app,
        Method::GET,
        &format!(
            "{API}/Users?filter={}",
            urlencoding(r#"userName eq "carol""#)
        ),
        None,
    )
    .await;
    let carol_id = carol["Resources"][0]["id"].as_str().expect("id").to_owned();
    call(
        &ctx.app,
        Method::PATCH,
        &format!("{API}/Users/{carol_id}"),
        Some(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "replace", "path": "active", "value": false }]
        })),
    )
    .await;

    let cases: &[(&str, i64)] = &[
        (r#"userName eq "ALICE""#, 1),
        (r#"userName co "li""#, 1),
        (r#"externalId eq "EXT-1""#, 0),
        (r#"externalId eq "ext-1""#, 1),
        ("active eq false", 1),
        ("active eq true", 2),
        (r#"userName eq "alice" or userName eq "billy""#, 2),
        (r#"not (userName eq "alice")"#, 2),
        (r#"userName co "li" and active eq true"#, 1),
        ("userName pr", 3),
    ];
    for (filter, expected) in cases {
        let (status, _, page) = call(
            &ctx.app,
            Method::GET,
            &format!("{API}/Users?filter={}", urlencoding(filter)),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{filter}: {page}");
        assert_eq!(
            page["totalResults"].as_i64().unwrap_or(-1),
            *expected,
            "filter {filter:?}"
        );
    }
}

#[tokio::test]
async fn scim_13_unsupported_or_malformed_filters_answer_invalid_syntax() {
    let Some(ctx) = start("scim-13").await else {
        return;
    };
    for filter in [
        r#"title eq "admin""#,
        r#"emails[type eq "work"].value eq "x@y.z""#,
        "userName eq",
        r#"userName eq "unterminated"#,
        "userName blorp \"x\"",
        "(userName eq \"x\"",
        r#"name.givenName eq "Ada""#,
    ] {
        let (status, _, body) = call(
            &ctx.app,
            Method::GET,
            &format!("{API}/Users?filter={}", urlencoding(filter)),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{filter:?}: {body}");
        assert_scim_envelope(&body, 400, Some("invalidSyntax"));
    }
    // Malformed pagination values answer the same envelope.
    let (status, _, body) = call(
        &ctx.app,
        Method::GET,
        &format!("{API}/Users?count=many"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_scim_envelope(&body, 400, Some("invalidSyntax"));
}

fn urlencoding(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                String::from(byte as char)
            }
            b' ' => "%20".to_owned(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Replace (PUT)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scim_14_put_replaces_profile_and_honors_active() {
    let Some(ctx) = start("scim-14").await else {
        return;
    };
    let (_, _, created) = call(
        &ctx.app,
        Method::POST,
        &format!("{API}/Users"),
        Some(create_body("ada", "ada@example.com", "okta-1")),
    )
    .await;
    let id = created["id"].as_str().expect("id").to_owned();

    // Idempotent PUT: unchanged attributes change nothing.
    let (status, _, same) = call(
        &ctx.app,
        Method::PUT,
        &format!("{API}/Users/{id}"),
        Some(create_body("ada", "ada@example.com", "okta-1")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{same}");
    assert_eq!(same["name"]["formatted"], created["name"]["formatted"]);

    // Profile + anchor replace, and the active flag suspends in the same
    // round-trip.
    let (status, _, updated) = call(
        &ctx.app,
        Method::PUT,
        &format!("{API}/Users/{id}"),
        Some(json!({
            "schemas": [core_user()],
            "userName": "ada",
            "name": { "formatted": "Ada Lovelace" },
            "emails": [{ "value": "ada.new@example.com", "primary": true }],
            "externalId": "okta-1-renumbered",
            "active": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["emails"][0]["value"], json!("ada.new@example.com"));
    assert_eq!(updated["name"]["formatted"], json!("Ada Lovelace"));
    assert_eq!(updated["externalId"], json!("okta-1-renumbered"));
    assert_eq!(updated["active"], json!(false));

    // userName is immutable through SCIM.
    let (status, _, body) = call(
        &ctx.app,
        Method::PUT,
        &format!("{API}/Users/{id}"),
        Some(json!({ "userName": "ada-renamed", "emails": [{"value": "ada.new@example.com"}] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_scim_envelope(&body, 400, Some("invalidValue"));
}

#[tokio::test]
async fn scim_15_put_cannot_steal_a_live_email() {
    let Some(ctx) = start("scim-15").await else {
        return;
    };
    let (_, _, alice) = call(
        &ctx.app,
        Method::POST,
        &format!("{API}/Users"),
        Some(create_body("alice", "alice@example.com", "ext-a")),
    )
    .await;
    call(
        &ctx.app,
        Method::POST,
        &format!("{API}/Users"),
        Some(create_body("bob", "bob@example.com", "ext-b")),
    )
    .await;
    let alice_id = alice["id"].as_str().expect("id");
    let (status, _, body) = call(
        &ctx.app,
        Method::PUT,
        &format!("{API}/Users/{alice_id}"),
        Some(json!({ "emails": [{ "value": "bob@example.com", "primary": true }] })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_scim_envelope(&body, 409, Some("uniqueness"));
}

// ---------------------------------------------------------------------------
// Patch + suspension semantics
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scim_16_patch_active_forms_and_session_revocation() {
    let Some(ctx) = start("scim-16").await else {
        return;
    };
    // A provisioned user that also holds a live session: suspension must
    // revoke it (the platform's suspend contract).
    let session_user = ctx
        .store
        .create_user("session@example.com", "ada", "Ada", Role::Member)
        .await
        .expect("store user");
    sqlx::query(
        "INSERT INTO users (id, username, email, name, hashed_password, status, login_type) \
         VALUES ($1, 'ada', 'session@example.com', 'Ada', NULL, 'active', 'oidc')",
    )
    .bind(session_user.id)
    .execute(&ctx.pool)
    .await
    .expect("user row");
    sqlx::query("INSERT INTO organization_members (organization_id, user_id) VALUES ($1, $2)")
        .bind(ctx.default_org)
        .bind(session_user.id)
        .execute(&ctx.pool)
        .await
        .expect("membership");
    let token = ctx
        .auth
        .issue_session(&session_user, AuthMethod::Oidc, Amr::PWD, false)
        .await
        .expect("session")
        .token;
    let id = session_user.id.to_string();

    // Value-only patch form: {"op":"replace","value":{"active":false}}.
    let (status, _, patched) = call(
        &ctx.app,
        Method::PATCH,
        &format!("{API}/Users/{id}"),
        Some(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "replace", "value": { "active": false } }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["active"], json!(false));

    // Suspension revoked the live session and recorded the transition.
    let tokens = ctx
        .store
        .list_tokens_for_user(session_user.id)
        .await
        .expect("tokens");
    assert!(
        tokens.iter().all(|token| token.revoked_at.is_some()),
        "every session revoked on suspension"
    );
    let trail: i64 = sqlx::query(
        "SELECT count(*) AS n FROM user_status_changes WHERE user_id = $1 AND new_status = 'suspended'",
    )
    .bind(session_user.id)
    .fetch_one(&ctx.pool)
    .await
    .expect("trail")
    .get("n");
    assert!(trail >= 1);
    assert!(!token.is_empty());

    // Reactivation through the `path` form restores access state.
    let (status, _, reactivated) = call(
        &ctx.app,
        Method::PATCH,
        &format!("{API}/Users/{id}"),
        Some(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "replace", "path": "active", "value": "true" }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reactivated}");
    assert_eq!(reactivated["active"], json!(true));
}

#[tokio::test]
async fn scim_17_patch_rejects_bad_operations() {
    let Some(ctx) = start("scim-17").await else {
        return;
    };
    let (_, _, created) = call(
        &ctx.app,
        Method::POST,
        &format!("{API}/Users"),
        Some(create_body("ada", "ada@example.com", "okta-1")),
    )
    .await;
    let id = created["id"].as_str().expect("id").to_owned();
    let patch = |operations: Value, schemas: Option<Value>| {
        json!({
            "schemas": schemas.unwrap_or_else(|| json!(["urn:ietf:params:scim:api:messages:2.0:PatchOp"])),
            "Operations": operations
        })
    };

    // Missing Operations array.
    let (status, _, body) = call(
        &ctx.app,
        Method::PATCH,
        &format!("{API}/Users/{id}"),
        Some(json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_scim_envelope(&body, 400, Some("invalidSyntax"));

    // Unknown op verb.
    let (status, _, body) = call(
        &ctx.app,
        Method::PATCH,
        &format!("{API}/Users/{id}"),
        Some(patch(
            json!([{ "op": "multiply", "path": "active", "value": true }]),
            None,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_scim_envelope(&body, 400, Some("invalidSyntax"));

    // Foreign message schema.
    let (status, _, body) = call(
        &ctx.app,
        Method::PATCH,
        &format!("{API}/Users/{id}"),
        Some(patch(
            json!([{ "op": "replace", "path": "active", "value": false }]),
            Some(json!(["urn:example:PatchOp"])),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_scim_envelope(&body, 400, Some("invalidSyntax"));
}

// ---------------------------------------------------------------------------
// Delete (deprovision) and re-provision
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scim_18_delete_suspends_then_reprovision_adopts() {
    let Some(ctx) = start("scim-18").await else {
        return;
    };
    let (_, _, created) = call(
        &ctx.app,
        Method::POST,
        &format!("{API}/Users"),
        Some(create_body("ada", "ada@example.com", "okta-1")),
    )
    .await;
    let id = created["id"].as_str().expect("id").to_owned();

    let (status, _, _) = call(&ctx.app, Method::DELETE, &format!("{API}/Users/{id}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // The identity survives as suspended (never deleted).
    let row = sqlx::query(
        "SELECT status::text AS status, (deleted_at IS NULL) AS live FROM users WHERE id = $1",
    )
    .bind(Uuid::parse_str(&id).expect("id"))
    .fetch_one(&ctx.pool)
    .await
    .expect("user row");
    assert_eq!(row.get::<String, _>("status"), "suspended");
    assert!(row.get::<bool, _>("live"), "identity row is never deleted");
    let (status, _, fetched) =
        call(&ctx.app, Method::GET, &format!("{API}/Users/{id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetched["active"], json!(false));

    // Replayed DELETE stays 204.
    let (status, _, _) = call(&ctx.app, Method::DELETE, &format!("{API}/Users/{id}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Re-provisioning without the externalId (the IdP forgot the anchor)
    // adopts the suspended identity instead of conflicting.
    let (status, _, adopted) = call(
        &ctx.app,
        Method::POST,
        &format!("{API}/Users"),
        Some(json!({
            "userName": "ada",
            "emails": [{ "value": "ada@example.com", "primary": true }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{adopted}");
    assert_eq!(adopted["id"], json!(id), "same identity adopted");
    assert_eq!(
        adopted["active"],
        json!(true),
        "re-provisioning reactivated"
    );
}

// ---------------------------------------------------------------------------
// Discovery documents + routing fallback
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scim_19_service_provider_config_and_discovery() {
    let Some(ctx) = start("scim-19").await else {
        return;
    };
    let (status, _, config) = call(
        &ctx.app,
        Method::GET,
        &format!("{API}/ServiceProviderConfig"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{config}");
    assert_eq!(config["patch"]["supported"], json!(true));
    assert_eq!(config["bulk"]["supported"], json!(false));
    assert_eq!(config["filter"]["supported"], json!(true));
    assert_eq!(config["filter"]["maxResults"], json!(200));
    assert_eq!(config["changePassword"]["supported"], json!(false));
    assert_eq!(
        config["authenticationScheme"][0]["type"],
        json!("oauthbearertoken")
    );

    let (status, _, types) =
        call(&ctx.app, Method::GET, &format!("{API}/ResourceTypes"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(types.as_array().expect("array").len(), 1);
    assert_eq!(types[0]["id"], json!("User"));
    assert_eq!(types[0]["schema"], json!(core_user()));

    let (status, _, one) = call(
        &ctx.app,
        Method::GET,
        &format!("{API}/ResourceTypes/User"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(one["endpoint"], json!("/api/v1/scim/v2/Users"));
    let (status, _, body) = call(
        &ctx.app,
        Method::GET,
        &format!("{API}/ResourceTypes/Group"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_scim_envelope(&body, 404, None);

    let (status, _, schemas) = call(&ctx.app, Method::GET, &format!("{API}/Schemas"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(schemas.as_array().expect("array").len(), 1);
    let (status, _, schema) = call(
        &ctx.app,
        Method::GET,
        &format!("{API}/Schemas/{}", core_urn_escaped()),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{schema}");
    assert_eq!(schema["id"], json!(core_user()));

    // Bulk is declared unsupported with the spec's error shape.
    let (status, _, body) = call(
        &ctx.app,
        Method::POST,
        &format!("{API}/Bulk"),
        Some(json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:BulkRequest"]})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_scim_envelope(&body, 400, Some("invalidSyntax"));

    // Unknown paths under /scim answer the JSON 404, never the HTML fallback.
    let (status, _, body) = call(&ctx.app, Method::GET, &format!("{API}/Nope"), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_scim_envelope(&body, 404, None);
}

fn core_urn_escaped() -> String {
    urlencoding(core_user())
}

// ---------------------------------------------------------------------------
// Audit trail
// ---------------------------------------------------------------------------

async fn audit_rows(pool: &PgPool) -> Vec<sqlx::postgres::PgRow> {
    sqlx::query(
        "SELECT action, resource_type, organization_id, user_id \
         FROM audit_logs \
         WHERE additional_values->'additional_fields'->>'automatic_subsystem' = 'scim' \
         ORDER BY created_at, id",
    )
    .fetch_all(pool)
    .await
    .expect("audit rows")
}

#[tokio::test]
async fn scim_20_audit_trail_tags_the_scim_subsystem() {
    let Some(ctx) = start("scim-20").await else {
        return;
    };
    let (_, _, created) = call(
        &ctx.app,
        Method::POST,
        &format!("{API}/Users"),
        Some(create_body("ada", "ada@example.com", "okta-1")),
    )
    .await;
    let id = created["id"].as_str().expect("id").to_owned();
    call(&ctx.app, Method::DELETE, &format!("{API}/Users/{id}"), None).await;

    let rows = audit_rows(&ctx.pool).await;
    let actions: Vec<String> = rows.iter().map(|row| row.get("action")).collect();
    assert_eq!(actions, ["create", "write"], "create + deprovision audited");
    for row in &rows {
        // The provisioner is not a real user: the actor is the nil UUID.
        assert_eq!(row.get::<Uuid, _>("user_id"), Uuid::nil());
        assert_eq!(row.get::<String, _>("resource_type"), "user");
        assert_eq!(row.get::<Uuid, _>("organization_id"), ctx.default_org);
    }
    // Reads never audit.
    call(&ctx.app, Method::GET, &format!("{API}/Users"), None).await;
    assert_eq!(audit_rows(&ctx.pool).await.len(), rows.len());
}
