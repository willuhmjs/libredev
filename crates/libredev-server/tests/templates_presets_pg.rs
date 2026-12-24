//! Real-Postgres tests for the preset enumeration routes: the active-version
//! compatibility route `GET /templates/{template_id}/presets` (R3) and the
//! version-scoped route
//! `GET /templates/{template_id}/versions/{version_id}/presets`. Only the
//! requested version's presets are listed, in deterministic name order, with
//! the default flag and parameter values round-tripped through
//! `BuildParameter`, empty results for versions without presets, and
//! existence-hiding 404s matching the sibling template GETs. The version
//! route additionally pins the (template, version) binding — a version of
//! another template is a 404 — and rides the same template-read RBAC and
//! restricted-PAT ceilings as the active route.
//!
//! Same harness idiom as `prebuilds_pg.rs`: a fresh migrated database per
//! test, the prebuilds router (which owns the presets route) plus the
//! templates router (which owns the version parameter-schema route) served
//! over a loopback listener, and fixtures seeded through SQL.

use std::sync::Arc;

use axum::Router;
use http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind, resource_scope_entry,
};
use libredev_server::authn::tokens;
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::templates::{SqlTemplateStore, TemplateStoreHandle};
use serde_json::json;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use std::net::SocketAddr;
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
    /// Creator's `read` PAT allow-listed to the seeded template (the
    /// restricted-credential ceiling on template reads).
    pat_allowed: String,
    /// Creator's `read` PAT allow-listed to an unrelated id (the ceiling must
    /// intersect the creator floor and hide even existence).
    pat_foreign: String,
    template_id: Uuid,
    /// Version active at seed time (carries the two seeded presets).
    active_version_id: Uuid,
    /// Older version whose preset must stay invisible until activation.
    inactive_version_id: Uuid,
    /// Template whose active version has no presets at all.
    empty_template_id: Uuid,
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
        let (outsider_id, outsider_token) = seed_person(
            &auth_store,
            &auth,
            &pool,
            "outsider",
            "outsider@example.com",
        )
        .await;

        let organization_id = Uuid::now_v7();
        let other_org_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'primary'), ($2, 'other')")
            .bind(organization_id)
            .bind(other_org_id)
            .execute(&pool)
            .await
            .expect("seed organizations");
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(ada_id)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed ada membership");
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(outsider_id)
            .bind(other_org_id)
            .execute(&pool)
            .await
            .expect("seed outsider membership");

        // `dev`: two versions, the second active. Seeded out of alphabetical
        // order on purpose (versions oldest-first, preset `medium` before
        // `alpha`) so the assertions prove the server's ordering.
        let template_id = seed_template(&pool, organization_id, ada_id, "dev").await;
        let inactive_version_id =
            seed_version(&pool, organization_id, template_id, ada_id, "v1").await;
        let active_version_id =
            seed_version(&pool, organization_id, template_id, ada_id, "v2").await;
        sqlx::query("UPDATE templates SET active_version_id = $2 WHERE id = $1")
            .bind(template_id)
            .bind(active_version_id)
            .execute(&pool)
            .await
            .expect("activate v2");
        seed_preset(
            &pool,
            inactive_version_id,
            "v1-only",
            false,
            &[("region", "us-east-1")],
        )
        .await;
        seed_preset(
            &pool,
            active_version_id,
            "medium",
            true,
            &[("size", "m"), ("region", "eu-central-1")],
        )
        .await;
        seed_preset(&pool, active_version_id, "alpha", false, &[]).await;

        // `empty`: an active version with no presets.
        let empty_template_id = seed_template(&pool, organization_id, ada_id, "empty").await;
        let empty_version_id =
            seed_version(&pool, organization_id, empty_template_id, ada_id, "v1").await;
        sqlx::query("UPDATE templates SET active_version_id = $2 WHERE id = $1")
            .bind(empty_template_id)
            .bind(empty_version_id)
            .execute(&pool)
            .await
            .expect("activate empty version");

        // Scoped read PATs riding the creator's identity: one allow-listed to
        // the seeded template, one to an unrelated id. Reads need no plain
        // scope, but a resource allow-list still derives the intersection
        // ceiling (`authn::store::authorization_scope`).
        let pat_allowed = mint_read_pat(&auth, ada_id, template_id).await;
        let pat_foreign = mint_read_pat(&auth, ada_id, Uuid::now_v7()).await;

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        let store: TemplateStoreHandle = Arc::new(SqlTemplateStore::new(pool.clone()));
        let app = Router::new()
            .nest(
                "/api/v1",
                libredev_server::prebuilds::handlers::routes()
                    .layer(AddExtensionLayer::new(auth.clone())),
            )
            .nest(
                "/api/v1",
                libredev_server::templates::templates_routes()
                    .layer(AddExtensionLayer::new(store))
                    .layer(AddExtensionLayer::new(auth)),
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
            pat_allowed,
            pat_foreign,
            template_id,
            active_version_id,
            inactive_version_id,
            empty_template_id,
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

    async fn get(&self, token: &str, template_id: Uuid) -> (StatusCode, serde_json::Value) {
        let response = reqwest::Client::new()
            .get(format!(
                "http://{}/api/v1/templates/{template_id}/presets",
                self.addr
            ))
            .bearer_auth(token)
            .send()
            .await
            .expect("request");
        let status = response.status();
        let value = response.json().await.unwrap_or(serde_json::Value::Null);
        (status, value)
    }

    async fn get_raw(&self, token: &str, path: &str) -> (StatusCode, serde_json::Value) {
        let response = reqwest::Client::new()
            .get(format!("http://{}{path}", self.addr))
            .bearer_auth(token)
            .send()
            .await
            .expect("request");
        let status = response.status();
        let value = response.json().await.unwrap_or(serde_json::Value::Null);
        (status, value)
    }
}

/// Mint a `read`-scoped PAT for `user_id`, allow-listed to one concrete
/// resource id (the intersection ceiling under test).
async fn mint_read_pat(auth: &AuthService, user_id: Uuid, allowed: Uuid) -> String {
    let (id, secret, token) = tokens::mint("pat").expect("mint PAT");
    let hashed_secret = auth.tokens().hash_secret(&secret).expect("hash PAT");
    auth.store()
        .create_token(
            &id,
            NewToken {
                user_id,
                kind: TokenKind::Pat,
                hashed_secret,
                scopes: vec!["read".to_owned(), resource_scope_entry(allowed)],
                name: format!("preset-read-{id}"),
                lifetime_secs: 3600,
                absolute_lifetime_secs: None,
                auth_method: AuthMethod::Token,
                amr: Amr::empty(),
                pending_mfa: false,
                csrf_token: None,
            },
        )
        .await
        .expect("store PAT");
    token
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
    sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')")
        .bind(user.id)
        .bind(username)
        .bind(email)
        .execute(pool)
        .await
        .expect("seed user");
    (user.id, issued.token)
}

/// Template with no active version yet; versions attach through
/// [`seed_version`].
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

/// A version with a completed import job (the shape activation reads).
async fn seed_version(
    pool: &PgPool,
    organization_id: Uuid,
    template_id: Uuid,
    creator_id: Uuid,
    name: &str,
) -> Uuid {
    let version_id = Uuid::now_v7();
    let import_job_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO provisioner_jobs
             (id, organization_id, initiator_id, job_type, provisioner, input, completed_at)
         VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}'::jsonb, now())",
    )
    .bind(import_job_id)
    .bind(organization_id)
    .bind(creator_id)
    .execute(pool)
    .await
    .expect("seed import job");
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

async fn seed_preset(
    pool: &PgPool,
    version_id: Uuid,
    name: &str,
    is_default: bool,
    parameters: &[(&str, &str)],
) {
    let preset_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO template_presets
             (id, template_version_id, name, description, icon, is_default)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(preset_id)
    .bind(version_id)
    .bind(name)
    .bind(format!("preset {name}"))
    .bind("/icon.png")
    .bind(is_default)
    .execute(pool)
    .await
    .expect("seed preset");
    for (pname, pvalue) in parameters {
        sqlx::query(
            "INSERT INTO template_preset_parameters (preset_id, name, value)
             VALUES ($1, $2, $3)",
        )
        .bind(preset_id)
        .bind(pname)
        .bind(pvalue)
        .execute(pool)
        .await
        .expect("seed preset parameter");
    }
}

// ---------------------------------------------------------------------------
// Enumeration
// ---------------------------------------------------------------------------

/// The list carries exactly the active version's presets, ordered by name
/// regardless of seed order, with the single default flag, parameter values
/// round-tripped as `BuildParameter` name/value pairs (name-ordered), and
/// `updated_at` mirroring `created_at` (the table has no update column).
/// An active-version switch re-points the enumeration; a version without
/// presets lists empty; unknown and malformed template ids hide existence.
#[tokio::test]
async fn presets_enumerate_active_version_in_order() {
    let Some(fix) = Fix::start("tpl-presets-list").await else {
        return;
    };
    let (status, body) = fix.get(&fix.ada_token, fix.template_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let presets = body.as_array().expect("preset array");
    assert_eq!(presets.len(), 2, "only the active version lists: {body}");
    assert_eq!(presets[0]["name"], json!("alpha"));
    assert_eq!(presets[1]["name"], json!("medium"));
    for preset in presets {
        let name = preset["name"].as_str().expect("preset name");
        assert_eq!(
            preset["template_version_id"],
            json!(fix.active_version_id.to_string())
        );
        assert_eq!(preset["description"], json!(format!("preset {name}")));
        assert_eq!(preset["icon"], json!("/icon.png"));
        assert_eq!(preset["created_at"], preset["updated_at"]);
    }
    assert_eq!(presets[0]["is_default"], json!(false));
    assert_eq!(presets[0]["default_values"], json!([]));
    assert_eq!(presets[1]["is_default"], json!(true));
    assert_eq!(
        presets[1]["default_values"],
        json!([
            { "name": "region", "value": "eu-central-1" },
            { "name": "size", "value": "m" },
        ])
    );

    // A template whose active version has no presets lists empty, 200.
    let (status, body) = fix.get(&fix.ada_token, fix.empty_template_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!([]));

    // Switching the active version switches the enumeration.
    sqlx::query("UPDATE templates SET active_version_id = $2 WHERE id = $1")
        .bind(fix.template_id)
        .bind(fix.inactive_version_id)
        .execute(&fix.pool)
        .await
        .expect("activate v1");
    let (status, body) = fix.get(&fix.ada_token, fix.template_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let presets = body.as_array().expect("preset array");
    assert_eq!(presets.len(), 1);
    assert_eq!(presets[0]["name"], json!("v1-only"));
    assert_eq!(
        presets[0]["template_version_id"],
        json!(fix.inactive_version_id.to_string())
    );
    assert_eq!(
        presets[0]["default_values"],
        json!([{ "name": "region", "value": "us-east-1" }])
    );

    // Unknown ids and non-UUID segments are 404, not 500/400.
    let (status, body) = fix.get(&fix.ada_token, Uuid::now_v7()).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], json!("NOT_FOUND"));
    let (status, _) = fix
        .get_raw(&fix.ada_token, "/api/v1/templates/not-a-uuid/presets")
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    fix.finish().await;
}

/// A member of another organization gets the same 404 the sibling template
/// GETs answer: existence outside the caller's organization is not
/// disclosed.
#[tokio::test]
async fn presets_hide_foreign_organization_templates() {
    let Some(fix) = Fix::start("tpl-presets-isolation").await else {
        return;
    };
    let (status, body) = fix.get(&fix.outsider_token, fix.template_id).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], json!("NOT_FOUND"));
    fix.finish().await;
}

/// Presets never cross templates: a sibling template in the same organization
/// with its own default preset changes neither listing, and the enumeration
/// is strictly keyed by each template's active version.
#[tokio::test]
async fn presets_do_not_leak_between_templates_of_one_organization() {
    let Some(fix) = Fix::start("tpl-presets-templates").await else {
        return;
    };
    let (organization_id, creator_id): (Uuid, Uuid) =
        sqlx::query_as("SELECT organization_id, created_by FROM templates WHERE id = $1")
            .bind(fix.template_id)
            .fetch_one(&fix.pool)
            .await
            .expect("template owner facts");

    let sibling_id = seed_template(&fix.pool, organization_id, creator_id, "sibling").await;
    let sibling_version =
        seed_version(&fix.pool, organization_id, sibling_id, creator_id, "v1").await;
    sqlx::query("UPDATE templates SET active_version_id = $2 WHERE id = $1")
        .bind(sibling_id)
        .bind(sibling_version)
        .execute(&fix.pool)
        .await
        .expect("activate sibling version");
    seed_preset(
        &fix.pool,
        sibling_version,
        "sibling-default",
        true,
        &[("size", "xl")],
    )
    .await;

    // The original template still lists only its own two presets.
    let (status, body) = fix.get(&fix.ada_token, fix.template_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let names: Vec<&str> = body
        .as_array()
        .expect("preset array")
        .iter()
        .map(|preset| preset["name"].as_str().expect("preset name"))
        .collect();
    assert_eq!(names, vec!["alpha", "medium"], "{body}");
    for preset in body.as_array().expect("array") {
        assert_eq!(
            preset["template_version_id"],
            json!(fix.active_version_id.to_string())
        );
    }

    // The sibling lists only its own; the shared default flag is per version.
    let (status, body) = fix.get(&fix.ada_token, sibling_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let presets = body.as_array().expect("preset array");
    assert_eq!(presets.len(), 1, "{body}");
    assert_eq!(presets[0]["name"], json!("sibling-default"));
    assert_eq!(presets[0]["is_default"], json!(true));
    assert_eq!(
        presets[0]["template_version_id"],
        json!(sibling_version.to_string())
    );
    assert_eq!(
        presets[0]["default_values"],
        json!([{ "name": "size", "value": "xl" }])
    );

    fix.finish().await;
}

// ---------------------------------------------------------------------------
// Rich parameter schema
// ---------------------------------------------------------------------------

/// The creation-form surface: display-ordered `{ name, schema }` documents,
/// empty list for schema-less versions, `default` stripped from sensitive
/// parameters, and 404s (not 403s) for versions outside the caller's view or
/// outside the named template.
#[tokio::test]
async fn version_parameters_prompt_creation_forms() {
    let Some(fix) = Fix::start("tpl-version-parameters").await else {
        return;
    };
    for (name, schema, order) in [
        (
            "size",
            json!({"type": "string", "default": "m",
                   "x-libredev": {"options": [{"value": "m", "name": "Medium"}]}}),
            1,
        ),
        (
            "image",
            json!({"type": "string", "default": "ubuntu:24.04"}),
            0,
        ),
        (
            "token",
            json!({"type": "string", "default": "declared-secret",
                   "x-libredev": {"sensitive": true, "form": "password"}}),
            2,
        ),
    ] {
        sqlx::query(
            "INSERT INTO template_version_parameters
                 (template_version_id, name, schema, display_order)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(fix.active_version_id)
        .bind(name)
        .bind(schema)
        .bind(order)
        .execute(&fix.pool)
        .await
        .expect("seed parameter schema");
    }

    let (status, body) = fix
        .get_raw(
            &fix.ada_token,
            &format!(
                "/api/v1/templates/{}/versions/{}/parameters",
                fix.template_id, fix.active_version_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let parameters = body.as_array().expect("parameter array");
    assert_eq!(
        parameters
            .iter()
            .map(|p| p["name"].as_str().expect("name"))
            .collect::<Vec<_>>(),
        vec!["image", "size", "token"],
        "display order then name"
    );
    assert_eq!(parameters[0]["schema"]["default"], json!("ubuntu:24.04"));
    assert_eq!(
        parameters[1]["schema"]["x-libredev"]["options"][0]["name"],
        json!("Medium")
    );
    assert_eq!(
        parameters[2]["schema"].get("default"),
        None,
        "sensitive defaults never ship: {}",
        parameters[2]
    );
    assert_eq!(
        parameters[2]["schema"]["x-libredev"]["sensitive"],
        json!(true)
    );

    // A version without rich parameters answers an empty list.
    let (status, body) = fix
        .get_raw(
            &fix.ada_token,
            &format!(
                "/api/v1/templates/{}/versions/{}/parameters",
                fix.template_id, fix.inactive_version_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!([]));

    // A version of another template under the same token is a 404: the route
    // is keyed by (template, version) membership, not the raw version id.
    let (status, body) = fix
        .get_raw(
            &fix.ada_token,
            &format!(
                "/api/v1/templates/{}/versions/{}/parameters",
                fix.empty_template_id, fix.active_version_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // Outside the organization (and unknown/malformed ids) hide existence.
    let (status, _) = fix
        .get_raw(
            &fix.outsider_token,
            &format!(
                "/api/v1/templates/{}/versions/{}/parameters",
                fix.template_id, fix.active_version_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = fix
        .get_raw(
            &fix.ada_token,
            &format!(
                "/api/v1/templates/{}/versions/nope/parameters",
                fix.template_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    fix.finish().await;
}

// ---------------------------------------------------------------------------
// Version-scoped preset enumeration
// ---------------------------------------------------------------------------

async fn organization_of(fix: &Fix, template_id: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT organization_id FROM templates WHERE id = $1")
        .bind(template_id)
        .fetch_one(&fix.pool)
        .await
        .expect("template organization")
}

async fn creator_of(fix: &Fix, template_id: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT created_by FROM templates WHERE id = $1")
        .bind(template_id)
        .fetch_one(&fix.pool)
        .await
        .expect("template creator")
}

/// The nested route lists any bound version's own presets: the active
/// version's listing matches the compatibility route exactly, an older
/// (inactive) version lists exactly its own presets — proving cross-version
/// isolation and enabling pinned-version pickers — and a bound version
/// without presets answers the empty array. Foreign pairs, unknown ids, and
/// malformed ids all hide existence.
#[tokio::test]
async fn version_presets_enumerate_any_bound_version() {
    let Some(fix) = Fix::start("tpl-presets-versions").await else {
        return;
    };
    let route = |version: Uuid| {
        format!(
            "/api/v1/templates/{}/versions/{}/presets",
            fix.template_id, version
        )
    };

    // The active version through the version route equals the compatibility
    // route's listing (name order, default flag, parameter pins).
    let (status, active_body) = fix.get(&fix.ada_token, fix.template_id).await;
    assert_eq!(status, StatusCode::OK, "{active_body}");
    let (status, version_body) = fix
        .get_raw(&fix.ada_token, &route(fix.active_version_id))
        .await;
    assert_eq!(status, StatusCode::OK, "{version_body}");
    assert_eq!(version_body, active_body, "routes agree on the active version");

    // The older, inactive version lists only its own preset: nothing from
    // the active version leaks down, and vice versa.
    let (status, body) = fix
        .get_raw(&fix.ada_token, &route(fix.inactive_version_id))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let presets = body.as_array().expect("preset array");
    assert_eq!(presets.len(), 1, "cross-version isolation: {body}");
    assert_eq!(presets[0]["name"], json!("v1-only"));
    assert_eq!(
        presets[0]["template_version_id"],
        json!(fix.inactive_version_id.to_string())
    );
    assert_eq!(presets[0]["is_default"], json!(false));
    assert_eq!(
        presets[0]["default_values"],
        json!([{ "name": "region", "value": "us-east-1" }])
    );

    // A bound version without presets — old pinned versions included — is a
    // 200 with the empty array, never a conflict or 404.
    let organization_id = organization_of(&fix, fix.template_id).await;
    let creator_id = creator_of(&fix, fix.template_id).await;
    let empty_preset_version =
        seed_version(&fix.pool, organization_id, fix.template_id, creator_id, "v3-bare").await;
    let (status, body) = fix
        .get_raw(&fix.ada_token, &route(empty_preset_version))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!([]));

    // A version that exists but belongs to ANOTHER template is a 404: the
    // route keys on the (template, version) pair, never the raw version id.
    let (status, body) = fix
        .get_raw(
            &fix.ada_token,
            &format!(
                "/api/v1/templates/{}/versions/{}/presets",
                fix.empty_template_id, fix.active_version_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "foreign pair: {body}");
    assert_eq!(body["code"], json!("NOT_FOUND"));

    // Unknown template, unknown version, and malformed segments hide
    // existence exactly like the sibling reads.
    let (status, _) = fix
        .get_raw(
            &fix.ada_token,
            &format!(
                "/api/v1/templates/{}/versions/{}/presets",
                Uuid::now_v7(),
                fix.active_version_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = fix.get_raw(&fix.ada_token, &route(Uuid::now_v7())).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = fix
        .get_raw(
            &fix.ada_token,
            &format!("/api/v1/templates/{}/versions/nope/presets", fix.template_id),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Outside the organization the version route answers the same 404 as the
    // active route: existence is hidden before any version lookup matters.
    let (status, _) = fix
        .get_raw(&fix.outsider_token, &route(fix.active_version_id))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Sibling isolation: a preset seeded on a sibling template's version
    // never joins this template's version listing, and the sibling version
    // itself stays foreign to `dev` even though both are readable by ada.
    let sibling_organization = organization_of(&fix, fix.empty_template_id).await;
    let sibling_creator = creator_of(&fix, fix.empty_template_id).await;
    let sibling_id = seed_template(&fix.pool, sibling_organization, sibling_creator, "sibling2").await;
    let sibling_version =
        seed_version(&fix.pool, sibling_organization, sibling_id, sibling_creator, "v1").await;
    seed_preset(
        &fix.pool,
        sibling_version,
        "sibling-only",
        false,
        &[("size", "xl")],
    )
    .await;
    let (status, body) = fix
        .get_raw(&fix.ada_token, &route(fix.inactive_version_id))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let names: Vec<&str> = body
        .as_array()
        .expect("array")
        .iter()
        .map(|preset| preset["name"].as_str().expect("name"))
        .collect();
    assert_eq!(names, vec!["v1-only"], "{body}");
    let (status, _) = fix.get_raw(&fix.ada_token, &route(sibling_version)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    fix.finish().await;
}

/// Restricted PATs ride the same ceilings on the version route as on the
/// active route: an allow-list covering the template reads both routes
/// (compatibility preserved for scoped credentials); an allow-list pinned to
/// an unrelated id is rejected with the existence-hiding 404 on both routes,
/// intersecting even the creator floor.
#[tokio::test]
async fn version_presets_respect_restricted_read_pats() {
    let Some(fix) = Fix::start("tpl-presets-versions-pat").await else {
        return;
    };
    let route = format!(
        "/api/v1/templates/{}/versions/{}/presets",
        fix.template_id, fix.inactive_version_id
    );

    let (status, body) = fix.get_raw(&fix.pat_allowed, &route).await;
    assert_eq!(status, StatusCode::OK, "allow-listed PAT reads: {body}");
    let presets = body.as_array().expect("preset array");
    assert_eq!(presets.len(), 1);
    assert_eq!(presets[0]["name"], json!("v1-only"));

    let (status, body) = fix
        .get_raw(
            &fix.pat_allowed,
            &format!("/api/v1/templates/{}/presets", fix.template_id),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "allow-listed PAT reads the active route: {body}"
    );
    assert_eq!(body.as_array().expect("array").len(), 2);

    let (status, body) = fix.get_raw(&fix.pat_foreign, &route).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "foreign-allow-list PAT: {body}"
    );
    assert_eq!(body["code"], json!("NOT_FOUND"));

    let (status, _) = fix
        .get_raw(
            &fix.pat_foreign,
            &format!("/api/v1/templates/{}/presets", fix.template_id),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    fix.finish().await;
}
