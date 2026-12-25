//! Real-Postgres HTTP contracts for `GET /builds/{buildId}/secrets`.
//!
//! These tests are written for the owning validation lane; this write-only
//! gate did not execute them. They cover workspace owner/ACL-reader success,
//! anonymous/member/cross-organization/scope denial, identity and unknown-build
//! behavior, empty lists, and explicit plaintext/ciphertext non-disclosure.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use http::StatusCode;
use libredev_crypto::envelope::Keyring;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind, resource_scope_entry,
};
use libredev_server::authn::tokens;
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::secrets::{DeliveryPolicy, SecretsBudgets, SecretsService};
use libredev_server::{builds, workspaces};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const ROOT_KEY: [u8; 32] = [0x48; 32];
const PLAINTEXT_CANARY: &str = "build-secret-plaintext-canary-9f27c4";
const SECRET_NAME: &str = "API_TOKEN";
const SECRET_ENV: &str = "API_TOKEN_ENV";

#[derive(Clone)]
struct Actor {
    id: Uuid,
    token: String,
}

struct Reply {
    status: StatusCode,
    body: Value,
    raw: String,
    cache_control: Option<String>,
}

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    auth: AuthService,
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    template_id: Uuid,
    owner: Actor,
    reader: Actor,
    member: Actor,
    outsider: Actor,
}

impl Fixture {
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
            .max_connections(12)
            .connect(&fresh.url)
            .await
            .expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());

        let organization_id = Uuid::now_v7();
        let other_organization_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'primary'), ($2, 'other')")
            .bind(organization_id)
            .bind(other_organization_id)
            .execute(&pool)
            .await
            .expect("seed organizations");

        let config = libredev_config::Deployment {
            access_url: Some(url::Url::parse("http://build-secrets.test/").expect("access url")),
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let owner = seed_person(
            &auth_store,
            &auth,
            &pool,
            "owner",
            &[organization_id],
        )
        .await;
        let reader = seed_person(
            &auth_store,
            &auth,
            &pool,
            "reader",
            &[organization_id],
        )
        .await;
        let member = seed_person(
            &auth_store,
            &auth,
            &pool,
            "member",
            &[organization_id],
        )
        .await;
        let outsider = seed_person(
            &auth_store,
            &auth,
            &pool,
            "outsider",
            &[other_organization_id],
        )
        .await;

        let template_id = Uuid::now_v7();
        let version_id = Uuid::now_v7();
        let import_job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  workspace_tags, completed_at)
             VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}'::jsonb,
                     '{}'::jsonb, now())",
        )
        .bind(import_job_id)
        .bind(organization_id)
        .bind(owner.id)
        .execute(&pool)
        .await
        .expect("seed import job");
        let file_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO files (id, hash, created_by, mimetype, data, kind)
             VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
        )
        .bind(file_id)
        .bind(format!("seed-{version_id}"))
        .bind(owner.id)
        .bind(b"seed-source-archive".to_vec())
        .execute(&pool)
        .await
        .expect("seed source file");
        sqlx::query(
            "INSERT INTO template_versions
                 (id, template_id, organization_id, name, created_by, import_job_id,
                  source_file_id)
             VALUES ($1, $2, $3, 'v1', $4, $5, $6)",
        )
        .bind(version_id)
        .bind(template_id)
        .bind(organization_id)
        .bind(owner.id)
        .bind(import_job_id)
        .bind(file_id)
        .execute(&pool)
        .await
        .expect("seed version");
        sqlx::query(
            "INSERT INTO templates
                 (id, organization_id, name, provisioner, active_version_id, created_by)
             VALUES ($1, $2, 'dev', 'terraform', $3, $4)",
        )
        .bind(template_id)
        .bind(organization_id)
        .bind(version_id)
        .bind(owner.id)
        .execute(&pool)
        .await
        .expect("seed template");

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        state.secrets = Some(Arc::new(SecretsService::new(
            pool.clone(),
            Keyring::new(1, ROOT_KEY),
            SecretsBudgets::default(),
            DeliveryPolicy::default(),
        )));
        let app = Router::new()
            .nest(
                "/api/v1",
                workspaces::routes()
                    .merge(builds::routes())
                    .layer(AddExtensionLayer::new(auth.clone()))
                    .with_state(state.clone()),
            )
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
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
            auth,
            addr,
            server,
            template_id,
            owner,
            reader,
            member,
            outsider,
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

    async fn request(
        &self,
        actor: Option<&Actor>,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Reply {
        let mut request = reqwest::Client::new().request(
            method,
            format!("http://{}{path}", self.addr),
        );
        if let Some(actor) = actor {
            request = request.bearer_auth(&actor.token);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("request");
        let status = response.status();
        let cache_control = response
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let raw = response.text().await.expect("response body");
        let body = serde_json::from_str(&raw).unwrap_or(Value::Null);
        Reply {
            status,
            body,
            raw,
            cache_control,
        }
    }

    async fn get(&self, actor: Option<&Actor>, path: &str) -> Reply {
        self.request(actor, reqwest::Method::GET, path, None)
            .await
    }

    async fn create_workspace(&self, name: &str, secrets: Value) -> Value {
        let reply = self
            .request(
                Some(&self.owner),
                reqwest::Method::POST,
                "/api/v1/workspaces",
                Some(json!({
                    "name": name,
                    "template_id": self.template_id,
                    "secrets": secrets,
                })),
            )
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.raw);
        reply.body
    }

    async fn set_read_acl(&self, workspace: Uuid, actor: &Actor) {
        sqlx::query("UPDATE workspaces SET user_acl = $2, group_acl = '{}'::jsonb WHERE id = $1")
            .bind(workspace)
            .bind(json!({ actor.id.to_string(): ["read"] }))
            .execute(&self.pool)
            .await
            .expect("set reader ACL");
    }

    async fn pat(&self, actor: &Actor, scopes: &[&str], allowed_resources: &[Uuid]) -> Actor {
        let (id, secret, token) = tokens::mint("pat").expect("mint PAT");
        let hashed_secret = self.auth.tokens().hash_secret(&secret).expect("hash PAT");
        let mut canonical_scopes = scopes
            .iter()
            .map(|scope| (*scope).to_owned())
            .collect::<Vec<_>>();
        canonical_scopes.extend(allowed_resources.iter().map(|id| resource_scope_entry(*id)));
        self.auth
            .store()
            .create_token(
                &id,
                NewToken {
                    user_id: actor.id,
                    kind: TokenKind::Pat,
                    hashed_secret,
                    scopes: canonical_scopes,
                    name: format!("build-secret-read-{id}"),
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
        Actor {
            id: actor.id,
            token,
        }
    }

    async fn stored_ciphertext(&self, build: Uuid) -> String {
        sqlx::query_scalar("SELECT value FROM workspace_secrets WHERE workspace_build_id = $1")
            .bind(build)
            .fetch_one(&self.pool)
            .await
            .expect("stored ciphertext")
    }
}

async fn seed_person(
    auth_store: &Arc<InMemoryAuthStore>,
    auth: &AuthService,
    pool: &PgPool,
    username: &str,
    organizations: &[Uuid],
) -> Actor {
    let user = auth_store
        .create_user(
            &format!("{username}@example.com"),
            username,
            "not-a-password-hash",
            Role::Member,
        )
        .await
        .expect("create auth user");
    let issued = auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue session");
    sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')")
        .bind(user.id)
        .bind(username)
        .bind(format!("{username}@example.com"))
        .execute(pool)
        .await
        .expect("seed user");
    for organization in organizations {
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(user.id)
            .bind(organization)
            .execute(pool)
            .await
            .expect("seed membership");
    }
    Actor {
        id: user.id,
        token: issued.token,
    }
}

fn workspace_id(created: &Value) -> Uuid {
    Uuid::parse_str(created["id"].as_str().expect("workspace id")).expect("workspace uuid")
}

fn build_id(created: &Value) -> Uuid {
    Uuid::parse_str(created["latest_build"]["id"].as_str().expect("build id"))
        .expect("build uuid")
}

fn secret_path(build: Uuid) -> String {
    format!("/api/v1/builds/{build}/secrets")
}

fn secret_input() -> Value {
    json!([{
        "name": SECRET_NAME,
        "value": PLAINTEXT_CANARY,
        "env_name": SECRET_ENV,
        "file_path": "",
        "ephemeral": false
    }])
}

fn assert_no_value_material(reply: &Reply, ciphertext: &str) {
    for canary in [PLAINTEXT_CANARY, ciphertext] {
        assert!(
            !reply.raw.contains(canary),
            "response disclosed secret value material: {}",
            reply.raw
        );
    }
}

fn assert_no_secret_material(reply: &Reply, ciphertext: &str) {
    assert_no_value_material(reply, ciphertext);
    for metadata_canary in [SECRET_NAME, SECRET_ENV] {
        assert!(
            !reply.raw.contains(metadata_canary),
            "denial disclosed secret metadata: {}",
            reply.raw
        );
    }
}

#[tokio::test]
async fn owner_and_acl_reader_receive_only_approved_value_free_metadata() {
    let Some(f) = Fixture::start("build_secret_read_owner_reader").await else {
        return;
    };
    let created = f.create_workspace("private", secret_input()).await;
    let workspace = workspace_id(&created);
    let build = build_id(&created);
    f.set_read_acl(workspace, &f.reader).await;
    let ciphertext = f.stored_ciphertext(build).await;
    assert!(ciphertext.starts_with("ldv1."));
    assert!(!ciphertext.contains(PLAINTEXT_CANARY));

    for actor in [&f.owner, &f.reader] {
        let reply = f.get(Some(actor), &secret_path(build)).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.raw);
        assert_eq!(reply.cache_control.as_deref(), Some("no-store"));
        let rows = reply.body.as_array().expect("metadata array");
        assert_eq!(rows.len(), 1);
        let row = rows[0].as_object().expect("metadata object");
        let mut keys = row.keys().map(String::as_str).collect::<Vec<_>>();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "cleared",
                "created_at",
                "env_name",
                "ephemeral",
                "file_path",
                "id",
                "name",
                "source",
                "workspace_build_id",
                "workspace_id",
            ]
        );
        for forbidden in [
            "value",
            "plaintext",
            "ciphertext",
            "encrypted_value",
            "key_version",
            "stored",
            "stored_text",
        ] {
            assert!(!row.contains_key(forbidden), "leaked field {forbidden}");
        }
        assert_eq!(rows[0]["workspace_id"], json!(workspace));
        assert_eq!(rows[0]["workspace_build_id"], json!(build));
        assert_eq!(rows[0]["name"], SECRET_NAME);
        assert_eq!(rows[0]["env_name"], SECRET_ENV);
        assert_eq!(rows[0]["source"], "request");
        assert_eq!(rows[0]["cleared"], false);
        assert_no_value_material(&reply, &ciphertext);
    }
    f.finish().await;
}

#[tokio::test]
async fn anonymous_member_outsider_and_out_of_scope_credentials_are_denied() {
    let Some(f) = Fixture::start("build_secret_read_denials").await else {
        return;
    };
    let created = f.create_workspace("private", secret_input()).await;
    let build = build_id(&created);
    let ciphertext = f.stored_ciphertext(build).await;
    let path = secret_path(build);

    let anonymous = f.get(None, &path).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_no_secret_material(&anonymous, &ciphertext);

    for actor in [&f.member, &f.outsider] {
        let reply = f.get(Some(actor), &path).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{}", reply.raw);
        assert_no_secret_material(&reply, &ciphertext);
    }

    let wrong_scope = f.pat(&f.owner, &["workspace:update"], &[]).await;
    let reply = f.get(Some(&wrong_scope), &path).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.raw);
    assert_no_secret_material(&reply, &ciphertext);

    let wrong_resource = f.pat(&f.owner, &["read"], &[f.template_id]).await;
    let reply = f.get(Some(&wrong_resource), &path).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND, "{}", reply.raw);
    assert_no_secret_material(&reply, &ciphertext);
    f.finish().await;
}

#[tokio::test]
async fn wrong_workspace_organization_and_unknown_build_hide_while_empty_list_is_success() {
    let Some(f) = Fixture::start("build_secret_read_identities").await else {
        return;
    };
    let first = f.create_workspace("first", secret_input()).await;
    let first_workspace = workspace_id(&first);
    let first_build = build_id(&first);
    let second = f.create_workspace("second", json!([])).await;
    let second_build = build_id(&second);
    f.set_read_acl(first_workspace, &f.reader).await;
    let ciphertext = f.stored_ciphertext(first_build).await;

    // The reader can read only the first workspace, not another build in the
    // same organization. Organization membership alone grants nothing.
    let wrong_workspace = f.get(Some(&f.reader), &secret_path(second_build)).await;
    assert_eq!(wrong_workspace.status, StatusCode::NOT_FOUND);
    assert_no_secret_material(&wrong_workspace, &ciphertext);

    let wrong_organization = f.get(Some(&f.outsider), &secret_path(first_build)).await;
    assert_eq!(wrong_organization.status, StatusCode::NOT_FOUND);
    assert_no_secret_material(&wrong_organization, &ciphertext);

    let unknown = f.get(Some(&f.owner), &secret_path(Uuid::now_v7())).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_no_secret_material(&unknown, &ciphertext);

    let empty = f.get(Some(&f.owner), &secret_path(second_build)).await;
    assert_eq!(empty.status, StatusCode::OK, "{}", empty.raw);
    assert_eq!(empty.body, json!([]));
    assert_eq!(empty.cache_control.as_deref(), Some("no-store"));
    assert_no_secret_material(&empty, &ciphertext);
    f.finish().await;
}
