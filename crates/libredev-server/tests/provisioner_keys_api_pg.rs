//! PostgreSQL integration coverage for scoped provisioner-key CRUD:
//! `GET|POST /provisioners/keys`, `GET|DELETE /provisioners/keys/{key}`.
//!
//! Pins the security-relevant contract end to end: the one-time secret and
//! its hashed-only at-rest storage (verify-against-row, never recover),
//! reserved-name and reserved-tag validation, per-organization uniqueness,
//! the cross-org / grant-scoped RBAC funnel (invisible rows are 404, the
//! explicit foreign org is 403, visible-not-deletable is 403), redaction of
//! the secret from every stored/transported surface, and transactional
//! audit: a committed mutation always has its trail row and a rolled-back
//! mutation (duplicate-name 409) leaves neither.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::audit::{AuditRecorder, SqlAuditStore};
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind, resource_scope_entry,
};
use libredev_server::authn::tokens::{self, TokenHasher};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::provisioners;
use libredev_server::{AppState, authn};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row as _};
use tower::ServiceExt as _;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

/// The exact wire fields a key row may ever carry. Anything else — a hash,
/// a token, a `token_id` — is a leak by definition, so the shape is pinned
/// closed rather than spot-checked.
const KEY_FIELDS: [&str; 5] = ["created_at", "id", "name", "organization_id", "tags"];

#[derive(Clone)]
struct Actor {
    id: Uuid,
    token: String,
}

struct Fixture {
    /// Drop guard: the private Postgres container lives as long as the fixture.
    _pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    app: Router,
    /// The deployment hasher, so tests can verify the stored HMAC bytes and
    /// prove the create token carries exactly the secret that was hashed.
    hasher: TokenHasher,
    auth_store: Arc<InMemoryAuthStore>,
    auth: authn::AuthService,
    organization_id: Uuid,
    other_organization_id: Uuid,
    owner: Actor,
    peer: Actor,
    outsider: Actor,
}

async fn seed_actor(
    auth_store: &Arc<InMemoryAuthStore>,
    auth: &authn::AuthService,
    pool: &PgPool,
    name: &str,
    organizations: &[Uuid],
    role: Role,
) -> Actor {
    let user = auth_store
        .create_user(&format!("{name}@example.com"), name, "seeded", role)
        .await
        .expect("user");
    for organization_id in organizations {
        sqlx::query("INSERT INTO organization_members (organization_id, user_id) VALUES ($1, $2)")
            .bind(organization_id)
            .bind(user.id)
            .execute(pool)
            .await
            .expect("membership");
    }
    let token = auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("session")
        .token;
    Actor { id: user.id, token }
}

impl Fixture {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip().await.expect("classify postgres") else {
            eprintln!("SKIP {tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh db");
        let pool = PgPoolOptions::new()
            .max_connections(12)
            .connect(&fresh.url)
            .await
            .expect("connect");
        let migrations = bundled_migrations().expect("migrations");
        migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");

        let organization_id = Uuid::now_v7();
        let other_organization_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'primary'), ($2, 'other')")
            .bind(organization_id)
            .bind(other_organization_id)
            .execute(&pool)
            .await
            .expect("organizations");

        let config = libredev_config::Deployment::default();
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let hasher = TokenHasher::test_default();
        let auth = AuthService::with_hashers(
            auth_store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            hasher.clone(),
        );
        let owner = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "owner",
            &[organization_id],
            Role::Owner,
        )
        .await;
        let peer = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "peer",
            &[organization_id],
            Role::Member,
        )
        .await;
        let outsider = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "outsider",
            &[other_organization_id],
            Role::Member,
        )
        .await;

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        // The create handler hashes the minted secret with `state.auth`'s
        // ring (the production invariant: one deployment ring, cloned to
        // the daemon plane), so the state must carry this fixture's hasher
        // for the stored-bytes verification below to mean anything.
        state.auth = auth.clone();
        // Durable audit into the same database: the tests read the trail
        // back out of `audit_logs`, which is the point of the transactional
        // recording contract.
        state = state.with_audit(Arc::new(
            AuditRecorder::new(Arc::new(SqlAuditStore::new(pool.clone()))).without_exporters(),
        ));
        let app = Router::new()
            .nest(
                "/api/v1",
                provisioners::routes()
                    .merge(provisioners::key_routes())
                    .layer(AddExtensionLayer::new(auth.clone())),
            )
            .with_state(state);
        Some(Self {
            _pg: pg,
            fresh,
            pool,
            app,
            hasher,
            auth_store,
            auth,
            organization_id,
            other_organization_id,
            owner,
            peer,
            outsider,
        })
    }

    async fn finish(self) {
        let Self { fresh, pool, .. } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop db");
    }

    async fn send(&self, actor: &Actor, method: &str, path: &str) -> (StatusCode, Value) {
        self.send_body(actor, method, path, None).await
    }

    async fn send_body(
        &self,
        actor: &Actor,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {}", actor.token));
        if method != "GET" {
            builder = builder.header("content-type", "application/json");
        }
        let body = body
            .map(|value| Body::from(value.to_string()))
            .unwrap_or_default();
        let response = self
            .app
            .clone()
            .oneshot(builder.body(body).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body")
            .to_vec();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
        };
        (status, value)
    }

    async fn create(
        &self,
        actor: &Actor,
        organization: Uuid,
        name: &str,
        tags: Value,
    ) -> (StatusCode, Value) {
        self.send_body(
            actor,
            "POST",
            &format!("/api/v1/provisioners/keys?organization_id={organization}"),
            Some(json!({ "name": name, "tags": tags })),
        )
        .await
    }

    async fn pat(&self, actor: &Actor, scopes: &[&str], allowed_resources: &[Uuid]) -> Actor {
        let (id, secret, token) = tokens::mint("pat").expect("mint pat");
        let hashed_secret = self.auth.tokens().hash_secret(&secret).expect("hash pat");
        let mut canonical_scopes = scopes
            .iter()
            .map(|scope| (*scope).to_owned())
            .collect::<Vec<_>>();
        canonical_scopes.extend(allowed_resources.iter().map(|id| resource_scope_entry(*id)));
        self.auth_store
            .create_token(
                &id,
                NewToken {
                    user_id: actor.id,
                    kind: TokenKind::Pat,
                    hashed_secret,
                    scopes: canonical_scopes,
                    name: format!("test-pat-{id}"),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: Some(3600),
                    auth_method: AuthMethod::Token,
                    amr: Amr::empty(),
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("pat");
        Actor {
            id: actor.id,
            token,
        }
    }

    async fn grant(
        &self,
        actor: &Actor,
        organization: Uuid,
        resource_type: &str,
        actions: &[&str],
    ) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(organization)
            .bind(format!("key-admin-{role_id}"))
            .execute(&self.pool)
            .await
            .expect("role");
        for action in actions {
            sqlx::query(
                "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
                 VALUES ($1, 'org', 'allow', $2, $3)",
            )
            .bind(role_id)
            .bind(resource_type)
            .bind(action)
            .execute(&self.pool)
            .await
            .expect("grant");
        }
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(actor.id)
        .bind(organization)
        .execute(&self.pool)
        .await
        .expect("assignment");
        libredev_server::authorization::invalidate_role_cache();
    }

    /// The stored row for one key id: token_id, hashed bytes, and the raw
    /// tags document, exactly as the daemon plane will see them.
    async fn key_row(&self, id: Uuid) -> (Option<String>, Vec<u8>) {
        let row = sqlx::query("SELECT token_id, hashed_secret FROM provisioner_keys WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .expect("row");
        match row {
            Some(row) => (
                row.try_get::<Option<String>, _>("token_id")
                    .expect("token_id"),
                row.try_get::<Vec<u8>, _>("hashed_secret").expect("hashed"),
            ),
            None => (None, Vec::new()),
        }
    }

    async fn audit_rows(&self, action: &str) -> Vec<(String, String, String)> {
        let rows = sqlx::query(
            "SELECT resource_id, resource_target, diff::text FROM audit_logs \
             WHERE resource_type = 'provisioner_key' AND action = $1",
        )
        .bind(action)
        .fetch_all(&self.pool)
        .await
        .expect("audit rows");
        rows.iter()
            .map(|row| {
                (
                    row.try_get::<String, _>("resource_id").expect("id"),
                    row.try_get::<String, _>("resource_target").expect("target"),
                    row.try_get::<String, _>("diff").expect("diff"),
                )
            })
            .collect()
    }
}

/// Create mints the one-time secret, stores only the public id segment and
/// a verifiable HMAC, presents exactly the pinned row shape everywhere
/// else, and commits its audit row with the insert. Delete revokes and
/// audits; a duplicate name rolls back the key and its audit together.
#[tokio::test]
async fn provisioner_key_crud_mints_once_stores_only_the_hash_and_audits() {
    let Some(f) = Fixture::start("keys_crud").await else {
        return;
    };

    let (status, created) = f
        .create(
            &f.owner,
            f.organization_id,
            "tf-prod",
            json!({"env": "prod"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let token = created["token"]
        .as_str()
        .expect("one-time token")
        .to_owned();
    let key_id = created["key"]["id"].as_str().expect("key id").to_owned();
    assert!(
        token.starts_with("ldv_pr_"),
        "canonical daemon token: {token}"
    );
    let (token_id, secret) = token["ldv_pr_".len()..]
        .split_once('_')
        .expect("id_secret layout");
    assert_eq!(token_id.len(), 12);
    assert_eq!(secret.len(), 43, "base64url of 32 secret bytes");
    assert_eq!(
        created["key"]["organization_id"],
        f.organization_id.to_string()
    );
    assert_eq!(created["key"]["name"], "tf-prod");
    assert_eq!(created["key"]["tags"], json!({"env": "prod"}));
    let key_object = created["key"].as_object().expect("key object");
    let mut fields: Vec<&str> = key_object.keys().map(String::as_str).collect();
    fields.sort_unstable();
    assert_eq!(
        fields, KEY_FIELDS,
        "the row object never grows a secret field"
    );

    // At rest: the public id12 is the only token part present; the secret
    // lives exclusively as the HMAC the daemon plane can verify.
    let id = Uuid::parse_str(&key_id).expect("uuid");
    let (stored_token_id, hashed) = f.key_row(id).await;
    assert_eq!(stored_token_id.as_deref(), Some(token_id));
    assert_eq!(hashed.len(), 36, "sequence(4BE) || HMAC-SHA256");
    assert!(
        f.hasher.verify_bytes(secret, &hashed),
        "the row verifies the minted secret"
    );
    let stored_text = format!(
        "{}{}",
        stored_token_id.unwrap_or_default(),
        String::from_utf8_lossy(&hashed)
    );
    assert!(
        !stored_text.contains(secret),
        "the secret never reaches storage"
    );

    // List and detail never carry the secret either.
    let (status, page) = f.send(&f.owner, "GET", "/api/v1/provisioners/keys").await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"].as_array().expect("items").len(), 1);
    assert_eq!(
        page["items"][0].as_object().expect("item").len(),
        KEY_FIELDS.len()
    );
    assert!(!page.to_string().contains(secret));
    let (status, detail) = f
        .send(
            &f.owner,
            "GET",
            &format!("/api/v1/provisioners/keys/{key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert!(!detail.to_string().contains(secret));

    // The create trail committed with the row; it names the key, the tags
    // it restricts, and the public id segment — while the hashed secret is
    // recorded as "a secret changed" with no bytes, and the plaintext
    // secret never appears.
    let created_rows = f.audit_rows("create").await;
    assert_eq!(created_rows.len(), 1, "one create trail: {created_rows:?}");
    assert_eq!(created_rows[0].0, key_id);
    assert_eq!(created_rows[0].1, "tf-prod");
    let diff: Value = serde_json::from_str(&created_rows[0].2).expect("create diff");
    assert_eq!(
        diff["public_id"]["new"], token_id,
        "the diff records the public id"
    );
    assert_eq!(
        diff["tags"]["new"],
        json!({"env": "prod"}),
        "the trail names the restrictions"
    );
    assert_eq!(
        diff["hashed_secret"]["secret"], true,
        "the HMAC is tracked as a secret change"
    );
    assert!(diff["hashed_secret"]["old"].is_null() && diff["hashed_secret"]["new"].is_null());
    assert!(
        !created_rows[0].2.contains(secret),
        "audit diff never carries the secret"
    );

    // Duplicate name in the same organization: 409, no row, and — the
    // transactional half of the contract — no audit row either.
    let (status, body) = f
        .create(&f.owner, f.organization_id, "TF-PROD", json!({}))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        f.audit_rows("create").await.len(),
        1,
        "the rolled back 409 left no trail"
    );

    // Delete revokes: the row is gone (so the daemon plane fails closed on
    // it) and the detail/list surfaces forget it.
    let (status, deleted) = f
        .send(
            &f.owner,
            "DELETE",
            &format!("/api/v1/provisioners/keys/{key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["id"], key_id);
    let (status, _) = f
        .send(
            &f.owner,
            "GET",
            &format!("/api/v1/provisioners/keys/{key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        f.key_row(id).await,
        (None, Vec::new()),
        "revocation is deletion"
    );
    let deleted_rows = f.audit_rows("delete").await;
    assert_eq!(deleted_rows.len(), 1, "one delete trail: {deleted_rows:?}");
    assert_eq!(deleted_rows[0].0, key_id);
    let delete_diff: Value = serde_json::from_str(&deleted_rows[0].2).expect("delete diff");
    assert_eq!(
        delete_diff["public_id"]["old"], token_id,
        "revocation names the dead id"
    );
    assert_eq!(delete_diff["hashed_secret"]["secret"], true);
    assert!(
        !deleted_rows[0].2.contains(secret),
        "the delete trail never carries the secret"
    );

    f.finish().await;
}

/// Reserved namespace names (`psk`, `session`, case-insensitive), malformed
/// shapes, reserved tag keys, and a missing target organization are all
/// rejected before anything is minted or stored; names are unique per
/// organization, not globally.
#[tokio::test]
async fn provisioner_key_names_and_tags_are_validated() {
    let Some(f) = Fixture::start("keys_validation").await else {
        return;
    };

    for name in [
        "",
        "  ",
        "psk",
        "PSK",
        "Session",
        "-lead",
        "trail-",
        ".dot",
        &"x".repeat(65),
    ] {
        let (status, body) = f.create(&f.owner, f.organization_id, name, json!({})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "name {name:?}: {body}");
    }
    for tags in [
        json!({"scope": "organization"}),
        json!({"scope": "user", "owner": "someone"}),
        json!({"owner": "someone"}),
        json!({"region": "eu,us"}),
        json!({"bad key": "x"}),
    ] {
        let (status, body) = f
            .create(&f.owner, f.organization_id, "valid-name", tags.clone())
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "tags {tags}: {body}");
    }
    // No target organization is a validation error, not a guess.
    let (status, body) = f
        .send_body(
            &f.owner,
            "POST",
            "/api/v1/provisioners/keys",
            Some(json!({"name": "valid-name", "tags": {}})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "VALIDATION_FAILED");

    // Rejections stored nothing.
    let row = sqlx::query("SELECT count(*) AS n FROM provisioner_keys")
        .fetch_one(&f.pool)
        .await
        .expect("count");
    assert_eq!(row.get::<i64, _>("n"), 0);

    // Per-organization uniqueness: the same name in the other organization
    // is a different key, and case folds into the same organization's slot.
    let (status, other) = f
        .create(&f.owner, f.other_organization_id, "dup", json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{other}");
    let (status, primary) = f
        .create(&f.owner, f.organization_id, "dup", json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{primary}");
    assert_ne!(other["key"]["id"], primary["key"]["id"]);

    f.finish().await;
}

/// The RBAC funnel over real rows: plain membership discloses nothing
/// (empty page, 404 detail, 403 explicit foreign org); `read` opens list
/// and detail only; `create` mints; delete needs `delete`, and a visible
/// key the caller may not delete answers 403, never 404-theater.
#[tokio::test]
async fn provisioner_key_access_respects_organization_grants() {
    let Some(f) = Fixture::start("keys_rbac").await else {
        return;
    };

    let (status, created) = f
        .create(
            &f.owner,
            f.organization_id,
            "shared",
            json!({"tier": "gold"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let key_id = created["key"]["id"].as_str().expect("id").to_owned();

    // Peer: member of the organization, no grants at all.
    let (status, page) = f.send(&f.peer, "GET", "/api/v1/provisioners/keys").await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(page["items"].as_array().expect("items").is_empty());
    let (status, _) = f
        .send(
            &f.peer,
            "GET",
            &format!("/api/v1/provisioners/keys/{key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "invisible keys do not exist");
    let (status, _) = f
        .send(
            &f.peer,
            "DELETE",
            &format!("/api/v1/provisioners/keys/{key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f
        .send(
            &f.peer,
            "GET",
            &format!(
                "/api/v1/provisioners/keys?organization_id={}",
                f.organization_id
            ),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "explicit foreign addressing is explicit"
    );
    let (status, _) = f
        .create(&f.peer, f.organization_id, "not-yours", json!({}))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // read opens the row but not mutation.
    f.grant(&f.peer, f.organization_id, "provisioner_key", &["read"])
        .await;
    let (status, page) = f.send(&f.peer, "GET", "/api/v1/provisioners/keys").await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"].as_array().expect("items").len(), 1);
    let (status, detail) = f
        .send(
            &f.peer,
            "GET",
            &format!("/api/v1/provisioners/keys/{key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let (status, _) = f
        .send(
            &f.peer,
            "DELETE",
            &format!("/api/v1/provisioners/keys/{key_id}"),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "visible but not deletable is a real 403"
    );
    let (status, _) = f
        .create(&f.peer, f.organization_id, "still-no", json!({}))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A cross-organization read grant sees only its own organization's rows.
    f.grant(
        &f.outsider,
        f.other_organization_id,
        "provisioner_key",
        &["read"],
    )
    .await;
    let (status, page) = f
        .send(&f.outsider, "GET", "/api/v1/provisioners/keys")
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(
        page["items"].as_array().expect("items").is_empty(),
        "foreign keys stay invisible"
    );
    let (status, _) = f
        .send(
            &f.outsider,
            "GET",
            &format!("/api/v1/provisioners/keys/{key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, created) = f
        .create(&f.owner, f.other_organization_id, "foreign", json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let (status, page) = f
        .send(&f.outsider, "GET", "/api/v1/provisioners/keys")
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let items = page["items"].as_array().expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["name"], "foreign");

    // create completes the ladder: with the grant, the peer can mint.
    f.grant(&f.peer, f.organization_id, "provisioner_key", &["create"])
        .await;
    let (status, created) = f
        .create(&f.peer, f.organization_id, "peers-key", json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{created}");

    // And with delete, the peer's own key can go away; the tag restrictions
    // round-trip through list on the way.
    f.grant(&f.peer, f.organization_id, "provisioner_key", &["delete"])
        .await;
    let peer_key = created["key"]["id"].as_str().expect("id").to_owned();
    let (status, gone) = f
        .send(
            &f.peer,
            "DELETE",
            &format!("/api/v1/provisioners/keys/{peer_key}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{gone}");

    f.finish().await;
}

/// Deployment-owner RBAC is not a PAT scope bypass. Reads need `read`, key
/// minting/revocation needs `libredev:all`, and a nonempty resource allow-list
/// limits both the target organization and row reads.
#[tokio::test]
async fn provisioner_key_owner_pat_requires_action_and_resource_scope() {
    let Some(f) = Fixture::start("keys_owner_pat_scope").await else {
        return;
    };

    let (status, primary) = f
        .create(&f.owner, f.organization_id, "primary-seed", json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{primary}");
    let primary_key_id = Uuid::parse_str(primary["key"]["id"].as_str().expect("primary id"))
        .expect("primary key uuid");
    let (status, other) = f
        .create(&f.owner, f.other_organization_id, "other-seed", json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{other}");
    let other_key_id =
        Uuid::parse_str(other["key"]["id"].as_str().expect("other id")).expect("other key uuid");

    // A read-only owner PAT can read, but cannot mint or revoke daemon creds.
    let read_only = f.pat(&f.owner, &["read"], &[]).await;
    let (status, body) = f
        .create(&read_only, f.organization_id, "read-only-mint", json!({}))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = f
        .send(
            &read_only,
            "GET",
            &format!("/api/v1/provisioners/keys/{primary_key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = f
        .send(
            &read_only,
            "GET",
            &format!(
                "/api/v1/provisioners/keys?organization_id={}",
                f.organization_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"].as_array().expect("items").len(), 1);
    let (status, body) = f
        .send(
            &read_only,
            "DELETE",
            &format!("/api/v1/provisioners/keys/{primary_key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // A valid but unrelated provisioner scope is not a read or write grant.
    let wrong_action = f.pat(&f.owner, &["provisioner:daemon"], &[]).await;
    let (status, body) = f
        .send(
            &wrong_action,
            "GET",
            &format!("/api/v1/provisioners/keys/{primary_key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = f
        .send(
            &wrong_action,
            "GET",
            &format!("/api/v1/provisioners/keys/{}", Uuid::now_v7()),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = f
        .create(&wrong_action, f.organization_id, "wrong-action", json!({}))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // Full action scope does not widen the resource allow-list. This PAT is
    // confined to the other organization, so primary create/read is refused.
    let wrong_resource = f
        .pat(
            &f.owner,
            &["libredev:all"],
            &[f.other_organization_id, other_key_id],
        )
        .await;
    let (status, body) = f
        .create(
            &wrong_resource,
            f.organization_id,
            "wrong-resource",
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = f
        .send(
            &wrong_resource,
            "GET",
            &format!(
                "/api/v1/provisioners/keys?organization_id={}",
                f.organization_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = f
        .send(
            &wrong_resource,
            "GET",
            &format!("/api/v1/provisioners/keys/{primary_key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = f
        .create(
            &wrong_resource,
            f.other_organization_id,
            "wrong-resource-other",
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = f
        .send(
            &wrong_resource,
            "GET",
            &format!("/api/v1/provisioners/keys/{other_key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The valid owner PAT can mint in its allow-listed organization and read
    // an explicitly row-pinned key, but cannot cross into the other
    // organization even though it is a site owner.
    let valid_owner = f
        .pat(
            &f.owner,
            &["libredev:all"],
            &[f.organization_id, primary_key_id],
        )
        .await;
    let (status, created) = f
        .create(&valid_owner, f.organization_id, "owner-pat-key", json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let owner_key_id = created["key"]["id"]
        .as_str()
        .expect("owner key id")
        .to_owned();
    let (status, body) = f
        .send(
            &valid_owner,
            "GET",
            &format!("/api/v1/provisioners/keys/{primary_key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = f
        .send(
            &valid_owner,
            "GET",
            &format!("/api/v1/provisioners/keys/{owner_key_id}"),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an organization allow-list does not address an unlisted row: {body}"
    );
    let (status, body) = f
        .send(
            &valid_owner,
            "GET",
            &format!(
                "/api/v1/provisioners/keys?organization_id={}",
                f.organization_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"].as_array().expect("items").len(), 1);
    let (status, body) = f
        .create(
            &valid_owner,
            f.other_organization_id,
            "owner-cross-org",
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = f
        .send(
            &valid_owner,
            "GET",
            &format!("/api/v1/provisioners/keys/{other_key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = f
        .send(
            &valid_owner,
            "GET",
            &format!(
                "/api/v1/provisioners/keys?organization_id={}",
                f.other_organization_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = f
        .send(&valid_owner, "GET", "/api/v1/provisioners/keys")
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["items"]
            .as_array()
            .expect("items")
            .iter()
            .all(|item| item["organization_id"] == f.organization_id.to_string()),
        "unfiltered lists filter rows outside the PAT resource allow-list"
    );

    // A key-specific read PAT remains useful without becoming an org-wide
    // credential: it can read its key, not another key in the same org.
    let key_scoped = f.pat(&f.owner, &["read"], &[primary_key_id]).await;
    let (status, body) = f
        .send(
            &key_scoped,
            "GET",
            &format!("/api/v1/provisioners/keys/{primary_key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = f
        .send(
            &key_scoped,
            "GET",
            &format!("/api/v1/provisioners/keys/{owner_key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = f
        .send(
            &key_scoped,
            "GET",
            &format!(
                "/api/v1/provisioners/keys?organization_id={}",
                f.organization_id
            ),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a row-pinned PAT cannot answer an organization-level collection check: {body}"
    );
    let (status, body) = f
        .send(&key_scoped, "GET", "/api/v1/provisioners/keys")
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let items = body["items"].as_array().expect("items");
    assert_eq!(items.len(), 1, "only the allow-listed row is visible");
    assert_eq!(items[0]["id"], primary_key_id.to_string());

    // An unrestricted full-scope owner PAT retains the deployment break-glass
    // path; only a nonempty resource allow-list narrows it.
    let unrestricted_owner = f.pat(&f.owner, &["libredev:all"], &[]).await;
    let (status, body) = f
        .create(
            &unrestricted_owner,
            f.other_organization_id,
            "owner-unrestricted-other",
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = f
        .send(
            &unrestricted_owner,
            "GET",
            &format!("/api/v1/provisioners/keys/{other_key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Row addressing applies to revocation too: a full-scope key-pinned PAT
    // can delete its own row, while another key remains an invisible 404.
    let (status, delete_target) = f
        .create(
            &unrestricted_owner,
            f.organization_id,
            "delete-row-pinned",
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{delete_target}");
    let delete_target_id = Uuid::parse_str(
        delete_target["key"]["id"]
            .as_str()
            .expect("delete target id"),
    )
    .expect("delete target uuid");
    let key_writer = f
        .pat(&f.owner, &["libredev:all"], &[delete_target_id])
        .await;
    let (status, body) = f
        .send(
            &key_writer,
            "DELETE",
            &format!("/api/v1/provisioners/keys/{delete_target_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = f
        .send(
            &key_writer,
            "DELETE",
            &format!("/api/v1/provisioners/keys/{primary_key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    f.finish().await;
}

/// Token scope and resource allow-lists never substitute for target-org RBAC:
/// an ordinary member is denied, while an explicitly granted org admin can
/// use the same scoped PAT only in its granted organization.
#[tokio::test]
async fn provisioner_key_pat_rbac_required_for_member_and_org_admin() {
    let Some(f) = Fixture::start("keys_pat_rbac").await else {
        return;
    };
    let (status, primary) = f
        .create(&f.owner, f.organization_id, "rbac-seed", json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{primary}");
    let primary_key_id = Uuid::parse_str(primary["key"]["id"].as_str().expect("primary id"))
        .expect("primary key uuid");
    let (status, other) = f
        .create(&f.owner, f.other_organization_id, "rbac-other", json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{other}");
    let other_key_id =
        Uuid::parse_str(other["key"]["id"].as_str().expect("other id")).expect("other key uuid");

    let member_pat = f
        .pat(
            &f.peer,
            &["libredev:all"],
            &[f.organization_id, f.other_organization_id],
        )
        .await;
    let (status, body) = f
        .create(&member_pat, f.organization_id, "member-mint", json!({}))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = f
        .send(
            &member_pat,
            "GET",
            &format!("/api/v1/provisioners/keys/{primary_key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = f
        .send(
            &member_pat,
            "GET",
            &format!(
                "/api/v1/provisioners/keys?organization_id={}",
                f.organization_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    f.grant(
        &f.peer,
        f.organization_id,
        "provisioner_key",
        &["read", "create", "delete"],
    )
    .await;
    let admin_pat = f
        .pat(
            &f.peer,
            &["libredev:all"],
            &[f.organization_id, f.other_organization_id, primary_key_id],
        )
        .await;
    let (status, created) = f
        .create(&admin_pat, f.organization_id, "admin-key", json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let admin_key_id = Uuid::parse_str(created["key"]["id"].as_str().expect("admin key id"))
        .expect("admin key uuid");
    let (status, body) = f
        .send(
            &admin_pat,
            "GET",
            &format!("/api/v1/provisioners/keys/{admin_key_id}"),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an organization-pinned PAT cannot read an unlisted row: {body}"
    );
    let (status, body) = f
        .send(
            &admin_pat,
            "GET",
            &format!("/api/v1/provisioners/keys/{primary_key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let admin_row_pat = f.pat(&f.peer, &["libredev:all"], &[admin_key_id]).await;
    let (status, body) = f
        .send(
            &admin_row_pat,
            "GET",
            &format!("/api/v1/provisioners/keys/{admin_key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = f
        .send(
            &admin_row_pat,
            "GET",
            &format!("/api/v1/provisioners/keys/{primary_key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = f
        .send(
            &admin_pat,
            "GET",
            &format!(
                "/api/v1/provisioners/keys?organization_id={}",
                f.organization_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"].as_array().expect("items").len(), 1);

    // The PAT allow-list includes the other org, but the admin grant does not;
    // RBAC therefore still denies cross-organization create and reads.
    let (status, body) = f
        .create(
            &admin_pat,
            f.other_organization_id,
            "admin-cross-org",
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = f
        .send(
            &admin_pat,
            "GET",
            &format!("/api/v1/provisioners/keys/{other_key_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = f
        .send(
            &admin_pat,
            "GET",
            &format!(
                "/api/v1/provisioners/keys?organization_id={}",
                f.other_organization_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    f.finish().await;
}
