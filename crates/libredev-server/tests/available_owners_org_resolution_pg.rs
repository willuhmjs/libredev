//! Real-Postgres tests for organization-aware template resolution on
//! `GET /templates/{template}/available-owners`.
//!
//! The through-line: template NAMES are only unique per
//! `(organization_id, lower(name))`, so name-based owner discovery must
//! never pick a same-named row from another organization. The suite covers
//! the organization-qualified path (`?organization=` id or exact name,
//! case-insensitively), the compatibility path for unscoped names (single
//! visible candidate succeeds, genuine ambiguity is refused with a
//! validation naming `organization`), the unchanged uuid fast path, and the
//! disclosure rules: foreign templates stay 404, ungranted members stay 403,
//! deployment owners keep the deployment-wide listing, and no response ever
//! confirms that a same-named template exists in a foreign organization.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::{AppState, workspaces};
use serde_json::Value;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

#[derive(Clone)]
struct Actor {
    id: Uuid,
    username: String,
    token: String,
}

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    primary_id: Uuid,
    other_id: Uuid,
    /// Template `dev` in `primary`.
    dev_primary_id: Uuid,
    /// Template `dev` in `other` — the same name, a different organization.
    dev_other_id: Uuid,
    /// Template `solo` in `primary` — a name no other organization owns.
    solo_id: Uuid,
    /// Template `ghost` in `other` — invisible to `primary` members.
    ghost_id: Uuid,
    root: Actor,
    /// Member of BOTH organizations with user-read in each.
    ada: Actor,
    /// Member of `primary` with user-read.
    pam: Actor,
    /// Member of `other` only, with user-read: the outsider to `primary`.
    omar: Actor,
    /// Extra active member of `primary` (owner candidate population).
    bea: Actor,
    /// Member of `primary` WITHOUT the user-read grant: answers 403.
    vera: Actor,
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

        let primary_id = Uuid::now_v7();
        let other_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'primary'), ($2, 'other')")
            .bind(primary_id)
            .bind(other_id)
            .execute(&pool)
            .await
            .expect("seed organizations");

        let config = libredev_config::Deployment {
            access_url: Some(url::Url::parse("http://owners.test/").expect("access url")),
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        // Site owner without any organization membership: keeps the
        // deployment-wide listing and the site wildcard.
        let root = seed_person(&auth_store, &auth, &pool, "root", Role::Owner, &[]).await;
        let ada = seed_person(
            &auth_store,
            &auth,
            &pool,
            "ada",
            Role::Member,
            &[primary_id, other_id],
        )
        .await;
        let pam = seed_person(
            &auth_store,
            &auth,
            &pool,
            "pam",
            Role::Member,
            &[primary_id],
        )
        .await;
        let omar = seed_person(
            &auth_store,
            &auth,
            &pool,
            "omar",
            Role::Member,
            &[other_id],
        )
        .await;
        let bea = seed_person(
            &auth_store,
            &auth,
            &pool,
            "bea",
            Role::Member,
            &[primary_id],
        )
        .await;
        let vera = seed_person(
            &auth_store,
            &auth,
            &pool,
            "vera",
            Role::Member,
            &[primary_id],
        )
        .await;

        // Templates: `dev` lives in BOTH organizations (different owner
        // populations), `solo` only in `primary`, `ghost` only in `other`.
        // Owner discovery reads only the `templates` row, so a NULL active
        // version is the honest minimal seed here.
        let dev_primary_id = Uuid::now_v7();
        let dev_other_id = Uuid::now_v7();
        let solo_id = Uuid::now_v7();
        let ghost_id = Uuid::now_v7();
        for (id, organization, name, author) in [
            (dev_primary_id, primary_id, "dev", pam.id),
            (solo_id, primary_id, "solo", pam.id),
            (dev_other_id, other_id, "dev", omar.id),
            (ghost_id, other_id, "ghost", omar.id),
        ] {
            sqlx::query(
                "INSERT INTO templates (id, organization_id, name, provisioner, created_by)
                 VALUES ($1, $2, $3, 'terraform', $4)",
            )
            .bind(id)
            .bind(organization)
            .bind(name)
            .bind(author)
            .execute(&pool)
            .await
            .expect("seed template");
        }

        // The route under test rides `workspaces::routes()` itself.
        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                workspaces::routes()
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
            addr,
            server,
            primary_id,
            other_id,
            dev_primary_id,
            dev_other_id,
            solo_id,
            ghost_id,
            root,
            ada,
            pam,
            omar,
            bea,
            vera,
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

    async fn owners_request(&self, actor: &Actor, ref_: &str) -> (StatusCode, Value) {
        let response = reqwest::Client::new()
            .get(format!(
                "http://{}/api/v1/templates/{ref_}/available-owners",
                self.addr
            ))
            .bearer_auth(&actor.token)
            .send()
            .await
            .expect("request");
        let status = response.status();
        let value = response.json().await.unwrap_or(Value::Null);
        (status, value)
    }

    /// Save a `user:read` grant for `actor` in `organization` and
    /// invalidate the role cache, exactly the way the delegated-create
    /// suite unlocks owner discovery.
    async fn grant_user_read(&self, actor: &Actor, organization: Uuid) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(organization)
            .bind(format!("owners-user-read-{role_id}"))
            .execute(&self.pool)
            .await
            .expect("seed role");
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
             VALUES ($1, 'org', 'allow', 'user', 'read')",
        )
        .bind(role_id)
        .execute(&self.pool)
        .await
        .expect("seed role grant");
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id)
             VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(actor.id)
        .bind(organization)
        .execute(&self.pool)
        .await
        .expect("assign role");
        libredev_server::authorization::invalidate_role_cache();
    }

    async fn grant_listing_rights(&self) {
        self.grant_user_read(&self.ada, self.primary_id).await;
        self.grant_user_read(&self.ada, self.other_id).await;
        self.grant_user_read(&self.pam, self.primary_id).await;
        self.grant_user_read(&self.omar, self.other_id).await;
    }
}

fn usernames(body: &Value) -> Vec<String> {
    body["owners"]
        .as_array()
        .expect("owners array")
        .iter()
        .map(|owner| owner["username"].as_str().expect("username").to_owned())
        .collect()
}

async fn seed_person(
    auth_store: &Arc<InMemoryAuthStore>,
    auth: &AuthService,
    pool: &PgPool,
    username: &str,
    role: Role,
    organizations: &[Uuid],
) -> Actor {
    let user = auth_store
        .create_user(
            &format!("{username}@example.com"),
            username,
            "not-a-password-hash",
            role,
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
        username: username.to_owned(),
        token: issued.token,
    }
}

/// Organization-qualified names resolve on `(organization_id, lower(name))`:
/// the same name in two organizations answers each organization's own owner
/// population, case-insensitively, whether the organization arrives by id or
/// by name.
#[tokio::test]
async fn organization_qualified_names_pick_the_named_organizations_population() {
    let Some(f) = Fixture::start("owners_qualified").await else {
        return;
    };
    f.grant_listing_rights().await;

    let (status, body) = f.owners_request(&f.ada, "dev?organization=primary").await;
    assert_eq!(status, StatusCode::OK, "primary-qualified dev: {body}");
    assert_eq!(usernames(&body), ["ada", "bea", "pam", "vera"]);
    let bea_entry = body["owners"]
        .as_array()
        .expect("owners array")
        .iter()
        .find(|owner| owner["username"] == "bea")
        .expect("bea is a primary owner candidate");
    assert_eq!(bea_entry["id"], f.bea.id.to_string());

    let (status, body) = f.owners_request(&f.ada, "dev?organization=other").await;
    assert_eq!(status, StatusCode::OK, "other-qualified dev: {body}");
    assert_eq!(usernames(&body), ["ada", "omar"]);

    // Name matching is case-insensitive on both segments.
    let (status, body) = f.owners_request(&f.ada, "DEV?organization=PRIMARY").await;
    assert_eq!(status, StatusCode::OK, "case-insensitive qualification: {body}");
    assert_eq!(usernames(&body), ["ada", "bea", "pam", "vera"]);

    // The organization also arrives by id with the same result.
    let (status, body) = f
        .owners_request(&f.ada, &format!("dev?organization={}", f.other_id))
        .await;
    assert_eq!(status, StatusCode::OK, "id-qualified dev: {body}");
    assert_eq!(usernames(&body), ["ada", "omar"]);

    f.finish().await;
}

/// An unscoped duplicate name is refused honestly — with a validation naming
/// `organization` — for every caller who can see both candidates, including
/// the deployment owner. The server never guesses a row.
#[tokio::test]
async fn ambiguous_unscoped_names_are_refused_not_guessed() {
    let Some(f) = Fixture::start("owners_ambiguous").await else {
        return;
    };
    f.grant_listing_rights().await;

    let (status, body) = f.owners_request(&f.ada, "dev").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "dual-org dev: {body}");
    assert_eq!(body["code"], "VALIDATION_FAILED");
    assert_eq!(body["validations"][0]["field"], "organization");

    // The deployment owner sees every organization, so the same ambiguity
    // refusal applies to the site wildcard.
    let (status, body) = f.owners_request(&f.root, "dev").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "site owner dev: {body}");
    assert_eq!(body["validations"][0]["field"], "organization");

    f.finish().await;
}

/// Compatibility: a bare name that is unique among the organizations the
/// caller can see keeps resolving, member and deployment owner alike.
#[tokio::test]
async fn unique_unscoped_names_keep_resolving() {
    let Some(f) = Fixture::start("owners_unique").await else {
        return;
    };
    f.grant_listing_rights().await;

    let (status, body) = f.owners_request(&f.pam, "solo").await;
    assert_eq!(status, StatusCode::OK, "unique unscoped solo: {body}");
    assert_eq!(usernames(&body), ["ada", "bea", "pam", "vera"]);

    let (status, body) = f.owners_request(&f.ada, "solo").await;
    assert_eq!(status, StatusCode::OK, "solo is unique for ada too: {body}");
    assert_eq!(usernames(&body), ["ada", "bea", "pam", "vera"]);

    // The deployment owner keeps the deployment-wide listing for a unique
    // name (root included: every active user may own a workspace).
    let (status, body) = f.owners_request(&f.root, "solo").await;
    assert_eq!(status, StatusCode::OK, "site owner solo: {body}");
    assert_eq!(usernames(&body), ["ada", "bea", "omar", "pam", "root", "vera"]);

    f.finish().await;
}

/// A member of exactly ONE organization holding the name sees only that
/// organization's row: the foreign same-named template neither adds
/// ambiguity nor gets selected. A name living only in a foreign organization
/// stays a plain 404 — no existence leak.
#[tokio::test]
async fn foreign_same_named_templates_are_never_selected_or_leaked() {
    let Some(f) = Fixture::start("owners_foreign").await else {
        return;
    };
    f.grant_listing_rights().await;

    // omar sees only `other`'s `dev`: exactly one visible candidate, so the
    // compatibility path resolves it — and only lists `other`'s population.
    let (status, body) = f.owners_request(&f.omar, "dev").await;
    assert_eq!(status, StatusCode::OK, "single-visible dev: {body}");
    assert_eq!(usernames(&body), ["ada", "omar"]);

    let (status, body) = f.owners_request(&f.pam, "dev").await;
    assert_eq!(status, StatusCode::OK, "single-visible dev for pam: {body}");
    assert_eq!(usernames(&body), ["ada", "bea", "pam", "vera"]);

    // Names owned only by a foreign organization answer the plain 404,
    // identical to a name that does not exist anywhere.
    let (status, missing) = f.owners_request(&f.pam, "ghost").await;
    let (status_absent, missing_absent) = f.owners_request(&f.pam, "nowhere").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "foreign ghost: {missing}");
    assert_eq!(status_absent, StatusCode::NOT_FOUND);
    assert_eq!(missing, missing_absent, "foreign and absent names are identical");

    let (status, body) = f.owners_request(&f.omar, "solo").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "foreign solo: {body}");

    // Qualifying with the foreign organization does not open it either:
    // omar asking `primary`'s `dev` gets the same 404 as the unknown name.
    let (status, body) = f
        .owners_request(&f.omar, "dev?organization=primary")
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "cross-org qualification: {body}");
    assert_eq!(body, missing_absent, "qualification answers the plain 404");

    f.finish().await;
}

/// The uuid fast path is unchanged (globally unique ids, foreign uuids stay
/// hidden), and an organization-qualified uuid whose named organization does
/// not own the row answers 404 — never a fallback to the foreign row's
/// organization, even for the deployment owner.
#[tokio::test]
async fn uuid_fast_path_is_unchanged_and_never_falls_back() {
    let Some(f) = Fixture::start("owners_uuid").await else {
        return;
    };
    f.grant_listing_rights().await;

    // Fast path, unchanged: member of the owning organization by id.
    let (status, body) = f.owners_request(&f.pam, &f.dev_primary_id.to_string()).await;
    assert_eq!(status, StatusCode::OK, "uuid fast path: {body}");
    assert_eq!(usernames(&body), ["ada", "bea", "pam", "vera"]);

    // A foreign uuid answers 404 exactly as an unknown uuid would.
    let (status, _) = f.owners_request(&f.pam, &f.ghost_id.to_string()).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "foreign uuid stays hidden");

    // A unique template by uuid resolves on the fast path unchanged.
    let (status, body) = f.owners_request(&f.pam, &f.solo_id.to_string()).await;
    assert_eq!(status, StatusCode::OK, "unique uuid fast path: {body}");
    assert_eq!(usernames(&body), ["ada", "bea", "pam", "vera"]);

    // Matching qualification rides fine; mismatched qualification is 404,
    // not a silently re-scoped answer — for the site owner as well.
    let (status, body) = f
        .owners_request(
            &f.pam,
            &format!("{}?organization={}", f.dev_primary_id, f.primary_id),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "matching qualification: {body}");
    assert_eq!(usernames(&body), ["ada", "bea", "pam", "vera"]);

    let (status, _) = f
        .owners_request(
            &f.pam,
            &format!("{}?organization={}", f.dev_primary_id, f.other_id),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "mismatched qualification");

    let (status, _) = f
        .owners_request(
            &f.root,
            &format!("{}?organization={}", f.dev_primary_id, f.other_id),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "site owner never gets a cross-org uuid fallback"
    );

    // Root keeps the deployment-wide listing for a correctly-qualified uuid.
    let (status, body) = f
        .owners_request(
            &f.root,
            &format!("{}?organization=other", f.dev_other_id),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "qualified site listing: {body}");
    assert_eq!(usernames(&body), ["ada", "bea", "omar", "pam", "root", "vera"]);

    // Qualifying with an organization the caller does not belong to answers
    // the plain 404 even when the uuid itself is the caller's own template.
    let (status, _) = f
        .owners_request(
            &f.omar,
            &format!("{}?organization=other", f.dev_primary_id),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "primary uuid via other org");

    f.finish().await;
}

/// Pre-existing gates survive the resolution rework: a member of the owning
/// organization without the `user:read` grant answers 403 (not 404, not a
/// listing), and an unknown uuid is the plain 404.
#[tokio::test]
async fn ungranted_members_and_unknown_refs_keep_their_answers() {
    let Some(f) = Fixture::start("owners_gates").await else {
        return;
    };
    f.grant_listing_rights().await;

    // vera is a primary member without user-read.
    let (status, body) = f.owners_request(&f.vera, "solo").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "ungranted member: {body}");
    let (status, body) = f.owners_request(&f.vera, "dev?organization=primary").await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "ungranted member, qualified: {body}"
    );

    let (status, _) = f.owners_request(&f.pam, &Uuid::now_v7().to_string()).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "unknown uuid: plain 404");
    let (status, _) = f.owners_request(&f.pam, "solo?organization=nowhere").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "unknown organization: plain 404");

    f.finish().await;
}
