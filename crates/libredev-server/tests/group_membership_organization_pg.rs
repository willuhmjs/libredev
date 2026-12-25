//! Real-PostgreSQL tests for the server-side group-membership organization
//! boundary on `PUT /api/v1/groups/{group}/members` and the member reads.
//!
//! The through-line: a group's membership is an organization-scoped
//! relationship. The whole-set replacement must validate the ENTIRE intended
//! final set against `organization_members` for the group's organization,
//! inside the replacement transaction and before any delete, insert, audit,
//! or outbox write. Every request here is a direct HTTP call against a
//! loopback server — exactly how a scripted client bypasses the Svelte
//! settings page's client-side `userBelongsToOrganization` courtesy check;
//! the server-side gate is the boundary. The suite covers outsider
//! rejection, mixed valid/invalid atomicity (unchanged rows, audit logs,
//! and export outbox), duplicate/unknown/deleted ids, the suspended-but-live
//! status rule, legacy cross-organization rows (hidden from member reads,
//! never re-admitted, removable by omission), serialized concurrent
//! replacements, and a store-level proof that a concurrent organization
//! membership revocation cannot slip between the eligibility check and the
//! writes.
//!
//! Test naming: GM-NN.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::{Router, http::StatusCode};
use libredev_db::{MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::tokens::TokenHasher;
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::backfill;
use libredev_server::shutdown::NoopRegistry;
use libredev_server::{AppState, ServerOptions};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::Row as _;
use tokio::net::TcpListener;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

// Shim for the `#[path]`-included module: its `use crate::{...}` lines
// resolve against this crate root. Same strategy as `tests/orgs_groups.rs`.
#[allow(unused_imports)]
use libredev_server::{ApiError, ApiResult, audit, authn, authorization};

#[path = "../src/users/mod.rs"]
mod users;

struct Actor {
    id: Uuid,
    #[allow(dead_code)] // fixture identity; asserted through responses
    username: String,
}

struct Ctx {
    _pg: TestPg,
    pool: PgPool,
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    store: Arc<InMemoryAuthStore>,
    auth: AuthService,
    owner_token: String,
    /// Home organization: owns the group under test.
    home: Uuid,
    /// A second, unrelated organization.
    away: Uuid,
    /// Group `team` inside `home`.
    group: Uuid,
    ada: Actor,  // live member of `home`
    pam: Actor,  // live member of `home`
    omar: Actor, // live member of `away` only: the outsider to `home`
}

impl Ctx {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            eprintln!("SKIP {tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = fresh.pool().await.expect("pool");
        let migrations = bundled_migrations().expect("bundled migrations");
        migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("apply migrations");

        let config = libredev_config::Deployment::default();
        let store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_hashers(
            store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            TokenHasher::test_default(),
        );
        let owner = store
            .create_user("owner@example.com", "owner", "seeded", Role::Owner)
            .await
            .expect("create owner");
        let owner_token = auth
            .issue_session(&owner, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("owner session")
            .token;
        seed_user_row(&pool, owner.id, "owner", "owner@example.com").await;

        let home = Uuid::now_v7();
        let away = Uuid::now_v7();
        for (id, name) in [(home, "home"), (away, "away")] {
            sqlx::query("INSERT INTO organizations (id, name, display_name) VALUES ($1, $2, $2)")
                .bind(id)
                .bind(name)
                .execute(&pool)
                .await
                .expect("seed organization");
        }
        let ada = Ctx::seed_member(&store, &auth, &pool, "ada", &[home]).await;
        let pam = Ctx::seed_member(&store, &auth, &pool, "pam", &[home]).await;
        let omar = Ctx::seed_member(&store, &auth, &pool, "omar", &[away]).await;

        let group = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO groups (id, organization_id, name, display_name) \
             VALUES ($1, $2, 'team', 'Team')",
        )
        .bind(group)
        .bind(home)
        .execute(&pool)
        .await
        .expect("seed group");

        let state = AppState::with_options(
            config,
            ServerOptions::default(),
            Some(pool.clone()),
            Arc::new(NoopRegistry),
        )
        .with_auth(auth.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                users::routes()
                    .merge(backfill::backfill_router())
                    .layer(AddExtensionLayer::new(auth.clone()))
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
            _pg: pg,
            pool,
            addr,
            server,
            store,
            auth,
            owner_token,
            home,
            away,
            group,
            ada,
            pam,
            omar,
        })
    }

    async fn close(self) {
        let Self {
            _pg,
            pool,
            server,
            ..
        } = self;
        let _ = _pg;
        server.abort();
        pool.close().await;
    }

    async fn seed_member(
        store: &Arc<InMemoryAuthStore>,
        auth: &AuthService,
        pool: &PgPool,
        username: &str,
        organizations: &[Uuid],
    ) -> Actor {
        let user = store
            .create_user(
                &format!("{username}@example.com"),
                username,
                "seeded",
                Role::Member,
            )
            .await
            .expect("create member");
        auth.issue_session(&user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("member session");
        seed_user_row(pool, user.id, username, &format!("{username}@example.com")).await;
        for organization in organizations {
            sqlx::query(
                "INSERT INTO organization_members (organization_id, user_id) VALUES ($1, $2)",
            )
            .bind(organization)
            .bind(user.id)
            .execute(pool)
            .await
            .expect("seed membership");
        }
        Actor {
            id: user.id,
            username: username.to_owned(),
        }
    }

    /// A live user belonging to NO organization: the pure outsider.
    async fn member_of_nothing(&self, username: &str) -> Actor {
        Ctx::seed_member(&self.store, &self.auth, &self.pool, username, &[]).await
    }

    async fn join(&self, user: Uuid, organization: Uuid) {
        sqlx::query("INSERT INTO organization_members (organization_id, user_id) VALUES ($1, $2)")
            .bind(organization)
            .bind(user)
            .execute(&self.pool)
            .await
            .expect("seed membership");
    }

    async fn put_members(&self, users: &[Uuid]) -> (StatusCode, Value) {
        self.put_members_at(self.group, users).await
    }

    async fn put_members_at(&self, group: Uuid, users: &[Uuid]) -> (StatusCode, Value) {
        let response = reqwest::Client::new()
            .put(format!(
                "http://{}/api/v1/groups/{}/members",
                self.addr, group
            ))
            .bearer_auth(&self.owner_token)
            .json(&json!({ "users": users }))
            .send()
            .await
            .expect("PUT members");
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn get_members(&self) -> (StatusCode, Value) {
        let response = reqwest::Client::new()
            .get(format!(
                "http://{}/api/v1/groups/{}/members",
                self.addr, self.group
            ))
            .bearer_auth(&self.owner_token)
            .send()
            .await
            .expect("GET members");
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }
}

fn listed_ids(body: &Value) -> Vec<Uuid> {
    body["users"]
        .as_array()
        .expect("users array")
        .iter()
        .map(|entry| entry["id"].as_str().expect("id").parse().expect("uuid"))
        .collect()
}

fn listed_usernames(body: &Value) -> Vec<String> {
    body["users"]
        .as_array()
        .expect("users array")
        .iter()
        .map(|entry| entry["username"].as_str().expect("username").to_owned())
        .collect()
}

fn sorted(mut ids: Vec<Uuid>) -> Vec<Uuid> {
    ids.sort();
    ids
}

async fn stored_member_ids(pool: &PgPool, group: Uuid) -> Vec<Uuid> {
    sorted(
        sqlx::query("SELECT user_id FROM group_members WHERE group_id = $1")
            .bind(group)
            .fetch_all(pool)
            .await
            .expect("stored member ids")
            .into_iter()
            .map(|row| row.get("user_id"))
            .collect(),
    )
}

async fn group_audit_count(pool: &PgPool, group: Uuid) -> i64 {
    sqlx::query(
        "SELECT count(*) AS total FROM audit_logs \
         WHERE resource_type = 'group' AND resource_id = $1",
    )
    .bind(group.to_string())
    .fetch_one(pool)
    .await
    .expect("group audit count")
    .get("total")
}

async fn outbox_count(pool: &PgPool) -> i64 {
    sqlx::query("SELECT count(*) AS total FROM audit_export_outbox")
        .fetch_one(pool)
        .await
        .expect("outbox count")
        .get("total")
}

async fn seed_user_row(pool: &PgPool, id: Uuid, username: &str, email: &str) {
    sqlx::query(
        "INSERT INTO users (id, username, email, name, hashed_password, status) \
         VALUES ($1, $2, $3, $4, 'seeded'::bytea, 'active')",
    )
    .bind(id)
    .bind(username)
    .bind(email)
    .bind(format!("User {username}"))
    .execute(pool)
    .await
    .expect("seed user row");
}

/// GM-01: valid whole-set replacement succeeds with unchanged response
/// shape; any outsider in the set — alone or mixed with valid ids — is
/// refused with the `users` validation, atomically: memberships, group
/// audit rows, and export-outbox rows are all untouched by the refusal.
#[tokio::test]
async fn gm_01_outsider_refusal_is_atomic_and_valid_sets_succeed() {
    let Some(ctx) = Ctx::start("gm01").await else {
        return;
    };

    // Valid replacement: the unchanged success contract (200 + full
    // profiles for the requested ids).
    let (status, ok) = ctx.put_members(&[ctx.ada.id, ctx.pam.id]).await;
    assert_eq!(status, StatusCode::OK, "valid set: {ok}");
    assert_eq!(
        sorted(listed_ids(&ok)),
        sorted(vec![ctx.ada.id, ctx.pam.id]),
        "success response shape unchanged: {ok}"
    );
    assert_eq!(
        stored_member_ids(&ctx.pool, ctx.group).await,
        sorted(vec![ctx.ada.id, ctx.pam.id])
    );
    let audits_after_ok = group_audit_count(&ctx.pool, ctx.group).await;
    assert!(
        audits_after_ok >= 1,
        "the valid replacement wrote its audit row"
    );

    let audits = group_audit_count(&ctx.pool, ctx.group).await;
    let outbox = outbox_count(&ctx.pool).await;

    // Outsider alone.
    let stranger = ctx.member_of_nothing("stranger").await;
    let (status, body) = ctx.put_members(&[stranger.id]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "outsider alone: {body}");
    assert_eq!(body["code"], "VALIDATION_FAILED", "{body}");
    assert_eq!(body["validations"][0]["field"], "users", "{body}");

    // Mixed valid + invalid: refused as a whole, nothing half-applied.
    let (status, mixed) = ctx.put_members(&[ctx.ada.id, ctx.pam.id, stranger.id]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "mixed set: {mixed}");
    assert_eq!(mixed["validations"][0]["field"], "users", "{mixed}");

    // Member of the OTHER organization is an outsider here too.
    let (status, foreign) = ctx.put_members(&[ctx.ada.id, ctx.pam.id, ctx.omar.id]).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "cross-org member: {foreign}"
    );
    assert_eq!(foreign["validations"][0]["field"], "users", "{foreign}");

    // Refusals changed nothing: still exactly {ada, pam}, no new audit or
    // outbox rows.
    assert_eq!(
        stored_member_ids(&ctx.pool, ctx.group).await,
        sorted(vec![ctx.ada.id, ctx.pam.id]),
        "refusals must not touch membership rows"
    );
    assert_eq!(
        group_audit_count(&ctx.pool, ctx.group).await,
        audits,
        "refusals must not write audit rows"
    );
    assert_eq!(
        outbox_count(&ctx.pool).await,
        outbox,
        "refusals must not queue outbox exports"
    );

    // The outsider can join the organization and then be added: the rule
    // is the organization boundary, not a per-user blacklist.
    ctx.join(stranger.id, ctx.home).await;
    let (status, joined) = ctx
        .put_members(&[ctx.ada.id, ctx.pam.id, stranger.id])
        .await;
    assert_eq!(status, StatusCode::OK, "joined member: {joined}");
    assert_eq!(
        stored_member_ids(&ctx.pool, ctx.group).await,
        sorted(vec![ctx.ada.id, ctx.pam.id, stranger.id])
    );

    ctx.close().await;
}

/// GM-02: duplicate ids, unknown ids, and deleted (soft-deleted) users are
/// all refused with the `users` validation while the stored set is
/// unchanged; a suspended-but-live member of the organization stays
/// eligible (the intended live rule is `deleted_at IS NULL`, matching the
/// pre-existing `require_live_users` gate).
#[tokio::test]
async fn gm_02_duplicates_unknowns_and_deleted_ids_refused_live_rule_unchanged() {
    let Some(ctx) = Ctx::start("gm02").await else {
        return;
    };
    let (status, ok) = ctx.put_members(&[ctx.ada.id, ctx.pam.id]).await;
    assert_eq!(status, StatusCode::OK, "baseline: {ok}");
    let baseline = sorted(vec![ctx.ada.id, ctx.pam.id]);

    let (status, dup) = ctx.put_members(&[ctx.ada.id, ctx.ada.id]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "duplicate ids: {dup}");
    assert_eq!(dup["validations"][0]["field"], "users", "{dup}");

    let (status, unknown) = ctx.put_members(&[ctx.ada.id, Uuid::now_v7()]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "unknown id: {unknown}");
    assert_eq!(unknown["validations"][0]["field"], "users", "{unknown}");

    // A deleted row inside the organization is still ineligible.
    let gone = ctx.member_of_nothing("gone").await;
    ctx.join(gone.id, ctx.home).await;
    sqlx::query("UPDATE users SET deleted_at = now() WHERE id = $1")
        .bind(gone.id)
        .execute(&ctx.pool)
        .await
        .expect("soft delete user");
    let (status, deleted) = ctx.put_members(&[ctx.ada.id, gone.id]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "deleted user: {deleted}");
    assert_eq!(deleted["validations"][0]["field"], "users", "{deleted}");

    assert_eq!(stored_member_ids(&ctx.pool, ctx.group).await, baseline);

    // Suspended-but-live members keep the pre-existing live/status rule:
    // suspension never removed group eligibility, and this lane does not
    // change that.
    let su = Ctx::seed_member(&ctx.store, &ctx.auth, &ctx.pool, "su", &[ctx.home]).await;
    sqlx::query("UPDATE users SET status = 'suspended' WHERE id = $1")
        .bind(su.id)
        .execute(&ctx.pool)
        .await
        .expect("suspend user");
    let (status, with_su) = ctx.put_members(&[ctx.ada.id, su.id]).await;
    assert_eq!(status, StatusCode::OK, "suspended live member: {with_su}");
    assert_eq!(
        stored_member_ids(&ctx.pool, ctx.group).await,
        sorted(vec![ctx.ada.id, su.id])
    );

    ctx.close().await;
}

/// GM-03: legacy cross-organization `group_members` rows (written before
/// the boundary) never disclose full profiles through the member read or
/// the replacement response, are never re-admitted by a whole-set PUT that
/// names them, and stay removable by omission — the workflow that keeps
/// legacy data cleanable without a migration.
#[tokio::test]
async fn gm_03_legacy_cross_org_rows_hidden_then_removable() {
    let Some(ctx) = Ctx::start("gm03").await else {
        return;
    };
    let (status, ok) = ctx.put_members(&[ctx.ada.id]).await;
    assert_eq!(status, StatusCode::OK, "baseline: {ok}");

    // Forge the legacy state directly: omar (an `away` member) holds a
    // `group_members` row in a `home` group.
    sqlx::query("INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)")
        .bind(ctx.group)
        .bind(ctx.omar.id)
        .execute(&ctx.pool)
        .await
        .expect("seed legacy outsider row");

    // The read hides the legacy row instead of disclosing the profile.
    let (status, listed) = ctx.get_members().await;
    assert_eq!(status, StatusCode::OK, "legacy read: {listed}");
    assert_eq!(
        listed_usernames(&listed),
        ["ada".to_owned()],
        "legacy outsider must not appear"
    );
    let text = listed.to_string();
    assert!(
        !text.contains("omar@example.com") && !text.contains(&ctx.omar.id.to_string()),
        "no profile disclosure for the legacy row: {text}"
    );

    // Naming the legacy row in a replacement is refused (final-set rule),
    // even though the row already exists…
    let (status, keep) = ctx.put_members(&[ctx.ada.id, ctx.omar.id]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "keep outsider: {keep}");
    assert_eq!(keep["validations"][0]["field"], "users", "{keep}");
    assert_eq!(
        stored_member_ids(&ctx.pool, ctx.group).await,
        sorted(vec![ctx.ada.id, ctx.omar.id]),
        "refusal keeps both stored rows"
    );

    // …while the omission-style replacement succeeds and cleans up. The
    // success response also never projects the outsider being removed.
    let (status, cleaned) = ctx.put_members(&[ctx.ada.id]).await;
    assert_eq!(status, StatusCode::OK, "legacy cleanup: {cleaned}");
    assert_eq!(listed_usernames(&cleaned), ["ada".to_owned()], "{cleaned}");
    assert_eq!(stored_member_ids(&ctx.pool, ctx.group).await, vec![ctx.ada.id]);

    let (status, after) = ctx.get_members().await;
    assert_eq!(status, StatusCode::OK, "read after cleanup: {after}");
    assert_eq!(listed_ids(&after), vec![ctx.ada.id]);

    ctx.close().await;
}

/// GM-04: concurrent replacements serialize on the group row lock. A valid
/// set racing an invalid set leaves the valid outcome and the honest 400;
/// two valid races resolve to exactly one whole set (never a torn mix),
/// because each transaction validates AFTER acquiring the lock.
#[tokio::test]
async fn gm_04_concurrent_replacements_are_serialized() {
    let Some(ctx) = Ctx::start("gm04").await else {
        return;
    };

    // Valid vs outsider: the outsider PUT must refuse regardless of which
    // transaction acquires the lock first.
    let valid = ctx.put_members(&[ctx.ada.id, ctx.pam.id]);
    let invalid = ctx.put_members(&[ctx.ada.id, ctx.omar.id]);
    let ((valid_status, valid_body), (invalid_status, invalid_body)) =
        tokio::join!(valid, invalid);
    assert_eq!(valid_status, StatusCode::OK, "{valid_body}");
    assert_eq!(
        invalid_status,
        StatusCode::BAD_REQUEST,
        "{invalid_body}"
    );
    assert_eq!(invalid_body["validations"][0]["field"], "users");
    assert_eq!(
        stored_member_ids(&ctx.pool, ctx.group).await,
        sorted(vec![ctx.ada.id, ctx.pam.id]),
        "the valid set is the committed outcome"
    );

    // Valid vs valid: both succeed; the stored state is exactly ONE whole
    // set — the last committer's — never an interleaved mix or a partially
    // applied set.
    let wide = ctx.put_members(&[ctx.ada.id, ctx.pam.id]);
    let narrow = ctx.put_members(&[ctx.pam.id]);
    let ((wide_status, wide_body), (narrow_status, narrow_body)) = tokio::join!(wide, narrow);
    assert_eq!(wide_status, StatusCode::OK, "{wide_body}");
    assert_eq!(narrow_status, StatusCode::OK, "{narrow_body}");
    let final_ids = stored_member_ids(&ctx.pool, ctx.group).await;
    let wide_expected = sorted(vec![ctx.ada.id, ctx.pam.id]);
    let narrow_expected = vec![ctx.pam.id];
    assert!(
        final_ids == wide_expected || final_ids == narrow_expected,
        "final membership must be exactly one committed whole set, got {final_ids:?}"
    );

    ctx.close().await;
}

/// GM-05: the eligibility check holds authoritative rows, so a concurrent
/// organization membership revocation cannot slip between the check and the
/// membership writes. Store-level proof: a transaction that passes
/// `require_organization_member_ids` for `ada` keeps the DELETE of ada's
/// `organization_members` row blocked (row-locked `FOR SHARE`) until the
/// transaction rolls back; a check started after the revocation lands then
/// refuses.
#[tokio::test]
async fn gm_05_membership_revocation_cannot_race_the_check() {
    let Some(ctx) = Ctx::start("gm05").await else {
        return;
    };
    let mut tx = ctx.pool.begin().await.expect("begin tx");

    // The replacement protocol: lock the group, then validate.
    let organization = users::store::lock_group_organization(&mut *tx, ctx.group)
        .await
        .expect("lock group");
    assert_eq!(organization, ctx.home);
    users::store::require_organization_member_ids(&mut *tx, organization, &[ctx.ada.id])
        .await
        .expect("ada is eligible at check time");

    // While the validating transaction is still open, a revocation of that
    // very organization row must queue behind the FOR SHARE lock — it
    // cannot mutate the authoritative state this check just certified.
    let pool = ctx.pool.clone();
    let organization_row = ctx.home;
    let revoked = ctx.ada.id;
    let revoker = tokio::spawn(async move {
        sqlx::query(
            "DELETE FROM organization_members WHERE organization_id = $1 AND user_id = $2",
        )
        .bind(organization_row)
        .bind(revoked)
        .execute(&pool)
        .await
        .expect("revoke membership")
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(400), &revoker)
            .await
            .is_err(),
        "the revocation must block while the validating transaction holds the row locks"
    );

    // Roll the checking transaction back; the revocation then proceeds and
    // the very next eligibility check honestly refuses.
    drop(tx);
    let revoked_rows = revoker.await.expect("revocation completes").rows_affected();
    assert_eq!(revoked_rows, 1, "the queued revocation applies after the rollback");
    let mut tx = ctx.pool.begin().await.expect("re-begin tx");
    let organization = users::store::lock_group_organization(&mut *tx, ctx.group)
        .await
        .expect("lock group again");
    let refusal = users::store::require_organization_member_ids(
        &mut *tx,
        organization,
        &[ctx.ada.id, ctx.pam.id],
    )
    .await;
    assert!(refusal.is_err(), "revoked member is no longer eligible");
    drop(tx);

    ctx.close().await;
}

/// GM-06: unknown and deleted groups keep answering the plain 404 (the
/// locked in-transaction re-read enforces the same live-row predicate as
/// the pre-transaction scope read, so existence hiding is unchanged); an
/// empty final set is a legal replacement.
#[tokio::test]
async fn gm_06_scope_errors_and_empty_set_unchanged() {
    let Some(ctx) = Ctx::start("gm06").await else {
        return;
    };
    let (status, ok) = ctx.put_members(&[ctx.ada.id, ctx.pam.id]).await;
    assert_eq!(status, StatusCode::OK, "baseline: {ok}");

    let (status, cleared) = ctx.put_members(&[]).await;
    assert_eq!(status, StatusCode::OK, "empty set: {cleared}");
    assert!(listed_ids(&cleared).is_empty());
    assert!(stored_member_ids(&ctx.pool, ctx.group).await.is_empty());

    // A soft-deleted group answers 404 — the same envelope an unknown id
    // gets — and the locked re-read inside the replacement transaction
    // enforces the identical live-row predicate, so a group deleted after
    // the scope read still cannot receive a partial write.
    sqlx::query("UPDATE groups SET deleted_at = now() WHERE id = $1")
        .bind(ctx.group)
        .execute(&ctx.pool)
        .await
        .expect("soft delete group");
    let (status, gone) = ctx.put_members(&[ctx.ada.id]).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "deleted group: {gone}");
    let (status_absent, absent) = ctx.put_members(&[ctx.ada.id]).await;
    let (status_unknown, unknown) = ctx
        .put_members_at(Uuid::now_v7(), &[ctx.ada.id])
        .await;
    assert_eq!(status_absent, StatusCode::NOT_FOUND, "gone group: {absent}");
    assert_eq!(status_unknown, StatusCode::NOT_FOUND, "unknown: {unknown}");
    // Same envelope semantics for deleted and unknown groups (request ids
    // are allowed to differ per request).
    assert_eq!(gone["code"], unknown["code"], "{gone} vs {unknown}");
    assert_eq!(gone["message"], unknown["message"], "{gone} vs {unknown}");

    ctx.close().await;
}
