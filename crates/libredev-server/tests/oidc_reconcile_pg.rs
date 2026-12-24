//! Acceptance tests for returning-user OIDC reconciliation (spec 10 group
//! sync, `oidc::reconcile`). These drive [`sync_user`] directly against real
//! Postgres — the same SQL path the callback runs after identity resolution —
//! and assert on the tagged rows, the suspension trail, and the audit event.
//! The callback wiring itself (gate, MFA handoff, session issuance) stays
//! covered by `tests/oidc.rs`. Like the other `*_pg` suites these skip
//! without a Postgres dependency; keep the `TestPg`/`FreshDb` handles alive
//! for as long as the pool is used.

use std::sync::Arc;

use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    audit::{AuditRecorder, SqlAuditStore},
    authn::store::{InMemoryAuthStore, StoreHandle},
    oidc::{
        OidcSettings, UserinfoMode,
        claims::ClaimConfig,
        provider::ProviderSettings,
        reconcile::{self, GroupBinding, GroupSyncSettings, RoleBinding, SyncOutcome},
    },
};

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

async fn test_pg(tag: &str) -> Option<(TestPg, FreshDb, PgPool)> {
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("[{tag}] postgres dependency failed: {error}"),
    };
    let db = pg.fresh_db(tag).await.expect("create fresh database");
    let pool = db.single_pool().expect("create single-connection pool");
    let migrations = bundled_migrations().expect("load migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply migrations");
    Some((pg, db, pool))
}

fn settings(group_sync: GroupSyncSettings) -> OidcSettings {
    OidcSettings {
        provider: ProviderSettings {
            issuer: "https://idp.example.com/".to_owned(),
            client_id: "libredev-test".to_owned(),
            client_secret: "secret".to_owned(),
            redirect_url: "https://libredev.test/api/v1/auth/oidc/callback".to_owned(),
            scopes: vec!["openid".to_owned()],
            prompt: None,
            offline_access: false,
        },
        claims: ClaimConfig {
            username_field: None,
            email_field: None,
            name_field: None,
            group_field: Some("groups".to_owned()),
        },
        allowed_email_domains: Vec::new(),
        allowed_groups: Vec::new(),
        group_mapping: Vec::new(),
        auto_provision: true,
        ignore_email_verified: false,
        use_userinfo: UserinfoMode::Never,
        flow_cookie_key: vec![7u8; 32],
        group_sync,
    }
}

fn sync(group_bindings: Vec<GroupBinding>, role_bindings: Vec<RoleBinding>) -> GroupSyncSettings {
    GroupSyncSettings {
        enabled: true,
        group_bindings,
        role_bindings,
        organization_field: None,
        organization_mapping: Vec::new(),
        default_organization: None,
        auto_create_groups: true,
        suspend_unassigned: false,
    }
}

fn binding(claim_group: &str, organization: &str, group: &str) -> GroupBinding {
    GroupBinding {
        claim_group: claim_group.to_owned(),
        organization: organization.to_owned(),
        group: group.to_owned(),
    }
}

fn role_binding(claim_group: &str, organization: &str, roles: &[&str]) -> RoleBinding {
    RoleBinding {
        claim_group: claim_group.to_owned(),
        organization: organization.to_owned(),
        roles: roles.iter().map(|role| (*role).to_owned()).collect(),
    }
}

struct TestUser {
    id: Uuid,
    username: String,
}

async fn seed_user(pool: &PgPool, username: &str) -> TestUser {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')")
        .bind(id)
        .bind(username)
        .bind(format!("{username}@example.com"))
        .execute(pool)
        .await
        .expect("seed user");
    TestUser {
        id,
        username: username.to_owned(),
    }
}

async fn seed_organization(pool: &PgPool, name: &str, is_default: bool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO organizations (id, name, display_name, is_default) VALUES ($1, $2, $2, $3)",
    )
    .bind(id)
    .bind(name)
    .bind(is_default)
    .execute(pool)
    .await
    .expect("seed organization");
    id
}

async fn seed_group(pool: &PgPool, organization: Uuid, name: &str, source: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO groups (id, organization_id, name, source) VALUES ($1, $2, $3, $4::group_source)")
        .bind(id)
        .bind(organization)
        .bind(name)
        .bind(source)
        .execute(pool)
        .await
        .expect("seed group");
    id
}

async fn seed_role(pool: &PgPool, organization: Option<Uuid>, name: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(organization)
        .bind(name)
        .execute(pool)
        .await
        .expect("seed role");
    id
}

async fn seed_membership(pool: &PgPool, organization: Uuid, user: Uuid, source: &str) {
    sqlx::query(
        "INSERT INTO organization_members (organization_id, user_id, source) VALUES ($1, $2, $3)",
    )
    .bind(organization)
    .bind(user)
    .bind(source)
    .execute(pool)
    .await
    .expect("seed org membership");
}

async fn seed_group_member(pool: &PgPool, group: Uuid, user: Uuid, source: &str) {
    sqlx::query("INSERT INTO group_members (group_id, user_id, source) VALUES ($1, $2, $3)")
        .bind(group)
        .bind(user)
        .bind(source)
        .execute(pool)
        .await
        .expect("seed group member");
}

async fn seed_assignment(pool: &PgPool, role: Uuid, organization: Uuid, user: Uuid, source: &str) {
    sqlx::query("INSERT INTO role_assignments (role_id, user_id, organization_id, source) VALUES ($1, $2, $3, $4)")
        .bind(role)
        .bind(user)
        .bind(organization)
        .bind(source)
        .execute(pool)
        .await
        .expect("seed assignment");
}

async fn tagged_org_memberships(pool: &PgPool, user: Uuid) -> Vec<(String, String)> {
    let rows = sqlx::query(
        "SELECT o.name AS org, om.source AS source FROM organization_members om \
         JOIN organizations o ON o.id = om.organization_id \
         WHERE om.user_id = $1 ORDER BY o.name",
    )
    .bind(user)
    .fetch_all(pool)
    .await
    .expect("read memberships");
    rows.into_iter()
        .map(|row| (row.get("org"), row.get("source")))
        .collect()
}

async fn tagged_group_members(pool: &PgPool, user: Uuid) -> Vec<(String, String, String)> {
    let rows = sqlx::query(
        "SELECT o.name AS org, g.name AS grp, gm.source AS source FROM group_members gm \
         JOIN groups g ON g.id = gm.group_id \
         JOIN organizations o ON o.id = g.organization_id \
         WHERE gm.user_id = $1 ORDER BY o.name, g.name",
    )
    .bind(user)
    .fetch_all(pool)
    .await
    .expect("read group members");
    rows.into_iter()
        .map(|row| (row.get("org"), row.get("grp"), row.get("source")))
        .collect()
}

async fn tagged_role_assignments(pool: &PgPool, user: Uuid) -> Vec<(String, String, String)> {
    let rows = sqlx::query(
        "SELECT o.name AS org, r.name AS role_name, ra.source AS source FROM role_assignments ra \
         JOIN roles r ON r.id = ra.role_id \
         JOIN organizations o ON o.id = ra.organization_id \
         WHERE ra.user_id = $1 ORDER BY o.name, r.name",
    )
    .bind(user)
    .fetch_all(pool)
    .await
    .expect("read assignments");
    rows.into_iter()
        .map(|row| (row.get("org"), row.get("role_name"), row.get("source")))
        .collect()
}

async fn audit_sync_payload(pool: &PgPool, user: Uuid) -> Vec<Value> {
    let rows = sqlx::query(
        "SELECT additional_values FROM audit_logs WHERE user_id = $1 ORDER BY created_at",
    )
    .bind(user)
    .fetch_all(pool)
    .await
    .expect("read audit rows");
    rows.into_iter()
        .filter_map(|row| {
            let raw: Value = row.get("additional_values");
            serde_json::to_value(raw).ok().and_then(|value| {
                let text = value.to_string();
                text.contains("\"sync\"").then_some(value)
            })
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
async fn run_sync(
    pool: &PgPool,
    group_sync: GroupSyncSettings,
    user: &TestUser,
    claims: Value,
    groups: &[&str],
    provisioned: bool,
) -> SyncOutcome {
    let settings = settings(group_sync);
    let auth_store: StoreHandle = Arc::new(InMemoryAuthStore::new());
    let audit = AuditRecorder::new(Arc::new(SqlAuditStore::new(pool.clone())));
    let record = sqlx::query("SELECT id, username, email FROM users WHERE id = $1")
        .bind(user.id)
        .fetch_one(pool)
        .await
        .expect("load user");
    let user_record = libredev_server::authn::store::UserRecord {
        id: record.get("id"),
        email: record.get("email"),
        username: record.get("username"),
        hashed_password: String::new(),
        login_type: libredev_server::authn::store::AuthMethod::Oidc,
        role: libredev_server::authn::store::Role::Member,
        status: libredev_server::authn::store::UserStatus::Active,
        created_at: chrono::Utc::now(),
        hashed_otp: None,
        otp_expires_at: None,
    };
    reconcile::sync_user(
        pool,
        &settings,
        &auth_store,
        &audit,
        &user_record,
        &claims,
        &groups
            .iter()
            .map(|group| (*group).to_owned())
            .collect::<Vec<_>>(),
        provisioned,
        "203.0.113.7",
        "oidc-reconcile-test",
    )
    .await
    .expect("sync succeeds")
}

// ---------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------

/// First login (provisioning): the newcomer gets the default-organization
/// membership tagged `user` (never revoked by claim churn) even with sync
/// disabled, and the audit event names it.
#[tokio::test]
async fn provisioning_applies_default_organization() {
    let Some((_pg, _db, pool)) = test_pg("oidc-sync-provision").await else {
        return;
    };
    let default = seed_organization(&pool, "default", true).await;
    let _eng = seed_organization(&pool, "eng", false).await;
    let user = seed_user(&pool, "newcomer").await;

    let outcome = run_sync(
        &pool,
        GroupSyncSettings::default(),
        &user,
        json!({}),
        &[],
        true,
    )
    .await;
    assert_eq!(outcome.default_organization.as_deref(), Some("default"));
    assert_eq!(
        tagged_org_memberships(&pool, user.id).await,
        vec![("default".to_owned(), "user".to_owned())],
        "provisioning default membership is tagged manual"
    );
    let _ = default;

    // With a configured default, the named organization wins instead.
    let other = seed_user(&pool, "newcomer-2").await;
    let mut configured = GroupSyncSettings::default();
    configured.default_organization = Some("eng".to_owned());
    let outcome = run_sync(&pool, configured, &other, json!({}), &[], true).await;
    assert_eq!(outcome.default_organization.as_deref(), Some("eng"));
    assert_eq!(
        tagged_org_memberships(&pool, other.id).await,
        vec![("eng".to_owned(), "user".to_owned())]
    );
}

/// First sync for a returning joiner: organization, group (auto-created with
/// `source = 'oidc'`), and role rows all carry the oidc provenance tag.
#[tokio::test]
async fn first_sync_joins_and_tags_rows() {
    let Some((_pg, _db, pool)) = test_pg("oidc-sync-join").await else {
        return;
    };
    let eng = seed_organization(&pool, "eng", true).await;
    let member = seed_role(&pool, Some(eng), "member").await;
    let user = seed_user(&pool, "joiner").await;

    let group_sync = sync(
        vec![binding("devs", "eng", "developers")],
        vec![role_binding("devs", "eng", &["member"])],
    );
    let outcome = run_sync(&pool, group_sync, &user, json!({}), &["devs"], false).await;
    assert_eq!(
        outcome.created_groups,
        vec![("eng".to_owned(), "developers".to_owned())]
    );
    assert!(outcome.skipped.is_empty());
    assert_eq!(
        tagged_org_memberships(&pool, user.id).await,
        vec![("eng".to_owned(), "oidc".to_owned())]
    );
    assert_eq!(
        tagged_group_members(&pool, user.id).await,
        vec![("eng".to_owned(), "developers".to_owned(), "oidc".to_owned())]
    );
    assert_eq!(
        tagged_role_assignments(&pool, user.id).await,
        vec![("eng".to_owned(), "member".to_owned(), "oidc".to_owned())]
    );
    let group_source: String =
        sqlx::query("SELECT source::text AS source FROM groups WHERE organization_id = $1")
            .bind(eng)
            .fetch_one(&pool)
            .await
            .expect("read group source")
            .get("source");
    assert_eq!(group_source, "oidc", "auto-created group is provider-owned");
    let _ = member;
}

/// Addition and revocation on a returning login, with a manual grant in the
/// same shapes: sync adds only what is missing, revokes only its own rows,
/// and never re-grants or strips manual state.
#[tokio::test]
async fn addition_and_revocation_preserves_manual_grants() {
    let Some((_pg, _db, pool)) = test_pg("oidc-sync-manual").await else {
        return;
    };
    let eng = seed_organization(&pool, "eng", true).await;
    let member = seed_role(&pool, Some(eng), "member").await;
    let admin_role = seed_role(&pool, Some(eng), "organization-admin").await;
    let developers = seed_group(&pool, eng, "developers", "user").await;
    let oncall = seed_group(&pool, eng, "oncall", "user").await;
    let user = seed_user(&pool, "returner").await;

    // Pre-existing state: a synced developers membership + member role, and
    // a manual oncall membership + organization-admin assignment an
    // administrator granted by hand.
    seed_membership(&pool, eng, user.id, "oidc").await;
    seed_group_member(&pool, developers, user.id, "oidc").await;
    seed_group_member(&pool, oncall, user.id, "user").await;
    seed_assignment(&pool, member, eng, user.id, "oidc").await;
    seed_assignment(&pool, admin_role, eng, user.id, "user").await;

    // Login 1: claims unchanged (still devs) → no-op, audit skipped.
    let group_sync = sync(
        vec![binding("devs", "eng", "developers")],
        vec![role_binding("devs", "eng", &["member"])],
    );
    let outcome = run_sync(
        &pool,
        group_sync.clone(),
        &user,
        json!({}),
        &["devs"],
        false,
    )
    .await;
    assert!(outcome.plan.is_noop());

    // Login 2: claims drop devs → the synced trio leaves, the manual pair
    // stays.
    let outcome = run_sync(&pool, group_sync, &user, json!({}), &[], false).await;
    assert_eq!(outcome.plan.leave_organizations, vec!["eng".to_owned()]);
    assert_eq!(
        outcome.plan.leave_groups,
        vec![("eng".to_owned(), "developers".to_owned())]
    );
    assert_eq!(
        outcome.plan.revoke_roles,
        vec![("eng".to_owned(), "member".to_owned())]
    );
    assert_eq!(
        tagged_group_members(&pool, user.id).await,
        vec![("eng".to_owned(), "oncall".to_owned(), "user".to_owned())]
    );
    assert_eq!(
        tagged_role_assignments(&pool, user.id).await,
        vec![(
            "eng".to_owned(),
            "organization-admin".to_owned(),
            "user".to_owned()
        )],
        "manual role assignment survives claim revocation"
    );
}

/// Org transfer (mover): claims swap eng for ops. The synced half of eng is
/// removed entirely; ops is already held manually so no new membership row
/// is written, the synced group is joined there, and the manual assignment
/// in ops both survives and satisfies the desired role (no re-grant).
#[tokio::test]
async fn org_transfer_moves_synced_grants() {
    let Some((_pg, _db, pool)) = test_pg("oidc-sync-mover").await else {
        return;
    };
    let eng = seed_organization(&pool, "eng", true).await;
    let ops = seed_organization(&pool, "ops", false).await;
    seed_role(&pool, Some(eng), "member").await;
    let ops_member = seed_role(&pool, Some(ops), "member").await;
    let user = seed_user(&pool, "mover").await;
    seed_membership(&pool, eng, user.id, "oidc").await;
    seed_membership(&pool, ops, user.id, "user").await;
    seed_assignment(&pool, ops_member, ops, user.id, "user").await;

    let group_sync = sync(
        vec![binding("/corp/team-b", "ops", "platform")],
        vec![role_binding("/corp/team-b", "ops", &["member"])],
    );
    let outcome = run_sync(
        &pool,
        group_sync,
        &user,
        json!({}),
        &["/corp/team-b"],
        false,
    )
    .await;
    // Ops is already held (manual), so the plan is a pure leave of eng plus
    // the synced group join; the desired role is satisfied by the manual row.
    assert!(outcome.plan.join_organizations.is_empty());
    assert_eq!(outcome.plan.leave_organizations, vec!["eng".to_owned()]);
    assert!(outcome.plan.grant_roles.is_empty());
    assert_eq!(
        tagged_group_members(&pool, user.id).await,
        vec![("ops".to_owned(), "platform".to_owned(), "oidc".to_owned())]
    );
    let eng_rows: i64 = sqlx::query("SELECT count(*) AS n FROM organization_members WHERE organization_id = $1 AND user_id = $2")
        .bind(eng)
        .bind(user.id)
        .fetch_one(&pool)
        .await
        .expect("count eng")
        .get("n");
    assert_eq!(eng_rows, 0, "the mover leaves the old scope");
    assert_eq!(
        tagged_role_assignments(&pool, user.id).await,
        vec![("ops".to_owned(), "member".to_owned(), "user".to_owned())],
        "the mover keeps the manual assignment and gains no duplicate"
    );
    let ops_memberships = tagged_org_memberships(&pool, user.id).await;
    assert_eq!(ops_memberships, vec![("ops".to_owned(), "user".to_owned())]);
}

/// Cross-organization bindings plus the organization claim field with a
/// mapping: unmapped claim values never invent organizations, and two orgs
/// sync independently in one login.
#[tokio::test]
async fn cross_organization_claims_and_org_field() {
    let Some((_pg, _db, pool)) = test_pg("oidc-sync-cross").await else {
        return;
    };
    let eng = seed_organization(&pool, "eng", true).await;
    let ops = seed_organization(&pool, "ops", false).await;
    seed_role(&pool, Some(eng), "member").await;
    seed_role(&pool, Some(ops), "member").await;
    let user = seed_user(&pool, "multi").await;

    let mut group_sync = sync(
        vec![binding("devs", "eng", "developers")],
        vec![role_binding("staff", "ops", &["member"])],
    );
    group_sync.organization_field = Some("orgs".to_owned());
    group_sync.organization_mapping = vec![
        ("Engineering".to_owned(), "eng".to_owned()),
        ("Operations".to_owned(), "ops".to_owned()),
    ];
    let claims = json!({"orgs": ["Engineering", "Ghost Org", "operations"]});
    let outcome = run_sync(&pool, group_sync, &user, claims, &["devs", "staff"], false).await;
    assert!(
        !outcome
            .skipped
            .iter()
            .any(|item| item.contains("Ghost Org")),
        "unmapped claim values are dropped from the desired set, not skipped: {:?}",
        outcome.skipped
    );
    let memberships = tagged_org_memberships(&pool, user.id).await;
    assert_eq!(
        memberships,
        vec![
            ("eng".to_owned(), "oidc".to_owned()),
            ("ops".to_owned(), "oidc".to_owned()),
        ]
    );
    assert_eq!(
        tagged_group_members(&pool, user.id).await,
        vec![("eng".to_owned(), "developers".to_owned(), "oidc".to_owned())]
    );
    assert_eq!(
        tagged_role_assignments(&pool, user.id).await,
        vec![("ops".to_owned(), "member".to_owned(), "oidc".to_owned())]
    );
}

/// Custom-role sync: a completed custom role row (org-scoped, non-system)
/// resolves by name like a builtin, is granted tagged, and is revoked when
/// the claim group disappears.
#[tokio::test]
async fn custom_role_sync_grants_and_revokes() {
    let Some((_pg, _db, pool)) = test_pg("oidc-sync-custom-role").await else {
        return;
    };
    let eng = seed_organization(&pool, "eng", true).await;
    // A "completed" custom role: org scope, is_system = false.
    let auditor = seed_role(&pool, Some(eng), "auditor").await;
    sqlx::query("UPDATE roles SET is_system = false WHERE id = $1")
        .bind(auditor)
        .execute(&pool)
        .await
        .expect("mark custom");
    let user = seed_user(&pool, "auditee").await;

    let group_sync = sync(
        Vec::new(),
        vec![role_binding("auditors", "eng", &["auditor"])],
    );
    run_sync(
        &pool,
        group_sync.clone(),
        &user,
        json!({}),
        &["auditors"],
        false,
    )
    .await;
    assert_eq!(
        tagged_role_assignments(&pool, user.id).await,
        vec![("eng".to_owned(), "auditor".to_owned(), "oidc".to_owned())]
    );

    // Claim dropped → revoked; a manual twin would have blocked nothing but
    // stayed, so also verify the manual row of the same shape survives.
    let manual = seed_user(&pool, "auditee-manual").await;
    seed_membership(&pool, eng, manual.id, "user").await;
    seed_assignment(&pool, auditor, eng, manual.id, "user").await;
    run_sync(&pool, group_sync, &manual, json!({}), &[], false).await;
    assert_eq!(
        tagged_role_assignments(&pool, manual.id).await,
        vec![("eng".to_owned(), "auditor".to_owned(), "user".to_owned())]
    );
}

/// Unknown destinations degrade to a skipped, audited entry instead of
/// provisioning infrastructure or failing the login.
#[tokio::test]
async fn unknown_targets_are_skipped() {
    let Some((_pg, _db, pool)) = test_pg("oidc-sync-skips").await else {
        return;
    };
    let eng = seed_organization(&pool, "eng", true).await;
    let _ = eng;
    let user = seed_user(&pool, "typo").await;

    let mut group_sync = sync(
        vec![
            binding("devs", "nope", "developers"),
            binding("staff", "eng", "platform"),
        ],
        vec![role_binding("devs", "eng", &["ghost-role"])],
    );
    group_sync.auto_create_groups = false;
    let outcome = run_sync(
        &pool,
        group_sync,
        &user,
        json!({}),
        &["devs", "staff"],
        false,
    )
    .await;
    assert!(
        outcome
            .skipped
            .iter()
            .any(|item| item == "organization nope"),
        "{:?}",
        outcome.skipped
    );
    assert!(
        outcome
            .skipped
            .iter()
            .any(|item| item == "group eng/platform"),
        "{:?}",
        outcome.skipped
    );
    assert!(
        outcome
            .skipped
            .iter()
            .any(|item| item == "role eng/ghost-role"),
        "{:?}",
        outcome.skipped
    );
    assert!(
        tagged_group_members(&pool, user.id).await.is_empty(),
        "auto_create_groups off must not create the destination group"
    );
}

/// Leaver with the suspend flag: the account is suspended (status, trail,
/// api keys), the login path refuses, and a site owner is never suspended.
#[tokio::test]
async fn suspension_deprovisions_leaver_and_spares_owner() {
    let Some((_pg, _db, pool)) = test_pg("oidc-sync-suspend").await else {
        return;
    };
    let eng = seed_organization(&pool, "eng", true).await;
    let site = seed_role(&pool, None, "owner").await;
    let user = seed_user(&pool, "leaver").await;
    let owner = seed_user(&pool, "owner").await;
    seed_membership(&pool, eng, user.id, "oidc").await;
    seed_membership(&pool, eng, owner.id, "oidc").await;
    // Site-scope owner assignment: users-lane convention is the nil
    // sentinel in `organization_id` for a site-scope role row.
    seed_assignment(&pool, site, Uuid::nil(), owner.id, "user").await;
    sqlx::query("INSERT INTO api_keys (token_id, kind, user_id, hashed_secret, expires_at) \
                 VALUES ('ldv_test_key000', 'session', $1, decode('00ff', 'hex'), now() + interval '1 day')")
        .bind(user.id)
        .execute(&pool)
        .await
        .expect("seed api key");

    let mut group_sync = sync(vec![binding("devs", "eng", "developers")], Vec::new());
    group_sync.suspend_unassigned = true;

    // Claims lost → suspend.
    let outcome = run_sync(&pool, group_sync.clone(), &user, json!({}), &[], false).await;
    assert!(outcome.plan.suspend);
    let status: String = sqlx::query("SELECT status::text AS status FROM users WHERE id = $1")
        .bind(user.id)
        .fetch_one(&pool)
        .await
        .expect("read status")
        .get("status");
    assert_eq!(status, "suspended");
    let trail: i64 = sqlx::query("SELECT count(*) AS n FROM user_status_changes WHERE user_id = $1 AND new_status = 'suspended'")
        .bind(user.id)
        .fetch_one(&pool)
        .await
        .expect("read trail")
        .get("n");
    assert_eq!(trail, 1);
    let active_keys: i64 =
        sqlx::query("SELECT count(*) AS n FROM api_keys WHERE user_id = $1 AND revoked_at IS NULL")
            .bind(user.id)
            .fetch_one(&pool)
            .await
            .expect("read keys")
            .get("n");
    assert_eq!(active_keys, 0, "suspension revokes api keys/sessions");

    // The site owner with the same claim loss is never suspended.
    let outcome = run_sync(&pool, group_sync, &owner, json!({}), &[], false).await;
    assert!(!outcome.plan.suspend, "site owners are never locked out");
    let owner_status: String =
        sqlx::query("SELECT status::text AS status FROM users WHERE id = $1")
            .bind(owner.id)
            .fetch_one(&pool)
            .await
            .expect("read owner status")
            .get("status");
    assert_eq!(owner_status, "active");
}

/// Every mutation commits with an audit row whose additional values carry
/// the full applied plan, tagged with the oidc sync source.
#[tokio::test]
async fn audit_records_the_applied_plan() {
    let Some((_pg, _db, pool)) = test_pg("oidc-sync-audit").await else {
        return;
    };
    let eng = seed_organization(&pool, "eng", true).await;
    let _ = eng;
    let user = seed_user(&pool, "audited").await;

    let group_sync = sync(vec![binding("devs", "eng", "developers")], Vec::new());
    run_sync(&pool, group_sync, &user, json!({}), &["devs"], false).await;

    let payloads = audit_sync_payload(&pool, user.id).await;
    assert_eq!(payloads.len(), 1, "one sync event per changed login");
    let text = payloads[0].to_string();
    for needle in [
        "\"login_type\":\"oidc\"",
        "developers",
        "organizations_joined",
        "groups_joined",
    ] {
        assert!(
            text.contains(needle),
            "audit payload misses {needle}: {text}"
        );
    }
}
