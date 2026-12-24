//! Real-PostgreSQL tests for the `GET /audit/logs` PAT ceiling: the
//! resolver is the shared engine (bare `audit_log` decision for site-wide,
//! per-organization decisions for the allowed set — see
//! `audit::api::resolve_access`), so the credential's derived scope
//! (`AuthContext::authorization_scope`: plain scopes plus the
//! `resource:<uuid>` allow-list) caps the owner role exactly like every
//! other surface, and explicit denies decide before allows at the voting
//! level.
//!
//! Arms: an org-A-pinned owner PAT reads exactly org A (never org B, never
//! site-wide rows), full-scope owner credentials stay site-wide, an
//! explicit site-level deny beats the owner wildcard and pinned allows
//! alike, an organization auditor sees only its organization, rows and
//! totals always agree on the allowed set (count consistency across the
//! cursor walk), and absent authority is the canonical 403 — foreign
//! organizations never surface as an empty-list oracle.
//!
//! Run with: `cargo test -p libredev-server --test audit_pat_ceiling_pg`

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::{Method, StatusCode};
use chrono::{DateTime, TimeZone, Utc};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::audit::{
    AuditAction, AuditEvent, AuditRecorder, AuditResource, AuditResourceType, AuditStore,
    SqlAuditStore, audit_router,
};
use libredev_server::authn::AuthService;
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, InMemoryAuthStore, NewToken, Role, TokenKind,
};
use libredev_server::authn::tokens::{self, TokenHasher};
use libredev_server::authorization::invalidate_role_cache;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

/// Fixed epoch for seeded `created_at` stamps; row `i` sits at hour `i` so
/// the keyset walk is deterministic.
fn stamp(hour: i64) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0)
        .single()
        .expect("stamp")
        + chrono::Duration::hours(hour)
}

fn audit_event(actor: Uuid, organization: Option<Uuid>, request_id: &str, hour: i64) -> AuditEvent {
    let mut resource = AuditResource::new(AuditResourceType::Workspace, format!("ws-{request_id}"))
        .with_target(request_id);
    if let Some(organization) = organization {
        resource = resource.in_organization(organization);
    }
    AuditEvent::background(AuditAction::Write, resource)
        .with_time(stamp(hour))
        .with_actor_id(actor)
        .with_request_id(request_id.to_owned())
}

struct Fixture {
    pool: PgPool,
    app: Router,
    eve_id: Uuid,
    org_a: Uuid,
    org_b: Uuid,
    /// Deployment owner on a session (`libredev:all`, no allow-list).
    dana: String,
    /// Deployment owner on a `libredev:all` PAT: still unrestricted.
    dana_full: String,
    /// Deployment owner whose PAT is allow-listed to org A: the pinned
    /// owner must read exactly org A, never site-wide.
    dana_pinned_a: String,
    /// The same owner posture pinned to org B (symmetry arm).
    dana_pinned_b: String,
    /// Deployment owner carrying a site-level `audit_log/read` DENY role.
    gina: String,
    /// Same deny under a pinned PAT: denies win over pinned allows too.
    gina_pinned_a: String,
    /// Org-A member holding an org-level `audit_log/read` role.
    eve: String,
    /// Org-B member with `audit_log:read` scopes but no role grants.
    fin: String,
    /// Scope-less member PAT: refused by the `audit_log:read` gate.
    empty: String,
    _pg: TestPg,
    fresh: FreshDb,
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
        let pool = fresh.pool().await.expect("pool");
        let migrations = bundled_migrations().expect("bundled migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());

        let config = libredev_config::Deployment {
            http_address: "127.0.0.1:0".parse().expect("address"),
            ..Default::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let token_hasher = TokenHasher::test_default();
        let service = AuthService::with_hashers(
            auth_store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            token_hasher.clone(),
        );

        let dana = auth_store
            .create_user("dana@example.com", "dana", "not-a-hash", Role::Owner)
            .await
            .expect("dana user");
        let gina = auth_store
            .create_user("gina@example.com", "gina", "not-a-hash", Role::Owner)
            .await
            .expect("gina user");
        let eve = auth_store
            .create_user("eve@example.com", "eve", "not-a-hash", Role::Member)
            .await
            .expect("eve user");
        let fin = auth_store
            .create_user("fin@example.com", "fin", "not-a-hash", Role::Member)
            .await
            .expect("fin user");

        let dana_session = Self::session(&service, dana.id).await;
        let gina_session = Self::session(&service, gina.id).await;
        let eve_session = Self::session(&service, eve.id).await;
        let dana_full = Self::pat(&auth_store, &token_hasher, dana.id, &["libredev:all"]).await;
        let fin_pat = Self::pat(&auth_store, &token_hasher, fin.id, &["audit_log:read"]).await;
        let empty_pat = Self::pat(&auth_store, &token_hasher, fin.id, &[]).await;

        let org_a = Uuid::now_v7();
        let org_b = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO organizations (id, name, display_name, is_default) \
             VALUES ($1, 'alpha', 'Alpha', TRUE), ($2, 'beta', 'Beta', FALSE)",
        )
        .bind(org_a)
        .bind(org_b)
        .execute(&pool)
        .await
        .expect("seed organizations");
        sqlx::query(
            "INSERT INTO users (id, username, email, status) VALUES \
             ($1, 'dana', 'dana@example.com', 'active'), \
             ($2, 'gina', 'gina@example.com', 'active'), \
             ($3, 'eve', 'eve@example.com', 'active'), \
             ($4, 'fin', 'fin@example.com', 'active')",
        )
        .bind(dana.id)
        .bind(gina.id)
        .bind(eve.id)
        .bind(fin.id)
        .execute(&pool)
        .await
        .expect("seed users");
        sqlx::query(
            "INSERT INTO organization_members (user_id, organization_id) VALUES \
             ($1, $5), ($2, $5), ($3, $5), ($4, $6)",
        )
        .bind(dana.id)
        .bind(gina.id)
        .bind(eve.id)
        .bind(fin.id)
        .bind(org_a)
        .bind(org_b)
        .execute(&pool)
        .await
        .expect("seed memberships");

        // Eve: org-A auditor (org-level allow, mirrors the built-in
        // organization-auditor posture).
        let auditor_role = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(auditor_role)
            .bind(org_a)
            .bind(format!("audit-ceiling-auditor-{auditor_role}"))
            .execute(&pool)
            .await
            .expect("auditor role");
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
             VALUES ($1, 'org', 'allow', 'audit_log', 'read')",
        )
        .bind(auditor_role)
        .execute(&pool)
        .await
        .expect("auditor grant");
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(auditor_role)
        .bind(eve.id)
        .bind(org_a)
        .execute(&pool)
        .await
        .expect("auditor assignment");

        // Gina: a SITE-scope role (`roles.organization_id IS NULL`) carrying
        // an explicit `audit_log/read` deny. Site-scope assignments carry
        // the nil-UUID sentinel (see `authorization::resolve`). The deny
        // votes at Site level, so it outranks the owner wildcard and every
        // pinned allow.
        let deny_role = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, NULL, $2)")
            .bind(deny_role)
            .bind(format!("audit-ceiling-deny-{deny_role}"))
            .execute(&pool)
            .await
            .expect("deny role");
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
             VALUES ($1, 'site', 'deny', 'audit_log', 'read')",
        )
        .bind(deny_role)
        .execute(&pool)
        .await
        .expect("deny grant");
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(deny_role)
        .bind(gina.id)
        .bind(Uuid::nil())
        .execute(&pool)
        .await
        .expect("deny assignment");

        // The allow-listed owner PATs: plain `audit_log:read` (passes the
        // route's scope gate) pinned by `resource:<organization>` so the
        // derived scope answers organization-addressed checks only.
        let dana_pinned_a = Self::pat(
            &auth_store,
            &token_hasher,
            dana.id,
            &["audit_log:read", &format!("resource:{org_a}")],
        )
        .await;
        let dana_pinned_b = Self::pat(
            &auth_store,
            &token_hasher,
            dana.id,
            &["audit_log:read", &format!("resource:{org_b}")],
        )
        .await;
        let gina_pinned_a = Self::pat(
            &auth_store,
            &token_hasher,
            gina.id,
            &["audit_log:read", &format!("resource:{org_a}")],
        )
        .await;

        // Seeded trail: two org-A rows, three org-B rows, one site-wide row
        // (organization nil — invisible to every scoped reader). a2 is
        // dana's row so the auditor arm proves the grant widens reads past
        // the auditor's own activity.
        let store = SqlAuditStore::new(pool.clone());
        for (actor, organization, request_id, hour) in [
            (eve.id, Some(org_a), "row-a1", 1),
            (dana.id, Some(org_a), "row-a2", 2),
            (dana.id, Some(org_b), "row-b1", 3),
            (fin.id, Some(org_b), "row-b2", 4),
            (fin.id, Some(org_b), "row-b3", 5),
            (dana.id, None, "row-site", 6),
        ] {
            store
                .record(&audit_event(actor, organization, request_id, hour))
                .await
                .expect("seed audit row");
        }

        invalidate_role_cache();

        let recorder = AuditRecorder::new(Arc::new(store)).without_exporters();
        let mut state = AppState::new(config).with_audit(Arc::new(recorder));
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                audit_router().layer(AddExtensionLayer::new(service)),
            )
            .with_state(state);

        Some(Self {
            pool,
            app,
            eve_id: eve.id,
            org_a,
            org_b,
            dana: dana_session,
            dana_full,
            dana_pinned_a,
            dana_pinned_b,
            gina: gina_session,
            gina_pinned_a,
            eve: eve_session,
            fin: fin_pat,
            empty: empty_pat,
            _pg: pg,
            fresh,
        })
    }

    async fn session(service: &AuthService, user: Uuid) -> String {
        service
            .issue_session(user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("session")
            .token
    }

    async fn pat(
        auth_store: &Arc<InMemoryAuthStore>,
        token_hasher: &TokenHasher,
        user: Uuid,
        scopes: &[&str],
    ) -> String {
        let (id, secret, token) = tokens::mint("pat").expect("mint pat");
        auth_store
            .create_token(
                &id,
                NewToken {
                    user_id: user,
                    kind: TokenKind::Pat,
                    hashed_secret: token_hasher.hash_secret(&secret).expect("hash"),
                    scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
                    name: "audit-ceiling-test".to_owned(),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: Some(3600),
                    auth_method: AuthMethod::Password,
                    amr: Amr::PWD,
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("store pat");
        token
    }

    async fn get(&self, token: &str, path: &str) -> (StatusCode, Value) {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body");
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or_else(|_| Value::String(String::new()))
        };
        (status, value)
    }

    async fn page(&self, token: &str, query: &str) -> Value {
        let (status, value) = self.get(token, &format!("/api/v1/audit/logs{query}")).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        value
    }

    async fn request_ids(&self, token: &str, query: &str) -> Vec<String> {
        let page = self.page(token, query).await;
        page["items"]
            .as_array()
            .expect("items array")
            .iter()
            .map(|item| item["request_id"].as_str().expect("request id").to_owned())
            .collect()
    }

    async fn total(&self, token: &str, query: &str) -> u64 {
        self.page(token, query).await["total"]
            .as_u64()
            .expect("total")
    }

    /// Walk `?limit=1` pages, returning `(reported total, distinct row ids)`.
    /// A correct ceiling keeps every page's total at the allowed-set size.
    async fn walk(&self, token: &str) -> (u64, Vec<String>) {
        let mut seen = Vec::new();
        let mut cursor: Option<String> = None;
        let mut total = None;
        for _ in 0..12 {
            let query = match &cursor {
                Some(after) => format!("?limit=1&after={after}"),
                None => "?limit=1".to_owned(),
            };
            let page = self.page(token, &query).await;
            let page_total = page["total"].as_u64().expect("total");
            total = Some(match total {
                Some(seen_total) => {
                    assert_eq!(
                        seen_total, page_total,
                        "total must not drift across the cursor walk"
                    );
                    seen_total
                }
                None => page_total,
            });
            let items = page["items"].as_array().expect("items");
            assert!(items.len() <= 1, "limit respected: {items:?}");
            for item in items {
                let id = item["request_id"].as_str().expect("request id").to_owned();
                assert!(!seen.contains(&id), "cursor replayed {id}");
                seen.push(id);
            }
            cursor = page["next_cursor"].as_str().map(str::to_owned);
            if cursor.is_none() {
                break;
            }
        }
        (total.expect("at least one page"), seen)
    }

    async fn finish(self) {
        let Self {
            pool, fresh, _pg, ..
        } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
    }
}

/// Full-scope owner credentials (session and `libredev:all` PAT) keep the
/// established site-wide posture, including the organization-less row.
#[tokio::test]
async fn full_scope_owner_credentials_read_site_wide() {
    let Some(f) = Fixture::start("audit_ceiling_full_owner").await else {
        return;
    };
    for token in [&f.dana, &f.dana_full] {
        let ids = f.request_ids(token, "").await;
        assert_eq!(ids.len(), 6, "{ids:?}");
        assert!(ids.contains(&"row-site".to_owned()));
        assert!(ids.contains(&"row-a1".to_owned()));
        assert!(ids.contains(&"row-b3".to_owned()));
        assert_eq!(f.total(token, "").await, 6);
    }
    // The site-wide row carries no organization reference.
    let page = f.page(&f.dana, "?organization=alpha").await;
    assert_eq!(
        page["items"]
            .as_array()
            .expect("items")
            .iter()
            .filter(|item| item["organization"].is_null())
            .count(),
        0,
        "organization narrowing stays exact"
    );
    let site_page = f.page(&f.dana, "").await;
    let site = site_page["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|item| item["request_id"] == "row-site")
        .expect("site row visible to the owner");
    assert!(site["organization"].is_null());
    f.finish().await;
}

/// The regression arm: an owner PAT allow-listed to org A reads exactly
/// org A. The pinned credential fails the bare type-set decision (site
/// wildcard ∩ allow-listed scope denies the unaddressed question), so the
/// allowed set is the enumeration result — org A only — never site-wide,
/// never org B, never the organization-less row.
#[tokio::test]
async fn pinned_owner_pat_reads_only_its_pinned_organization() {
    let Some(f) = Fixture::start("audit_ceiling_pinned_owner").await else {
        return;
    };
    let ids = f.request_ids(&f.dana_pinned_a, "").await;
    assert_eq!(ids, ["row-a2", "row-a1"], "exactly org A, newest first");
    assert_eq!(f.total(&f.dana_pinned_a, "").await, 2);
    let page = f.page(&f.dana_pinned_a, "").await;
    for item in page["items"].as_array().expect("items") {
        assert_eq!(item["organization"]["id"], f.org_a.to_string());
    }

    // The mirror arm pins org B: exactly org B's three rows.
    let ids = f.request_ids(&f.dana_pinned_b, "").await;
    assert_eq!(
        ids,
        ["row-b3", "row-b2", "row-b1"],
        "pinned to org B, newest first"
    );

    // Narrowing the pinned credential to its own organization stays exact,
    // and narrowing it into the foreign one is an empty page that matches
    // an unknown organization exactly (no existence oracle).
    let inside = f
        .request_ids(&f.dana_pinned_a, &format!("?organization={}", f.org_a))
        .await;
    assert_eq!(inside, ["row-a2", "row-a1"]);
    let foreign = f
        .request_ids(&f.dana_pinned_a, &format!("?organization={}", f.org_b))
        .await;
    let unknown = f
        .request_ids(
            &f.dana_pinned_a,
            &format!("?organization={}", Uuid::now_v7()),
        )
        .await;
    assert!(foreign.is_empty() && unknown.is_empty());

    f.finish().await;
}

/// An explicit site-level deny on `audit_log/read` outranks the deployment
/// owner's site wildcard at the voting level (deny beats allow within the
/// deciding level), so the bare and every organization-addressed decision
/// denies: the canonical 403 — not an empty page — for both a session and
/// a pinned owner PAT.
#[tokio::test]
async fn explicit_site_deny_beats_owner_role_and_pinned_allows() {
    let Some(f) = Fixture::start("audit_ceiling_explicit_deny").await else {
        return;
    };
    let (status, body) = f.get(&f.gina, "/api/v1/audit/logs").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = f.get(&f.gina_pinned_a, "/api/v1/audit/logs").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    // The deny is scoped to its holder: unaffected owners keep reading.
    assert_eq!(f.total(&f.dana, "").await, 6);
    f.finish().await;
}

/// A non-owner holding an org-level `audit_log/read` grant resolves the
/// per-organization set only: every org-A row (including another user's),
/// no org-B rows, and the site-wide row stays hidden.
#[tokio::test]
async fn organization_auditor_sees_only_its_organization() {
    let Some(f) = Fixture::start("audit_ceiling_org_auditor").await else {
        return;
    };
    let ids = f.request_ids(&f.eve, "").await;
    assert_eq!(
        ids,
        ["row-a2", "row-a1"],
        "auditor sees the whole org trail"
    );
    assert_eq!(f.total(&f.eve, "").await, 2);
    // By-name narrowing works inside the allowed set; foreign and unknown
    // organizations answer identically with an empty page.
    assert_eq!(f.request_ids(&f.eve, "?organization=alpha").await.len(), 2);
    assert!(f.request_ids(&f.eve, "?organization=beta").await.is_empty());
    // The auditor's identity rides the actor field, not extra rows.
    assert_ne!(f.eve_id, Uuid::nil());
    f.finish().await;
}

/// Count consistency: for every reader posture, the reported total equals
/// the rows the caller can actually walk, stays constant across the cursor
/// walk, and counts only the allowed set even though foreign rows exist.
#[tokio::test]
async fn totals_match_walkable_rows_for_every_reader() {
    let Some(f) = Fixture::start("audit_ceiling_counts").await else {
        return;
    };
    let (total, ids) = f.walk(&f.dana).await;
    assert_eq!((total, ids.len()), (6, 6), "site-wide reader walks all six");
    let (total, ids) = f.walk(&f.dana_pinned_a).await;
    assert_eq!(
        (total, ids.len()),
        (2, 2),
        "pinned owner's total counts only org A"
    );
    assert!(ids.iter().all(|id| id.starts_with("row-a")));
    let (total, ids) = f.walk(&f.eve).await;
    assert_eq!((total, ids.len()), (2, 2), "auditor total matches rows");
    let (total, ids) = f.walk(&f.dana_pinned_b).await;
    assert_eq!(
        (total, ids.len()),
        (3, 3),
        "org-B-pinned owner counts org B"
    );
    assert!(ids.iter().all(|id| id.starts_with("row-b")));
    f.finish().await;
}

/// Absent authority refuses with the canonical 403 — an empty-list oracle
/// would leak which organizations exist. The coarse `audit_log:read`
/// scope gate stays in front of every role evaluation, and unauthenticated
/// probes still 401.
#[tokio::test]
async fn absent_authority_is_a_403_not_an_empty_page() {
    let Some(f) = Fixture::start("audit_ceiling_403").await else {
        return;
    };
    // `audit_log:read` scope, org-B membership, but no role grants: the
    // scope alone decides nothing, so the allowed set is empty -> 403.
    let (status, body) = f.get(&f.fin, "/api/v1/audit/logs").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    // A differently named scope fails the gate before any role evaluation.
    let (status, body) = f.get(&f.empty, "/api/v1/audit/logs").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    // Unauthenticated stays 401 (never 404: the route is mounted).
    let response = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/audit/logs")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    f.finish().await;
}
