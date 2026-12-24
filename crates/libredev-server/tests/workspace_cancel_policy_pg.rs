//! PostgreSQL security matrix for the `templates.allow_user_cancel_jobs`
//! enforcement shared by `POST/PATCH /builds/{id}/cancel`
//! (`builds::cancel_policy::enforce_cancel_policy`) and the generic
//! `POST|PATCH /provisioner-jobs/{job}/cancel` surface
//! (`cancel_policy::enforce_provisioner_job_cancel_policy`).
//!
//! The template flag is a policy ceiling layered on top of — never a
//! replacement for — the existing cancellation authorization:
//! `workspace:update` credential scope, workspace visibility, the RBAC
//! `workspace` update grant, the terminal-job 409 guard, and the
//! `expect_status` check all keep their exact semantics on the build route;
//! the generic route keeps its `provisioner_job` read/update RBAC,
//! credential-scope intersection, and 409 guard untouched, and now layers a
//! **second** ceiling for `workspace_build` jobs on top: the authoritative
//! parent workspace update decision (`workspace:update` credential literal
//! plus the RBAC workspace `update` grant ∩ credential scope ∩ `resource:`
//! allow-list ∩ owner floor), resolved from the build row keyed by the
//! path-pinned job id — both ceilings must pass before the template policy
//! or the mutation, on pending jobs included (Coder parity for
//! `CancelProvisionerJob`). The matrix pins:
//!
//! * flag `true` preserves every currently authorized cancellation (running
//!   jobs included) on both surfaces;
//! * flag `false` denies a non-owner whose RBAC explicitly grants the
//!   mutation (workspace update on the build route, `provisioner_job`
//!   update on the generic route) on a *running* job — with `403` and no
//!   provisioner side effect (no `canceled_at`, status never enters
//!   `canceling`);
//! * only owner-role users override a `false` flag — the workspace's own
//!   owner without the owner role is refused on a running job (Coder
//!   parity, reverting the first lane's widening);
//! * the pending-job exception is explicit: `false` does not block pending
//!   cancellations (nothing has been provisioned yet), on both surfaces;
//! * cross-organization and ungranted callers keep the unchanged 404/403
//!   existence-hiding split, under both flag values — the flag never grants;
//! * PAT scope and `resource:` allow-list ceilings outrank the flag in both
//!   directions (a `true` flag does not widen a restricted token), and a
//!   credential that fully passes the ceiling still meets the policy;
//! * on the generic route, `provisioner_job` update alone no longer cancels
//!   a `workspace_build` job: without `workspace` update the caller gets the
//!   generic `403` under flag `true` with zero side effects (running *and*
//!   pending — the pending exception follows both ceilings), the terminal
//!   `409` still precedes the new ceiling, the owner role does not bypass
//!   it, and the workspace decision is intersected by the credential's
//!   scope and `resource:` allow-list exactly like the generic ceiling is;
//! * on the generic route the flag family is scoped to `workspace_build`
//!   jobs (import kinds cancel unchanged) and an unresolvable build row
//!   fails closed with `503`, canceling nothing;
//! * the stored column (never a default) drives the verdict, and the column
//!   cannot be nulled into an "unknown, assume true" state.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_proto::provisioner::v1 as pb;
use libredev_server::AppState;
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind, resource_scope_entry,
};
use libredev_server::authn::tokens;
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::builds;
use libredev_server::provisioners;
use prost::Message as _;
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row as _};
use tower::ServiceExt as _;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

#[derive(Clone)]
struct Actor {
    id: Uuid,
    token: String,
}

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    auth: AuthService,
    app: Router,
    organization_id: Uuid,
    template_id: Uuid,
    workspace_id: Uuid,
    build_id: Uuid,
    build_job_id: Uuid,
    owner: Actor,
    peer: Actor,
    admin: Actor,
    outsider: Actor,
}

impl Fixture {
    /// Seeds: primary org (`owner`, `peer`, `admin`) vs other org
    /// (`outsider`); template `dev` (flag left at its baseline default), one
    /// owner-owned workspace with one build on one pending job.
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
            .expect("organizations");
        let config = libredev_config::Deployment {
            access_url: Some(url::Url::parse("http://cancel-policy.test/").expect("url")),
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let owner = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "owner",
            Role::Member,
            &[organization_id],
        )
        .await;
        let peer = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "peer",
            Role::Member,
            &[organization_id],
        )
        .await;
        let admin = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "admin",
            Role::Owner,
            &[organization_id],
        )
        .await;
        let outsider = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "outsider",
            Role::Member,
            &[other_organization_id],
        )
        .await;

        let template_id = Uuid::now_v7();
        let version_id = Uuid::now_v7();
        let import_job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  template_source_archive, payload, started_at, completed_at)
             VALUES ($1, $2, $3, 'template_version_import', 'terraform', $4, $5, $6, now(), now())",
        )
        .bind(import_job_id)
        .bind(organization_id)
        .bind(owner.id)
        .bind(json!({ "template_version_id": version_id }))
        .bind(b"seed-archive".to_vec())
        .bind(pb::TemplateImportJob::default().encode_to_vec())
        .execute(&pool)
        .await
        .expect("import job");
        sqlx::query(
            "INSERT INTO template_versions
                 (id, template_id, organization_id, name, created_by, import_job_id)
             VALUES ($1, $2, $3, 'v1', $4, $5)",
        )
        .bind(version_id)
        .bind(template_id)
        .bind(organization_id)
        .bind(owner.id)
        .bind(import_job_id)
        .execute(&pool)
        .await
        .expect("version");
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
        .expect("template");

        let workspace_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name)
             VALUES ($1, $2, $3, $4, 'dev')",
        )
        .bind(workspace_id)
        .bind(organization_id)
        .bind(owner.id)
        .bind(template_id)
        .execute(&pool)
        .await
        .expect("workspace");
        let build_id = Uuid::now_v7();
        let build_job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', $4)",
        )
        .bind(build_job_id)
        .bind(organization_id)
        .bind(owner.id)
        .bind(json!({ "workspace_build_id": build_id }))
        .execute(&pool)
        .await
        .expect("build job");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition, initiator_id, job_id)
             VALUES ($1, $2, $3, 1, 'start', $4, $5)",
        )
        .bind(build_id)
        .bind(workspace_id)
        .bind(version_id)
        .bind(owner.id)
        .bind(build_job_id)
        .execute(&pool)
        .await
        .expect("build");

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                builds::routes_with_log_poll(Duration::from_millis(10))
                    .merge(provisioners::routes())
                    .layer(AddExtensionLayer::new(auth.clone())),
            )
            .with_state(state);
        Some(Self {
            pg,
            fresh,
            pool,
            auth,
            app,
            organization_id,
            template_id,
            workspace_id,
            build_id,
            build_job_id,
            owner,
            peer,
            admin,
            outsider,
        })
    }

    async fn finish(self) {
        let Self {
            pg: _, fresh, pool, ..
        } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop db");
    }

    async fn send(&self, actor: &Actor, method: &str, path: &str) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {}", actor.token))
            .body(Body::empty())
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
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

    async fn cancel(&self, actor: &Actor) -> (StatusCode, Value) {
        self.send(
            actor,
            "POST",
            &format!("/api/v1/builds/{}/cancel", self.build_id),
        )
        .await
    }

    /// The generic queue surface against the seeded build job: the bypass
    /// this lane closes must apply the same policy there.
    async fn cancel_job_api(&self, actor: &Actor) -> (StatusCode, Value) {
        self.cancel_job_api_of(actor, self.build_job_id).await
    }

    async fn cancel_job_api_of(&self, actor: &Actor, job_id: Uuid) -> (StatusCode, Value) {
        self.send(
            actor,
            "POST",
            &format!("/api/v1/provisioner-jobs/{job_id}/cancel"),
        )
        .await
    }

    async fn set_cancel_flag(&self, allowed: bool) {
        sqlx::query("UPDATE templates SET allow_user_cancel_jobs = $1 WHERE id = $2")
            .bind(allowed)
            .bind(self.template_id)
            .execute(&self.pool)
            .await
            .expect("set cancel flag");
    }

    /// Drives the seeded job to `running` (the generated status column flips
    /// on `started_at`), clearing any prior cancellation stamps so a test can
    /// re-arm the same build.
    async fn start_build_job(&self) {
        self.start_job(self.build_job_id).await;
    }

    /// Drives any seeded job to `running`, clearing prior cancellation stamps.
    async fn start_job(&self, job_id: Uuid) {
        sqlx::query(
            "UPDATE provisioner_jobs SET started_at = now(), completed_at = NULL,
             canceled_at = NULL, error = '' WHERE id = $1",
        )
        .bind(job_id)
        .execute(&self.pool)
        .await
        .expect("start job");
    }

    /// `(status, completed, canceled)` for the seeded build job — `canceled`
    /// is the only provisioner cancellation side effect the endpoints can
    /// produce, so every denial assertion pairs with `canceled == false`.
    async fn job_state(&self) -> (String, bool, bool) {
        self.job_state_of(self.build_job_id).await
    }

    /// `(status, completed, canceled)` for any job id.
    async fn job_state_of(&self, job_id: Uuid) -> (String, bool, bool) {
        let row = sqlx::query(
            "SELECT status::text AS status, completed_at IS NOT NULL AS completed,
                    canceled_at IS NOT NULL AS canceled FROM provisioner_jobs WHERE id = $1",
        )
        .bind(job_id)
        .fetch_one(&self.pool)
        .await
        .expect("job state");
        (row.get("status"), row.get("completed"), row.get("canceled"))
    }

    /// Seeds a second, pending `template_version_import` job in the primary
    /// organization: the generic cancel route must keep its pre-policy
    /// behavior for that kind (different policy family, no flag involved).
    async fn seed_import_job(&self) -> Uuid {
        let job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  template_source_archive, payload)
             VALUES ($1, $2, $3, 'template_version_import', 'terraform', $4, $5, $6)",
        )
        .bind(job_id)
        .bind(self.organization_id)
        .bind(self.owner.id)
        .bind(json!({}))
        .bind(b"seed-archive".to_vec())
        .bind(pb::TemplateImportJob::default().encode_to_vec())
        .execute(&self.pool)
        .await
        .expect("import job");
        job_id
    }

    /// Seeds a `workspace_build`-kind job with **no** `workspace_builds`
    /// row: the governing policy is unresolvable, only reachable by seeding
    /// broken data. The generic gate must fail closed instead of defaulting.
    async fn seed_orphan_build_job(&self) -> Uuid {
        let job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', $4)",
        )
        .bind(job_id)
        .bind(self.organization_id)
        .bind(self.owner.id)
        .bind(json!({}))
        .execute(&self.pool)
        .await
        .expect("orphan build job");
        job_id
    }

    /// Grants an org-level role on `resource`/`action` (an explicit
    /// non-owner grant: enough to pass the workspace-update ceiling, which
    /// is exactly what the template prohibition must then constrain).
    async fn grant(&self, actor: &Actor, resource_type: &str, actions: &[&str]) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(self.organization_id)
            .bind(format!("cancel-policy-{role_id}"))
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
        .bind(self.organization_id)
        .execute(&self.pool)
        .await
        .expect("assignment");
        libredev_server::authorization::invalidate_role_cache();
    }

    /// Mints a real PAT for `actor` through the auth store: `scopes` are the
    /// plain scope names, `allowed_resources` become `resource:<uuid>`
    /// allow-list entries (the ceiling `AuthContext::authorization_scope`
    /// intersects with the role decision).
    async fn pat(&self, actor: &Actor, scopes: &[&str], allowed_resources: &[Uuid]) -> Actor {
        let (id, secret, token) = tokens::mint("pat").expect("mint PAT");
        let hashed_secret = self
            .auth
            .tokens()
            .hash_secret(&secret)
            .expect("hash PAT secret");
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
                    name: format!("cancel-policy-pat-{id}"),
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
}

async fn seed_actor(
    store: &Arc<InMemoryAuthStore>,
    auth: &AuthService,
    pool: &PgPool,
    username: &str,
    role: Role,
    organizations: &[Uuid],
) -> Actor {
    let user = store
        .create_user(
            &format!("{username}@example.com"),
            username,
            "not-used",
            role,
        )
        .await
        .expect("auth user");
    let token = auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("session")
        .token;
    sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')")
        .bind(user.id)
        .bind(username)
        .bind(format!("{username}@example.com"))
        .execute(pool)
        .await
        .expect("user row");
    for organization in organizations {
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(user.id)
            .bind(organization)
            .execute(pool)
            .await
            .expect("membership");
    }
    Actor { id: user.id, token }
}

/// Flag `true` (set explicitly, not just the baseline default) preserves the
/// status-quo cancellation authority of a granted non-owner on a running
/// job: the enforcement adds nothing for permitted policies.
#[tokio::test]
async fn flag_true_preserves_authorized_non_owner_cancel_of_running_jobs() {
    let Some(f) = Fixture::start("cancel_policy_flag_true_running").await else {
        return;
    };
    f.set_cancel_flag(true).await;
    f.grant(&f.peer, "workspace", &["update"]).await;
    f.start_build_job().await;
    assert_eq!(f.job_state().await.0, "running");

    let (status, body) = f.cancel(&f.peer).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["job"]["status"], "canceling");
    assert_eq!(
        f.job_state().await,
        ("canceling".to_owned(), false, true),
        "the permitted path must still run the provisioner cancellation"
    );
    f.finish().await;
}

/// Flag `false` denies a non-owner whose org role explicitly grants
/// `workspace update` on a running job — the exact audited gap — with `403`
/// (the caller sees the workspace, the mutation is refused) and zero
/// provisioner side effects. The `expect_status` conflict check keeps
/// precedence over the policy, so state-machine answers stay unchanged.
#[tokio::test]
async fn flag_false_denies_non_owner_running_cancel_without_side_effect() {
    let Some(f) = Fixture::start("cancel_policy_flag_false_peer").await else {
        return;
    };
    f.set_cancel_flag(false).await;
    f.grant(&f.peer, "workspace", &["update"]).await;
    f.start_build_job().await;

    // A wrong expect_status is still the state machine's 409, never a
    // policy answer, and still touches nothing.
    let (status, _) = f
        .send(
            &f.peer,
            "POST",
            &format!("/api/v1/builds/{}/cancel?expect_status=pending", f.build_id),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(f.job_state().await, ("running".to_owned(), false, false));

    let (status, body) = f.cancel(&f.peer).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let message = body["message"].as_str().unwrap_or_default();
    assert!(
        message.to_lowercase().contains("owner"),
        "the denial must name the legitimate override path: {body}"
    );
    assert_eq!(
        f.job_state().await,
        ("running".to_owned(), false, false),
        "a denial must not stamp canceled_at or flip the job toward canceling"
    );
    f.finish().await;
}

/// Under flag `false`, the workspace's own owner without the owner role is
/// refused on a running job (the reviewed strict-Coder-parity decision,
/// reverting the first lane's workspace-ownership widening): the
/// prohibition is an operator decision recorded on the template and protects
/// in-flight infrastructure changes from every user; the override is the
/// deployment owner role alone.
#[tokio::test]
async fn flag_false_denies_the_workspace_owner_without_the_owner_role() {
    let Some(f) = Fixture::start("cancel_policy_owner_denied_without_role").await else {
        return;
    };
    f.set_cancel_flag(false).await;
    f.start_build_job().await;

    let (status, body) = f.cancel(&f.owner).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let message = body["message"].as_str().unwrap_or_default();
    assert!(
        message.to_lowercase().contains("owner"),
        "the denial must name the owner-role override path: {body}"
    );
    assert_eq!(
        f.job_state().await,
        ("running".to_owned(), false, false),
        "the refusal must not stamp canceled_at or flip the job toward canceling"
    );
    // The same actor with the owner role passes — the role is the whole
    // differentiator (mirrors `flag_false_allows_the_owner_role_override`).
    f.finish().await;
}

/// Under flag `false`, an owner-role user who is not the workspace owner —
/// holding the very same org-level `workspace update` grant as the denied
/// peer above — keeps cancellation authority: template policy never
/// constrains deployment admins.
#[tokio::test]
async fn flag_false_allows_the_owner_role_override() {
    let Some(f) = Fixture::start("cancel_policy_owner_role_override").await else {
        return;
    };
    f.set_cancel_flag(false).await;
    f.grant(&f.admin, "workspace", &["update"]).await;
    f.start_build_job().await;

    let (status, body) = f.cancel(&f.admin).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["job"]["status"], "canceling");
    assert_eq!(f.job_state().await, ("canceling".to_owned(), false, true));
    f.finish().await;
}

/// The pending-job exception is explicit policy, not an accident of the
/// running-job rule: with flag `false`, the same non-owner whose running-job
/// cancel is denied (test above) still cancels a *pending* job, because a
/// pending job has touched no provider resources.
#[tokio::test]
async fn flag_false_keeps_pending_cancellation_explicitly_allowed() {
    let Some(f) = Fixture::start("cancel_policy_pending_exception").await else {
        return;
    };
    f.set_cancel_flag(false).await;
    f.grant(&f.peer, "workspace", &["update"]).await;
    assert_eq!(
        f.job_state().await,
        ("pending".to_owned(), false, false),
        "the exception only means something on a pending job"
    );

    let (status, body) = f.cancel(&f.peer).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["job"]["status"], "canceled");
    assert_eq!(f.job_state().await, ("canceled".to_owned(), true, true));
    f.finish().await;
}

/// The flag never grants and visibility is untouched under both values:
/// cross-organization callers and ungranted same-org members keep the 404
/// existence-hiding split, a read-only grantee keeps the pre-policy `403`,
/// and nothing moves on any refusal.
#[tokio::test]
async fn flag_never_grants_and_visibility_split_is_unchanged() {
    let Some(f) = Fixture::start("cancel_policy_visibility").await else {
        return;
    };
    f.start_build_job().await;
    for allowed in [true, false] {
        f.set_cancel_flag(allowed).await;
        // Same-org membership alone: the build is invisible.
        let (status, _) = f.cancel(&f.peer).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "flag {allowed} must not leak"
        );
        // Cross-organization membership: same fixed 404.
        let (status, _) = f.cancel(&f.outsider).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "flag {allowed} must not leak"
        );
        assert_eq!(f.job_state().await, ("running".to_owned(), false, false));
    }
    // Readable-but-not-updatable callers keep the explicit 403 from the
    // workspace ceiling — it fires before any policy read, under both flags.
    f.grant(&f.peer, "workspace", &["read"]).await;
    for allowed in [true, false] {
        f.set_cancel_flag(allowed).await;
        let (status, _) = f.cancel(&f.peer).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "flag {allowed}");
        assert_eq!(f.job_state().await, ("running".to_owned(), false, false));
    }
    f.finish().await;
}

/// Credential ceilings outrank the template policy in both directions:
/// a `workspace:update`-less PAT is refused at the scope gate; a PAT whose
/// `resource:` allow-list excludes the workspace stays hidden even with the
/// RBAC grant and a `true` flag (the flag never widens a token); and a PAT
/// with the matching scope plus allow-list entry completes the cancellation.
#[tokio::test]
async fn pat_scope_and_resource_ceilings_outrank_the_flag() {
    let Some(f) = Fixture::start("cancel_policy_pat_ceilings").await else {
        return;
    };
    f.set_cancel_flag(true).await;
    f.grant(&f.peer, "workspace", &["update"]).await;
    f.start_build_job().await;

    // Scope ceiling first: a read-only PAT never reaches RBAC or policy.
    let read_pat = f.pat(&f.peer, &["read"], &[]).await;
    let (status, _) = f.cancel(&read_pat).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(f.job_state().await, ("running".to_owned(), false, false));

    // Resource ceiling: allow-listed to a foreign id only, the update grant
    // is intersected away and the build stays invisible despite flag true.
    let foreign_pat = f
        .pat(&f.peer, &["workspace:update"], &[Uuid::now_v7()])
        .await;
    let (status, _) = f.cancel(&foreign_pat).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(f.job_state().await, ("running".to_owned(), false, false));

    // Matching scope + allow-list entry: the ceiling passes and flag true
    // preserves the cancellation.
    let scoped_pat = f
        .pat(&f.peer, &["workspace:update"], &[f.workspace_id])
        .await;
    let (status, body) = f.cancel(&scoped_pat).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["job"]["status"], "canceling");
    assert_eq!(f.job_state().await, ("canceling".to_owned(), false, true));
    f.finish().await;
}

/// The verdict tracks the stored column value, not any default: flipping the
/// same workspace's template false re-denies the peer, flipping it back true
/// re-permits, and the column cannot be nulled into an "unknown, assume the
/// default" state (the NOT NULL constraint is the honesty guarantee against
/// the masking default).
#[tokio::test]
async fn stored_column_drives_the_verdict_and_cannot_be_nulled() {
    let Some(f) = Fixture::start("cancel_policy_column_honesty").await else {
        return;
    };
    f.grant(&f.peer, "workspace", &["update"]).await;
    f.start_build_job().await;

    f.set_cancel_flag(false).await;
    let (status, _) = f.cancel(&f.peer).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(f.job_state().await, ("running".to_owned(), false, false));

    f.set_cancel_flag(true).await;
    let (status, body) = f.cancel(&f.peer).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(f.job_state().await, ("canceling".to_owned(), false, true));

    // There is no third state to lie about: the column is NOT NULL, so a
    // policy read can only ever see true, false, or an honest error.
    let nulled = sqlx::query("UPDATE templates SET allow_user_cancel_jobs = NULL WHERE id = $1")
        .bind(f.template_id)
        .execute(&f.pool)
        .await;
    assert!(nulled.is_err(), "the flag column must stay NOT NULL");
    f.finish().await;
}

// ---------------------------------------------------------------------------
// Generic surface: `POST|PATCH /provisioner-jobs/{job}/cancel` on a
// `workspace_build` job must meet the same policy, layered on top of (never
// replacing) its full ceiling: `provisioner_job` RBAC/scope, the 409 guard,
// and the authoritative parent-workspace update ceiling. Every generic
// allow-case below grants BOTH role ceilings (or rides the owner wildcard /
// workspace-owner floor); every deny-case proves zero side effects.
// ---------------------------------------------------------------------------

/// Flag `true` (explicitly set) preserves the status-quo cancellation
/// authority of a granted non-owner on a running workspace-build job through
/// the generic route once **both** ceilings — `provisioner_job` update and
/// the parent `workspace` update — pass: the enforcement adds nothing for
/// permitted policies.
#[tokio::test]
async fn generic_flag_true_preserves_authorized_non_owner_cancel_of_running_jobs() {
    let Some(f) = Fixture::start("cancel_policy_generic_flag_true").await else {
        return;
    };
    f.set_cancel_flag(true).await;
    f.grant(&f.peer, "provisioner_job", &["read", "update"])
        .await;
    f.grant(&f.peer, "workspace", &["update"]).await;
    f.start_build_job().await;
    assert_eq!(f.job_state().await.0, "running");

    let (status, body) = f.cancel_job_api(&f.peer).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "canceling");
    assert_eq!(
        f.job_state().await,
        ("canceling".to_owned(), false, true),
        "the permitted generic path must still run the provisioner cancellation"
    );
    f.finish().await;
}

/// Flag `false` denies a non-owner whose org role explicitly grants both
/// ceilings — `provisioner_job` update and parent `workspace` update — on a
/// running workspace-build job — the generic API bypass gate 63 closed —
/// with the policy `403` and zero provisioner side effects. A terminal job
/// still answers the state machine's 409 before any ceiling or policy read.
#[tokio::test]
async fn generic_flag_false_denies_non_owner_running_cancel_without_side_effect() {
    let Some(f) = Fixture::start("cancel_policy_generic_flag_false").await else {
        return;
    };
    f.set_cancel_flag(false).await;
    f.grant(&f.peer, "provisioner_job", &["read", "update"])
        .await;
    f.grant(&f.peer, "workspace", &["update"]).await;
    f.start_build_job().await;

    let (status, body) = f.cancel_job_api(&f.peer).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let message = body["message"].as_str().unwrap_or_default();
    assert!(
        message.to_lowercase().contains("owner"),
        "the denial must name the owner-role override path: {body}"
    );
    assert_eq!(
        f.job_state().await,
        ("running".to_owned(), false, false),
        "a denial must not stamp canceled_at or flip the job toward canceling"
    );

    // Terminal state keeps its 409 from the guard, before any policy read,
    // still touching nothing.
    sqlx::query("UPDATE provisioner_jobs SET completed_at = now() WHERE id = $1")
        .bind(f.build_job_id)
        .execute(&f.pool)
        .await
        .expect("complete job");
    let (status, _) = f.cancel_job_api(&f.peer).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(f.job_state().await, ("succeeded".to_owned(), true, false));
    f.finish().await;
}

/// Workspace-owner behavior under the reviewed parity decision: on the
/// generic surface too, the workspace's own owner (member role) holding
/// explicit `provisioner_job` read+update is refused on a running job while
/// the flag is false — ownership grants nothing the role does not. The new
/// parent-workspace ceiling does not change the answer: the owner passes it
/// through the built-in owner floor and is refused by the flag, so the
/// denial is the policy `403` naming the owner-role override path (not the
/// generic ceiling envelope).
#[tokio::test]
async fn generic_flag_false_denies_the_workspace_owner_without_the_owner_role() {
    let Some(f) = Fixture::start("cancel_policy_generic_owner_denied").await else {
        return;
    };
    f.set_cancel_flag(false).await;
    f.grant(&f.owner, "provisioner_job", &["read", "update"])
        .await;
    f.start_build_job().await;

    let (status, body) = f.cancel_job_api(&f.owner).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let message = body["message"].as_str().unwrap_or_default();
    assert!(
        message.to_lowercase().contains("owner"),
        "the owner floor passes the workspace ceiling, so this must be the \
         policy denial naming the owner-role override: {body}"
    );
    assert_eq!(
        f.job_state().await,
        ("running".to_owned(), false, false),
        "the refusal must leave the running job untouched"
    );
    f.finish().await;
}

/// Flag `false` on the generic route yields only to the deployment owner
/// role: an owner-role user completes the cancellation (role isolated as the
/// differentiator). Both ceilings ride the owner's site wildcard — the
/// parent `workspace` update decision included — so the permission genuinely
/// requires both ceilings plus the role.
#[tokio::test]
async fn generic_flag_false_allows_the_owner_role_override() {
    let Some(f) = Fixture::start("cancel_policy_generic_owner_role").await else {
        return;
    };
    f.set_cancel_flag(false).await;
    f.grant(&f.admin, "provisioner_job", &["read", "update"])
        .await;
    f.start_build_job().await;

    let (status, body) = f.cancel_job_api(&f.admin).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "canceling");
    assert_eq!(f.job_state().await, ("canceling".to_owned(), false, true));
    f.finish().await;
}

/// The pending exception is explicit on the generic surface too: the peer
/// whose running-job cancel is denied still cancels a *pending* job under
/// flag `false` — a pending job has touched no provider resources. The
/// exception short-circuits the flag only: the peer still holds both
/// ceilings (`provisioner_job` update and parent `workspace` update); the
/// denial-free pending path without the workspace grant is pinned by
/// `generic_parent_workspace_ceiling_applies_to_running_and_pending_jobs`.
#[tokio::test]
async fn generic_flag_false_keeps_pending_cancellation_explicitly_allowed() {
    let Some(f) = Fixture::start("cancel_policy_generic_pending").await else {
        return;
    };
    f.set_cancel_flag(false).await;
    f.grant(&f.peer, "provisioner_job", &["read", "update"])
        .await;
    f.grant(&f.peer, "workspace", &["update"]).await;
    assert_eq!(
        f.job_state().await,
        ("pending".to_owned(), false, false),
        "the exception only means something on a pending job"
    );

    let (status, body) = f.cancel_job_api(&f.peer).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "canceled");
    assert_eq!(f.job_state().await, ("canceled".to_owned(), true, true));
    f.finish().await;
}

/// The flag never grants and the generic existence-hiding split is untouched
/// under both values: ungranted same-org members and cross-organization
/// callers keep the fixed 404, a read-only grantee keeps the pre-policy 403
/// from the RBAC ceiling, and nothing moves on any refusal.
#[tokio::test]
async fn generic_flag_never_grants_and_visibility_split_is_unchanged() {
    let Some(f) = Fixture::start("cancel_policy_generic_visibility").await else {
        return;
    };
    f.start_build_job().await;
    for allowed in [true, false] {
        f.set_cancel_flag(allowed).await;
        // Same-org membership alone: the job is invisible and uncancellable.
        let (status, _) = f.cancel_job_api(&f.peer).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "flag {allowed} must not leak"
        );
        // Cross-organization membership: same fixed 404.
        let (status, _) = f.cancel_job_api(&f.outsider).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "flag {allowed} must not leak"
        );
        assert_eq!(f.job_state().await, ("running".to_owned(), false, false));
    }
    // Readable-but-not-updatable callers keep the explicit 403 from the
    // `provisioner_job` ceiling — it fires before any policy read.
    f.grant(&f.peer, "provisioner_job", &["read"]).await;
    for allowed in [true, false] {
        f.set_cancel_flag(allowed).await;
        let (status, _) = f.cancel_job_api(&f.peer).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "flag {allowed}");
        assert_eq!(f.job_state().await, ("running".to_owned(), false, false));
    }
    f.finish().await;
}

/// Credential ceilings outrank the policy on the generic route in both
/// directions, and a credential that fully passes the ceiling still meets
/// the flag: a `read`-scoped PAT is refused by the scope intersection; a
/// `provisioner:daemon` PAT pinned to a foreign id never even sees the job
/// (flag `true` does not widen a token); a `provisioner:daemon` PAT pinned
/// exactly to this job id passes the `provisioner_job` ceiling but is
/// refused by the **parent-workspace scope intersection** — the workspace
/// decision demands the `workspace:update` credential literal and its
/// scope/allow-list intersection, so a generic provisioner token cannot
/// bypass it, under flag `true` included; and a PAT carrying both scopes,
/// pinned to job row and parent workspace, passes the ceilings yet still
/// eats the flag-`false` `403` until the flag flips `true`.
#[tokio::test]
async fn generic_pat_ceilings_outrank_the_policy() {
    let Some(f) = Fixture::start("cancel_policy_generic_pat").await else {
        return;
    };
    f.set_cancel_flag(true).await;
    f.grant(&f.peer, "provisioner_job", &["read", "update"])
        .await;
    f.grant(&f.peer, "workspace", &["update"]).await;
    f.start_build_job().await;

    // Scope ceiling: the read PAT can see the job (read scope) but the
    // mutation is intersected away — visible refusal, nothing moves.
    let read_pat = f.pat(&f.peer, &["read"], &[]).await;
    let (status, _) = f.cancel_job_api(&read_pat).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(f.job_state().await, ("running".to_owned(), false, false));

    // Resource ceiling: a pinned allow-list addresses this job row only
    // through the pin; a foreign pin keeps the job invisible despite flag true.
    let foreign_pat = f
        .pat(&f.peer, &["provisioner:daemon"], &[Uuid::now_v7()])
        .await;
    let (status, _) = f.cancel_job_api(&foreign_pat).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(f.job_state().await, ("running".to_owned(), false, false));

    // Generic provisioner token: the job pin passes the `provisioner_job`
    // ceiling, but the credential cannot carry the workspace decision —
    // refused with the generic 403 (no owner-role naming: this is a ceiling,
    // not the flag), even under flag `true`.
    let daemon_pat = f
        .pat(&f.peer, &["provisioner:daemon"], &[f.build_job_id])
        .await;
    let (status, body) = f.cancel_job_api(&daemon_pat).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let message = body["message"].as_str().unwrap_or_default().to_lowercase();
    assert!(
        message.contains("permission") || message.contains("scope"),
        "expected a credential/ceiling refusal: {body}"
    );
    assert!(
        !message.contains("owner"),
        "the workspace ceiling must answer before the flag, without the \
         policy's owner-role wording: {body}"
    );
    assert_eq!(
        f.job_state().await,
        ("running".to_owned(), false, false),
        "the workspace-scope refusal must not stamp anything"
    );

    // Both scopes, both rows pinned: the ceilings pass. The template policy
    // still refuses the member (flag false), then permits once flipped
    // (flag true).
    let pinned_pat = f
        .pat(
            &f.peer,
            &["provisioner:daemon", "workspace:update"],
            &[f.build_job_id, f.workspace_id],
        )
        .await;
    f.set_cancel_flag(false).await;
    let (status, body) = f.cancel_job_api(&pinned_pat).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        f.job_state().await,
        ("running".to_owned(), false, false),
        "the policy refusal must not stamp anything"
    );

    f.set_cancel_flag(true).await;
    let (status, body) = f.cancel_job_api(&pinned_pat).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "canceling");
    assert_eq!(f.job_state().await, ("canceling".to_owned(), false, true));
    f.finish().await;
}

/// The flag family is scoped to `workspace_build` jobs: a running
/// `template_version_import` job — the queue kind behind the template
/// import/dry-run policy family — is still canceled through the generic
/// route by the same granted peer under flag `false`, while the seeded
/// workspace build stays untouched.
#[tokio::test]
async fn generic_other_job_kinds_are_unchanged_by_the_flag() {
    let Some(f) = Fixture::start("cancel_policy_generic_other_kinds").await else {
        return;
    };
    f.set_cancel_flag(false).await;
    f.grant(&f.peer, "provisioner_job", &["read", "update"])
        .await;
    let import_job = f.seed_import_job().await;
    f.start_job(import_job).await;
    f.start_build_job().await;

    let (status, body) = f.cancel_job_api_of(&f.peer, import_job).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "canceling");
    assert_eq!(
        f.job_state_of(import_job).await,
        ("canceling".to_owned(), false, true),
        "import jobs keep their pre-policy cooperative cancel"
    );
    assert_eq!(
        f.job_state().await,
        ("running".to_owned(), false, false),
        "the workspace build must not be touched by the import cancel"
    );
    f.finish().await;
}

/// Fail-closed honesty on the generic route: a `workspace_build` job whose
/// build/workspace row cannot be resolved (only seedable with broken data)
/// answers `503` with the job untouched — an unknown policy is never
/// silently treated as the column default, in either flag direction.
#[tokio::test]
async fn generic_unresolvable_build_row_fails_closed() {
    let Some(f) = Fixture::start("cancel_policy_generic_fail_closed").await else {
        return;
    };
    f.grant(&f.peer, "provisioner_job", &["read", "update"])
        .await;
    let orphan = f.seed_orphan_build_job().await;
    f.start_job(orphan).await;

    for allowed in [true, false] {
        f.set_cancel_flag(allowed).await;
        let (status, body) = f.cancel_job_api_of(&f.peer, orphan).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(
            f.job_state_of(orphan).await,
            ("running".to_owned(), false, false),
            "an unknown policy must cancel nothing"
        );
    }
    f.finish().await;
}

/// The parent-workspace update ceiling closes the remaining generic-API
/// gap: `provisioner_job` read+update alone no longer cancels a
/// `workspace_build` job. A granted non-owner without `workspace` update
/// gets the route's generic `403` under flag `true` — a ceiling answer, so
/// it must not carry the policy's owner-role wording — and cancels nothing,
/// on a running **and** a pending job (the pending exception follows both
/// ceilings). The terminal `409` guard still precedes the new ceiling. Once
/// the same actor also holds `workspace` update, both ceilings pass and the
/// previously refused cancellation proceeds.
#[tokio::test]
async fn generic_parent_workspace_ceiling_applies_to_running_and_pending_jobs() {
    let Some(f) = Fixture::start("cancel_policy_generic_ws_ceiling").await else {
        return;
    };
    f.set_cancel_flag(true).await;
    f.grant(&f.peer, "provisioner_job", &["read", "update"])
        .await;
    f.start_build_job().await;

    // Running, flag true: the job ceiling alone is no longer enough.
    let (status, body) = f.cancel_job_api(&f.peer).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let message = body["message"].as_str().unwrap_or_default().to_lowercase();
    assert!(
        message.contains("permission"),
        "generic ceiling envelope expected: {body}"
    );
    assert!(
        !message.contains("owner"),
        "the workspace ceiling answers before the flag, without the \
         policy's owner-role wording: {body}"
    );
    assert_eq!(
        f.job_state().await,
        ("running".to_owned(), false, false),
        "the ceiling denial must not stamp canceled_at or notify the daemon"
    );

    // Terminal jobs keep the state machine's 409: the guard precedes the
    // new ceiling, and the answer never becomes a workspace disclosure.
    sqlx::query("UPDATE provisioner_jobs SET completed_at = now() WHERE id = $1")
        .bind(f.build_job_id)
        .execute(&f.pool)
        .await
        .expect("complete job");
    let (status, _) = f.cancel_job_api(&f.peer).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(f.job_state().await, ("succeeded".to_owned(), true, false));

    // Pending: the explicit non-destructive exception does not exempt the
    // new ceiling either.
    sqlx::query(
        "UPDATE provisioner_jobs SET started_at = NULL, completed_at = NULL,
         canceled_at = NULL WHERE id = $1",
    )
    .bind(f.build_job_id)
    .execute(&f.pool)
    .await
    .expect("re-pend job");
    assert_eq!(f.job_state().await, ("pending".to_owned(), false, false));
    let (status, _) = f.cancel_job_api(&f.peer).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        f.job_state().await,
        ("pending".to_owned(), false, false),
        "the pending exception applies only after both ceilings"
    );

    // Same actor, both ceilings: the earlier refusals were the workspace
    // ceiling alone, and the pending exception then proceeds untouched.
    f.grant(&f.peer, "workspace", &["update"]).await;
    let (status, body) = f.cancel_job_api(&f.peer).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "canceled");
    assert_eq!(f.job_state().await, ("canceled".to_owned(), true, true));
    f.finish().await;
}

/// The parent-workspace decision is intersected by the credential's
/// `resource:` allow-list, not just by its scope names: a PAT that passes
/// the `provisioner_job` ceiling exactly (both scopes, pinned to this job
/// row) is refused the workspace update when the allow-list does not pin
/// the parent workspace — with flag `true` and zero side effects — while
/// the same credential additionally pinned to the workspace completes the
/// cancellation. The flag never widens either pinning.
#[tokio::test]
async fn generic_parent_workspace_allowlist_pin_intersects_the_ceiling() {
    let Some(f) = Fixture::start("cancel_policy_generic_ws_pin").await else {
        return;
    };
    f.set_cancel_flag(true).await;
    f.grant(&f.peer, "provisioner_job", &["read", "update"])
        .await;
    f.grant(&f.peer, "workspace", &["update"]).await;
    f.start_build_job().await;

    // Pinned to the job row only: the generic ceiling passes (the job id is
    // pinned), the parent workspace decision is intersected away.
    let job_only = f
        .pat(
            &f.peer,
            &["provisioner:daemon", "workspace:update"],
            &[f.build_job_id],
        )
        .await;
    let (status, _) = f.cancel_job_api(&job_only).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        f.job_state().await,
        ("running".to_owned(), false, false),
        "an allow-list that omits the parent workspace must cancel nothing"
    );

    // Both rows pinned: both ceilings pass and flag `true` preserves the
    // cooperative cancellation.
    let both_pinned = f
        .pat(
            &f.peer,
            &["provisioner:daemon", "workspace:update"],
            &[f.build_job_id, f.workspace_id],
        )
        .await;
    let (status, body) = f.cancel_job_api(&both_pinned).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "canceling");
    assert_eq!(f.job_state().await, ("canceling".to_owned(), false, true));
    f.finish().await;
}

/// Ceilings are conjunctive: the owner-role policy override authorizes only
/// once BOTH ceilings pass, so it cannot rescue a credential the ceilings
/// themselves refuse. An owner-role user whose PAT scope cannot carry the
/// parent workspace update (`provisioner:daemon` only: the generic job
/// ceiling passes through the owner wildcard, the workspace literal/scope
/// intersection refuses) is denied under both flag values with zero side
/// effects; the same user's unrestricted session passes both ceilings and
/// overrides the `false` flag.
#[tokio::test]
async fn generic_owner_role_does_not_bypass_the_workspace_ceiling() {
    let Some(f) = Fixture::start("cancel_policy_generic_owner_ceiling").await else {
        return;
    };
    f.start_build_job().await;
    let restricted = f.pat(&f.admin, &["provisioner:daemon"], &[]).await;

    for allowed in [true, false] {
        f.set_cancel_flag(allowed).await;
        let (status, _) = f.cancel_job_api(&restricted).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "flag {allowed}");
        assert_eq!(
            f.job_state().await,
            ("running".to_owned(), false, false),
            "the owner role must not stamp past a refused ceiling"
        );
    }

    // Unrestricted owner credential: both ceilings ride the site wildcard,
    // and the owner role overrides the false flag (mirrors
    // `generic_flag_false_allows_the_owner_role_override`).
    f.set_cancel_flag(false).await;
    let (status, body) = f.cancel_job_api(&f.admin).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "canceling");
    assert_eq!(f.job_state().await, ("canceling".to_owned(), false, true));
    f.finish().await;
}

/// Trusted internal cancellation stays outside the route's policy by
/// construction: the direct `canceled_at` stamping the prebuilds
/// pool-retirement path performs inside its own store transaction (and the
/// daemon plane's cooperative completion) never routes through the
/// user-facing gates. A row already stamped this way is reported honestly
/// by the queue surface and answered with the terminal `409` by the cancel
/// route — the gate reads the policy for refusals, it never unwinds or
/// re-litigates a committed system cancellation (flag `false` included,
/// because the route is not the writer).
#[tokio::test]
async fn generic_store_level_cancellation_is_outside_the_route_gate() {
    let Some(f) = Fixture::start("cancel_policy_generic_internal_store_cancel").await else {
        return;
    };
    f.set_cancel_flag(false).await;
    f.start_build_job().await;

    // The trusted-path shape: a committed direct stamp, no HTTP surface.
    sqlx::query("UPDATE provisioner_jobs SET canceled_at = now() WHERE id = $1")
        .bind(f.build_job_id)
        .execute(&f.pool)
        .await
        .expect("system cancel");
    assert_eq!(
        f.job_state().await,
        ("canceling".to_owned(), false, true),
        "the store-level cancel stands"
    );

    // The user-facing route treats it as terminal state: 409, row unchanged.
    // The site owner rides the first ceiling untouched, so the answer is the
    // 409 state machine, before the new workspace ceiling is even consulted.
    let (status, body) = f.cancel_job_api(&f.admin).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(f.job_state().await, ("canceling".to_owned(), false, true));
    f.finish().await;
}
