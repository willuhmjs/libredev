//! Real-Postgres authorization matrix for the coder-agents vertical (slice 3).
//!
//! No routes are mounted, so every check drives the lane's own decision
//! surface end to end: `SqlResourceProbe` resolves the row facts,
//! `resolve_coder_agents_actor` compiles roles + owner floor + credential
//! scope, and `coder_agents::rbac` gates ACL mutations and creation. The
//! matrix covers owner floors, organization roles, user/group ACLs, the
//! parent-chat attachment derivation, personal-vs-organization credential
//! boundaries, cross-tenant denial, revocation (membership, role, group,
//! ACL), and the resource-restricted PAT creation veto.

use std::sync::Arc;

use chrono::{Duration as ChronoDuration, Utc};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::acl::{self, PrincipalKind};
use libredev_server::authn::middleware::{AuthContext, CredentialTransport};
use libredev_server::authn::store::{
    Amr, AuthMethod, Role, TokenKind, TokenRecord, UserRecord, resource_scope_entry,
};
use libredev_server::authorization::model::{Acl, Action, Resource, resources};
use libredev_server::authorization::{
    Decision, ResourceProbe, SqlResourceProbe, evaluate, invalidate_role_cache,
};
use libredev_server::coder_agents::{
    CoderRowFacts, acl_columns, attachment_resource, authorize_create, parse_acl_mutation,
    require_acl_mutation, resolve_coder_agents_actor,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

struct Fixture {
    /// Kept alive on purpose: dropping the container handle tears the
    /// backing Postgres down under the live pools.
    _pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    org_a: Uuid,
    org_b: Uuid,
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
            // Every test in this file owns a pool against the one shared
            // container; keep the per-suite ceiling small so the parallel
            // fixtures never exhaust Postgres' connection budget.
            .max_connections(4)
            .acquire_timeout(std::time::Duration::from_secs(60))
            .connect(&fresh.url)
            .await
            .expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());
        let org_a = Uuid::now_v7();
        let org_b = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'primary'), ($2, 'other')")
            .bind(org_a)
            .bind(org_b)
            .execute(&pool)
            .await
            .expect("seed organizations");
        invalidate_role_cache();
        Some(Self {
            _pg: pg,
            fresh,
            pool,
            org_a,
            org_b,
        })
    }

    async fn close(self) {
        self.pool.close().await;
        self.fresh.destroy().await.expect("destroy fresh database");
    }

    /// Seed a person: a `users` row (for eligibility checks), organization
    /// memberships, and the in-memory-store-free [`AuthContext`] the lane
    /// resolvers consume. `owner` maps to the deployment-owner posture.
    async fn person(&self, username: &str, owner: bool, organizations: &[Uuid]) -> AuthContext {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')",
        )
        .bind(id)
        .bind(username)
        .bind(format!("{username}@example.com"))
        .execute(&self.pool)
        .await
        .expect("seed user");
        for organization in organizations {
            sqlx::query(
                "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)",
            )
            .bind(id)
            .bind(organization)
            .execute(&self.pool)
            .await
            .expect("seed membership");
        }
        invalidate_role_cache();
        full_context(id, username, owner)
    }

    async fn chat(
        &self,
        organization: Uuid,
        owner: Uuid,
        user_acl: Value,
        group_acl: Value,
    ) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO coder_chats (id, organization_id, owner_id, title, provider_id,
                                      model_id, user_acl, group_acl)
             VALUES ($1, $2, $3, 'matrix chat', $4, 'gpt-test', $5, $6)",
        )
        .bind(id)
        .bind(organization)
        .bind(owner)
        .bind(Uuid::now_v7())
        .bind(user_acl)
        .bind(group_acl)
        .execute(&self.pool)
        .await
        .expect("seed chat");
        id
    }

    async fn provider(
        &self,
        organization: Uuid,
        owner: Uuid,
        user_acl: Value,
        group_acl: Value,
    ) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO ai_providers (id, organization_id, owner_id, name, provider_type,
                                       base_url, user_acl, group_acl)
             VALUES ($1, $2, $3, $4, 'openai_compatible', 'http://models.test/v1', $5, $6)",
        )
        .bind(id)
        .bind(organization)
        .bind(owner)
        .bind(format!("provider-{id}"))
        .bind(user_acl)
        .bind(group_acl)
        .execute(&self.pool)
        .await
        .expect("seed provider");
        id
    }

    async fn mcp_server(&self, organization: Uuid, owner: Uuid) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO mcp_servers (id, organization_id, owner_id, name, url)
             VALUES ($1, $2, $3, $4, 'http://mcp.test/rpc')",
        )
        .bind(id)
        .bind(organization)
        .bind(owner)
        .bind(format!("mcp-{id}"))
        .execute(&self.pool)
        .await
        .expect("seed mcp server");
        id
    }

    async fn org_skill(&self, organization: Uuid, owner: Uuid) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO organization_skills (id, organization_id, owner_id, name, content)
             VALUES ($1, $2, $3, $4, 'be helpful')",
        )
        .bind(id)
        .bind(organization)
        .bind(owner)
        .bind(format!("skill-{id}"))
        .execute(&self.pool)
        .await
        .expect("seed organization skill");
        id
    }

    async fn user_skill(&self, owner: Uuid) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO user_skills (id, user_id, name, content) VALUES ($1, $2, $3, 'be helpful')",
        )
        .bind(id)
        .bind(owner)
        .bind(format!("personal-{id}"))
        .execute(&self.pool)
        .await
        .expect("seed personal skill");
        id
    }

    async fn attachment(&self, chat: Uuid, organization: Uuid, owner: Uuid) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO coder_attachments (id, chat_id, organization_id, owner_id, filename,
                                            media_type, sha256, size_bytes, ciphertext,
                                            key_version)
             VALUES ($1, $2, $3, $4, 'log.txt', 'text/plain',
                     '0000000000000000000000000000000000000000000000000000000000000000',
                     3, '\\x616263', 1)",
        )
        .bind(id)
        .bind(chat)
        .bind(organization)
        .bind(owner)
        .execute(&self.pool)
        .await
        .expect("seed attachment");
        id
    }

    async fn set_chat_acl(&self, chat: Uuid, user_acl: Value, group_acl: Value) {
        sqlx::query("UPDATE coder_chats SET user_acl = $2, group_acl = $3 WHERE id = $1")
            .bind(chat)
            .bind(user_acl)
            .bind(group_acl)
            .execute(&self.pool)
            .await
            .expect("set chat acl");
    }

    /// Seed `roles` / `role_grants` / `role_assignments` for one user.
    async fn grant_role(
        &self,
        user: &Uuid,
        organization: Uuid,
        level: &str,
        effect: &str,
        resource_type: &str,
        actions: &[&str],
    ) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(organization)
            .bind(format!("coder-rbac-{role_id}"))
            .execute(&self.pool)
            .await
            .expect("seed role");
        for action in actions {
            sqlx::query(
                "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(role_id)
            .bind(level)
            .bind(effect)
            .bind(resource_type)
            .bind(action)
            .execute(&self.pool)
            .await
            .expect("seed role grant");
        }
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(user)
        .bind(organization)
        .execute(&self.pool)
        .await
        .expect("assign role");
        invalidate_role_cache();
    }

    async fn remove_membership(&self, user: &Uuid, organization: Uuid) {
        sqlx::query("DELETE FROM organization_members WHERE user_id = $1 AND organization_id = $2")
            .bind(user)
            .bind(organization)
            .execute(&self.pool)
            .await
            .expect("remove membership");
        invalidate_role_cache();
    }

    /// Seed a group in `organization` with `member` in it; returns the id.
    async fn group(&self, organization: Uuid, name: &str, members: &[Uuid]) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO groups (id, organization_id, name, display_name)
             VALUES ($1, $2, $3, 'Matrix group')",
        )
        .bind(id)
        .bind(organization)
        .bind(name)
        .execute(&self.pool)
        .await
        .expect("seed group");
        for member in members {
            sqlx::query("INSERT INTO group_members (user_id, group_id) VALUES ($1, $2)")
                .bind(member)
                .bind(id)
                .execute(&self.pool)
                .await
                .expect("seed group member");
        }
        invalidate_role_cache();
        id
    }

    async fn remove_from_group(&self, user: &Uuid, group: Uuid) {
        sqlx::query("DELETE FROM group_members WHERE user_id = $1 AND group_id = $2")
            .bind(user)
            .bind(group)
            .execute(&self.pool)
            .await
            .expect("remove group member");
        invalidate_role_cache();
    }

    async fn soft_delete_chat(&self, chat: Uuid) {
        sqlx::query("UPDATE coder_chats SET deleted_at = now() WHERE id = $1")
            .bind(chat)
            .execute(&self.pool)
            .await
            .expect("soft delete chat");
    }

    /// Resolve through the lane funnel and evaluate one action against the
    /// probed row facts (exactly the flow the future handlers run).
    async fn check(
        &self,
        auth: &AuthContext,
        resource_type: &str,
        id: Uuid,
        action: Action,
    ) -> Decision {
        let facts = SqlResourceProbe::new(self.pool.clone())
            .probe(resource_type, id)
            .await
            .expect("probe")
            .expect("row facts");
        let resolved = resolve_coder_agents_actor(&self.pool, auth)
            .await
            .expect("resolve");
        let mut resource = Resource::new(resource_type).with_id(id);
        if let Some(owner) = facts.owner {
            resource = resource.with_owner(owner);
        }
        if let Some(organization) = facts.organization {
            resource = resource.in_org(organization);
        }
        resource.acl = facts.acl;
        evaluate(&resolved.actor, &resolved.grants, action, &resource)
    }

    async fn allows(&self, auth: &AuthContext, resource_type: &str, id: Uuid, action: Action) {
        assert!(
            self.check(auth, resource_type, id, action).await.is_allow(),
            "expected {} {} on {resource_type}/{id}",
            auth.user.username,
            action.as_str()
        );
    }

    async fn denies(
        &self,
        auth: &AuthContext,
        resource_type: &str,
        id: Uuid,
        action: Action,
        expected: &str,
    ) {
        let decision = self.check(auth, resource_type, id, action).await;
        assert_eq!(
            decision.reason_code(),
            expected,
            "expected {expected} for {} {} on {resource_type}/{id}, got {:?}",
            auth.user.username,
            action.as_str(),
            decision
        );
    }
}

/// A browser-session-equivalent credential: `libredev:all` with no
/// allow-list is the one posture with no derived engine scope.
fn full_context(user_id: Uuid, username: &str, deployment_owner: bool) -> AuthContext {
    AuthContext {
        user: user_record(user_id, username, deployment_owner),
        token: token_record(user_id, &["libredev:all"], &[]),
        transport: CredentialTransport::Bearer,
    }
}

fn user_record(id: Uuid, username: &str, deployment_owner: bool) -> UserRecord {
    UserRecord {
        id,
        email: format!("{username}@example.com"),
        username: username.to_owned(),
        hashed_password: "not-a-password-hash".to_owned(),
        login_type: AuthMethod::Password,
        role: if deployment_owner {
            Role::Owner
        } else {
            Role::Member
        },
        status: libredev_server::authn::store::UserStatus::Active,
        created_at: Utc::now(),
        hashed_otp: None,
        otp_expires_at: None,
    }
}

fn token_record(user_id: Uuid, scopes: &[&str], allow_list: &[Uuid]) -> TokenRecord {
    let mut stored: Vec<String> = scopes.iter().map(|scope| (*scope).to_owned()).collect();
    for id in allow_list {
        stored.push(resource_scope_entry(*id));
    }
    TokenRecord {
        id: format!("tok-{}", Uuid::now_v7()),
        user_id,
        kind: TokenKind::Pat,
        hashed_secret: "v1:00000001:hash".to_owned(),
        scopes: stored,
        name: "matrix".to_owned(),
        created_at: Utc::now(),
        lifetime_secs: 3600,
        last_used_at: None,
        last_used_ip: None,
        expires_at: Utc::now() + ChronoDuration::hours(1),
        absolute_expires_at: None,
        auth_method: AuthMethod::Token,
        amr: Amr::empty(),
        revoked_at: None,
        csrf_token: None,
        pending_mfa: false,
    }
}

/// Same person, different credential: a PAT with plain scopes and an
/// optional concrete-resource allow-list.
fn pat(auth: &AuthContext, scopes: &[&str], allow_list: &[Uuid]) -> AuthContext {
    AuthContext {
        user: auth.user.clone(),
        token: token_record(auth.user.id, scopes, allow_list),
        transport: CredentialTransport::Bearer,
    }
}

fn acl_entry(id: Uuid, actions: &[&str]) -> Value {
    json!({ id.to_string(): actions })
}

/// Rebuild the lane's row facts from the probe (the slice-4 handler flow).
async fn facts_of(pool: &PgPool, resource_type: &str, id: Uuid) -> CoderRowFacts {
    let facts = SqlResourceProbe::new(pool.clone())
        .probe(resource_type, id)
        .await
        .expect("probe")
        .expect("row exists");
    CoderRowFacts {
        id,
        owner: facts.owner,
        organization: facts.organization,
        user_acl: Value::Object(
            facts
                .acl
                .users
                .iter()
                .map(|(principal, actions)| {
                    (
                        principal.to_string(),
                        Value::Array(actions.iter().map(|a| json!(a)).collect()),
                    )
                })
                .collect(),
        ),
        group_acl: Value::Object(
            facts
                .acl
                .groups
                .iter()
                .map(|(principal, actions)| {
                    (
                        principal.to_string(),
                        Value::Array(actions.iter().map(|a| json!(a)).collect()),
                    )
                })
                .collect(),
        ),
    }
}

#[tokio::test]
async fn owner_floor_org_roles_and_tenancy_boundaries() {
    let Some(f) = Fixture::start("coder_agents_rbac_matrix").await else {
        return;
    };
    let owner = f.person("chat-owner", false, &[f.org_a]).await;
    let member = f.person("plain-member", false, &[f.org_a]).await;
    let admin = f.person("org-admin", false, &[f.org_a]).await;
    let outsider = f.person("other-org", false, &[f.org_b]).await;
    let root = f.person("site-root", true, &[]).await;

    let chat = f.chat(f.org_a, owner.user.id, json!({}), json!({})).await;
    let provider = f
        .provider(f.org_a, owner.user.id, json!({}), json!({}))
        .await;
    let mcp = f.mcp_server(f.org_a, owner.user.id).await;
    let org_skill = f.org_skill(f.org_a, owner.user.id).await;
    let personal_skill = f.user_skill(owner.user.id).await;

    f.grant_role(&admin.user.id, f.org_a, "org", "allow", "*", &["*"])
        .await;

    // The owner floor: every verb on every owned row, with no seeded roles.
    for (resource_type, id) in [
        (resources::CODER_CHAT, chat),
        (resources::AI_PROVIDER, provider),
        (resources::MCP_SERVER, mcp),
        (resources::CODER_SKILL, org_skill),
        (resources::CODER_SKILL, personal_skill),
    ] {
        for action in [
            Action::Read,
            Action::Update,
            Action::Delete,
            Action::Share,
            Action::Run,
            Action::ReadSecret,
        ] {
            f.allows(&owner, resource_type, id, action).await;
        }
    }

    // Organization membership alone is not authority on a peer's rows.
    for (resource_type, id) in [
        (resources::CODER_CHAT, chat),
        (resources::AI_PROVIDER, provider),
        (resources::MCP_SERVER, mcp),
        (resources::CODER_SKILL, org_skill),
        (resources::CODER_SKILL, personal_skill),
    ] {
        for action in [Action::Read, Action::Run, Action::ReadSecret] {
            f.denies(&member, resource_type, id, action, "not_permitted")
                .await;
            f.denies(&outsider, resource_type, id, action, "not_permitted")
                .await;
        }
    }

    // The organization administrator manages every organization row,
    // including credential metadata — but never a personal skill row,
    // which carries no organization for the org grant to bind against.
    for (resource_type, id) in [
        (resources::CODER_CHAT, chat),
        (resources::AI_PROVIDER, provider),
        (resources::MCP_SERVER, mcp),
        (resources::CODER_SKILL, org_skill),
    ] {
        for action in [
            Action::Read,
            Action::Run,
            Action::ReadSecret,
            Action::Update,
        ] {
            f.allows(&admin, resource_type, id, action).await;
        }
    }
    f.denies(
        &admin,
        resources::CODER_SKILL,
        personal_skill,
        Action::Read,
        "not_permitted",
    )
    .await;

    // The cross-org administrator posture: a wildcard role in org B never
    // reaches org A's rows.
    f.grant_role(&outsider.user.id, f.org_b, "org", "allow", "*", &["*"])
        .await;
    f.denies(
        &outsider,
        resources::CODER_CHAT,
        chat,
        Action::Read,
        "not_permitted",
    )
    .await;

    // The deployment owner's site wildcard answers everywhere.
    f.allows(&root, resources::CODER_CHAT, chat, Action::Read)
        .await;
    f.allows(&root, resources::AI_PROVIDER, provider, Action::ReadSecret)
        .await;

    // Explicit deny beats the owner floor through the level ladder.
    f.grant_role(
        &owner.user.id,
        f.org_a,
        "org",
        "deny",
        resources::CODER_CHAT,
        &["run"],
    )
    .await;
    f.denies(
        &owner,
        resources::CODER_CHAT,
        chat,
        Action::Run,
        "explicit_deny",
    )
    .await;
    f.allows(&owner, resources::CODER_CHAT, chat, Action::Read)
        .await;

    // A member's credential ceiling: a run-only PAT reaches run on an
    // organization-shared row but never read or read_secret. (The ACL
    // share below is what grants the role side; the scope answers here.)
    let run_only = pat(&member, &["coder_agents:run"], &[]);
    f.set_chat_acl(chat, acl_entry(member.user.id, &["run", "read"]), json!({}))
        .await;
    f.allows(&run_only, resources::CODER_CHAT, chat, Action::Run)
        .await;
    // The role side allows read through the ACL, but the credential
    // ceiling never lets a run token read the chat.
    f.denies(
        &run_only,
        resources::CODER_CHAT,
        chat,
        Action::Read,
        "scope_denied",
    )
    .await;
    f.denies(
        &run_only,
        resources::CODER_CHAT,
        chat,
        Action::ReadSecret,
        "not_permitted",
    )
    .await;

    // Former member: the organization wildcard stops firing the moment the
    // membership row goes (cache invalidated, as every writer must).
    let before = member.user.id;
    f.remove_membership(&before, f.org_a).await;
    f.denies(
        &member,
        resources::CODER_CHAT,
        chat,
        Action::Run,
        "not_permitted",
    )
    .await;

    f.close().await;
}

#[tokio::test]
async fn acl_shares_group_escalation_and_attachments() {
    let Some(f) = Fixture::start("coder_agents_rbac_acl").await else {
        return;
    };
    let owner = f.person("acl-owner", false, &[f.org_a]).await;
    let reader = f.person("acl-reader", false, &[f.org_a]).await;
    let grouper = f.person("acl-grouper", false, &[f.org_a]).await;
    let outsider = f.person("acl-outsider", false, &[f.org_b]).await;
    let sharer = f.person("acl-sharer", false, &[f.org_a]).await;

    let group = f.group(f.org_a, "chat-readers", &[grouper.user.id]).await;
    // The cross-org group membership is stored but inert: the engine's ACL
    // rule only fires for organization members.
    let foreign_group = f
        .group(f.org_b, "other-org-group", &[outsider.user.id])
        .await;

    let chat = f
        .chat(
            f.org_a,
            owner.user.id,
            json!({
                reader.user.id.to_string(): ["read"],
                outsider.user.id.to_string(): ["read"]
            }),
            json!({
                group.to_string(): ["run"],
                foreign_group.to_string(): ["read"]
            }),
        )
        .await;
    let attachment = f.attachment(chat, f.org_a, owner.user.id).await;

    // User ACL: exactly the stored verb.
    f.allows(&reader, resources::CODER_CHAT, chat, Action::Read)
        .await;
    f.denies(
        &reader,
        resources::CODER_CHAT,
        chat,
        Action::Run,
        "not_permitted",
    )
    .await;
    f.denies(
        &reader,
        resources::CODER_CHAT,
        chat,
        Action::Update,
        "not_permitted",
    )
    .await;
    f.denies(
        &reader,
        resources::CODER_CHAT,
        chat,
        Action::ReadSecret,
        "not_permitted",
    )
    .await;

    // Group ACL: fires for current members, and cross-organization entries
    // never fire even with a live membership row in the group.
    f.allows(&grouper, resources::CODER_CHAT, chat, Action::Run)
        .await;
    f.denies(
        &grouper,
        resources::CODER_CHAT,
        chat,
        Action::Read,
        "not_permitted",
    )
    .await;
    f.denies(
        &outsider,
        resources::CODER_CHAT,
        chat,
        Action::Read,
        "not_permitted",
    )
    .await;

    // Attachments derive from the parent chat: the reader's parent `read`
    // covers attachment reads, `run` still denies.
    let parent = facts_of(&f.pool, resources::CODER_CHAT, chat).await;
    let resource = attachment_resource(attachment, &parent);
    let resolved = resolve_coder_agents_actor(&f.pool, &reader)
        .await
        .expect("resolve");
    assert!(
        evaluate(&resolved.actor, &resolved.grants, Action::Read, &resource).is_allow(),
        "attachment read must follow the parent chat's ACL"
    );
    assert!(
        evaluate(&resolved.actor, &resolved.grants, Action::Run, &resource).is_deny(),
        "attachment read must not widen to run"
    );
    // The probe derives the same facts through the parent join…
    let attachment_facts = SqlResourceProbe::new(f.pool.clone())
        .probe(resources::CODER_ATTACHMENT, attachment)
        .await
        .expect("probe")
        .expect("attachment facts from parent chat");
    assert_eq!(attachment_facts.owner, Some(owner.user.id));
    assert_eq!(attachment_facts.organization, Some(f.org_a));
    assert!(attachment_facts.acl.users.contains_key(&reader.user.id));
    // …and a soft-deleted parent hides the attachment entirely (deny).
    f.soft_delete_chat(chat).await;
    assert!(
        SqlResourceProbe::new(f.pool.clone())
            .probe(resources::CODER_ATTACHMENT, attachment)
            .await
            .expect("probe")
            .is_none(),
        "a deleted parent chat must leave no attachment facts"
    );
    // Fresh parent chat (the soft-delete probe above consumed the old one),
    // carrying the reader's ACL entry for the escalation section below.
    let chat = f
        .chat(
            f.org_a,
            owner.user.id,
            acl_entry(reader.user.id, &["read"]),
            json!({}),
        )
        .await;
    // The owner shares through the lane's ACL helpers: Share gate, then
    // escalation guard, then the shared jsonb merge — exactly the future
    // handler pipeline.
    let resolved_owner = resolve_coder_agents_actor(&f.pool, &owner)
        .await
        .expect("resolve owner");
    let row = facts_of(&f.pool, resources::CODER_CHAT, chat).await;
    let resource = row.resource(resources::CODER_CHAT);
    let grant = parse_acl_mutation(
        resources::CODER_CHAT,
        acl::PermissionMutation {
            principal_type: "user".to_owned(),
            principal_id: sharer.user.id.to_string(),
            actions: Some(vec!["read".to_owned(), "run".to_owned()]),
        },
        true,
    )
    .expect("valid grant");
    require_acl_mutation(&resolved_owner, &resource, &grant, true).expect("owner may share");
    let (users, groups) = acl_columns(
        PrincipalKind::User,
        true,
        &row.user_acl,
        &row.group_acl,
        &grant,
        libredev_server::coder_agents::CHAT_SHARE_ACTIONS,
    );
    f.set_chat_acl(chat, users.clone(), groups).await;
    f.allows(&sharer, resources::CODER_CHAT, chat, Action::Read)
        .await;
    f.allows(&sharer, resources::CODER_CHAT, chat, Action::Run)
        .await;

    // Escalation guard: a peer with a role-granted `share` but only an ACL
    // `read` can re-share read, never a verb they never held.
    f.grant_role(
        &reader.user.id,
        f.org_a,
        "org",
        "allow",
        resources::CODER_CHAT,
        &["share"],
    )
    .await;
    let row = facts_of(&f.pool, resources::CODER_CHAT, chat).await;
    let resource = row.resource(resources::CODER_CHAT);
    let resolved_reader = resolve_coder_agents_actor(&f.pool, &reader)
        .await
        .expect("resolve");
    let same = parse_acl_mutation(
        resources::CODER_CHAT,
        acl::PermissionMutation {
            principal_type: "user".to_owned(),
            principal_id: grouper.user.id.to_string(),
            actions: Some(vec!["read".to_owned()]),
        },
        true,
    )
    .expect("valid");
    require_acl_mutation(&resolved_reader, &resource, &same, true)
        .expect("a held action may be re-shared");
    for verb in ["update", "run", "delete"] {
        let wider = parse_acl_mutation(
            resources::CODER_CHAT,
            acl::PermissionMutation {
                principal_type: "user".to_owned(),
                principal_id: grouper.user.id.to_string(),
                actions: Some(vec![verb.to_owned()]),
            },
            true,
        )
        .expect("valid shape");
        assert!(
            require_acl_mutation(&resolved_reader, &resource, &wider, true).is_err(),
            "sharing \"{verb}\" without holding it must fail"
        );
    }
    // Without any share authority the gate denies before the guard.
    let resolved_member = resolve_coder_agents_actor(&f.pool, &grouper)
        .await
        .expect("resolve");
    assert!(require_acl_mutation(&resolved_member, &resource, &same, true).is_err());

    // Revocation: leaving the group stops the run verb (group ids are part
    // of the cached principal, so writers invalidate).
    f.remove_from_group(&grouper.user.id, group).await;
    f.denies(
        &grouper,
        resources::CODER_CHAT,
        chat,
        Action::Run,
        "not_permitted",
    )
    .await;
    // The owner's whole-principal removal shrinks the document away.
    let resolved_owner = resolve_coder_agents_actor(&f.pool, &owner)
        .await
        .expect("resolve owner");
    let row = facts_of(&f.pool, resources::CODER_CHAT, chat).await;
    let resource = row.resource(resources::CODER_CHAT);
    let removal = parse_acl_mutation(
        resources::CODER_CHAT,
        acl::PermissionMutation {
            principal_type: "user".to_owned(),
            principal_id: sharer.user.id.to_string(),
            actions: None,
        },
        false,
    )
    .expect("whole delete");
    require_acl_mutation(&resolved_owner, &resource, &removal, false).expect("owner may unshare");
    let (users, groups) = acl_columns(
        PrincipalKind::User,
        false,
        &row.user_acl,
        &row.group_acl,
        &removal,
        libredev_server::coder_agents::CHAT_SHARE_ACTIONS,
    );
    f.set_chat_acl(chat, users, groups).await;
    f.denies(
        &sharer,
        resources::CODER_CHAT,
        chat,
        Action::Read,
        "not_permitted",
    )
    .await;

    f.close().await;
}

#[tokio::test]
async fn acl_principal_eligibility_enforces_the_org_boundary() {
    let Some(f) = Fixture::start("coder_agents_rbac_eligibility").await else {
        return;
    };
    let active = f.person("eligible-active", false, &[f.org_a]).await;
    let outsider = f.person("eligible-outsider", false, &[f.org_b]).await;
    let suspended = f.person("eligible-suspended", false, &[f.org_a]).await;
    sqlx::query("UPDATE users SET status = 'suspended' WHERE id = $1")
        .bind(suspended.user.id)
        .execute(&f.pool)
        .await
        .expect("suspend");
    let ghost = f.person("eligible-deleted", false, &[f.org_a]).await;
    sqlx::query("UPDATE users SET deleted_at = now() WHERE id = $1")
        .bind(ghost.user.id)
        .execute(&f.pool)
        .await
        .expect("soft delete");
    let home_group = f.group(f.org_a, "home", &[]).await;
    let foreign_group = f.group(f.org_b, "foreign", &[]).await;

    assert!(
        acl::principal_is_eligible(&f.pool, PrincipalKind::User, active.user.id, f.org_a)
            .await
            .expect("eligible lookup")
    );
    for principal in [
        outsider.user.id,
        suspended.user.id,
        ghost.user.id,
        Uuid::now_v7(),
    ] {
        assert!(
            !acl::principal_is_eligible(&f.pool, PrincipalKind::User, principal, f.org_a)
                .await
                .expect("eligible lookup"),
            "{principal} must not be grantable in org A"
        );
    }
    assert!(
        acl::principal_is_eligible(&f.pool, PrincipalKind::Group, home_group, f.org_a)
            .await
            .expect("eligible lookup")
    );
    assert!(
        !acl::principal_is_eligible(&f.pool, PrincipalKind::Group, foreign_group, f.org_a)
            .await
            .expect("eligible lookup")
    );

    f.close().await;
}

#[tokio::test]
async fn probe_resolves_live_facts_and_hides_everything_else() {
    let Some(f) = Fixture::start("coder_agents_rbac_probe").await else {
        return;
    };
    let owner = f.person("probe-owner", false, &[f.org_a]).await;
    let reader = f.person("probe-reader", false, &[f.org_a]).await;
    let probe = SqlResourceProbe::new(f.pool.clone());
    let missing = Uuid::now_v7();
    for resource_type in [
        resources::CODER_CHAT,
        resources::CODER_ATTACHMENT,
        resources::AI_PROVIDER,
        resources::MCP_SERVER,
        resources::CODER_SKILL,
    ] {
        assert!(
            probe
                .probe(resource_type, missing)
                .await
                .expect("probe")
                .is_none(),
            "unknown {resource_type} ids deny"
        );
    }

    let chat = f
        .chat(
            f.org_a,
            owner.user.id,
            acl_entry(reader.user.id, &["read"]),
            json!({}),
        )
        .await;
    let facts = probe
        .probe(resources::CODER_CHAT, chat)
        .await
        .expect("probe")
        .expect("chat facts");
    assert_eq!(facts.owner, Some(owner.user.id));
    assert_eq!(facts.organization, Some(f.org_a));
    assert_eq!(
        facts.acl,
        Acl::from_columns(&acl_entry(reader.user.id, &["read"]), &json!({}))
    );

    let provider = f
        .provider(f.org_a, owner.user.id, json!({}), json!({}))
        .await;
    assert_eq!(
        probe
            .probe(resources::AI_PROVIDER, provider)
            .await
            .expect("probe")
            .expect("provider facts")
            .organization,
        Some(f.org_a)
    );
    let mcp = f.mcp_server(f.org_a, owner.user.id).await;
    assert_eq!(
        probe
            .probe(resources::MCP_SERVER, mcp)
            .await
            .expect("probe")
            .expect("mcp facts")
            .owner,
        Some(owner.user.id)
    );

    // Personal skills: owner is the user, no organization, no ACL.
    let personal = f.user_skill(owner.user.id).await;
    let facts = probe
        .probe(resources::CODER_SKILL, personal)
        .await
        .expect("probe")
        .expect("personal skill facts");
    assert_eq!(facts.owner, Some(owner.user.id));
    assert_eq!(facts.organization, None);
    assert!(facts.acl.is_empty());
    // Organization skills carry the full fact set under the same type.
    let org_skill = f.org_skill(f.org_a, owner.user.id).await;
    let facts = probe
        .probe(resources::CODER_SKILL, org_skill)
        .await
        .expect("probe")
        .expect("organization skill facts");
    assert_eq!(facts.organization, Some(f.org_a));

    // Soft-deleted rows are invisible under every type.
    f.soft_delete_chat(chat).await;
    assert!(
        probe
            .probe(resources::CODER_CHAT, chat)
            .await
            .expect("probe")
            .is_none()
    );
    sqlx::query("UPDATE user_skills SET deleted_at = now() WHERE id = $1")
        .bind(personal)
        .execute(&f.pool)
        .await
        .expect("soft delete skill");
    assert!(
        probe
            .probe(resources::CODER_SKILL, personal)
            .await
            .expect("probe")
            .is_none()
    );

    // The vertical's facts feed the engine end to end: the probed reader
    // fact pattern answers read on a shared chat.
    let chat = f
        .chat(
            f.org_a,
            owner.user.id,
            acl_entry(reader.user.id, &["read"]),
            json!({}),
        )
        .await;
    f.allows(&reader, resources::CODER_CHAT, chat, Action::Read)
        .await;

    f.close().await;
}

#[tokio::test]
async fn creation_gate_pins_scopes_and_fails_closed_for_allow_listed_pats() {
    let Some(f) = Fixture::start("coder_agents_rbac_create").await else {
        return;
    };
    let member = f.person("creator", false, &[f.org_a]).await;
    let outsider = f.person("foreign-creator", false, &[f.org_b]).await;
    let existing = f.chat(f.org_a, member.user.id, json!({}), json!({})).await;

    // Full member credential: organization creation passes the gate.
    authorize_create(
        &f.pool,
        &member,
        resources::CODER_CHAT,
        Some(f.org_a),
        "coder_agents:create",
    )
    .await
    .expect("member may create in their organization");
    // Foreign organization: the vertical's non-leading 404.
    let error = authorize_create(
        &f.pool,
        &member,
        resources::CODER_CHAT,
        Some(f.org_b),
        "coder_agents:create",
    )
    .await
    .expect_err("foreign creation denied");
    assert_eq!(
        error.error.code(),
        libredev_common::Code::NotFound,
        "foreign creation must not leak the organization"
    );
    // Personal rows carry no organization membership requirement.
    authorize_create(
        &f.pool,
        &outsider,
        resources::CODER_SKILL,
        None,
        "coder_agents:create",
    )
    .await
    .expect("any authenticated user may create a personal skill");

    // Scope ceiling: a run credential cannot create anything.
    let run_only = pat(&member, &["coder_agents:run"], &[]);
    let error = authorize_create(
        &f.pool,
        &run_only,
        resources::CODER_CHAT,
        Some(f.org_a),
        "coder_agents:create",
    )
    .await
    .expect_err("run scope cannot create");
    assert_eq!(error.error.code(), libredev_common::Code::Forbidden);

    // The create-file safeguard: an allow-listed credential is refused up
    // front — even one naming an existing chat, even with role grants.
    let pinned = pat(&member, &["coder_agents:create"], &[existing]);
    let error = authorize_create(
        &f.pool,
        &pinned,
        resources::CODER_CHAT,
        Some(f.org_a),
        "coder_agents:create",
    )
    .await
    .expect_err("allow-listed credentials never create");
    assert_eq!(error.error.code(), libredev_common::Code::Forbidden);
    f.grant_role(
        &member.user.id,
        f.org_a,
        "org",
        "allow",
        resources::CODER_CHAT,
        &["create"],
    )
    .await;
    assert!(
        authorize_create(
            &f.pool,
            &pinned,
            resources::CODER_CHAT,
            Some(f.org_a),
            "coder_agents:create"
        )
        .await
        .is_err(),
        "roles must not rescue an allow-listed creation credential"
    );

    // Even the un-vetoed path fails closed at the scope layer: the engine
    // question for a NEW row id answers only against allow-list-free
    // scopes, checked here through the same derivation the handlers run.
    let scope = pinned
        .token
        .authorization_scope()
        .expect("restricted credential");
    assert!(
        !scope.permits(resources::CODER_CHAT, Action::Create, Some(Uuid::now_v7())),
        "a brand-new id can never pre-exist in the allow-list"
    );
    // And the create credential never answers run/read_secret either.
    let create_pat = pat(&member, &["coder_agents:create"], &[]);
    let resolved = resolve_coder_agents_actor(&f.pool, &create_pat)
        .await
        .expect("resolve");
    let row = facts_of(&f.pool, resources::CODER_CHAT, existing).await;
    assert!(
        evaluate(
            &resolved.actor,
            &resolved.grants,
            Action::Run,
            &row.resource(resources::CODER_CHAT)
        )
        .is_deny(),
        "a create credential must not spend models"
    );
    assert!(
        evaluate(
            &resolved.actor,
            &resolved.grants,
            Action::ReadSecret,
            &row.resource(resources::CODER_CHAT)
        )
        .is_deny(),
        "a create credential must not read credential metadata"
    );

    f.close().await;
}

#[tokio::test]
async fn role_grant_revocation_requires_cache_invalidation() {
    let Some(f) = Fixture::start("coder_agents_rbac_cache").await else {
        return;
    };
    let member = f.person("cache-member", false, &[f.org_a]).await;
    let chat = f.chat(f.org_a, Uuid::now_v7(), json!({}), json!({})).await;

    f.denies(
        &member,
        resources::CODER_CHAT,
        chat,
        Action::Read,
        "not_permitted",
    )
    .await;
    f.grant_role(
        &member.user.id,
        f.org_a,
        "org",
        "allow",
        resources::CODER_CHAT,
        &["read"],
    )
    .await;
    f.allows(&member, resources::CODER_CHAT, chat, Action::Read)
        .await;

    // Drop the grant rows and invalidate: the denial takes effect
    // immediately through the vertical's resolver. (The 60-second
    // pre-invalidation snapshot itself is pinned by the `authorization`
    // lane's cache test; asserting it here would race the other fixtures'
    // invalidations, which bump the shared epoch.)
    let role_id: Uuid = sqlx::query_scalar(
        "SELECT ra.role_id FROM role_assignments ra
          WHERE ra.user_id = $1 AND ra.organization_id = $2",
    )
    .bind(member.user.id)
    .bind(f.org_a)
    .fetch_one(&f.pool)
    .await
    .expect("role id");
    sqlx::query("DELETE FROM role_grants WHERE role_id = $1")
        .bind(role_id)
        .execute(&f.pool)
        .await
        .expect("drop grant rows");
    invalidate_role_cache();
    f.denies(
        &member,
        resources::CODER_CHAT,
        chat,
        Action::Read,
        "not_permitted",
    )
    .await;

    f.close().await;
}
