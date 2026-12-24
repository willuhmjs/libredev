//! Live-Postgres coverage for the secrets module: envelope round-trips with
//! an injected test `KeyRing` (in-memory `libredev_crypto::envelope::Keyring`),
//! AAD row-binding rejection, value-free metadata projections, the delivery
//! resolution policy matrix, org-scoped RBAC, carry-forward eligibility, and
//! byte budgets.

use std::collections::BTreeSet;

use chrono::{Duration, Utc};
use sqlx::{Column as _, PgPool, Row as _};
use uuid::Uuid;

use libredev_agent_api::SecretSpec;
use libredev_crypto::envelope::{Context, Envelope, Keyring, Purpose};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::secrets::{
    CandidateOrigin, CreateVaultSecret, DeliveryCandidate, DeliveryPolicy, FilePathPolicy,
    PutWorkspaceSecret, SecretAccess, SecretText, SecretsBudgets, SecretsError, SecretsService,
    UpdateVaultSecret, VAULT_METADATA_PROJECTION, VaultScope, WORKSPACE_METADATA_PROJECTION,
    WorkspaceSecretSource, clean_file_path, resolve_delivery,
};
use libredev_server::secrets::batch::SecretImportEntry;

const KEY_V1: [u8; 32] = [0x11; 32];
const KEY_V2: [u8; 32] = [0x22; 32];

fn keyring_v1() -> Keyring {
    Keyring::new(1, KEY_V1)
}

async fn migrated_db(pg: &TestPg, tag: &str) -> (FreshDb, PgPool) {
    let db = pg.fresh_db(tag).await.expect("create fresh database");
    let pool = db.single_pool().expect("create single-connection pool");
    let migrations = bundled_migrations().expect("load migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply migrations");
    (db, pool)
}

async fn seed_org_user(pool: &PgPool, organization: Uuid, user: Uuid) {
    // Idempotent on the user id: tests may attach one principal to
    // several organizations.
    sqlx::query(
        "INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active') \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(user)
    .bind(format!("user-{user}"))
    .bind(format!("user-{user}@example.com"))
    .execute(pool)
    .await
    .expect("seed user");
    sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, $2)")
        .bind(organization)
        .bind(format!("org-{organization}"))
        .execute(pool)
        .await
        .expect("seed organization");
}

async fn seed_workspace(pool: &PgPool, workspace: Uuid, organization: Uuid, owner: Uuid) -> Uuid {
    sqlx::query(
        "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(workspace)
    .bind(organization)
    .bind(owner)
    .bind(Uuid::now_v7())
    .bind(format!("ws-{workspace}"))
    .execute(pool)
    .await
    .expect("seed workspace");
    workspace
}

async fn seed_build(pool: &PgPool, build: Uuid, workspace: Uuid, initiator: Uuid) {
    sqlx::query(
        "INSERT INTO workspace_builds \
            (id, workspace_id, template_version_id, build_number, transition, initiator_id, job_id) \
         VALUES ($1, $2, $3, 1, 'start', $4, $5)",
    )
    .bind(build)
    .bind(workspace)
    .bind(Uuid::now_v7())
    .bind(initiator)
    .bind(Uuid::now_v7())
    .execute(pool)
    .await
    .expect("seed build");
}

fn access(user: Uuid, organizations: &[Uuid]) -> SecretAccess {
    SecretAccess::for_organizations(user, organizations.iter().copied().collect::<BTreeSet<_>>())
}

fn create_input(organization: Uuid, user: Uuid, name: &str, value: &str) -> CreateVaultSecret {
    CreateVaultSecret {
        organization_id: organization,
        name: name.to_owned(),
        description: String::new(),
        scope: VaultScope::Owner,
        owner_id: Some(user),
        workspace_id: None,
        env_name: name.to_owned(),
        file_path: String::new(),
        enabled: true,
        value: SecretText::new(value),
        expires_at: None,
    }
}

fn service(pool: PgPool) -> SecretsService {
    SecretsService::new(
        pool,
        keyring_v1(),
        SecretsBudgets::default(),
        DeliveryPolicy::default(),
    )
}

#[tokio::test]
async fn vault_secret_round_trips_through_envelope_at_rest() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for secrets integration test");
    let (_db, pool) = migrated_db(&pg, "secrets_round_trip").await;
    let (organization, user) = (Uuid::now_v7(), Uuid::now_v7());
    seed_org_user(&pool, organization, user).await;
    let svc = service(pool.clone());
    let actor = access(user, &[organization]);

    let created = svc
        .create_vault_secret(
            &actor,
            create_input(organization, user, "API_KEY", "hunter2"),
        )
        .await
        .expect("create vault secret");
    assert_eq!(created.scope, VaultScope::Owner);
    // Debug output of every value-bearing type stays redacted.
    let rendered = format!("{created:?}");
    assert!(!rendered.contains("hunter2"));

    // The stored blob is ciphertext prefixed with the big-endian key version.
    let raw: Vec<u8> = sqlx::query("SELECT encrypted_value FROM vault_secrets WHERE id = $1")
        .bind(created.id)
        .fetch_one(&pool)
        .await
        .expect("read raw row")
        .try_get(0)
        .expect("read column");
    assert!(
        !raw.windows(b"hunter2".len()).any(|w| w == b"hunter2"),
        "plaintext must not appear at rest"
    );
    let key_version = u32::from_be_bytes(raw[..4].try_into().expect("version prefix"));
    assert_eq!(key_version, keyring_v1().active_version());
    let envelope = Envelope::from_parts(key_version, raw[4..].to_vec()).expect("envelope parts");
    let decrypted = keyring_v1()
        .decrypt(
            &envelope,
            Context::new(
                "vault_secrets",
                &created.id.to_string(),
                Purpose::VaultSecret,
            ),
        )
        .expect("decrypt with the test KeyRing");
    assert_eq!(decrypted, b"hunter2");

    let value = svc
        .vault_secret_value(&actor, organization, "API_KEY")
        .await
        .expect("service decrypt");
    assert_eq!(value.value.expose(), "hunter2");
    assert!(!format!("{value:?}").contains("hunter2"));

    // Update re-seals under the same row binding and decrypts back.
    svc.update_vault_secret(
        &actor,
        organization,
        "API_KEY",
        UpdateVaultSecret {
            value: Some(SecretText::new("hunter3")),
            ..Default::default()
        },
    )
    .await
    .expect("update value");
    let value = svc
        .vault_secret_value(&actor, organization, "API_KEY")
        .await
        .expect("decrypt after update");
    assert_eq!(value.value.expose(), "hunter3");

    svc.delete_vault_secret(&actor, organization, "API_KEY")
        .await
        .expect("soft delete");
    let missing = svc
        .vault_secret(&actor, organization, "API_KEY")
        .await
        .expect_err("deleted secret is gone");
    assert!(matches!(missing, SecretsError::NotFound));
}

#[tokio::test]
async fn ciphertext_moved_to_another_row_is_rejected_by_aad_binding() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for secrets integration test");
    let (_db, pool) = migrated_db(&pg, "secrets_aad_tamper").await;
    let (organization, user) = (Uuid::now_v7(), Uuid::now_v7());
    seed_org_user(&pool, organization, user).await;
    let svc = service(pool.clone());
    let actor = access(user, &[organization]);

    svc.create_vault_secret(&actor, create_input(organization, user, "A_KEY", "value-a"))
        .await
        .expect("create A");
    let b = svc
        .create_vault_secret(&actor, create_input(organization, user, "B_KEY", "value-b"))
        .await
        .expect("create B");

    // Attack simulation: a leaked-row copy that pastes A's ciphertext onto
    // B's row. The AAD binds the row UUID, so B must fail authentication.
    sqlx::query(
        "UPDATE vault_secrets SET encrypted_value = \
            (SELECT a.encrypted_value FROM vault_secrets a WHERE a.id = $2) \
         WHERE id = $1",
    )
    .bind(b.id)
    .bind({
        let id: Uuid = sqlx::query(
            "SELECT id FROM vault_secrets WHERE organization_id = $1 AND name = 'A_KEY'",
        )
        .bind(organization)
        .fetch_one(&pool)
        .await
        .expect("row A")
        .try_get("id")
        .expect("id");
        id
    })
    .execute(&pool)
    .await
    .expect("swap ciphertext between rows");

    // Metadata still reads; value reads must fail with an auth error.
    svc.vault_secret(&actor, organization, "B_KEY")
        .await
        .expect("metadata survives");
    let error = svc
        .vault_secret_value(&actor, organization, "B_KEY")
        .await
        .expect_err("row-bound AAD must reject moved ciphertext");
    assert!(
        matches!(error, SecretsError::Crypto(_)),
        "expected envelope auth failure, got {error:?}"
    );
}

#[tokio::test]
async fn metadata_projections_select_no_value_columns() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for secrets integration test");
    let (_db, pool) = migrated_db(&pg, "secrets_projection").await;
    let (organization, user) = (Uuid::now_v7(), Uuid::now_v7());
    seed_org_user(&pool, organization, user).await;
    let svc = service(pool.clone());
    let actor = access(user, &[organization]);
    svc.create_vault_secret(
        &actor,
        create_input(organization, user, "API_KEY", "hunter2"),
    )
    .await
    .expect("seed a row with a value");
    let workspace = seed_workspace(&pool, Uuid::now_v7(), organization, user).await;
    let build = Uuid::now_v7();
    seed_build(&pool, build, workspace, user).await;
    svc.put_workspace_secret(
        &actor,
        workspace,
        build,
        PutWorkspaceSecret {
            name: "S".to_owned(),
            value: SecretText::new("secret-value"),
            env_name: "S".to_owned(),
            file_path: String::new(),
            ephemeral: false,
            source: WorkspaceSecretSource::Request,
        },
    )
    .await
    .expect("seed a build secret");

    // The vault metadata projection contains no value column, and executing
    // it against the live table yields rows whose column names exclude the
    // ciphertext column entirely (SQL projection, not app-layer filtering).
    assert!(!VAULT_METADATA_PROJECTION.contains("encrypted_value"));
    let sql =
        format!("SELECT {VAULT_METADATA_PROJECTION} FROM vault_secrets WHERE organization_id = $1");
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(organization)
        .fetch_all(&pool)
        .await
        .expect("execute vault metadata projection");
    assert!(!rows.is_empty(), "projection must return the seeded row");
    for column in rows[0].columns() {
        assert_ne!(
            column.name(),
            "encrypted_value",
            "vault projection leaked {column:?}"
        );
        assert_ne!(column.name(), "value");
    }

    let sql = format!(
        "SELECT {WORKSPACE_METADATA_PROJECTION} FROM workspace_secrets WHERE workspace_build_id = $1"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(build)
        .fetch_all(&pool)
        .await
        .expect("execute workspace metadata projection");
    assert!(!rows.is_empty(), "projection must return the seeded row");
    for column in rows[0].columns() {
        assert_ne!(
            column.name(),
            "value",
            "workspace projection leaked {column:?}"
        );
        assert_ne!(column.name(), "encrypted_value");
    }

    // Service-level metadata reads never carry values either.
    let listed = svc
        .list_workspace_secrets(&actor, build)
        .await
        .expect("list metadata");
    assert_eq!(listed.len(), 1);
    assert!(!listed[0].cleared);
    assert!(!format!("{listed:?}").contains("secret-value"));
}

#[tokio::test]
async fn key_rotation_decrypts_old_rows_and_stamps_new_version() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for secrets integration test");
    let (_db, pool) = migrated_db(&pg, "secrets_rotation").await;
    let (organization, user) = (Uuid::now_v7(), Uuid::now_v7());
    seed_org_user(&pool, organization, user).await;
    let svc1 = service(pool.clone());
    let actor = access(user, &[organization]);
    let _old = svc1
        .create_vault_secret(
            &actor,
            create_input(organization, user, "OLD", "old-plaintext"),
        )
        .await
        .expect("create under v1");

    let mut rotated = Keyring::new(2, KEY_V2);
    rotated.add_key(1, KEY_V1).expect("retain old key");
    let svc2 = SecretsService::new(
        pool.clone(),
        rotated,
        SecretsBudgets::default(),
        DeliveryPolicy::default(),
    );

    let value = svc2
        .vault_secret_value(&actor, organization, "OLD")
        .await
        .expect("rotated keyring decrypts the old row");
    assert_eq!(value.value.expose(), "old-plaintext");

    let fresh = svc2
        .create_vault_secret(
            &actor,
            create_input(organization, user, "NEW", "new-plaintext"),
        )
        .await
        .expect("create under v2");
    let raw: Vec<u8> = sqlx::query("SELECT encrypted_value FROM vault_secrets WHERE id = $1")
        .bind(fresh.id)
        .fetch_one(&pool)
        .await
        .expect("read raw row")
        .try_get(0)
        .expect("column");
    assert_eq!(u32::from_be_bytes(raw[..4].try_into().expect("prefix")), 2);

    // The pre-rotation service no longer knows version 2.
    let error = svc1
        .vault_secret_value(&actor, organization, "NEW")
        .await
        .expect_err("v1-only keyring cannot read v2 rows");
    assert!(matches!(error, SecretsError::Crypto(_)));
}

#[tokio::test]
async fn organization_scope_hides_foreign_rows() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for secrets integration test");
    let (_db, pool) = migrated_db(&pg, "secrets_rbac").await;
    let (org_a, org_b, user) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    seed_org_user(&pool, org_a, user).await;
    seed_org_user(&pool, org_b, user).await;
    let svc = service(pool.clone());
    let in_a = access(user, &[org_a]);
    let in_b = access(user, &[org_b]);

    svc.create_vault_secret(&in_a, create_input(org_a, user, "A_ONLY", "a-value"))
        .await
        .expect("create in org A");

    // Same actor, different organization: everything reads as not-found so
    // existence never leaks.
    assert!(matches!(
        svc.vault_secret(&in_b, org_a, "A_ONLY").await,
        Err(SecretsError::NotFound)
    ));
    assert!(
        svc.list_vault_secrets(&in_b, org_a)
            .await
            .expect("list under foreign org access")
            .is_empty()
    );
    assert!(matches!(
        svc.delete_vault_secret(&in_b, org_a, "A_ONLY").await,
        Err(SecretsError::NotFound)
    ));
    // Even a member list in their own organization shows nothing.
    assert!(
        svc.list_vault_secrets(&in_b, org_b)
            .await
            .expect("list org B")
            .is_empty()
    );
    assert_eq!(
        svc.list_vault_secrets(&in_a, org_a)
            .await
            .expect("list org A")
            .len(),
        1
    );

    // Workspace secrets gate through the owning workspace's organization.
    let workspace = seed_workspace(&pool, Uuid::now_v7(), org_a, user).await;
    let build = Uuid::now_v7();
    seed_build(&pool, build, workspace, user).await;
    let rejected = svc
        .put_workspace_secret(
            &in_b,
            workspace,
            build,
            PutWorkspaceSecret {
                name: "X".to_owned(),
                value: SecretText::new("x"),
                env_name: "X".to_owned(),
                file_path: String::new(),
                ephemeral: false,
                source: WorkspaceSecretSource::Request,
            },
        )
        .await
        .expect_err("org B actor cannot write into an org A build");
    assert!(matches!(rejected, SecretsError::NotFound));
    assert!(
        svc.list_workspace_secrets(&in_b, build)
            .await
            .expect("foreign list")
            .is_empty()
    );
    assert_eq!(
        svc.clear_workspace_secrets(&in_b, build)
            .await
            .expect("foreign clear touches nothing"),
        0
    );
}

#[tokio::test]
async fn build_delivery_carries_forward_filters_and_file_kill_switch() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for secrets integration test");
    let (_db, pool) = migrated_db(&pg, "secrets_delivery").await;
    let (organization, user) = (Uuid::now_v7(), Uuid::now_v7());
    seed_org_user(&pool, organization, user).await;
    let workspace = seed_workspace(&pool, Uuid::now_v7(), organization, user).await;
    let build = Uuid::now_v7();
    seed_build(&pool, build, workspace, user).await;
    let svc = service(pool.clone());
    let actor = access(user, &[organization]);

    // Vault candidates: personal, organization-shared, expired, deleted.
    svc.create_vault_secret(
        &actor,
        create_input(organization, user, "GITHUB_TOKEN", "vault-p1"),
    )
    .await
    .expect("owner vault");
    svc.create_vault_secret(
        &actor,
        CreateVaultSecret {
            organization_id: organization,
            name: "ORG_KEY".to_owned(),
            description: String::new(),
            scope: VaultScope::Organization,
            owner_id: Some(user),
            workspace_id: None,
            env_name: "ORG_KEY".to_owned(),
            file_path: String::new(),
            enabled: true,
            value: SecretText::new("org-p2"),
            expires_at: None,
        },
    )
    .await
    .expect("org vault");
    svc.create_vault_secret(
        &actor,
        CreateVaultSecret {
            expires_at: Some(Utc::now() - Duration::hours(1)),
            ..create_input(organization, user, "EXPIRED", "late")
        },
    )
    .await
    .expect("expired vault");
    svc.create_vault_secret(&actor, create_input(organization, user, "GONE", "gone"))
        .await
        .expect("doomed vault");
    svc.delete_vault_secret(&actor, organization, "GONE")
        .await
        .expect("delete doomed vault");

    // Build-request secrets are written before carry-forward; they win.
    svc.put_workspace_secret(
        &actor,
        workspace,
        build,
        PutWorkspaceSecret {
            name: "GITHUB_TOKEN".to_owned(),
            value: SecretText::new("build-p0"),
            env_name: "GITHUB_TOKEN".to_owned(),
            file_path: String::new(),
            ephemeral: false,
            source: WorkspaceSecretSource::Request,
        },
    )
    .await
    .expect("request secret wins the name");
    svc.put_workspace_secret(
        &actor,
        workspace,
        build,
        PutWorkspaceSecret {
            name: "SSH_KEY".to_owned(),
            value: SecretText::new("file-p3"),
            env_name: String::new(),
            file_path: "~/secrets/id_ed25519".to_owned(),
            ephemeral: false,
            source: WorkspaceSecretSource::Request,
        },
    )
    .await
    .expect("file-path request secret");

    // The provisioner's build-time injection view shows exactly the vault
    // values that would ride into a build (expiry and delete filtered).
    let injection = svc
        .vault_secret_values_for_build(&actor, organization, workspace)
        .await
        .expect("injection view");
    assert_eq!(injection.len(), 2, "GITHUB_TOKEN vault + ORG_KEY ride");
    assert!(
        !format!("{injection:?}").contains("org-p2"),
        "Debug must redact"
    );

    // Materialization skips expired, deleted, and name-colliding rows.
    let inserted = svc
        .carry_forward_vault_secrets(&actor, workspace, build)
        .await
        .expect("carry forward");
    assert_eq!(inserted, 1, "only ORG_KEY rides; GITHUB_TOKEN collided");

    // Metadata projection lists all rows, none carrying values.
    let listed = svc
        .list_workspace_secrets(&actor, build)
        .await
        .expect("metadata list");
    assert_eq!(listed.len(), 3);
    assert!(listed.iter().all(|secret| !secret.cleared));
    assert!(
        !listed
            .iter()
            .any(|secret| secret.name == "EXPIRED" || secret.name == "GONE"),
        "ineligible vault rows must not be carried"
    );
    let carried = listed
        .iter()
        .find(|secret| secret.name == "ORG_KEY")
        .expect("carried row");
    assert_eq!(carried.source, WorkspaceSecretSource::CarryForward);
    assert_eq!(
        carried.env_name, "ORG_KEY",
        "env target defaults to the name"
    );

    // Values decrypt on the sanctioned read path only.
    let values = svc
        .workspace_secret_values(&actor, build)
        .await
        .expect("values read");
    assert_eq!(values.len(), 3);
    assert!(
        !values.iter().any(|secret| secret.metadata.cleared),
        "value reads exclude cleared rows"
    );
    assert!(
        !format!("{values:?}").contains("build-p0"),
        "Debug must redact"
    );

    // Resolution marks origins and delivered targets.
    let resolved = svc
        .resolve_build_delivery(&actor, build)
        .await
        .expect("resolve");
    assert_eq!(resolved.len(), 3);
    for secret in &resolved {
        match secret.name.as_str() {
            "GITHUB_TOKEN" | "SSH_KEY" => assert_eq!(secret.origin, CandidateOrigin::Build),
            "ORG_KEY" => assert_eq!(secret.origin, CandidateOrigin::User),
            other => unreachable!("unexpected {other}"),
        }
        assert!(
            secret.delivered(),
            "{other} must be delivered",
            other = secret.name
        );
    }

    // The agent-manifest projection matches the consumed contract.
    let specs = svc
        .manifest_specs_for_build(&actor, build)
        .await
        .expect("manifest specs");
    assert!(specs.contains(&SecretSpec {
        name: "GITHUB_TOKEN".to_owned(),
        value: "build-p0".to_owned(),
        file_path: String::new(),
    }));
    assert!(specs.contains(&SecretSpec {
        name: "ORG_KEY".to_owned(),
        value: "org-p2".to_owned(),
        file_path: String::new(),
    }));
    assert!(specs.contains(&SecretSpec {
        name: "SSH_KEY".to_owned(),
        value: "file-p3".to_owned(),
        file_path: "~/secrets/id_ed25519".to_owned(),
    }));
    assert!(
        !specs.iter().any(|spec| spec.value == "vault-p1"),
        "build secret won"
    );

    // Deployment file-path kill switch drops file specs; env specs stay.
    let blocked = SecretsService::new(
        pool.clone(),
        keyring_v1(),
        SecretsBudgets::default(),
        DeliveryPolicy {
            file_path: FilePathPolicy::Blocked,
        },
    );
    let specs = blocked
        .manifest_specs_for_build(&actor, build)
        .await
        .expect("blocked manifest");
    assert_eq!(specs.len(), 2, "only the two env specs survive the block");
    assert!(specs.iter().all(|spec| spec.file_path.is_empty()));

    // Clearing on build end NULLs values; metadata survives, delivery stops.
    let cleared = svc
        .clear_workspace_secrets(&actor, build)
        .await
        .expect("clear build secrets");
    assert_eq!(cleared, 3);
    assert!(
        svc.workspace_secret_values(&actor, build)
            .await
            .expect("values after clear")
            .is_empty()
    );
    assert_eq!(
        svc.manifest_specs_for_build(&actor, build)
            .await
            .expect("manifest after clear"),
        [] as [libredev_agent_api::SecretSpec; 0]
    );
    let listed = svc
        .list_workspace_secrets(&actor, build)
        .await
        .expect("metadata after clear");
    assert_eq!(listed.len(), 3);
    assert!(listed.iter().all(|secret| secret.cleared));
}

#[test]
fn resolution_policy_matrix() {
    let (build_id, user_id, disabled_id, taken_id) = (
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
    );
    let candidate = |id: Uuid,
                     origin: CandidateOrigin,
                     name: &str,
                     env_name: &str,
                     file_path: &str,
                     enabled: bool,
                     value: Option<&str>| {
        DeliveryCandidate {
            id,
            origin,
            name: name.to_owned(),
            env_name: env_name.to_owned(),
            file_path: file_path.to_owned(),
            enabled,
            value: value.map(SecretText::new),
        }
    };
    let candidates = vec![
        // User input first: output must preserve input order.
        candidate(
            user_id,
            CandidateOrigin::User,
            "u",
            "SHARED",
            "",
            true,
            Some("u"),
        ),
        candidate(
            disabled_id,
            CandidateOrigin::User,
            "d",
            "DISABLED",
            "",
            false,
            Some("d"),
        ),
        candidate(
            taken_id,
            CandidateOrigin::User,
            "t",
            "DISABLED",
            "",
            true,
            Some("t"),
        ),
        candidate(
            Uuid::now_v7(),
            CandidateOrigin::User,
            "c",
            "CLEARED",
            "",
            true,
            None,
        ),
        candidate(
            build_id,
            CandidateOrigin::Build,
            "b",
            "SHARED",
            "~/a//b",
            true,
            Some("b"),
        ),
        candidate(
            Uuid::now_v7(),
            CandidateOrigin::User,
            "f",
            "",
            "~/a/b",
            true,
            Some("f"),
        ),
        candidate(
            Uuid::now_v7(),
            CandidateOrigin::User,
            "k",
            "KILL",
            "~/kill",
            true,
            Some("k"),
        ),
    ];

    let allowed = resolve_delivery(&candidates, &DeliveryPolicy::default());
    assert_eq!(allowed.len(), candidates.len());
    assert_eq!(allowed[0].id, user_id, "input order preserved");

    // Build secrets win shared env targets.
    let (user, build) = (&allowed[0], &allowed[4]);
    assert_eq!(build.delivered_env_name.as_deref(), Some("SHARED"));
    assert!(user.delivered_env_name.is_none());
    assert_eq!(user.env_replaced_by, Some(build_id));

    // Disabled secrets deliver nothing and neither claim nor get replaced;
    // a healthy secret with the same target still delivers.
    let (disabled, taken) = (&allowed[1], &allowed[2]);
    assert!(!disabled.delivered());
    assert!(disabled.env_replaced_by.is_none());
    assert_eq!(taken.delivered_env_name.as_deref(), Some("DISABLED"));

    // Cleared (value-less) candidates deliver nothing and claim nothing.
    assert!(!allowed[3].delivered());
    assert!(allowed[3].value.is_none());

    // File paths collide after lexical cleaning; the build claim wins and
    // the delivered path keeps its raw (uncleaned) form.
    assert_eq!(build.delivered_file_path.as_deref(), Some("~/a//b"));
    assert_eq!(allowed[5].file_replaced_by, Some(build_id));
    assert!(allowed[5].delivered_file_path.is_none());

    // Env and file targets on one candidate deliver independently.
    let killer = &allowed[6];
    assert_eq!(killer.delivered_env_name.as_deref(), Some("KILL"));
    assert_eq!(killer.delivered_file_path.as_deref(), Some("~/kill"));

    // The kill switch drops file targets without touching env targets and
    // without inventing replacements.
    let blocked = resolve_delivery(
        &candidates,
        &DeliveryPolicy {
            file_path: FilePathPolicy::Blocked,
        },
    );
    assert_eq!(blocked[4].delivered_env_name.as_deref(), Some("SHARED"));
    assert!(blocked[4].delivered_file_path.is_none());
    assert!(blocked[6].delivered_env_name.is_some());
    assert!(blocked[6].delivered_file_path.is_none());
    assert!(blocked[6].file_replaced_by.is_none());
    assert!(blocked[6].value.is_some(), "env delivery keeps the value");

    // Path cleaning: double slashes and dot segments collapse; rooted and
    // home-relative spellings are not cross-matched.
    assert_eq!(clean_file_path("~/a//b"), "~/a/b");
    assert_eq!(clean_file_path("/x/./y"), "/x/y");
    assert_eq!(clean_file_path("/a/../b"), "/b");
    assert_eq!(clean_file_path(""), "");
    assert_ne!(clean_file_path("~/a"), clean_file_path("/home/u/a"));
}

#[tokio::test]
async fn byte_and_count_budgets_are_enforced() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for secrets integration test");
    let (_db, pool) = migrated_db(&pg, "secrets_budgets").await;
    let (organization, user) = (Uuid::now_v7(), Uuid::now_v7());
    seed_org_user(&pool, organization, user).await;
    let actor = access(user, &[organization]);

    // Single-value budget on the plaintext.
    let tight_value = SecretsService::new(
        pool.clone(),
        keyring_v1(),
        SecretsBudgets {
            secret_value_bytes: 4,
            ..SecretsBudgets::default()
        },
        DeliveryPolicy::default(),
    );
    let error = tight_value
        .create_vault_secret(
            &actor,
            create_input(organization, user, "BIG", "0123456789"),
        )
        .await
        .expect_err("value over the single-value budget");
    assert!(matches!(
        error,
        SecretsError::Budget {
            kind: libredev_server::secrets::BudgetKind::SingleValue,
            ..
        }
    ));

    // Per-owner count budget.
    let count_service = SecretsService::new(
        pool.clone(),
        keyring_v1(),
        SecretsBudgets {
            vault_per_owner: 2,
            ..SecretsBudgets::default()
        },
        DeliveryPolicy::default(),
    );
    count_service
        .create_vault_secret(&actor, create_input(organization, user, "N1", "a"))
        .await
        .expect("first within count");
    count_service
        .create_vault_secret(&actor, create_input(organization, user, "N2", "b"))
        .await
        .expect("second within count");
    let error = count_service
        .create_vault_secret(&actor, create_input(organization, user, "N3", "c"))
        .await
        .expect_err("third exceeds count");
    assert!(matches!(
        error,
        SecretsError::Budget {
            kind: libredev_server::secrets::BudgetKind::VaultCount,
            limit: 2
        }
    ));

    // Total budget counts stored bytes AFTER encryption (a 2-byte plaintext
    // already costs the envelope overhead, so two small secrets blow a
    // 60-byte budget). A fresh owner: the N1/N2 rows above already occupy
    // this owner's stored bytes on the same basis.
    let (total_org, total_user) = (Uuid::now_v7(), Uuid::now_v7());
    seed_org_user(&pool, total_org, total_user).await;
    let total_actor = access(total_user, &[total_org]);
    let total_service = SecretsService::new(
        pool.clone(),
        keyring_v1(),
        SecretsBudgets {
            vault_total_stored_bytes: 60,
            ..SecretsBudgets::default()
        },
        DeliveryPolicy::default(),
    );
    total_service
        .create_vault_secret(
            &total_actor,
            create_input(total_org, total_user, "T1", "aa"),
        )
        .await
        .expect("first fits even encrypted");
    let error = total_service
        .create_vault_secret(
            &total_actor,
            create_input(total_org, total_user, "T2", "bb"),
        )
        .await
        .expect_err("second exceeds the encrypted-bytes budget");
    assert!(matches!(
        error,
        SecretsError::Budget {
            kind: libredev_server::secrets::BudgetKind::VaultTotalBytes,
            limit: 60
        }
    ));

    // Per-build env budget on the same encrypted-bytes basis.
    let workspace = seed_workspace(&pool, Uuid::now_v7(), organization, user).await;
    let build = Uuid::now_v7();
    seed_build(&pool, build, workspace, user).await;
    let env_service = SecretsService::new(
        pool.clone(),
        keyring_v1(),
        SecretsBudgets {
            build_env_stored_bytes: 16,
            ..SecretsBudgets::default()
        },
        DeliveryPolicy::default(),
    );
    let error = env_service
        .put_workspace_secret(
            &actor,
            workspace,
            build,
            PutWorkspaceSecret {
                name: "E".to_owned(),
                value: SecretText::new("value"),
                env_name: "E".to_owned(),
                file_path: String::new(),
                ephemeral: false,
                source: WorkspaceSecretSource::Request,
            },
        )
        .await
        .expect_err("envelope overhead exceeds a 16-byte env budget");
    assert!(matches!(
        error,
        SecretsError::Budget {
            kind: libredev_server::secrets::BudgetKind::BuildEnvBytes,
            limit: 16
        }
    ));
}

/// The deployment file-path kill switch (`disable_user_secret_file_path`,
/// turned into `FilePathPolicy::Blocked` at boot by the configuration-root
/// lane): while blocked, the lifecycle API refuses file-target writes by
/// name, keeps env targets and batch imports flowing, preserves already
/// stored targets verbatim through unrelated updates, and — once `Allowed`
/// is effective again — the agent-manifest projection resumes delivering
/// from the preserved path without any rewrite.
#[tokio::test]
async fn blocked_file_path_policy_gates_writes_preserves_paths_and_resumes_delivery() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for secrets integration test");
    let (_db, pool) = migrated_db(&pg, "secrets_file_policy").await;
    let (organization, user) = (Uuid::now_v7(), Uuid::now_v7());
    seed_org_user(&pool, organization, user).await;
    let actor = access(user, &[organization]);
    let allowed = service(pool.clone());
    let blocked = SecretsService::new(
        pool.clone(),
        keyring_v1(),
        SecretsBudgets::default(),
        DeliveryPolicy {
            file_path: FilePathPolicy::Blocked,
        },
    );

    // Create: a file target is refused by name while blocked.
    let error = blocked
        .create_vault_secret(
            &actor,
            CreateVaultSecret {
                file_path: "~/app/token".to_owned(),
                ..create_input(organization, user, "NEW_FILE", "v")
            },
        )
        .await
        .expect_err("file targets must not be creatable while blocked");
    match error {
        SecretsError::Invalid { field, message } => {
            assert_eq!(field, "file_path");
            assert!(message.contains("disabled"), "honest copy: {message}");
        }
        other => panic!("expected an invalid file_path, got {other:?}"),
    }

    // Environment targets continue: single creates still succeed.
    blocked
        .create_vault_secret(&actor, create_input(organization, user, "ENV_ONLY", "v"))
        .await
        .expect("env targets still create while blocked");

    // Environment targets continue: batch imports (env targets by format)
    // still land, every row without a file target.
    let imported = blocked
        .import_vault_secrets(
            &actor,
            organization,
            vec![
                SecretImportEntry::new("BATCH_A", "a"),
                SecretImportEntry::new("BATCH_B", "b"),
            ],
        )
        .await
        .expect("batch imports still flow while blocked");
    assert_eq!(imported.len(), 2);
    assert!(imported.iter().all(|secret| secret.file_path.is_empty()));

    // Stored-path preservation across the disable: a row created while
    // `Allowed` keeps its exact target through blocked value updates.
    allowed
        .create_vault_secret(
            &actor,
            CreateVaultSecret {
                file_path: "~/secrets/id_ed25519".to_owned(),
                ..create_input(organization, user, "LEGACY", "v1")
            },
        )
        .await
        .expect("seed a dual-target row while Allowed");
    let updated = blocked
        .update_vault_secret(
            &actor,
            organization,
            "LEGACY",
            UpdateVaultSecret {
                value: Some(SecretText::new("v2")),
                description: Some("kept while blocked".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect("non-target updates stay available while blocked");
    assert_eq!(
        updated.file_path, "~/secrets/id_ed25519",
        "stored file paths must be preserved, never rewritten"
    );

    // Re-stating the stored path is a no-op; retargeting or adding a fresh
    // path stays refused while blocked.
    blocked
        .update_vault_secret(
            &actor,
            organization,
            "LEGACY",
            UpdateVaultSecret {
                file_path: Some("~/secrets/id_ed25519".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect("patching the stored path verbatim is unchanged");
    let error = blocked
        .update_vault_secret(
            &actor,
            organization,
            "LEGACY",
            UpdateVaultSecret {
                file_path: Some("~/other/path".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect_err("retargeting file_path must stay refused");
    assert!(
        matches!(error, SecretsError::Invalid { ref field, .. } if field == "file_path"),
        "expected an invalid file_path, got {error:?}"
    );

    // Delivery: Blocked drops file targets while env targets keep the value;
    // re-enabling resumes file delivery from the preserved path.
    let workspace = seed_workspace(&pool, Uuid::now_v7(), organization, user).await;
    let build = Uuid::now_v7();
    seed_build(&pool, build, workspace, user).await;
    allowed
        .carry_forward_vault_secrets(&actor, workspace, build)
        .await
        .expect("carry the vault rows forward");
    let blocked_specs = blocked
        .manifest_specs_for_build(&actor, build)
        .await
        .expect("blocked manifest");
    assert!(
        blocked_specs.iter().all(|spec| spec.file_path.is_empty()),
        "no file spec may ship while blocked"
    );
    assert!(
        blocked_specs
            .iter()
            .any(|spec| spec.name == "LEGACY" && spec.value == "v2"),
        "the env target keeps delivering while blocked"
    );
    let resumed = allowed
        .manifest_specs_for_build(&actor, build)
        .await
        .expect("manifest after re-enable");
    assert!(
        resumed
            .iter()
            .any(|spec| spec.name == "LEGACY" && spec.file_path == "~/secrets/id_ed25519"),
        "re-enabling must resume delivery from the preserved path"
    );
}
