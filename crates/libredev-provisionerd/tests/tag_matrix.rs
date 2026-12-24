#![allow(clippy::pedantic)]

mod pg_support;

use chrono::TimeDelta;
use libredev_provisionerd::Tags;
use libredev_provisionerd::store::{Claim, DaemonRegistration, DbStore, JobStatus};
use pg_support::{PgContext, tags};
use serde_json::json;
use uuid::Uuid;

const USER_A: &str = "11111111-1111-4111-8111-111111111111";
const USER_B: &str = "22222222-2222-4222-8222-222222222222";
const USER_C: &str = "33333333-3333-4333-8333-333333333333";

async fn register_matrix_daemon(
    ctx: &PgContext,
    organization_id: Uuid,
    name: &str,
    tags: Tags,
) -> String {
    let key_id = if tags.get("scope").map(String::as_str) == Some("user") {
        format!("session:{}", tags["owner"])
    } else {
        format!("psk:key-{name}")
    };
    ctx.store
        .register_daemon(&DaemonRegistration {
            organization_id: organization_id.to_string(),
            key_id,
            name: name.into(),
            provisioners: vec!["terraform".into()],
            tags,
            api_version: "1.0".into(),
            build_version: "test".into(),
        })
        .await
        .expect("register matrix daemon")
        .id
}

async fn insert_matrix_job(
    ctx: &PgContext,
    organization_id: Uuid,
    tags: &serde_json::Value,
) -> String {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO provisioner_jobs (
             id, organization_id, initiator_id, initiator_kind, initiator_name,
             job_type, provisioner, tags, input, template_source_archive, payload
         ) VALUES ($1, $2, $3, 'human', 'matrix', 'workspace_build'::provisioner_job_type,
                   'terraform'::provisioner_type, $4, '{}'::jsonb, '', '')",
    )
    .bind(id)
    .bind(organization_id)
    .bind(ctx.initiator_id)
    .bind(tags)
    .execute(&ctx.pool)
    .await
    .expect("insert matrix job");
    id.to_string()
}

/// SQL-backed counterpart of the in-memory acquirer tag matrix. Raw JSON is
/// intentional here: it exercises the claim predicate, including legacy rows
/// that predate reserved-tag normalization.
#[tokio::test]
async fn postgres_scope_owner_tag_matrix_matches_acquirer_contract() {
    let Some(ctx) = PgContext::start("pgscopematrix").await else {
        return;
    };
    let organization = || tags(&[("scope", "organization"), ("owner", "")]);
    let tagged_organization = || {
        tags(&[
            ("scope", "organization"),
            ("owner", ""),
            ("environment", "on-prem"),
        ])
    };
    let double_organization = || {
        tags(&[
            ("scope", "organization"),
            ("owner", ""),
            ("environment", "on-prem"),
            ("datacenter", "chicago"),
        ])
    };
    let organization_new_york = || {
        tags(&[
            ("scope", "organization"),
            ("owner", ""),
            ("environment", "on-prem"),
            ("datacenter", "new_york"),
        ])
    };
    let user_a = || tags(&[("scope", "user"), ("owner", USER_A)]);
    let user_b = || tags(&[("scope", "user"), ("owner", USER_B)]);
    let user_tagged = || {
        tags(&[
            ("scope", "user"),
            ("owner", USER_A),
            ("environment", "on-prem"),
        ])
    };
    let user_double = || {
        tags(&[
            ("scope", "user"),
            ("owner", USER_A),
            ("environment", "on-prem"),
            ("datacenter", "chicago"),
        ])
    };
    let user_double_new_york = || {
        tags(&[
            ("scope", "user"),
            ("owner", USER_A),
            ("environment", "on-prem"),
            ("datacenter", "new_york"),
        ])
    };
    let cases = [
        (
            "untagged organization job",
            organization(),
            organization(),
            true,
            false,
        ),
        (
            "tagged organization job",
            tagged_organization(),
            tagged_organization(),
            true,
            false,
        ),
        (
            "daemon has extra organization tag",
            tagged_organization(),
            double_organization(),
            true,
            false,
        ),
        (
            "double-tagged organization job",
            double_organization(),
            double_organization(),
            true,
            false,
        ),
        ("same user", user_a(), user_a(), true, false),
        (
            "user daemon has extra tag",
            user_a(),
            user_tagged(),
            true,
            false,
        ),
        (
            "user job and daemon have same tag",
            user_tagged(),
            user_tagged(),
            true,
            false,
        ),
        (
            "user daemon has extra tag",
            user_tagged(),
            user_double(),
            true,
            false,
        ),
        (
            "user job and daemon have multiple tags",
            user_double(),
            user_double(),
            true,
            false,
        ),
        (
            "untagged daemon and tagged job",
            tagged_organization(),
            organization(),
            false,
            false,
        ),
        (
            "tagged daemon and untagged job",
            organization(),
            tagged_organization(),
            false,
            false,
        ),
        (
            "double-tagged daemon and tagged job",
            double_organization(),
            tagged_organization(),
            false,
            false,
        ),
        (
            "differing organization tags",
            double_organization(),
            organization_new_york(),
            false,
            false,
        ),
        (
            "user daemon and organization job",
            organization(),
            user_a(),
            false,
            false,
        ),
        ("different user", user_b(), user_a(), false, false),
        (
            "organization daemon and user job",
            user_a(),
            organization(),
            false,
            false,
        ),
        (
            "organization daemon and tagged user job",
            user_tagged(),
            organization(),
            false,
            false,
        ),
        (
            "user daemon and tagged user job",
            user_tagged(),
            user_a(),
            false,
            false,
        ),
        (
            "user daemon has fewer tags than user job",
            user_double(),
            user_tagged(),
            false,
            false,
        ),
        (
            "differing user tags",
            user_double_new_york(),
            user_double(),
            false,
            false,
        ),
        (
            "matching tags in different organization",
            tagged_organization(),
            tagged_organization(),
            false,
            true,
        ),
    ];

    for (index, (name, job_tags, daemon_tags, expected, unmatched_org)) in
        cases.into_iter().enumerate()
    {
        let job_org = Uuid::now_v7();
        let daemon_org = if unmatched_org {
            Uuid::now_v7()
        } else {
            job_org
        };
        let job_tags_json = serde_json::to_value(&job_tags).expect("job tags");
        let job_id = insert_matrix_job(&ctx, job_org, &job_tags_json).await;
        let daemon = register_matrix_daemon(
            &ctx,
            daemon_org,
            &format!("matrix-{index}"),
            daemon_tags.clone(),
        )
        .await;
        let claim = Claim {
            organization_id: daemon_org.to_string(),
            provisioners: vec!["terraform".into()],
            tags: daemon_tags,
            daemon_id: daemon,
            lease_ttl: TimeDelta::seconds(90),
        };
        let claimed = ctx.store.claim_job(&claim).await.expect("claim attempt");
        if expected {
            assert_eq!(claimed.expect(name).job_id, job_id, "{name}");
        } else {
            assert!(claimed.is_none(), "{name} must not claim");
            assert_eq!(
                ctx.store.job(&job_id).await.unwrap().status,
                JobStatus::Queued,
                "{name}"
            );
        }
    }
    ctx.finish().await;
}

#[tokio::test]
async fn postgres_malformed_reserved_tags_fail_closed() {
    let Some(ctx) = PgContext::start("pgbadscopes").await else {
        return;
    };
    let organization = tags(&[("scope", "organization"), ("owner", "")]);
    let daemon = register_matrix_daemon(
        &ctx,
        ctx.organization_id,
        "bad-scope-daemon",
        organization.clone(),
    )
    .await;
    let user_daemon = register_matrix_daemon(
        &ctx,
        ctx.organization_id,
        "bad-scope-user-daemon",
        tags(&[("scope", "user"), ("owner", USER_A)]),
    )
    .await;
    for (name, raw, daemon_id, daemon_tags) in [
        (
            "missing user owner",
            json!({"scope": "user"}),
            user_daemon.clone(),
            tags(&[("scope", "user"), ("owner", USER_A)]),
        ),
        (
            "spoofed organization owner",
            json!({"scope": "organization", "owner": "spoofed"}),
            daemon.clone(),
            organization.clone(),
        ),
        (
            "invalid scope",
            json!({"scope": "invalid"}),
            daemon.clone(),
            organization.clone(),
        ),
        (
            "null scope",
            json!({"scope": null}),
            daemon.clone(),
            organization.clone(),
        ),
        (
            "non-object tags",
            json!([]),
            daemon.clone(),
            organization.clone(),
        ),
    ] {
        let job_id = insert_matrix_job(&ctx, ctx.organization_id, &raw).await;
        let claim = Claim {
            organization_id: ctx.organization_id.to_string(),
            provisioners: vec!["terraform".into()],
            tags: daemon_tags,
            daemon_id,
            lease_ttl: TimeDelta::seconds(90),
        };
        assert!(
            ctx.store
                .claim_job(&claim)
                .await
                .expect("claim attempt")
                .is_none(),
            "{name} must not be claimable"
        );
        let status: String =
            sqlx::query_scalar("SELECT status::text FROM provisioner_jobs WHERE id = $1")
                .bind(Uuid::parse_str(&job_id).expect("job UUID"))
                .fetch_one(&ctx.pool)
                .await
                .expect("raw job status");
        assert_eq!(status, "pending", "{name}");
    }
    ctx.finish().await;
}

/// Reapply the forward-only backfill to legacy rows in a real database. The
/// migration is idempotent, so this also verifies that a second run is safe.
#[tokio::test]
async fn postgres_tag_backfill_uses_trusted_owners_and_quarantines_bad_rows() {
    let Some(ctx) = PgContext::start("pgtagbackfill").await else {
        return;
    };
    let org_job = Uuid::now_v7();
    let import_job = Uuid::now_v7();
    let build_job = Uuid::now_v7();
    let invalid_job = Uuid::now_v7();
    let workspace_id = Uuid::now_v7();
    let workspace_owner = Uuid::parse_str(USER_C).unwrap();
    let actor_id = ctx.initiator_id;

    for (id, job_type, tags) in [
        (org_job, "workspace_build", json!({})),
        (
            import_job,
            "template_version_import",
            json!({"scope": "user", "owner": "spoofed"}),
        ),
        (build_job, "workspace_build", json!({"scope": "user"})),
        (invalid_job, "workspace_build", json!({"scope": "invalid"})),
    ] {
        sqlx::query(
            "INSERT INTO provisioner_jobs (
                 id, organization_id, initiator_id, initiator_kind, initiator_name,
                 job_type, provisioner, tags, input
             ) VALUES ($1, $2, $3, 'human', 'legacy', $4::provisioner_job_type,
                       'terraform'::provisioner_type, $5, '{}'::jsonb)",
        )
        .bind(id)
        .bind(ctx.organization_id)
        .bind(actor_id)
        .bind(job_type)
        .bind(tags)
        .execute(&ctx.pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name)
         VALUES ($1, $2, $3, $4, 'legacy-workspace')",
    )
    .bind(workspace_id)
    .bind(ctx.organization_id)
    .bind(workspace_owner)
    .bind(Uuid::now_v7())
    .execute(&ctx.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO workspace_builds (
             id, workspace_id, template_version_id, build_number, transition,
             initiator_id, job_id
         ) VALUES ($1, $2, $3, 1, 'start', $4, $5)",
    )
    .bind(Uuid::now_v7())
    .bind(workspace_id)
    .bind(Uuid::now_v7())
    .bind(actor_id)
    .bind(build_job)
    .execute(&ctx.pool)
    .await
    .unwrap();

    for (name, key_id, tags) in [
        (
            "legacy-session",
            format!("session:{USER_A}"),
            json!({"scope": "organization", "owner": "spoofed"}),
        ),
        (
            "legacy-psk-user",
            "psk:key-legacy-user".to_string(),
            json!({"scope": "user", "owner": USER_B}),
        ),
        (
            "legacy-invalid",
            "psk:key-legacy-invalid".to_string(),
            json!({"scope": "invalid"}),
        ),
    ] {
        sqlx::query(
            "INSERT INTO provisioners (
                 organization_id, key_id, name, provisioners, tags, version,
                 api_version, last_seen_at, status, updated_at
             ) VALUES ($1, $2, $3, ARRAY['terraform']::provisioner_type[], $4,
                       '', '1.0', now(), 'idle', now())",
        )
        .bind(ctx.organization_id)
        .bind(key_id)
        .bind(name)
        .bind(tags)
        .execute(&ctx.pool)
        .await
        .unwrap();
    }

    sqlx::raw_sql(include_str!(
        "../../libredev-db/migrations/0024_provisioner_tag_isolation.sql"
    ))
    .execute(&ctx.pool)
    .await
    .expect("backfill migration");

    for (id, expected) in [
        (org_job, json!({"scope": "organization", "owner": ""})),
        (
            import_job,
            json!({"scope": "user", "owner": actor_id.to_string()}),
        ),
        (
            build_job,
            json!({"scope": "user", "owner": workspace_owner.to_string()}),
        ),
        (invalid_job, json!({"scope": "organization", "owner": ""})),
    ] {
        let actual: serde_json::Value =
            sqlx::query_scalar("SELECT tags FROM provisioner_jobs WHERE id = $1")
                .bind(id)
                .fetch_one(&ctx.pool)
                .await
                .unwrap();
        assert_eq!(actual, expected, "job {id}");
    }
    let invalid: (bool, String, String) = sqlx::query_as(
        "SELECT completed_at IS NOT NULL, status::text, error
         FROM provisioner_jobs WHERE id = $1",
    )
    .bind(invalid_job)
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    assert!(invalid.0, "invalid incomplete job must be terminal");
    assert_eq!(invalid.1, "failed");
    assert!(invalid.2.contains("invalid or unowned"));

    for (name, expected_tags, expected_status) in [
        (
            "legacy-session",
            json!({"scope": "user", "owner": USER_A}),
            "idle",
        ),
        (
            "legacy-psk-user",
            json!({"scope": "organization", "owner": ""}),
            "offline",
        ),
        (
            "legacy-invalid",
            json!({"scope": "organization", "owner": ""}),
            "offline",
        ),
    ] {
        let (actual_tags, actual_status): (serde_json::Value, String) =
            sqlx::query_as("SELECT tags, status::text FROM provisioners WHERE name = $1")
                .bind(name)
                .fetch_one(&ctx.pool)
                .await
                .unwrap();
        assert_eq!(actual_tags, expected_tags, "daemon {name}");
        assert_eq!(actual_status, expected_status, "daemon {name}");
    }
    ctx.finish().await;
}
