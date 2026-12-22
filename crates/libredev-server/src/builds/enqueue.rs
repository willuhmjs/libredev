//! Atomic workspace-build + provisioner-job enqueue (spec 05 "queue handoff",
//! spec 06 wire contract).
//!
//! Every workspace transition is one immutable `workspace_builds` row plus one
//! `provisioner_jobs` row inserted in the same transaction, followed by a
//! transaction-local `pg_notify` on the channel the provisionerd daemon store
//! listens on (spec 05: post-after-commit is required so provisionerd cannot
//! race the inserting transaction; `pg_notify` inside the transaction defers
//! delivery to commit, which satisfies that requirement).
//!
//! The `payload` column is the prost-encoded [`pb::WorkspaceBuildJob`] selected
//! by `job_type`, mirroring the column contract of
//! `libredev_provisionerd::store::PgStore::enqueue_job`. Build and job ids are
//! minted here (`UUIDv7`) because the payload embeds the build id.

use libredev_proto::provisioner::v1 as pb;
use libredev_types::builds::{BuildReason, Transition};
use libredev_types::templates::BuildParameter;
use prost::Message as _;
use serde_json::json;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Same channel `libredev_provisionerd::store::pg::JOB_POSTED_CHANNEL` uses;
/// duplicated here because the server crate does not depend on provisionerd.
pub const JOB_POSTED_CHANNEL: &str = "provisioner_job_posted";

/// Everything one build + job insert needs. Callers own the transaction so the
/// workspace row lock, the dormancy clear, and the build parameters share one
/// atomic unit (spec 05: starting a dormant workspace clears `dormant_at`
/// inside the same transaction).
#[derive(Debug)]
pub struct NewBuild<'a> {
    pub workspace_id: Uuid,
    pub workspace_name: &'a str,
    pub organization_id: Uuid,
    pub initiator_id: Uuid,
    /// Display name copied onto the job (`initiator_name`, human kind).
    pub initiator_name: &'a str,
    pub build_number: i32,
    pub transition: Transition,
    pub reason: BuildReason,
    pub template_id: Uuid,
    pub template_name: &'a str,
    pub template_version_id: Uuid,
    pub provisioner: &'a str,
    /// Daemon tagset copied from the template version's import job so tagged
    /// daemons keep claiming this workspace's builds (tag containment rule,
    /// spec 06 section "Queue handoff").
    pub tags: serde_json::Value,
    /// Prior provisioner state copied forward from the latest build.
    pub prior_state: Vec<u8>,
    pub parameters: &'a [BuildParameter],
    /// Deployment access URL surfaced in job metadata.
    pub access_url: &'a str,
    /// Orphan delete: the job is inserted already succeeded with an empty
    /// synthetic result; no provisioner ever claims it (spec 16
    /// `CreateBuildRequest.orphan`).
    pub complete_now: bool,
}

/// Identity of the rows the enqueue inserted.
#[derive(Debug, Clone, Copy)]
pub struct EnqueuedBuild {
    pub build_id: Uuid,
    pub job_id: Uuid,
    pub build_number: i32,
}

pub(crate) fn transition_to_pg(transition: Transition) -> &'static str {
    match transition {
        Transition::Start | Transition::Unknown => "start",
        Transition::Stop => "stop",
        Transition::Delete => "delete",
    }
}

pub(crate) fn transition_to_pb(transition: Transition) -> i32 {
    match transition {
        Transition::Stop => pb::WorkspaceTransition::Stop as i32,
        Transition::Delete => pb::WorkspaceTransition::Delete as i32,
        Transition::Start | Transition::Unknown => pb::WorkspaceTransition::Start as i32,
    }
}

fn build_payload(new: &NewBuild<'_>, build_id: Uuid) -> Vec<u8> {
    let metadata = pb::Metadata {
        access_url: new.access_url.to_owned(),
        transition: transition_to_pb(new.transition),
        organization_id: new.organization_id.to_string(),
        workspace_id: new.workspace_id.to_string(),
        workspace_name: new.workspace_name.to_owned(),
        template_id: new.template_id.to_string(),
        template_version_id: new.template_version_id.to_string(),
        build_id: build_id.to_string(),
        build_number: new.build_number,
        workspace_owner_username: new.initiator_name.to_owned(),
        ..Default::default()
    };
    pb::WorkspaceBuildJob {
        workspace_build_id: build_id.to_string(),
        workspace_name: new.workspace_name.to_owned(),
        transition: transition_to_pb(new.transition),
        rich_parameter_values: new
            .parameters
            .iter()
            .map(|parameter| pb::VariableValue {
                name: parameter.name.clone(),
                value: parameter.value.clone(),
                sensitive: false,
            })
            .collect(),
        variable_values: Vec::new(),
        metadata: Some(metadata),
        state: new.prior_state.clone(),
        log_level: pb::LogLevel::Info as i32,
        previous_parameter_values: Vec::new(),
    }
    .encode_to_vec()
}

/// Inserts `workspace_builds`, its parameter rows, and `provisioner_jobs`, and
/// schedules the queue notification, all on the caller's transaction.
pub(crate) async fn enqueue_build_tx(
    tx: &mut Transaction<'_, Postgres>,
    new: &NewBuild<'_>,
) -> Result<EnqueuedBuild, libredev_common::Error> {
    let build_id = Uuid::now_v7();
    let job_id = Uuid::now_v7();

    for parameter in new.parameters {
        sqlx::query(
            "INSERT INTO workspace_build_parameters (workspace_build_id, name, value)
             VALUES ($1, $2, $3)",
        )
        .bind(build_id)
        .bind(&parameter.name)
        .bind(&parameter.value)
        .execute(&mut **tx)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("insert build parameters", Box::new(error))
        })?;
    }

    sqlx::query(
        "INSERT INTO workspace_builds (
             id, workspace_id, template_version_id, build_number, transition,
             initiator_id, reason, job_id
         ) VALUES ($1, $2, $3, $4, $5::workspace_transition, $6, $7::build_reason, $8)",
    )
    .bind(build_id)
    .bind(new.workspace_id)
    .bind(new.template_version_id)
    .bind(new.build_number)
    .bind(transition_to_pg(new.transition))
    .bind(new.initiator_id)
    .bind(new.reason.to_string())
    .bind(job_id)
    .execute(&mut **tx)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("insert workspace build", Box::new(error))
    })?;

    let payload = build_payload(new, build_id);
    // The daemon claims jobs, not files: copy the version's source archive
    // onto the job row (the durable link stays in `files`, mirrored here like
    // `templates::store::create_import_version`) so tofu runs against the
    // template module instead of an empty directory.
    let source_archive: Vec<u8> = if new.complete_now {
        Vec::new()
    } else {
        sqlx::query_scalar(
            "SELECT f.data FROM files f
             JOIN template_versions tv ON tv.source_file_id = f.id
             WHERE tv.id = $1",
        )
        .bind(new.template_version_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("load template source archive", Box::new(error))
        })?
        .ok_or_else(libredev_common::Error::not_found)?
    };
    let (completed_at, terminal_payload): (Option<chrono::DateTime<chrono::Utc>>, Option<Vec<u8>>) =
        if new.complete_now {
            let terminal = pb::CompletedJob {
                job_id: job_id.to_string(),
                r#type: Some(pb::completed_job::Type::WorkspaceBuild(
                    pb::CompletedWorkspaceBuild {
                        state: Vec::new(),
                        resources: Vec::new(),
                        timings: Vec::new(),
                        modules: Vec::new(),
                        resource_replacements: Vec::new(),
                        daily_cost: 0.0,
                    },
                )),
            };
            (Some(chrono::Utc::now()), Some(terminal.encode_to_vec()))
        } else {
            (None, None)
        };

    sqlx::query(
        "INSERT INTO provisioner_jobs (
             id, organization_id, initiator_id, initiator_kind, initiator_name,
             job_type, provisioner, tags, input, template_source_archive, payload,
             completed_at, terminal_payload
         ) VALUES ($1, $2, $3, 'human', $4, 'workspace_build'::provisioner_job_type,
                   $5::provisioner_type, $6, '{}'::jsonb, $7, $8, $9, COALESCE($10, ''))",
    )
    .bind(job_id)
    .bind(new.organization_id)
    .bind(new.initiator_id)
    .bind(new.initiator_name)
    .bind(new.provisioner)
    .bind(&new.tags)
    .bind(&source_archive)
    .bind(&payload)
    .bind(completed_at)
    .bind(terminal_payload)
    .execute(&mut **tx)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("insert provisioner job", Box::new(error))
    })?;

    if !new.complete_now {
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(JOB_POSTED_CHANNEL)
            .bind(
                json!({
                    "job_id": job_id.to_string(),
                    "organization_id": new.organization_id.to_string(),
                    "provisioner": new.provisioner,
                    "tags": new.tags,
                })
                .to_string(),
            )
            .execute(&mut **tx)
            .await
            .map_err(|error| {
                libredev_common::Error::from_source("notify provisioner job", Box::new(error))
            })?;
    }

    // Realtime wake for the workspace watchers (build events, not the
    // provisionerd job notice above): the new build refetch is driven off
    // the owner topic pair, commit-atomic like the job notify.
    let owner_id: Uuid = sqlx::query_scalar("SELECT owner_id FROM workspaces WHERE id = $1")
        .bind(new.workspace_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("load workspace owner for wake", Box::new(error))
        })?
        .ok_or_else(libredev_common::Error::not_found)?;
    crate::realtime::wake::workspace_in_tx(
        tx,
        owner_id,
        &crate::realtime::wake::workspace_build(new.workspace_id, build_id, new.build_number),
    )
    .await?;

    // Memory transports have no LISTEN loop: re-emit the wake after the
    // commit so in-process watchers refetch with the new build visible
    // (see `realtime::wake` module docs).
    crate::realtime::wake::workspace_local(
        owner_id,
        &crate::realtime::wake::workspace_build(new.workspace_id, build_id, new.build_number),
    )
    .await;

    Ok(EnqueuedBuild {
        build_id,
        job_id,
        build_number: new.build_number,
    })
}
