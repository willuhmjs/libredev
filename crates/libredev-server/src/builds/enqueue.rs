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

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::Utc;
use libredev_crypto::envelope::Keyring;
use libredev_proto::provisioner::v1 as pb;
use libredev_types::builds::{BuildReason, Transition};
use libredev_types::templates::BuildParameter;
use prost::Message as _;
use serde_json::json;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::parameters::{ResolvedBuildInputs, ResolvedValue, resolve_build_inputs, seal_value};

/// Same channel `libredev_provisionerd::store::pg::JOB_POSTED_CHANNEL` uses;
/// duplicated here to keep the notification contract explicit at this SQL boundary.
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
    /// Secret inputs supplied on the create/build request. Applied inside
    /// this same transaction by [`crate::secrets::build::apply_build_secrets_tx`]
    /// (set, remove by omission); never reaches the provisioner payload.
    pub secrets: &'a [libredev_types::builds::WorkspaceSecretInput],
    /// Copy the immediately previous build's live request secrets onto this
    /// build (skipping ephemeral and superseded rows). Every user-driven or
    /// automation-driven follow-up build sets this; a workspace's first
    /// build and a prebuild claim (whose "previous" rows belong to the pool
    /// system owner) do not.
    pub carry_secrets: bool,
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

fn proto_values(values: &[ResolvedValue]) -> Vec<pb::VariableValue> {
    values
        .iter()
        .map(|value| pb::VariableValue {
            name: value.name.clone(),
            value: value.value.clone(),
            sensitive: value.sensitive,
        })
        .collect()
}

fn build_payload(
    new: &NewBuild<'_>,
    build_id: Uuid,
    inputs: &ResolvedBuildInputs,
    external_auth_providers: crate::external_auth::ProviderRequirements,
) -> Vec<u8> {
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
        rich_parameter_values: proto_values(&inputs.parameters),
        variable_values: proto_values(&inputs.variables),
        metadata: Some(metadata),
        state: new.prior_state.clone(),
        log_level: pb::LogLevel::Info as i32,
        previous_parameter_values: proto_values(&inputs.previous_parameters),
        external_auth_providers,
    }
    .encode_to_vec()
}

/// Normalize reserved provisioner tags at the shared SQL enqueue boundary.
/// Build jobs belong to the workspace owner, not necessarily to the actor who
/// requested a stop/delete or an automatic transition.
fn normalize_job_tags(
    value: &serde_json::Value,
    owner_id: Uuid,
) -> Result<serde_json::Value, libredev_common::Error> {
    let tags: libredev_provisionerd::tags::Tags =
        serde_json::from_value(value.clone()).map_err(|error| {
            libredev_common::Error::from_source("decode provisioner job tags", Box::new(error))
        })?;
    let owner_id = owner_id.to_string();
    let tags =
        libredev_provisionerd::tags::normalize_tags(&tags, Some(&owner_id)).map_err(|error| {
            libredev_common::Error::from_source("normalize provisioner job tags", Box::new(error))
        })?;
    serde_json::to_value(tags).map_err(|error| {
        libredev_common::Error::from_source("encode provisioner job tags", Box::new(error))
    })
}

/// Inserts `workspace_builds`, its resolved input rows, and `provisioner_jobs`,
/// and schedules the queue notification, all on the caller's transaction.
///
/// This compatibility entry point is used by automation whose composition root
/// has not supplied a keyring yet.  Non-sensitive continuity is still resolved;
/// sensitive state fails closed rather than being written as plaintext.
#[allow(dead_code, reason = "kept for concurrent/out-of-tree enqueue callers")]
pub(crate) async fn enqueue_build_tx(
    tx: &mut Transaction<'_, Postgres>,
    new: &NewBuild<'_>,
) -> Result<EnqueuedBuild, libredev_common::Error> {
    enqueue_build_tx_with_options(tx, new, None, None).await
}

/// Enqueue with the deployment keyring and optional classic-variable overrides.
/// Rich overrides remain in `NewBuild.parameters`; omitted/empty override
/// collections mean inherit, not erase.
pub(crate) async fn enqueue_build_tx_with_options(
    tx: &mut Transaction<'_, Postgres>,
    new: &NewBuild<'_>,
    keyring: Option<Arc<Keyring>>,
    variable_overrides: Option<&BTreeMap<String, String>>,
) -> Result<EnqueuedBuild, libredev_common::Error> {
    let build_id = Uuid::now_v7();
    let job_id = Uuid::now_v7();
    // Resolve and decrypt before inserting any part of the build.  Errors roll
    // back the caller's transaction and cannot leave a half-projected input set.
    let inputs = resolve_build_inputs(tx, new, keyring.as_deref(), variable_overrides).await?;
    // Provisioning refusal (spec 04): a Start build must carry parameter
    // values that the target version evaluates to today. Same evaluator the
    // creation form talks to, so UI feedback and enforcement cannot diverge.
    // Stop/Delete replays carry the previous build's values and are exempt;
    // schema-less versions resolve nothing and pass through.
    if matches!(new.transition, Transition::Start | Transition::Unknown) {
        let owner_id: Option<Uuid> =
            sqlx::query_scalar("SELECT owner_id FROM workspaces WHERE id = $1")
                .bind(new.workspace_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|error| {
                    libredev_common::Error::from_source(
                        "load workspace owner for parameter check",
                        Box::new(error),
                    )
                })?;
        if let Some(owner_id) = owner_id {
            // Continuity parity with the input resolver: previous effective
            // values only count when the previous build pins the same
            // version (spec 04: a version change re-collects parameters).
            let previous_version: Option<Uuid> = sqlx::query_scalar(
                "SELECT template_version_id FROM workspace_builds
                  WHERE workspace_id = $1 AND build_number < $2
                  ORDER BY build_number DESC LIMIT 1",
            )
            .bind(new.workspace_id)
            .bind(new.build_number)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|error| {
                libredev_common::Error::from_source(
                    "load previous build version for parameter check",
                    Box::new(error),
                )
            })?;
            let previous: std::collections::BTreeMap<String, String> =
                if previous_version == Some(new.template_version_id) {
                    inputs
                        .previous_parameters
                        .iter()
                        .map(|value| (value.name.clone(), value.value.clone()))
                        .collect()
                } else {
                    std::collections::BTreeMap::new()
                };
            let request = crate::templates::parameters::build_parameter_map(new.parameters);
            crate::templates::parameters::enforce_build_parameters_tx(
                tx,
                new.template_version_id,
                owner_id,
                &request,
                &previous,
            )
            .await?;
        }
    }
    let now = Utc::now();
    let max_deadline = if new.transition == Transition::Start {
        crate::workspaces::schedule_policy::max_deadline_for_workspace_tx(
            tx,
            new.workspace_id,
            now,
        )
        .await?
    } else {
        None
    };
    // Unknown is a legacy internal start projection. It historically received
    // a TTL deadline without a quiet-hours max, so retain that distinction
    // while sharing the same target calculation as a normal start.
    let deadline_at = if matches!(new.transition, Transition::Start | Transition::Unknown) {
        let policy = crate::workspaces::deadline::load_policy_tx(tx, new.workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        crate::workspaces::deadline::initial_deadline_target(now, &policy, max_deadline)
    } else {
        None
    };
    let has_deadline = deadline_at.is_some();

    // A start build captures its autostop deadline when enqueued. The shared
    // deadline module selects workspace/template TTL and applies the same
    // eligible-next-autostart refinement used by activity bumps. Its policy
    // load rejects legacy/out-of-band durations above the management ceiling,
    // so overflow propagates as an error and rolls back this enqueue; `None`
    // remains reserved for intentional disabled/prebuild/no-target outcomes.
    // Pool members stay excluded because their reconciler owns their lifecycle.
    sqlx::query(
        "INSERT INTO workspace_builds (
             id, workspace_id, template_version_id, build_number, transition,
             initiator_id, reason, job_id, deadline_at, max_deadline_at, deadline_reason
         )
         SELECT $1, $2, $3, $4, $5::workspace_transition, $6, $7::build_reason, $8,
                $9, $10,
                CASE WHEN $11::boolean THEN 'build'::build_deadline_reason END",
    )
    .bind(build_id)
    .bind(new.workspace_id)
    .bind(new.template_version_id)
    .bind(new.build_number)
    .bind(transition_to_pg(new.transition))
    .bind(new.initiator_id)
    .bind(new.reason.to_string())
    .bind(job_id)
    .bind(deadline_at)
    .bind(max_deadline)
    .bind(has_deadline)
    .execute(&mut **tx)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("insert workspace build", Box::new(error))
    })?;

    // Workspace secrets ride this exact transaction (spec 18 section 1.6):
    // request inputs are sealed and inserted, the previous build's live
    // request rows carry forward (minus ephemeral and superseded rows), and
    // removals simply re-appear as "not carried". The build row above is
    // the anchor: any failure here rolls the whole enqueue back, so a build
    // never commits without its secrets. Provisioner payloads never include
    // secret values; delivery is exclusively through the agent manifest.
    crate::secrets::build::apply_build_secrets_tx(
        tx,
        keyring.as_deref(),
        &crate::secrets::SecretsBudgets::default(),
        // The deployment file-path kill switch is enforced at the request
        // boundary (`validate_secret_inputs` in the handlers) with the live
        // policy; carried rows keep their targets and the delivery policy
        // drops file targets at manifest time.
        true,
        new.workspace_id,
        build_id,
        if new.carry_secrets {
            Some(new.build_number)
        } else {
            None
        },
        new.secrets,
    )
    .await?;

    for parameter in &inputs.parameters {
        if !parameter.is_durable() {
            continue;
        }
        let stored = seal_value(
            keyring.as_deref(),
            "workspace_build_parameters",
            build_id,
            parameter,
        )?;
        sqlx::query(
            "INSERT INTO workspace_build_parameters
                 (workspace_build_id, name, value, sensitive, key_version)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(build_id)
        .bind(&parameter.name)
        .bind(&stored.value)
        .bind(parameter.sensitive)
        .bind(stored.key_version)
        .execute(&mut **tx)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("insert build parameters", Box::new(error))
        })?;
    }
    for variable in &inputs.variables {
        if !variable.is_durable() {
            continue;
        }
        let stored = seal_value(
            keyring.as_deref(),
            "workspace_build_variables",
            build_id,
            variable,
        )?;
        sqlx::query(
            "INSERT INTO workspace_build_variables
                 (workspace_build_id, name, value, sensitive, key_version)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(build_id)
        .bind(&variable.name)
        .bind(&stored.value)
        .bind(variable.sensitive)
        .bind(stored.key_version)
        .execute(&mut **tx)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("insert build variables", Box::new(error))
        })?;
    }

    // Store requirement IDs only. The control plane resolves plaintext tokens
    // after claim for the current workspace owner; no OAuth secret is written
    // into this payload or the provisioner_jobs row.
    let external_auth_providers = if new.complete_now {
        Vec::new()
    } else {
        crate::external_auth::requirements_for_build(
            &mut **tx,
            keyring.as_deref(),
            new.workspace_id,
            new.template_version_id,
        )
        .await?
    };
    let payload = build_payload(new, build_id, &inputs, external_auth_providers);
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

    let owner_id: Uuid = sqlx::query_scalar("SELECT owner_id FROM workspaces WHERE id = $1")
        .bind(new.workspace_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source(
                "load workspace owner for job tags",
                Box::new(error),
            )
        })?
        .ok_or_else(libredev_common::Error::not_found)?;
    let tags = normalize_job_tags(&new.tags, owner_id)?;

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
    .bind(&tags)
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
                    "tags": tags,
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

#[cfg(test)]
mod tag_tests {
    use super::*;

    #[test]
    fn shared_enqueue_normalizes_scope_owner_and_rejects_invalid_scope() {
        let owner = Uuid::now_v7();
        let user = normalize_job_tags(
            &json!({"scope": "user", "owner": "spoofed", "region": "eu"}),
            owner,
        )
        .expect("user tags");
        assert_eq!(user["scope"], "user");
        assert_eq!(user["owner"], owner.to_string());
        assert_eq!(user["region"], "eu");

        let organization = normalize_job_tags(&json!({}), owner).expect("organization tags");
        assert_eq!(organization, json!({"scope": "organization", "owner": ""}));
        assert!(normalize_job_tags(&json!({"scope": "invalid"}), owner).is_err());
    }
}
