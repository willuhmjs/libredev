//! Autostart parameter-mismatch preflight (LibreDev-owned read).
//!
//! A workspace under `automatic_updates = always` rides its template's ready
//! active version on every autostart, carrying the previous build's durable
//! parameters. When a new template version adds a required parameter (or
//! otherwise fails the carried values), the enqueue-time enforcement in
//! [`crate::builds::enqueue`] refuses the start build — the scheduler then
//! retries on every autostart and keeps failing, and nobody tells the owner
//! until they notice. This route answers that question up front, before any
//! build is attempted: `GET /workspaces/{id}/autostart-preflight` resolves
//! the version the *next* autostart would ride through the exact
//! version-selection policy ([`crate::builds::choose_version_source`] plus
//! the ready-import gate) and evaluates the exact parameter-carriage rule
//! the enforcement applies (previous durable values only when the target
//! version equals the version that produced them; an autostart itself never
//! submits values) through the same evaluator
//! ([`crate::templates::parameters::preflight_build_parameters_pool`]).
//!
//! Honesty rules:
//!
//! * The prediction is defined only for the implemented `always` policy.
//!   Other policies autostart on the pinned version, so they answer
//!   `applicable: false` with empty evaluation fields — no other update
//!   mode is inferred, and no `require_active_version` mode exists here.
//! * Nothing mutates: no build is enqueued, no lock is taken, and no
//!   parameter value crosses the wire — diagnostics carry field names and
//!   messages only (values are decrypted server-side strictly to evaluate,
//!   exactly as the enqueue does; a deployment without the envelope keyring
//!   cannot evaluate a sensitive-carrying workspace and propagates the
//!   same fail-closed error the autostart would hit).
//! * Access is as strict as the workspace read it describes: the plain
//!   `read` token scope, workspace `read` RBAC, and the credential's
//!   resource ceiling all apply; invisible workspaces stay invisible (404).

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, State};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use libredev_crypto::envelope::Keyring;
use libredev_types::builds::Transition;
use libredev_types::workspaces::{
    AutomaticUpdates, AutostartPreflight, AutostartPreflightDiagnostic,
};

use crate::authn::AuthContext;
use crate::authorization::Action;
use crate::builds::parameters::open_value;
use crate::builds::{choose_version_source, ready_upgrade_target};
use crate::templates::parameters::{ParameterDiagnostic, preflight_build_parameters_pool};
use crate::{ApiError, AppState};

use super::store;
use super::{automatic_updates_for_policy, require_workspace_action};

/// Same table label `builds::parameters::PARAMETER_TABLE` seals durable
/// rich parameters under; duplicated here to keep the crypto context string
/// explicit at this read boundary (mirrors the enqueue's channel-const
/// idiom).
const PARAMETER_TABLE: &str = "workspace_build_parameters";

/// One diagnostic field/message pair. The evaluator's `code` and `severity`
/// stay server-side: the wire shape is the same refusal text the enqueue
/// would have surfaced.
fn wire_diagnostic(diagnostic: &ParameterDiagnostic) -> AutostartPreflightDiagnostic {
    AutostartPreflightDiagnostic {
        field: diagnostic.field.clone(),
        message: diagnostic.message.clone(),
    }
}

/// Reduce the enforcement-predicting error diagnostics to the served
/// outcome: the mismatch flag, the sorted missing-required parameter names,
/// and the wire diagnostics in evaluator order.
fn outcome(
    errors: Vec<ParameterDiagnostic>,
) -> (bool, Vec<String>, Vec<AutostartPreflightDiagnostic>) {
    let mut missing: Vec<String> = errors
        .iter()
        .filter(|diagnostic| diagnostic.code == "required")
        .map(|diagnostic| diagnostic.field.clone())
        .collect();
    missing.sort();
    let mismatch = !errors.is_empty();
    (
        mismatch,
        missing,
        errors.iter().map(wire_diagnostic).collect(),
    )
}

/// The unevaluated answer: identity plus the honest policy facts. Used for
/// every policy other than the implemented `always` path, whose autostarts
/// stay on the pinned version and therefore have nothing to preflight.
fn not_applicable(
    workspace_id: Uuid,
    automatic_updates: AutomaticUpdates,
    lock_updates: bool,
) -> AutostartPreflight {
    AutostartPreflight {
        workspace_id,
        automatic_updates,
        lock_updates,
        applicable: false,
        latest_build_id: None,
        latest_version_id: None,
        target_version_id: None,
        template_active_version_id: None,
        outdated: false,
        parameter_mismatch: false,
        blocked_reason: None,
        missing_parameters: Vec::new(),
        diagnostics: Vec::new(),
    }
}

/// Newest build row (id, version) whose pin and durable parameters an
/// autostart would carry — the same "previous build" the input resolver and
/// the enqueue enforcement read (`build_number` descending, first row).
async fn latest_build(
    pool: &PgPool,
    workspace_id: Uuid,
) -> Result<Option<(Uuid, Uuid)>, libredev_common::Error> {
    let row = sqlx::query(
        "SELECT id, template_version_id FROM workspace_builds
          WHERE workspace_id = $1 ORDER BY build_number DESC LIMIT 1",
    )
    .bind(workspace_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("load latest build for preflight", Box::new(error))
    })?;
    let Some(row) = row else { return Ok(None) };
    Ok(Some((
        row.try_get("id").map_err(|error| {
            libredev_common::Error::from_source("decode latest build id", Box::new(error))
        })?,
        row.try_get("template_version_id").map_err(|error| {
            libredev_common::Error::from_source("decode latest build version", Box::new(error))
        })?,
    )))
}

/// The previous build's durable effective parameter values, opened exactly
/// like the input resolver's continuity read (same table, same
/// purpose-bound envelope context). A value that cannot be opened is a real
/// autostart failure too, so the error propagates instead of pretending the
/// carried set is empty.
async fn carried_parameters(
    pool: &PgPool,
    keyring: Option<&Keyring>,
    build_id: Uuid,
) -> Result<BTreeMap<String, String>, libredev_common::Error> {
    let rows = sqlx::query(
        "SELECT name, value, sensitive, key_version FROM workspace_build_parameters
          WHERE workspace_build_id = $1 ORDER BY name",
    )
    .bind(build_id)
    .fetch_all(pool)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("load carried build parameters", Box::new(error))
    })?;
    let mut carried = BTreeMap::new();
    for row in &rows {
        let name: String = row.try_get("name").map_err(|error| {
            libredev_common::Error::from_source("decode carried parameter name", Box::new(error))
        })?;
        let value: String = row.try_get("value").map_err(|error| {
            libredev_common::Error::from_source("decode carried parameter value", Box::new(error))
        })?;
        let sensitive: bool = row.try_get("sensitive").map_err(|error| {
            libredev_common::Error::from_source("decode carried parameter flag", Box::new(error))
        })?;
        let key_version: i32 = row.try_get("key_version").map_err(|error| {
            libredev_common::Error::from_source("decode carried key version", Box::new(error))
        })?;
        let opened = open_value(
            keyring,
            PARAMETER_TABLE,
            build_id,
            &name,
            &value,
            sensitive,
            key_version,
        )?;
        carried.insert(opened.name, opened.value);
    }
    Ok(carried)
}

/// Evaluate one preflight read end to end. Errors are the honest server
/// refusals (storage, keyring fail-closed); every *prediction* of an
/// autostart failure lives in the response body instead.
async fn preflight(
    state: &AppState,
    auth: &AuthContext,
    workspace_id: Uuid,
) -> Result<AutostartPreflight, libredev_common::Error> {
    // Exactly the credential `GET /workspaces/{id}` needs: the plain
    // `read` scope plus workspace-read RBAC and the PAT resource ceiling
    // (attached to the actor by `resolve_workspace_actor`).
    auth.require_scope("read").map_err(|error| error.error)?;
    let pool = state.db.clone().ok_or_else(|| {
        libredev_common::Error::unavailable("The workspace API requires a database connection.")
    })?;
    let row = store::fetch_workspace(&pool, workspace_id)
        .await?
        .ok_or_else(libredev_common::Error::not_found)?;
    require_workspace_action(&pool, auth, &row, Action::Read).await?;

    let automatic_updates = automatic_updates_for_policy(&row.update_policy);
    if automatic_updates != AutomaticUpdates::Always {
        // The pinned-version path cannot mismatch: its carried values are
        // exactly the ones the latest successful build passed with. Report
        // the policy honestly and evaluate nothing.
        return Ok(not_applicable(
            workspace_id,
            automatic_updates,
            row.lock_updates,
        ));
    }
    let keyring = state.secrets.as_ref().map(|secrets| secrets.keyring());

    let latest = latest_build(&pool, workspace_id).await?;
    let latest_build_id = latest.map(|(build_id, _)| build_id);
    let pinned = latest.map(|(_, version_id)| version_id);
    let template = store::fetch_template(&pool, row.template_id)
        .await?
        .ok_or_else(libredev_common::Error::not_found)?;
    // The same ready-import gate the scheduler applies before an automatic
    // upgrade: an unimported active version defers to the pin instead of
    // riding a build.
    let automatic_ready = if !row.lock_updates {
        ready_upgrade_target(&pool, template.id, template.active_version_id).await?
    } else {
        None
    };
    // The scheduler's exact start-time selection: no caller pin, then the
    // shared automatic-upgrade > pinned > template-active policy.
    let (target_version_id, blocked_reason) = match choose_version_source(
        Transition::Start,
        None,
        pinned,
        automatic_ready,
        template.active_version_id,
        &row.update_policy,
        row.lock_updates,
    ) {
        Ok((_source, version_id)) => (Some(version_id), None),
        Err(error) => (None, Some(error.message().to_owned())),
    };

    let mut parameter_mismatch = false;
    let mut missing_parameters = Vec::new();
    let mut diagnostics = Vec::new();
    if let Some(target_version_id) = target_version_id {
        // Enforcement parity: carried values count only when the target
        // equals the version that produced them; an upgrade re-collects,
        // so it carries nothing and required parameters surface as missing.
        let carried = match (pinned, latest_build_id) {
            (Some(pinned), Some(build_id)) if pinned == target_version_id => {
                carried_parameters(&pool, keyring.as_deref(), build_id).await?
            }
            _ => BTreeMap::new(),
        };
        let errors =
            preflight_build_parameters_pool(&pool, target_version_id, row.owner_id, &carried)
                .await?;
        (parameter_mismatch, missing_parameters, diagnostics) = outcome(errors);
    }

    Ok(AutostartPreflight {
        workspace_id,
        automatic_updates,
        lock_updates: row.lock_updates,
        applicable: true,
        latest_build_id,
        latest_version_id: pinned,
        target_version_id,
        template_active_version_id: template.active_version_id,
        outdated: pinned
            .is_some_and(|pinned| target_version_id.is_some_and(|target| target != pinned)),
        parameter_mismatch,
        blocked_reason,
        missing_parameters,
        diagnostics,
    })
}

/// `GET /workspaces/{workspaceId}/autostart-preflight`. Mounted by
/// [`super::routes`]; the read is side-effect free and safe to poll.
pub(crate) async fn get_autostart_preflight(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
) -> Result<Json<AutostartPreflight>, ApiError> {
    Ok(Json(preflight(&state, &auth, workspace_id).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn diagnostic(code: &'static str, field: &str, message: &str) -> ParameterDiagnostic {
        ParameterDiagnostic {
            severity: "error",
            field: field.to_owned(),
            code,
            message: message.to_owned(),
        }
    }

    #[test]
    fn matching_carried_set_answers_no_mismatch_and_no_missing() {
        let (mismatch, missing, diagnostics) = outcome(Vec::new());
        assert!(!mismatch);
        assert!(missing.is_empty());
        assert!(diagnostics.is_empty());
    }

    #[test]
    fn newly_required_parameters_surface_sorted_with_wire_messages() {
        let (mismatch, missing, diagnostics) = outcome(vec![
            diagnostic("required", "subnet", "is required with the current values"),
            diagnostic("required", "region", "is required with the current values"),
            diagnostic("invalid_number", "count", "must be a number"),
        ]);
        assert!(mismatch);
        // Only `required` refusals name missing values; the set is sorted
        // for a stable UI list, while diagnostics keep evaluator order.
        assert_eq!(missing, ["region", "subnet"]);
        assert_eq!(diagnostics.len(), 3);
        assert_eq!(diagnostics[2].field, "count");
        assert!(!diagnostics.iter().any(|d| d.message.is_empty()));
    }

    #[test]
    fn other_policies_never_claim_evaluation() {
        for policy in [AutomaticUpdates::Never, AutomaticUpdates::Unknown] {
            let view = not_applicable(Uuid::nil(), policy, true);
            assert!(!view.applicable);
            assert!(!view.outdated);
            assert!(!view.parameter_mismatch);
            assert!(view.lock_updates);
            assert_eq!(view.automatic_updates, policy);
            assert!(
                view.target_version_id.is_none()
                    && view.missing_parameters.is_empty()
                    && view.diagnostics.is_empty()
                    && view.blocked_reason.is_none()
            );
        }
    }
}
