//! Prebuild claim: parameter matching and the claim transaction.
//!
//! Matching runs before any row lock is taken: the request (template,
//! optional preset, parameter values) is scored against the live pools of
//! the template's active version, and only pools whose preset values agree
//! with every provided parameter survive. The claim transaction then walks
//! the ranked pools oldest-member-first until one yields an eligible
//! member. Every "no" path returns [`Claimed::No`], and the caller falls
//! back to a normal cold create: a wrong claim is never better than a cold
//! start.
//!
//! The claim itself is one transaction: pick the member (`FOR NO KEY UPDATE
//! SKIP LOCKED`, oldest-first), rewrite ownership onto the owner (the target
//! user of a delegated create, equal to the initiator for self-service),
//! consume the member row, charge the owner's quota (`is_prebuild` is
//! already false at this point, so the credit exemption no longer applies),
//! and enqueue the claim start build with the initiator as build initiator
//! and audit actor.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use sqlx::{PgPool, Row};
use uuid::Uuid;

use libredev_crypto::envelope::Keyring;
use libredev_types::templates::BuildParameter;

use crate::audit::event::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::audit::{AuditOutbox, AuditRecorder};
use crate::workspaces::store::{is_org_member, is_org_member_tx};

use super::reinit;
use super::store;

/// Request-level inputs a claim needs. Mirrors `ClaimPrebuildRequest` plus
/// the parameter values used for matching.
#[derive(Clone)]
pub struct ClaimRequest<'a> {
    pub template_id: Uuid,
    /// Explicit preset selection; when set, only that preset's pool can win.
    pub preset_id: Option<Uuid>,
    /// The workspace name the claimer wants (validated by the caller).
    pub name: String,
    pub parameters: &'a [BuildParameter],
    pub variable_values: Option<&'a BTreeMap<String, String>>,
    /// Secret inputs from the create request that claimed this member. They
    /// ride the claim build; the member's pool-owned history contributes
    /// nothing (no carry-forward across the ownership boundary).
    pub secrets: &'a [libredev_types::builds::WorkspaceSecretInput],
}

impl std::fmt::Debug for ClaimRequest<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ClaimRequest")
            .field("template_id", &self.template_id)
            .field("preset_id", &self.preset_id)
            .field("name", &self.name)
            .field("parameters", &self.parameters)
            .field(
                "variable_values",
                &self.variable_values.map(|values| {
                    values
                        .keys()
                        .map(|name| (name, "<redacted>"))
                        .collect::<BTreeMap<_, _>>()
                }),
            )
            .field(
                "secrets",
                &self
                    .secrets
                    .iter()
                    .map(|secret| (&secret.name, secret.value.as_ref().map(|_| "<redacted>")))
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// Identity of a successful claim, for response assembly, audit, and logs.
#[derive(Debug, Clone)]
pub struct ClaimOutcome {
    pub workspace_id: Uuid,
    pub workspace_name: String,
    pub build_id: Uuid,
    pub pool_id: Uuid,
    pub member_id: Uuid,
    pub organization_id: Uuid,
}

/// Claim attempt result: either a claimed workspace or a reasoned *no*.
#[derive(Debug)]
pub enum Claimed {
    /// A member was claimed and committed.
    Yes(ClaimOutcome),
    /// Nothing was claimed (and nothing will be for this request): no pool,
    /// no parameter match, ambiguous match, or no member currently
    /// eligible. The caller answers with a normal cold create.
    No(ClaimRefusal),
}

/// Why a claim did not happen. Logged by the caller; never surfaced as an
/// error (the cold-start path owns the user-visible response).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimRefusal {
    /// The template has no live pools on its active version.
    NoPools,
    /// The caller is not a member of any pool's organization.
    NotInPoolOrg,
    /// No pool's preset agrees with the provided parameters.
    NoParameterMatch,
    /// Several presets match equally exactly; picking one would be a coin
    /// flip, and a coin flip is how wrong claims happen.
    Ambiguous,
    /// Matched pools exist but none currently has an eligible member.
    NoEligibleMember,
    /// The template is deprecated: new workspaces (warm or cold) are refused
    /// before any member is consumed. The cold fallback refuses identically.
    DeprecatedTemplate,
}

/// Create/claim preflight shared by the claim entry paths (the inline
/// preset-backed create and the dedicated claim endpoint): the template must
/// exist, live in an organization the claimer can create in, and not be
/// deprecated. The cold create repeats the same checks inside
/// [`crate::workspaces::WorkspaceService::create`]; the decisive ones (org
/// membership, deprecation) run *again* inside the claim transaction.
///
/// A deleted/missing template answers 404, a foreign template is hidden the
/// same way (mirroring the create path: no disclosure outside the org), a
/// deprecated template answers 409.
pub(crate) async fn check_claim_preflight(
    pool: &PgPool,
    claimer_id: Uuid,
    is_site_owner: bool,
    template_id: Uuid,
) -> Result<store::ClaimTemplate, libredev_common::Error> {
    let template = store::load_claim_preflight(pool, template_id)
        .await?
        .ok_or_else(libredev_common::Error::not_found)?;
    if !is_site_owner && !is_org_member(pool, claimer_id, template.organization_id).await? {
        return Err(libredev_common::Error::not_found());
    }
    if !template.deprecated_reason.is_empty() {
        return Err(deprecated_template_error(&template.deprecated_reason));
    }
    Ok(template)
}

/// The one refusal shape deprecated templates produce on every path (warm
/// claim, inline claim, cold fallback): 409 whose message names deprecation
/// as the cause, identical across the three entry paths.
pub(crate) fn deprecated_template_error(reason: &str) -> libredev_common::Error {
    libredev_common::Error::conflict(format!(
        "This template is deprecated and does not accept new workspaces: {reason}."
    ))
}

/// One pool's match score against the request: how many of the pool's
/// preset parameters are *explicitly provided and equal*. `-1` signals a
/// hard mismatch (a provided parameter disagrees with the preset).
fn score_preset(provided: &[(String, String)], preset_parameters: &[(String, String)]) -> i32 {
    let mut score = 0;
    for (name, value) in provided {
        match preset_parameters.iter().find(|(pname, _)| pname == name) {
            Some((_, preset_value)) if preset_value == value => score += 1,
            // A provided parameter the preset does not carry, or carrying a
            // different value, cannot be satisfied by this pool's members.
            _ => return -1,
        }
    }
    // Preset parameters the request left implicit are filled from the
    // preset's own defaults, which is exactly what the members were built
    // with, so they impose no mismatch.
    score
}

/// Rank candidate pools by the reference matching rule: provided name/value
/// pairs must be a subset of the preset's values, and the *largest exact
/// subset* (most preset values pinned by the request) wins. Ties at the top
/// score across distinct presets are ambiguous.
///
/// Pure so the rule itself is unit-testable without a database.
fn rank_candidates(candidates: &[(Uuid, String, i32)]) -> Result<Vec<Uuid>, ClaimRefusal> {
    let matching: Vec<(Uuid, &String, i32)> = candidates
        .iter()
        .filter_map(|(pool_id, preset_name, score)| {
            (*score >= 0).then_some((*pool_id, preset_name, *score))
        })
        .collect();
    if matching.is_empty() {
        return Err(ClaimRefusal::NoParameterMatch);
    }
    let best = matching
        .iter()
        .map(|(_, _, score)| *score)
        .max()
        .unwrap_or(0);
    let mut winners: Vec<(Uuid, &String)> = matching
        .iter()
        .filter(|(_, _, score)| *score == best)
        .map(|(pool_id, preset_name, _)| (*pool_id, *preset_name))
        .collect();
    // Ties keep candidate order (pool id), which is stable per read; a
    // single winner claims, several distinct presets tie only if they score
    // equally on *different* presets (two pools of one preset cannot exist:
    // the pool key is unique per preset).
    winners.sort_by_key(|(pool_id, _)| *pool_id);
    let distinct_presets: BTreeSet<Uuid> = winners.iter().map(|(pool_id, _)| *pool_id).collect();
    if distinct_presets.len() > 1 {
        return Err(ClaimRefusal::Ambiguous);
    }
    Ok(winners.into_iter().map(|(pool_id, _)| pool_id).collect())
}

/// Attempt a claim for `request`, returning [`Claimed::No`] (never an
/// error) for every decision that routes the create to a cold build. Hard
/// storage failures propagate; the transient "member changed under us"
/// errors map back to [`ClaimRefusal::NoEligibleMember`] so a racing claim
/// or pool delete simply cold-starts instead of failing the user.
///
/// `owner_id` is the user the claimed workspace becomes the property of
/// (org membership, name uniqueness, quota, and the ownership rewrite key
/// off it); `initiator_id`/`initiator_username` is the human who ran the
/// claim (the claim build's initiator and the audit actor). Self-service
/// claims pass the same user twice; delegated creation passes the target
/// owner and the delegating caller respectively.
///
/// `allow_all_orgs` (site owner) skips the pool-organization membership
/// gate; everyone else may only claim members from pools in organizations
/// the *owner* belongs to.
#[allow(clippy::too_many_arguments)] // the claim needs the full actor/pool context
pub async fn try_claim(
    pool: &PgPool,
    access_url: &str,
    owner_id: Uuid,
    initiator_id: Uuid,
    initiator_username: &str,
    allow_all_orgs: bool,
    request: &ClaimRequest<'_>,
    parameter_keyring: Option<Arc<Keyring>>,
    audit: Option<Arc<AuditRecorder>>,
) -> Result<Claimed, libredev_common::Error> {
    let candidates = store::claim_candidates(pool, request.template_id).await?;
    if candidates.is_empty() {
        return Ok(Claimed::No(ClaimRefusal::NoPools));
    }
    // Deprecated templates never hand out a warm member (defense in depth
    // behind the entry-path preflight; the cold fallback refuses too).
    if let Some(template) = store::load_claim_preflight(pool, request.template_id).await?
        && !template.deprecated_reason.is_empty()
    {
        return Ok(Claimed::No(ClaimRefusal::DeprecatedTemplate));
    }
    let mut visible = Vec::new();
    for candidate in candidates {
        if allow_all_orgs || is_org_member(pool, owner_id, candidate.organization_id).await? {
            visible.push(candidate);
        }
    }
    if visible.is_empty() {
        return Ok(Claimed::No(ClaimRefusal::NotInPoolOrg));
    }

    let provided: Vec<(String, String)> = request
        .parameters
        .iter()
        .map(|parameter| (parameter.name.clone(), parameter.value.clone()))
        .collect();
    let ranked: Vec<Uuid> = if let Some(preset_id) = request.preset_id {
        let Some(candidate) = visible.iter().find(|c| c.preset_id == preset_id) else {
            return Ok(Claimed::No(ClaimRefusal::NoParameterMatch));
        };
        if score_preset(&provided, &candidate.parameters) < 0 {
            return Ok(Claimed::No(ClaimRefusal::NoParameterMatch));
        }
        vec![candidate.pool_id]
    } else {
        let scored: Vec<(Uuid, String, i32)> = visible
            .iter()
            .map(|candidate| {
                (
                    candidate.pool_id,
                    candidate.preset_name.clone(),
                    score_preset(&provided, &candidate.parameters),
                )
            })
            .collect();
        // Ranking refusals (ambiguity across presets) are not errors:
        // the caller falls through to a cold create, never a wrong claim.
        match rank_candidates(&scored) {
            Ok(ranked) => ranked,
            Err(refusal) => return Ok(Claimed::No(refusal)),
        }
    };

    for pool_id in ranked {
        match claim_one_pool(
            pool,
            access_url,
            owner_id,
            initiator_id,
            initiator_username,
            request,
            pool_id,
            allow_all_orgs,
            parameter_keyring.clone(),
            audit.clone(),
        )
        .await
        {
            Ok(claim) => return Ok(claim),
            Err(error) if error.code() == libredev_common::code::Code::Unavailable => {
                // Lost a race for this pool's member (or it vanished); keep
                // walking ranked pools, then cold-start.
                tracing::debug!(
                    %pool_id,
                    "prebuild claim lost its row race; trying the next candidate"
                );
            }
            Err(error) => return Err(error),
        }
    }
    Ok(Claimed::No(ClaimRefusal::NoEligibleMember))
}

/// One pool's claim transaction. Returns [`Claimed::No`] when this pool has
/// no member it could take right now.
#[allow(clippy::too_many_arguments)] // mirrors `try_claim`'s context per pool
async fn claim_one_pool(
    pool: &PgPool,
    access_url: &str,
    owner_id: Uuid,
    initiator_id: Uuid,
    initiator_username: &str,
    request: &ClaimRequest<'_>,
    pool_id: Uuid,
    allow_all_orgs: bool,
    parameter_keyring: Option<Arc<Keyring>>,
    audit: Option<Arc<AuditRecorder>>,
) -> Result<Claimed, libredev_common::Error> {
    let mut tx = pool.begin().await.map_err(|error| {
        libredev_common::Error::from_source("begin prebuild claim", Box::new(error))
    })?;
    let Some(member) = store::claim_eligible_member_tx(&mut tx, pool_id).await? else {
        return Ok(Claimed::No(ClaimRefusal::NoEligibleMember));
    };
    if store::name_taken_tx(&mut tx, owner_id, &request.name).await? {
        return Err(
            libredev_common::Error::conflict("A workspace with this name already exists.")
                .with_validation("name", "already taken"),
        );
    }
    let template = store::claim_template_tx(&mut tx, request.template_id).await?;
    // Decisive re-checks inside the transaction, before the ownership
    // rewrite: what the preflight saw is advisory (an admin can deprecate
    // the template or revoke the membership in the window), so the claim
    // itself refuses on the same facts and the rollback keeps the member
    // and quota untouched. The membership fact that decides is the NEW
    // OWNER's: the row this transaction produces belongs to them.
    if !template.deprecated_reason.is_empty() {
        return Err(deprecated_template_error(&template.deprecated_reason));
    }
    if !allow_all_orgs && !is_org_member_tx(&mut tx, owner_id, member.organization_id).await? {
        return Err(libredev_common::Error::forbidden(
            "You are not a member of this pool's organization.",
        ));
    }
    // The pool the member belongs to carries the winning preset (the
    // ranking above already resolved which pool the request maps to).
    let preset_row = sqlx::query(
        "SELECT pp.preset_id, tp.name AS preset_name
         FROM prebuild_pools pp
         JOIN template_presets tp ON tp.id = pp.preset_id
         WHERE pp.id = $1 AND pp.deleted_at IS NULL",
    )
    .bind(pool_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| store::db_err("load claimed pool preset", error))?
    .ok_or_else(libredev_common::Error::not_found)?;
    let pool_preset_id: Uuid = preset_row
        .try_get("preset_id")
        .map_err(|error| store::db_err("decode claimed pool preset", error))?;
    let preset_name: String = preset_row
        .try_get("preset_name")
        .map_err(|error| store::db_err("decode claimed preset name", error))?;

    // Ownership rewrite first: `is_prebuild = false` is what makes the
    // quota call below charge the new owner (see [`super`] module docs);
    // the rewrite target is the owner, never the initiator.
    store::reassign_claimed_workspace_tx(
        &mut tx,
        member.workspace_id,
        owner_id,
        &request.name,
        pool_preset_id,
    )
    .await?;
    // `claimed_by` records who executed the claim (the initiator), which is
    // exactly the audit-trail fact the column is for.
    store::consume_claimed_member_tx(&mut tx, member.member_id, initiator_id).await?;
    let enqueued = store::enqueue_claim_build_tx(
        &mut tx,
        &member,
        request.template_id,
        &template.name,
        &template.provisioner,
        pool_preset_id,
        initiator_id,
        initiator_username,
        request.parameters,
        request.variable_values,
        request.secrets,
        access_url,
        parameter_keyring,
    )
    .await?;

    // Durable reinit intent on the same transaction (migration 0052): the
    // row keys the claim build just created and the NEW owner just written,
    // so a rolled-back claim leaves no phantom intent and a committed claim
    // has exactly one. The projector advances it only when this claim build
    // terminalizes; the agent-facing stream slice serves the durable row.
    reinit::insert_reinit_intent_tx(
        &mut tx,
        member.workspace_id,
        enqueued.build_id,
        enqueued.build_number,
        owner_id,
    )
    .await?;

    // A successful claim is a workspace creation from the claimer's point of
    // view. Record that event on the same transaction as the ownership rewrite
    // and claim build, so the audit row and its transactional export outbox
    // entry commit or roll back together. The pool/member IDs remain useful
    // context, while template and preset facts make the create auditable.
    // The actor stays the initiator (who pressed the button); a delegated
    // claim additionally names the new owner so the trail shows both sides.
    let mut event = AuditEvent::background(
        AuditAction::Create,
        AuditResource::new(
            AuditResourceType::Workspace,
            member.workspace_id.to_string(),
        )
        .with_target(request.name.clone())
        .in_organization(member.organization_id),
    )
    .with_actor_id(initiator_id)
    .with_organization(member.organization_id)
    .with_optional_diff(
        None,
        Some(&serde_json::json!({
            "name": request.name,
            "template_id": request.template_id,
            "template_name": template.name,
            "preset_id": pool_preset_id,
            "preset_name": preset_name,
        })),
    )
    .with_additional(serde_json::json!({
        "kind": "prebuild_claim",
        "pool_id": pool_id.to_string(),
        "member_id": member.member_id.to_string(),
        "workspace_id": member.workspace_id.to_string(),
        "workspace_name": request.name,
        "build_id": enqueued.build_id.to_string(),
        "template_id": request.template_id,
        "template_name": template.name,
        "preset_id": pool_preset_id,
        "preset_name": preset_name,
        "owner_id": owner_id,
    }));
    "claimed a prebuilt workspace member".clone_into(&mut event.description);
    // Keep the claim's existing Postgres audit sink. In particular, do not
    // use the recorder's standalone fallback (or an in-memory transactional
    // write): either could leave an event behind when this transaction rolls
    // back. A durable recorder's outbox is queued on this same connection.
    store::insert_event_tx(&mut tx, &event).await?;
    if audit
        .as_ref()
        .and_then(|recorder| recorder.outbox())
        .is_some()
    {
        AuditOutbox::enqueue_tx(&mut tx, &event)
            .await
            .map_err(|error| {
                libredev_common::Error::from_source("workspace claim audit outbox", Box::new(error))
            })?;
    }

    tx.commit().await.map_err(|error| {
        libredev_common::Error::from_source("commit prebuild claim", Box::new(error))
    })?;
    tracing::info!(
        workspace_id = %member.workspace_id,
        build_id = %enqueued.build_id,
        pool_id = %pool_id,
        owner_id = %owner_id,
        initiator_id = %initiator_id,
        "prebuild member claimed"
    );
    Ok(Claimed::Yes(ClaimOutcome {
        workspace_id: member.workspace_id,
        workspace_name: request.name.clone(),
        build_id: enqueued.build_id,
        pool_id,
        member_id: member.member_id,
        organization_id: member.organization_id,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn param(name: &str, value: &str) -> (String, String) {
        (name.to_owned(), value.to_owned())
    }

    #[test]
    fn provided_subset_equal_to_preset_scores_one_per_pinned_value() {
        let preset = vec![
            ("region".to_owned(), "eu".to_owned()),
            ("size".to_owned(), "large".to_owned()),
        ];
        assert_eq!(score_preset(&[], &preset), 0);
        assert_eq!(score_preset(&[param("region", "eu")], &preset), 1);
        assert_eq!(
            score_preset(&[param("region", "eu"), param("size", "large")], &preset),
            2
        );
    }

    #[test]
    fn mismatching_or_unknown_parameter_never_matches() {
        let preset = vec![("region".to_owned(), "eu".to_owned())];
        assert_eq!(score_preset(&[param("region", "us")], &preset), -1);
        assert_eq!(score_preset(&[param("gpu", "yes")], &preset), -1);
    }

    #[test]
    fn ranking_prefers_the_largest_exact_subset() {
        let small = Uuid::now_v7();
        let large = Uuid::now_v7();
        let ranked = rank_candidates(&[
            (small, "small".to_owned(), 1),
            (large, "large".to_owned(), 2),
        ])
        .expect("one winner");
        assert_eq!(ranked, vec![large]);
    }

    #[test]
    fn ranking_reports_no_match_and_ambiguity() {
        assert_eq!(
            rank_candidates(&[(Uuid::now_v7(), "a".to_owned(), -1)]),
            Err(ClaimRefusal::NoParameterMatch)
        );
        let first = Uuid::now_v7();
        let second = Uuid::now_v7();
        assert_eq!(
            rank_candidates(&[(first, "a".to_owned(), 1), (second, "b".to_owned(), 1),]),
            Err(ClaimRefusal::Ambiguous)
        );
    }

    #[test]
    fn empty_request_single_pool_wins_many_pool_request_is_ambiguous() {
        let only = Uuid::now_v7();
        assert_eq!(
            rank_candidates(&[(only, "a".to_owned(), 0)]).expect("single"),
            vec![only]
        );
        assert_eq!(
            rank_candidates(&[
                (only, "a".to_owned(), 0),
                (Uuid::now_v7(), "b".to_owned(), 0),
            ]),
            Err(ClaimRefusal::Ambiguous)
        );
    }
}
