//! HTTP surface of the agent firewall lane.
//!
//! Two route families share this module by design:
//!
//! - The agent control plane (`/agent/firewall/*`, mounted with the agents
//!   lane's token service): `GET rules` serves the organization's current
//!   policy, `POST logs` ingests decision batches — lazily creating the
//!   session row on first arrival exactly like the reference boundary-logs
//!   path, and deduplicating reconnect replays on the agent's per-session
//!   sequence counter.
//! - The management/audit plane (`/organizations/{organization}/firewall/*`,
//!   `/organizations/{organization}/network/*`,
//!   `/agents/{agent_id}/network-decisions`): versioned policy CRUD behind
//!   `agent_firewall` RBAC, and decision/session reads behind owner/auditor
//!   RBAC (a workspace-read grant opens an agent's timeline; `audit_log`
//!   read opens the organization-wide view; plain organization members see
//!   only their own sessions).
//!
//! Ingestion never trusts the reporting agent for attribution: workspace,
//! organization, and owner ids always come from the token-scoped agent
//! context. Reported destinations are redacted of URL credentials here, at
//! the boundary, before anything is stored.

use axum::Json;
use axum::Router;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::request::Parts;
use axum::routing::{get, post};
use chrono::{Duration, Utc};
use libredev_agent_api::{
    Ack, FirewallAction, FirewallDirection, FirewallLogsRequest, MAX_FIREWALL_LOGS_PER_BATCH,
};
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::agents::AuthenticatedAgent;
use crate::audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::authn::AuthContext;
use crate::authorization::{Action, Authorizer, Resource, resources};
use crate::{ApiError, ApiResult, AppState};

use super::policy::{DecisionPage, MAX_VERSION_PAGE, PolicyView, PutPolicyRequest, validate_rules};
use super::store::{
    self, Decision, DecisionFilter, NetworkSession, NetworkSessionDetail, SessionLinkRow,
    VersionRow,
};

/// Default decision page size for the timeline surfaces.
const DEFAULT_DECISION_LIMIT: i64 = 200;
/// Hard page cap so one poll cannot drain the trail into a response body.
const MAX_DECISION_LIMIT: i64 = 1_000;
/// Default session page size.
const DEFAULT_SESSION_LIMIT: i64 = 50;
/// Hard session page cap.
const MAX_SESSION_LIMIT: i64 = 200;
/// Stored destinations are capped: a URL-credential redaction pass runs
/// first, then truncation, so the canary never survives in either case.
const MAX_DESTINATION_BYTES: usize = 512;
/// Clock-skew guard: a reported capture time further than this into the
/// server's future is rewritten to server-receive time (same posture as the
/// metadata collector's `collected_at`).
const MAX_FUTURE_SKEW: Duration = Duration::seconds(60);

/// The user-facing firewall routes (paths relative to `/api/v1`). Merged by
/// `router.rs::api_router_with_auth`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization}/firewall/policy",
            get(get_policy).put(put_policy),
        )
        .route(
            "/organizations/{organization}/firewall/policy/versions",
            get(list_versions),
        )
        .route(
            "/organizations/{organization}/network/sessions",
            get(list_sessions),
        )
        .route(
            "/organizations/{organization}/network/sessions/{session_id}",
            get(get_session),
        )
        .route(
            "/organizations/{organization}/network/sessions/{session_id}/logs",
            get(list_session_logs),
        )
        .route(
            "/organizations/{organization}/network/decisions",
            get(list_organization_decisions),
        )
        .route(
            "/agents/{agent_id}/network-decisions",
            get(list_agent_decisions),
        )
}

/// The agent-facing firewall routes (relative to `/api/v1`), mounted with
/// the same [`crate::agents::AuthenticatedAgent`] token service the other
/// `/agent/*` routes verify against.
pub fn agent_routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .route("/agent/firewall/rules", get(firewall_rules))
        .route("/agent/firewall/logs", post(report_firewall_logs))
        .layer(tower_http::add_extension::AddExtensionLayer::new(
            state.agents.clone(),
        ))
}

// ---------------------------------------------------------------------------
// Agent control plane
// ---------------------------------------------------------------------------

/// `GET /agent/firewall/rules`: the organization's current policy. An
/// organization that never published answers `version: 0`, disabled, empty
/// — the agent needs no special case for "no row".
async fn firewall_rules(
    State(state): State<AppState>,
    agent: AuthenticatedAgent,
) -> ApiResult<Json<libredev_agent_api::FirewallRulesResponse>> {
    let db = pool(&state)?;
    let view = policy_view(db, agent.context.organization_id).await?;
    Ok(Json(libredev_agent_api::FirewallRulesResponse {
        enabled: view.enabled,
        default_action: view.default_action,
        version: i64::from(view.version),
        rules: view.rules,
    }))
}

/// `POST /agent/firewall/logs`: one decision batch for one session.
///
/// Semantics (mirroring the reference boundary-logs ingestion, with the one
/// documented hardening that a malformed session id is a 400 instead of a
/// silent persistence skip, because our agent always mints one):
/// - empty batches ack and touch nothing;
/// - batches over [`MAX_FIREWALL_LOGS_PER_BATCH`] are refused with 400;
/// - the first batch carrying a session id lazily creates the session row;
///   an id already owned by a different agent reads as not-found instead of
///   merging trails;
/// - rows are idempotent on (session, agent sequence): a reconnect replay
///   re-acks without duplicating the trail;
/// - denies never persist a `matched_rule`; destinations lose URL
///   credentials before storage.
async fn report_firewall_logs(
    State(state): State<AppState>,
    agent: AuthenticatedAgent,
    body: Result<Json<FirewallLogsRequest>, JsonRejection>,
) -> ApiResult<Json<Ack>> {
    let report = handlers_body(body)?;
    if report.logs.is_empty() {
        tracing::debug!(
            agent_id = %agent.agent_id(),
            "empty firewall log batch, skipping"
        );
        return Ok(Json(Ack::ok()));
    }
    if report.logs.len() > MAX_FIREWALL_LOGS_PER_BATCH {
        return Err(ApiError::from(
            libredev_common::Error::validation(format!(
                "A firewall log batch carries at most {MAX_FIREWALL_LOGS_PER_BATCH} entries."
            ))
            .with_detail(format!("received {}", report.logs.len())),
        ));
    }
    let session_id = Uuid::parse_str(report.session_id.trim()).map_err(|_| {
        ApiError::from(
            libredev_common::Error::validation("Field `session_id` must be a UUID.")
                .with_validation("session_id", "expected a UUID minted by the agent"),
        )
    })?;
    let db = pool(&state)?;
    let context = &agent.context;
    let process = clip(&report.confined_process_name, 255);
    if !store::ensure_session(
        db,
        session_id,
        context.agent_id,
        context.workspace_id,
        context.organization_id,
        context.owner_id,
        &process,
    )
    .await?
    {
        // The id exists under another agent: refuse like any cross-agent
        // reference instead of appending to the other trail.
        return Err(ApiError::from(libredev_common::Error::not_found()));
    }

    let now = Utc::now();
    let mut inserted = 0usize;
    let mut allowed = 0usize;
    let mut denied = 0usize;
    let mut highest: Option<i64> = None;
    for entry in &report.logs {
        if entry.sequence_number < 0 {
            tracing::warn!(
                agent_id = %agent.agent_id(),
                sequence = entry.sequence_number,
                "skipping firewall decision with negative sequence"
            );
            continue;
        }
        highest = Some(
            highest
                .unwrap_or(entry.sequence_number)
                .max(entry.sequence_number),
        );
        let allow = entry.action == FirewallAction::Allow;
        if allow {
            allowed += 1;
        } else {
            denied += 1;
        }
        let captured_at = if entry.captured_at > now + MAX_FUTURE_SKEW {
            now
        } else {
            entry.captured_at
        };
        let destination = sanitize_destination(&entry.destination);
        // Denies carry no rule attribution (reference posture): the deny
        // fact is the finding, the rule identity stays server-side.
        let matched_rule = allow.then_some(entry.matched_rule.as_deref()).flatten();
        let protocol = entry.protocol.as_str();
        // Reported decisions are concrete flows; a sloppy `any` direction
        // is normalized to outbound (the agent's only reporting vantage).
        let direction = match entry.direction {
            FirewallDirection::Inbound => "inbound",
            _ => "outbound",
        };
        store::insert_decision(
            db,
            session_id,
            context.agent_id,
            context.workspace_id,
            context.organization_id,
            context.owner_id,
            entry.sequence_number,
            entry.action.as_str(),
            protocol,
            direction,
            &destination,
            entry.port.map(i32::from),
            matched_rule.map(|rule| clip(rule, 255)).as_deref(),
            captured_at,
        )
        .await
        .map(|new| {
            if new {
                inserted += 1;
            }
        })?;
    }
    if let Some(highest) = highest {
        store::bump_session_sequence(db, session_id, highest).await?;
    }
    tracing::info!(
        agent_id = %agent.agent_id(),
        workspace_id = %context.workspace_id,
        session_id = %session_id,
        received = report.logs.len(),
        inserted,
        allowed,
        denied,
        "agent firewall decisions ingested"
    );
    Ok(Json(Ack::ok()))
}

// ---------------------------------------------------------------------------
// Policy management
// ---------------------------------------------------------------------------

/// `GET /organizations/{organization}/firewall/policy`: the live version,
/// its rules, and its publish metadata.
async fn get_policy(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path(organization): Path<Uuid>,
) -> ApiResult<Json<PolicyView>> {
    auth.require_scope("read")?;
    let db = pool(&state)?;
    require_organization(db, organization).await?;
    require_firewall_read(&authz, organization)?;
    Ok(Json(policy_view(db, organization).await?))
}

/// `PUT /organizations/{organization}/firewall/policy`: publish a complete
/// replacement policy as a new immutable version. Failed validation writes
/// nothing; the previous version stays live.
async fn put_policy(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path(organization): Path<Uuid>,
    body: Result<Json<PutPolicyRequest>, JsonRejection>,
) -> ApiResult<Json<PolicyView>> {
    auth.require_scope("update")?;
    let db = pool(&state)?;
    require_organization(db, organization).await?;
    authz.require(
        Action::Update,
        &Resource::new(resources::AGENT_FIREWALL)
            .in_org(organization)
            .with_id(organization),
    )?;
    let Json(request) = body.map_err(handlers_json_rejected)?;
    let rules = validate_rules(&request.rules)?;
    let default_action = request.default_action.unwrap_or(FirewallAction::Deny);
    let row = store::publish_version(
        db,
        organization,
        request.enabled,
        default_action,
        &rules,
        authz.actor_id(),
    )
    .await?;
    let mut event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Write,
        AuditResource::new(
            AuditResourceType::from("agent_firewall_policy"),
            organization.to_string(),
        ),
    )
    .with_additional(json!({
        "kind": "agent_firewall_policy_published",
        "organization_id": organization.to_string(),
        "version": row.version,
        "enabled": row.enabled,
        "default_action": row.default_action,
        "rule_count": rules.len(),
    }));
    event.organization_id = Some(organization);
    crate::users::record_audit(&state.audit, &event).await?;
    Ok(Json(policy_view(db, organization).await?))
}

/// `GET /organizations/{organization}/firewall/policy/versions`: publish
/// history, newest first.
async fn list_versions(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path(organization): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<Vec<VersionRow>>> {
    auth.require_scope("read")?;
    let db = pool(&state)?;
    require_organization(db, organization).await?;
    require_firewall_read(&authz, organization)?;
    let limit = page_limit(query.limit, MAX_VERSION_PAGE, MAX_VERSION_PAGE);
    Ok(Json(store::list_versions(db, organization, limit).await?))
}

// ---------------------------------------------------------------------------
// Decision / session reads (owner + auditor RBAC)
// ---------------------------------------------------------------------------

/// Shared query surface for the cursor pages and session lists. Filters are
/// text-typed so a malformed value produces a validation error, never a
/// confusing 400 from a typed extractor.
#[derive(Debug, Deserialize)]
pub struct PageQuery {
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    agent_id: Option<String>,
    #[serde(default)]
    decision: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
}

impl PageQuery {
    fn cursor(&self) -> ApiResult<i64> {
        parse_cursor(self.after.as_deref())
    }

    fn limit(&self) -> i64 {
        page_limit(self.limit, DEFAULT_DECISION_LIMIT, MAX_DECISION_LIMIT)
    }

    fn agent(&self) -> ApiResult<Option<Uuid>> {
        parse_optional_uuid(self.agent_id.as_deref(), "agent_id")
    }

    fn session(&self) -> ApiResult<Option<Uuid>> {
        parse_optional_uuid(self.session_id.as_deref(), "session_id")
    }

    fn action(&self) -> ApiResult<Option<&'static str>> {
        parse_decision(self.decision.as_deref())
    }
}

/// Query surface for one session's decision log. Both bounds are optional;
/// rows remain ascending and `after` is exclusive while `before` is exclusive.
#[derive(Debug, Deserialize)]
pub struct SessionLogQuery {
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    before: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    decision: Option<String>,
}

impl SessionLogQuery {
    fn bounds(&self) -> ApiResult<(i64, Option<i64>)> {
        let after = parse_cursor(self.after.as_deref())?;
        let before = parse_before(self.before.as_deref())?;
        if before.is_some_and(|before| after >= before) {
            return Err(ApiError::from(
                libredev_common::Error::validation("Invalid session log cursor bounds.")
                    .with_validation("after", "must be less than before"),
            ));
        }
        Ok((after, before))
    }

    fn limit(&self) -> i64 {
        page_limit(self.limit, DEFAULT_DECISION_LIMIT, MAX_DECISION_LIMIT)
    }

    fn action(&self) -> ApiResult<Option<&'static str>> {
        parse_decision(self.decision.as_deref())
    }
}

fn parse_decision(raw: Option<&str>) -> ApiResult<Option<&'static str>> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some("allow") => Ok(Some("allow")),
        Some("deny") => Ok(Some("deny")),
        Some(other) => Err(ApiError::from(
            libredev_common::Error::validation("Invalid decision filter.")
                .with_validation("decision", format!("expected allow or deny, got {other}")),
        )),
    }
}

/// `GET /organizations/{organization}/network/sessions`: firewall sessions,
/// newest first. Plain organization members see only their own; a holder of
/// `audit_log/read` in the organization sees every member's (auditors and
/// the deployment owner).
async fn list_sessions(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path(organization): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<Vec<NetworkSession>>> {
    auth.require_scope("read")?;
    let db = pool(&state)?;
    require_organization(db, organization).await?;
    let owner_scope = decision_owner_scope(&authz, organization)?;
    let agent = query.agent()?;
    let limit = page_limit(query.limit, DEFAULT_SESSION_LIMIT, MAX_SESSION_LIMIT);
    Ok(Json(
        store::list_sessions(db, organization, owner_scope, agent, limit).await?,
    ))
}

/// `GET /organizations/{organization}/network/decisions`: organization-wide
/// decision timeline with a server-assigned sequence cursor. Same
/// owner/auditor narrowing as the session list.
async fn list_organization_decisions(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path(organization): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<DecisionPage>> {
    auth.require_scope("read")?;
    let db = pool(&state)?;
    require_organization(db, organization).await?;
    let owner_scope = decision_owner_scope(&authz, organization)?;
    Ok(Json(
        decision_page(db, organization, owner_scope, &query).await?,
    ))
}

/// `GET /agents/{agent_id}/network-decisions`: one agent's decision
/// timeline, gated exactly like the startup-log reads (workspace read over
/// the agent's workspace; unknown agents 404). This is the workspace page's
/// network-decision timeline feed.
async fn list_agent_decisions(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path(agent_id): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<DecisionPage>> {
    auth.require_scope("read")?;
    let db = pool(&state)?;
    let facts = crate::devcontainers::store::agent_facts(db, agent_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
    authz.require(
        Action::Read,
        &Resource::new(resources::WORKSPACE)
            .with_id(facts.workspace_id)
            .with_owner(facts.owner_id)
            .in_org(facts.organization_id),
    )?;
    Ok(Json(
        decision_page(db, facts.organization_id, None, &query.with_agent(agent_id)).await?,
    ))
}

impl PageQuery {
    /// Agent-scoped reads pin the agent filter; a caller-supplied
    /// `agent_id` on that route is simply overridden.
    fn with_agent(mut self, agent: Uuid) -> Self {
        self.agent_id = Some(agent.to_string());
        self
    }
}

/// `GET /organizations/{organization}/network/sessions/{session_id}`: one
/// session in the caller's owner/auditor scope. Link names are projected only
/// when the caller also has workspace read; audit access alone does not grant
/// workspace navigation metadata.
async fn get_session(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path((organization, session_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<NetworkSessionDetail>> {
    auth.require_scope("read")?;
    let db = pool(&state)?;
    require_organization(db, organization).await?;
    let (session, links, _) = authorized_session(db, &authz, organization, session_id).await?;
    let can_read_workspace = links.workspace_owner_id.is_some_and(|owner_id| {
        authz
            .decision(
                Action::Read,
                &Resource::new(resources::WORKSPACE)
                    .with_id(session.workspace_id)
                    .with_owner(owner_id)
                    .in_org(organization),
            )
            .is_allow()
    });
    let (agent_name, workspace_name, workspace_owner) = if can_read_workspace {
        (
            links.agent_name,
            links.workspace_name,
            links.workspace_owner,
        )
    } else {
        (None, None, None)
    };
    Ok(Json(NetworkSessionDetail {
        session,
        agent_name,
        workspace_name,
        workspace_owner,
        can_read_workspace,
    }))
}

/// `GET /organizations/{organization}/network/sessions/{session_id}/logs`:
/// one session's decisions in ascending server-sequence order. `after` and
/// `before` are exclusive sequence bounds; the response uses the same
/// `DecisionPage` envelope and resume cursor as the organization trail.
async fn list_session_logs(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path((organization, session_id)): Path<(Uuid, Uuid)>,
    Query(query): Query<SessionLogQuery>,
) -> ApiResult<Json<DecisionPage>> {
    auth.require_scope("read")?;
    let db = pool(&state)?;
    require_organization(db, organization).await?;
    let (session, _, owner_scope) =
        authorized_session(db, &authz, organization, session_id).await?;
    let (after, before) = query.bounds()?;
    let filter = DecisionFilter {
        organization,
        agent: None,
        session: Some(session.id),
        owner: owner_scope,
        action: query.action()?,
        after,
        before,
        limit: query.limit(),
    };
    let mut decisions = store::read_decisions(db, filter).await?;
    redact_decisions(&mut decisions);
    let next = decisions
        .last()
        .map_or(after, |decision| decision.sequence_number);
    Ok(Json(DecisionPage {
        decisions,
        next_sequence_number: next,
    }))
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Join the live policy row with its current version's rules. Organizations
/// without a policy read as `version: 0`, disabled, empty.
async fn policy_view(db: &PgPool, organization: Uuid) -> ApiResult<PolicyView> {
    let Some(row) = store::current_policy(db, organization).await? else {
        return Ok(PolicyView {
            organization_id: organization,
            enabled: false,
            default_action: FirewallAction::Deny,
            version: 0,
            rules: Vec::new(),
            updated_at: None,
        });
    };
    let rules = store::current_rules(db, row.id, row.version).await?;
    Ok(PolicyView {
        organization_id: row.organization_id,
        enabled: row.enabled,
        default_action: parse_action(&row.default_action),
        version: row.version,
        rules,
        updated_at: row.updated_at,
    })
}

/// Storage stores the validated enum spellings; anything else is treated as
/// the fail-closed default rather than panicking a read path.
fn parse_action(stored: &str) -> FirewallAction {
    match stored {
        "allow" => FirewallAction::Allow,
        _ => FirewallAction::Deny,
    }
}

/// RBAC for policy/version reads: `agent_firewall/read` in the organization
/// (deployment owner carries it through the site wildcard).
fn require_firewall_read(authz: &Authorizer, organization: Uuid) -> ApiResult<()> {
    authz.require(
        Action::Read,
        &Resource::new(resources::AGENT_FIREWALL)
            .in_org(organization)
            .with_id(organization),
    )
}

/// Owner/auditor narrowing shared by the session list and the org-wide
/// decision page. Returns `None` for auditors (see everything in the
/// organization) and the actor id for plain members (see only their own).
/// Non-members without an audit grant are refused with the canonical 403 —
/// no empty-list oracle for foreign organizations.
fn decision_owner_scope(authz: &Authorizer, organization: Uuid) -> ApiResult<Option<Uuid>> {
    let auditor = authz
        .decision(
            Action::Read,
            &Resource::new(resources::AUDIT_LOG).in_org(organization),
        )
        .is_allow();
    if auditor {
        return Ok(None);
    }
    if authz.actor().is_member_of(organization) {
        return Ok(Some(authz.actor_id()));
    }
    Err(ApiError::from(libredev_common::Error::forbidden(
        "You do not have permission to perform this action.",
    )))
}

/// Resolve the session and its owner/auditor scope in one existence-hiding
/// lookup. The returned scope is reused for the log query so a session cannot
/// be authorized in one request and then read with a different filter.
async fn authorized_session(
    db: &PgPool,
    authz: &Authorizer,
    organization: Uuid,
    session_id: Uuid,
) -> ApiResult<(NetworkSession, SessionLinkRow, Option<Uuid>)> {
    let owner_scope = decision_owner_scope(authz, organization)?;
    let Some((session, links)) =
        store::session_by_id(db, organization, session_id, owner_scope).await?
    else {
        return Err(ApiError::from(libredev_common::Error::not_found()));
    };
    Ok((session, links, owner_scope))
}

/// Defense in depth at the read boundary as well as ingestion: legacy or
/// hand-edited rows cannot render URL credentials, and deny rows never carry
/// rule attribution even if an old writer populated it.
fn redact_decisions(decisions: &mut [Decision]) {
    for decision in decisions {
        decision.destination = sanitize_destination(&decision.destination);
        if decision.action == "deny" {
            decision.matched_rule = None;
        }
    }
}

async fn decision_page(
    db: &PgPool,
    organization: Uuid,
    owner_scope: Option<Uuid>,
    query: &PageQuery,
) -> ApiResult<DecisionPage> {
    let after = query.cursor()?;
    let filter = DecisionFilter {
        organization,
        agent: query.agent()?,
        session: query.session()?,
        owner: owner_scope,
        action: query.action()?,
        after,
        before: None,
        limit: query.limit(),
    };
    let mut decisions = store::read_decisions(db, filter).await?;
    redact_decisions(&mut decisions);
    let next = decisions
        .last()
        .map_or(after, |decision| decision.sequence_number);
    Ok(DecisionPage {
        decisions,
        next_sequence_number: next,
    })
}

fn pool(state: &AppState) -> Result<&PgPool, ApiError> {
    state.db.as_ref().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "The agent firewall needs the control-plane database.",
        ))
    })
}

async fn require_organization(db: &PgPool, organization: Uuid) -> ApiResult<()> {
    if store::organization_exists(db, organization).await? {
        Ok(())
    } else {
        Err(ApiError::from(libredev_common::Error::not_found()))
    }
}

fn parse_cursor(raw: Option<&str>) -> ApiResult<i64> {
    let value = match raw.map(str::trim) {
        None | Some("") => 0,
        Some(value) => value.parse::<i64>().map_err(|_| invalid_cursor())?,
    };
    if value < 0 {
        return Err(invalid_cursor());
    }
    Ok(value)
}

fn invalid_cursor() -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid decision cursor.")
            .with_validation("after", "expected a non-negative integer"),
    )
}

fn parse_before(raw: Option<&str>) -> ApiResult<Option<i64>> {
    let value = match raw.map(str::trim) {
        None | Some("") => return Ok(None),
        Some(value) => value.parse::<i64>().map_err(|_| invalid_before_cursor())?,
    };
    if value < 0 {
        return Err(invalid_before_cursor());
    }
    Ok(Some(value))
}

fn invalid_before_cursor() -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid session log cursor.")
            .with_validation("before", "expected a non-negative integer"),
    )
}

fn parse_optional_uuid(raw: Option<&str>, field: &str) -> ApiResult<Option<Uuid>> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(value) => Uuid::parse_str(value).map(Some).map_err(|_| {
            ApiError::from(
                libredev_common::Error::validation("Invalid filter value.")
                    .with_validation(field, "expected a UUID"),
            )
        }),
    }
}

fn page_limit(requested: Option<i64>, default: i64, max: i64) -> i64 {
    requested
        .filter(|limit| *limit > 0)
        .unwrap_or(default)
        .min(max)
}

/// Clip to at most `max` bytes without splitting a UTF-8 sequence.
fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Ingestion-boundary redaction: URL credentials never enter the trail.
/// `scheme://user:pass@host/path` loses its authority userinfo (the last
/// `@` before the path wins, matching RFC 3986 where userinfo cannot
/// contain an unescaped `@`). Non-URL destinations pass the same clip so
/// oversized payloads cannot bloat rows.
fn sanitize_destination(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(scheme_end) = trimmed.find("://") else {
        return clip(trimmed, MAX_DESTINATION_BYTES);
    };
    let rest = &trimmed[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, remainder) = rest.split_at(authority_end);
    match authority.rfind('@') {
        Some(at) => {
            let mut redacted = String::with_capacity(trimmed.len());
            redacted.push_str(&trimmed[..scheme_end + 3]);
            redacted.push_str(&authority[at + 1..]);
            redacted.push_str(remainder);
            clip(&redacted, MAX_DESTINATION_BYTES)
        }
        None => clip(trimmed, MAX_DESTINATION_BYTES),
    }
}

/// Small indirections so the handler bodies stay declarative.
fn handlers_body(
    body: Result<Json<FirewallLogsRequest>, JsonRejection>,
) -> ApiResult<FirewallLogsRequest> {
    body.map(|Json(value)| value).map_err(|error| {
        ApiError::from(
            libredev_common::Error::validation("Request body must be valid agent API JSON.")
                .with_detail(error.body_text()),
        )
    })
}

fn handlers_json_rejected(error: JsonRejection) -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Request body must be valid JSON.")
            .with_detail(error.body_text()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_credentials_never_survive_ingest_sanitization() {
        assert_eq!(
            sanitize_destination("https://admin:hunter2@api.internal/v1/x?q=1"),
            "https://api.internal/v1/x?q=1"
        );
        // The userinfo runs up to the LAST `@` before the path (RFC 3986:
        // a bare `@` cannot appear unescaped in userinfo, so everything
        // before the last one is credentials).
        assert_eq!(
            sanitize_destination("https://svc:pw@registry.example.com"),
            "https://registry.example.com"
        );
        // Query strings survive; only the authority userinfo is stripped.
        assert_eq!(
            sanitize_destination("http://host:8080/p?token=keep-me"),
            "http://host:8080/p?token=keep-me"
        );
        // Non-URL destinations pass through (clipped).
        assert_eq!(
            sanitize_destination("93.184.216.34:443"),
            "93.184.216.34:443"
        );
        assert_eq!(
            sanitize_destination("  spaced.example.com  "),
            "spaced.example.com"
        );
    }

    #[test]
    fn oversized_destinations_are_clipped_without_splitting_utf8() {
        let wide = "é".repeat(MAX_DESTINATION_BYTES);
        let clipped = sanitize_destination(&wide);
        assert!(clipped.len() <= MAX_DESTINATION_BYTES);
        assert!(clipped.is_char_boundary(clipped.len()));
        let url = format!("https://u:p@host.example/{}", "a".repeat(1024));
        let clipped = sanitize_destination(&url);
        assert!(clipped.len() <= MAX_DESTINATION_BYTES);
        assert!(!clipped.contains("u:p@"));
    }

    #[test]
    fn cursor_and_decision_filters_refuse_garbage() {
        let query = PageQuery {
            after: Some("-1".to_owned()),
            limit: None,
            agent_id: None,
            decision: None,
            session_id: None,
        };
        assert!(query.cursor().is_err());
        let query = PageQuery {
            after: Some("abc".to_owned()),
            limit: None,
            agent_id: None,
            decision: None,
            session_id: None,
        };
        assert!(query.cursor().is_err());
        let query = PageQuery {
            after: None,
            limit: None,
            agent_id: None,
            decision: Some("maybe".to_owned()),
            session_id: None,
        };
        assert!(query.action().is_err());
        let query = PageQuery {
            after: None,
            limit: None,
            agent_id: Some("nope".to_owned()),
            decision: None,
            session_id: None,
        };
        assert!(query.agent().is_err());
        let empty = PageQuery {
            after: None,
            limit: None,
            agent_id: None,
            decision: None,
            session_id: None,
        };
        assert_eq!(empty.cursor().expect("absent cursor is the start"), 0);
        assert_eq!(empty.limit(), DEFAULT_DECISION_LIMIT);
        assert_eq!(empty.action().expect("absent filter is open"), None);
    }

    #[test]
    fn session_log_bounds_are_ordered_and_validated() {
        let query = SessionLogQuery {
            after: Some("2".to_owned()),
            before: Some("5".to_owned()),
            limit: None,
            decision: None,
        };
        assert_eq!(query.bounds().expect("ordered bounds"), (2, Some(5)));
        let query = SessionLogQuery {
            after: Some("5".to_owned()),
            before: Some("2".to_owned()),
            limit: None,
            decision: None,
        };
        assert!(query.bounds().is_err());
        let query = SessionLogQuery {
            after: None,
            before: Some("-1".to_owned()),
            limit: None,
            decision: None,
        };
        assert!(query.bounds().is_err());
    }
}
