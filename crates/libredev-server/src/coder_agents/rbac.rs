//! Authorization and ACL vocabulary for the coder-agents vertical (plan §3).
//!
//! This module is the single agreement point between the engine, the probe,
//! the PAT catalog, and the (not yet mounted) route handlers:
//!
//! - **Resources.** The vertical's five types are
//!   [`resources::CODER_CHAT`], [`resources::CODER_ATTACHMENT`],
//!   [`resources::AI_PROVIDER`], [`resources::MCP_SERVER`], and
//!   [`resources::CODER_SKILL`]. Attachments carry no independent ACL:
//!   their checks run against the parent chat's owner/org/ACL facts with
//!   the attachment row's own id ([`attachment_resource`]); a missing or
//!   soft-deleted parent chat yields no facts and denies.
//! - **Owner floor.** [`resolve_coder_agents_actor`] attaches the vertical
//!   wildcards from [`crate::authorization::resolve::coder_agents_owner_floor`]
//!   to the resolved actor, mirroring the built-in workspace-owner floor.
//!   The floor fires only for owned rows; explicit denies and the
//!   credential scope keep their normal precedence (deny first, roles ∩
//!   scope). Unlike the workspace resolver this resolver is the ONLY way
//!   the floor enters evaluation: it is deliberately not part of
//!   [`crate::authorization::resolve::Authz::resolve_user`], so surfaces
//!   outside the vertical never see it.
//! - **ACL vocabulary.** Per-type grantable sets below. `create` never is
//!   (nothing to create inside a row), `share` never is (sharing authority
//!   comes only from ownership or roles, never transitively), and
//!   `read_secret` never is (credential metadata is role/owner-only).
//!   Skills are the narrowest: sharing shares INSTRUCTION TEXT only, so
//!   the set is exactly `read`.
//! - **Creation gate.** [`authorize_create`] mirrors the templates lane's
//!   create-file safeguard: a credential carrying a concrete resource
//!   allow-list is rejected outright — a brand-new id can never pre-exist
//!   in that list, so creation-time PATs fail closed instead of leaning on
//!   the scope intersection.

use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use crate::ApiError;
use crate::acl::{
    ParsedMutation, PermissionMutation, PrincipalKind, acl_remove_entry, acl_set_entry,
};
use crate::authn::middleware::AuthContext;
use crate::authn::store::Role;
use crate::authorization::evaluate;
use crate::authorization::model::{Acl, Action, Resource, resources};
use crate::authorization::resolve::{Authz, ResolvedActor, coder_agents_owner_floor};

/// Actions a chat grant may carry. `run` is a distinct verb so a read-only
/// share can never spend models; `delete` removes the chat (and, by the
/// store's cascade rules, its history).
pub const CHAT_SHARE_ACTIONS: &[Action] =
    &[Action::Read, Action::Update, Action::Run, Action::Delete];

/// Actions an AI-provider grant may carry: reading the row's metadata and
/// completing through it. Provider management (`update`/`delete`) and
/// credential metadata (`read_secret`) stay role/owner-only.
pub const PROVIDER_SHARE_ACTIONS: &[Action] = &[Action::Read, Action::Run];

/// Actions an MCP-server grant may carry, mirroring providers: read the
/// configuration row, invoke its tools. Server administration stays
/// role/owner-only.
pub const MCP_SERVER_SHARE_ACTIONS: &[Action] = &[Action::Read, Action::Run];

/// Actions a skill grant may carry. Exactly `read`: sharing a skill shares
/// instruction text for use, never renames, deletion, or any execution
/// authority (skill content is data the runtime injects, not a runnable).
pub const CODER_SKILL_SHARE_ACTIONS: &[Action] = &[Action::Read];

/// The grantable action set for a coder-agents resource type, `None` for
/// types outside the vertical. Attachments are deliberately absent: their
/// ACL entries live on the parent chat, never on the attachment.
#[must_use]
pub fn grantable_actions(resource_type: &str) -> Option<&'static [Action]> {
    match resource_type {
        resources::CODER_CHAT => Some(CHAT_SHARE_ACTIONS),
        resources::AI_PROVIDER => Some(PROVIDER_SHARE_ACTIONS),
        resources::MCP_SERVER => Some(MCP_SERVER_SHARE_ACTIONS),
        resources::CODER_SKILL => Some(CODER_SKILL_SHARE_ACTIONS),
        _ => None,
    }
}

/// The authoritative authorization facts of one vertical row (or, for
/// attachments, of its parent chat). Missing owner/org facts stay `None`:
/// the engine then simply finds no owner fast-path and no org context, so
/// an incomplete fact set denies rather than widens.
#[derive(Clone, Debug)]
pub struct CoderRowFacts {
    /// Row id.
    pub id: Uuid,
    /// Owning user (`owner_id`, or `user_id` for personal skills).
    pub owner: Option<Uuid>,
    /// Owning organization; `None` for personal skill rows, which carry no
    /// organization and no ACL.
    pub organization: Option<Uuid>,
    /// Raw `user_acl` jsonb document.
    pub user_acl: Value,
    /// Raw `group_acl` jsonb document.
    pub group_acl: Value,
}

impl CoderRowFacts {
    /// The engine resource for checks against this row. `resource_type`
    /// names what the caller is actually asking about (its own type for
    /// every vertical table; [`resources::CODER_ATTACHMENT`] when the
    /// facts come from the parent chat of an attachment check).
    #[must_use]
    pub fn resource(&self, resource_type: &str) -> Resource {
        let mut resource = Resource::new(resource_type).with_id(self.id);
        if let Some(owner) = self.owner {
            resource = resource.with_owner(owner);
        }
        if let Some(organization) = self.organization {
            resource = resource.in_org(organization);
        }
        resource.with_acl(Acl::from_columns(&self.user_acl, &self.group_acl))
    }
}

/// Attachment check facts: the attachment row's own id (so scopes pin the
/// attachment being read, not the chat) answered against the parent
/// chat's owner/org/ACL — the vertical's "no independent ACL" rule. The
/// caller must supply live parent facts: a missing or soft-deleted parent
/// means the caller never reaches this constructor (deny before evaluate).
#[must_use]
pub fn attachment_resource(attachment_id: Uuid, parent: &CoderRowFacts) -> Resource {
    parent
        .resource(resources::CODER_ATTACHMENT)
        .with_id(attachment_id)
}

/// Resolve the caller once for one request or list scan, exactly like the
/// workspace lane's resolver: database roles plus the vertical's owner
/// floor, intersected with the request's credential scope. The floor is
/// inserted HERE and nowhere else — callers that use
/// [`Authz::resolve_user`] directly do not hold it.
///
/// # Errors
///
/// Returns the canonical internal envelope on database failure; a failed
/// resolution never means "allow".
pub async fn resolve_coder_agents_actor(
    pool: &PgPool,
    auth: &AuthContext,
) -> Result<ResolvedActor, ApiError> {
    let mut resolved = Authz::new(pool.clone())
        .resolve_user(auth.user.id, auth.user.role == Role::Owner)
        .await
        .map_err(crate::authorization::ResolveError::into_api_error)?;
    // Roles and the credential are independent constraints: attach the
    // request scope so every later evaluation (including list rows) uses
    // roles ∩ scope, floor included.
    resolved.actor.scope = auth.authorization_scope();
    resolved.grants.extend(coder_agents_owner_floor());
    Ok(resolved)
}

fn forbidden(detail: impl Into<String>) -> ApiError {
    ApiError::from(
        libredev_common::Error::forbidden("You do not have permission to perform this operation.")
            .with_detail(detail.into()),
    )
}

/// Creation-time gate for a coder-agents row (plan §3.3). Runs before the
/// store insert. The rule mirrors the templates lane's `POST /files`
/// safeguard:
///
/// 1. the credential must carry `scope_name` (or `libredev:all`);
/// 2. a credential with a concrete resource allow-list is denied outright
///    — a brand-new id can never pre-exist in that list, so a
///    resource-restricted PAT cannot create vertical rows, fail closed
///    rather than leaning on the scope intersection;
/// 3. when the row lands in an organization, the actor must hold a live
///    membership there (tenant isolation is decided, not assumed from the
///    path parameter);
/// 4. the engine must answer `Create` for the (type, owner=caller) floor
///    question, through [`resolve_coder_agents_actor`] so the credential
///    ceiling is part of the decision.
///
/// Personal rows (user skills) pass `organization: None`; the membership
/// check only makes sense for organization-scoped creations.
///
/// # Errors
///
/// `403` on scope, allow-list, membership, or engine denial; the canonical
/// internal envelope on database failure.
pub async fn authorize_create(
    pool: &PgPool,
    auth: &AuthContext,
    resource_type: &str,
    organization: Option<Uuid>,
    scope_name: &str,
) -> Result<(), ApiError> {
    let vertical =
        grantable_actions(resource_type).is_some() || resource_type == resources::CODER_ATTACHMENT;
    if !vertical {
        return Err(ApiError::from(
            libredev_common::Error::validation("Invalid coder-agents creation.").with_validation(
                "resource_type",
                format!("\"{resource_type}\" is outside the coder-agents vertical"),
            ),
        ));
    }
    auth.require_scope(scope_name)?;
    if !auth.token.allowed_resources().is_empty() {
        return Err(forbidden(format!(
            "A resource-restricted token cannot create {resource_type} rows."
        )));
    }
    let resolved = resolve_coder_agents_actor(pool, auth).await?;
    // Non-members get the vertical's non-leaking 404: creation into a
    // foreign organization leaks nothing about the organization.
    if let Some(organization) = organization {
        if !resolved.actor.is_member_of(organization) {
            return Err(ApiError::from(libredev_common::Error::not_found()));
        }
    }
    let mut resource = Resource::new(resource_type).with_owner(auth.user.id);
    if let Some(organization) = organization {
        resource = resource.in_org(organization);
    }
    if evaluate(&resolved.actor, &resolved.grants, Action::Create, &resource).is_allow() {
        return Ok(());
    }
    Err(forbidden(format!(
        "You do not have permission to create {resource_type} rows."
    )))
}

/// Validate a permission document against the vertical's vocabulary for
/// `resource_type` (see [`grantable_actions`]). `require_actions` is `true`
/// for grants and `false` for whole-principal removals, exactly like the
/// workspace/template lanes.
///
/// # Errors
///
/// Returns the spec-17 validation envelope for unknown verbs, empty or
/// duplicated action lists, malformed principals, and for
/// [`resources::CODER_ATTACHMENT`] (no independent ACL).
pub fn parse_acl_mutation(
    resource_type: &str,
    body: PermissionMutation,
    require_actions: bool,
) -> Result<ParsedMutation, ApiError> {
    let vocabulary = grantable_actions(resource_type).ok_or_else(|| {
        ApiError::from(
            libredev_common::Error::validation("Invalid sharing request.").with_validation(
                "resource_type",
                if resource_type == resources::CODER_ATTACHMENT {
                    "attachments share through their parent chat"
                } else {
                    "resource type has no coder-agents ACL"
                },
            ),
        )
    })?;
    body.parse(vocabulary, require_actions)
}

/// Gates for one ACL mutation on a vertical row:
///
/// - the caller must hold `Share` on the row itself (owner floor, a real
///   role grant, or the deployment-owner wildcard — an ACL entry can vote
///   `share` only if it was legacy-written; the vocabulary above prevents
///   creating new ones);
/// - grant path: escalation guard — every action being handed out must be
///   one the caller holds themselves on this same row, so a peer shared
///   `read` (even with a role-granted `share`) cannot mint permissions
///   they never had.
///
/// Organization-boundary eligibility of the principal is checked by the
/// caller through [`crate::acl::principal_is_eligible`] before writing,
/// and removals only ever shrink the document (no eligibility gate).
///
/// # Errors
///
/// `403` when `Share` or any handed-out action is not held.
pub fn require_acl_mutation(
    resolved: &ResolvedActor,
    resource: &Resource,
    parsed: &ParsedMutation,
    is_grant: bool,
) -> Result<(), ApiError> {
    if evaluate(&resolved.actor, &resolved.grants, Action::Share, resource).is_deny() {
        return Err(forbidden("You cannot manage sharing on this resource."));
    }
    if is_grant {
        for action in parsed.actions.as_deref().unwrap_or_default() {
            let Ok(action) = action.parse::<Action>() else {
                continue;
            };
            if evaluate(&resolved.actor, &resolved.grants, action, resource).is_deny() {
                return Err(forbidden(format!(
                    "You cannot grant \"{action}\" because you do not hold it on this resource."
                )));
            }
        }
    }
    Ok(())
}

/// Compute the new `(user_acl, group_acl)` documents for one mutation,
/// reusing the shared jsonb merge/removal semantics (all-actions aliases
/// are replaced verbatim on write and expanded on targeted removal).
/// `vocabulary` must be the type's [`grantable_actions`] set.
#[must_use]
pub fn acl_columns(
    kind: PrincipalKind,
    is_grant: bool,
    user_acl: &Value,
    group_acl: &Value,
    parsed: &ParsedMutation,
    vocabulary: &[Action],
) -> (Value, Value) {
    match (kind, is_grant) {
        (PrincipalKind::User, true) => (
            acl_set_entry(
                user_acl,
                parsed.principal,
                &parsed.actions.clone().unwrap_or_default(),
            ),
            group_acl.clone(),
        ),
        (PrincipalKind::Group, true) => (
            user_acl.clone(),
            acl_set_entry(
                group_acl,
                parsed.principal,
                &parsed.actions.clone().unwrap_or_default(),
            ),
        ),
        (PrincipalKind::User, false) => (
            acl_remove_entry(
                user_acl,
                parsed.principal,
                parsed.actions.as_deref(),
                vocabulary,
            ),
            group_acl.clone(),
        ),
        (PrincipalKind::Group, false) => (
            user_acl.clone(),
            acl_remove_entry(
                group_acl,
                parsed.principal,
                parsed.actions.as_deref(),
                vocabulary,
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use uuid::Uuid;

    use super::*;
    use crate::authorization::model::{Actor, Grant, Level, Scope};

    fn action_names(actions: &[Action]) -> Vec<&'static str> {
        actions.iter().map(|action| action.as_str()).collect()
    }

    #[test]
    fn grantable_sets_are_exactly_the_plan_vocabulary() {
        assert_eq!(
            action_names(CHAT_SHARE_ACTIONS),
            vec!["read", "update", "run", "delete"]
        );
        assert_eq!(action_names(PROVIDER_SHARE_ACTIONS), vec!["read", "run"]);
        assert_eq!(action_names(MCP_SERVER_SHARE_ACTIONS), vec!["read", "run"]);
        assert_eq!(action_names(CODER_SKILL_SHARE_ACTIONS), vec!["read"]);
        // Nothing anywhere hands out the escalation verbs.
        for set in [
            CHAT_SHARE_ACTIONS,
            PROVIDER_SHARE_ACTIONS,
            MCP_SERVER_SHARE_ACTIONS,
            CODER_SKILL_SHARE_ACTIONS,
        ] {
            for never in [Action::Create, Action::Share, Action::ReadSecret] {
                assert!(
                    !set.contains(&never),
                    "\"{}\" must never be peer-grantable",
                    never.as_str()
                );
            }
        }
    }

    #[test]
    fn grantable_lookup_covers_the_vertical_and_excludes_attachments() {
        assert_eq!(
            grantable_actions(resources::CODER_CHAT),
            Some(CHAT_SHARE_ACTIONS)
        );
        assert_eq!(
            grantable_actions(resources::AI_PROVIDER),
            Some(PROVIDER_SHARE_ACTIONS)
        );
        assert_eq!(
            grantable_actions(resources::MCP_SERVER),
            Some(MCP_SERVER_SHARE_ACTIONS)
        );
        assert_eq!(
            grantable_actions(resources::CODER_SKILL),
            Some(CODER_SKILL_SHARE_ACTIONS)
        );
        // The attachment ACL lives on the parent chat, never on the row.
        assert_eq!(grantable_actions(resources::CODER_ATTACHMENT), None);
        assert_eq!(grantable_actions(resources::WORKSPACE), None);
    }

    fn mutation(kind: &str, id: Uuid, actions: Option<Vec<&str>>) -> PermissionMutation {
        PermissionMutation {
            principal_type: kind.to_owned(),
            principal_id: id.to_string(),
            actions: actions.map(|list| list.into_iter().map(str::to_owned).collect()),
        }
    }

    #[test]
    fn parse_enforces_the_per_type_vocabulary() {
        let principal = Uuid::now_v7();
        // Chat verbs.
        assert!(
            parse_acl_mutation(
                resources::CODER_CHAT,
                mutation("user", principal, Some(vec!["read", "run"])),
                true
            )
            .is_ok()
        );
        // A provider accepts `run` but not the chat's row-management verbs.
        assert!(
            parse_acl_mutation(
                resources::AI_PROVIDER,
                mutation("user", principal, Some(vec!["run"])),
                true
            )
            .is_ok()
        );
        assert!(
            parse_acl_mutation(
                resources::AI_PROVIDER,
                mutation("user", principal, Some(vec!["update"])),
                true
            )
            .is_err()
        );
        // Skills share read only: even `run` is refused.
        assert!(
            parse_acl_mutation(
                resources::CODER_SKILL,
                mutation("group", principal, Some(vec!["read"])),
                true
            )
            .is_ok()
        );
        assert!(
            parse_acl_mutation(
                resources::CODER_SKILL,
                mutation("group", principal, Some(vec!["run"])),
                true
            )
            .is_err()
        );
        // The escalation verbs never parse anywhere.
        for action in ["share", "create", "read_secret"] {
            assert!(
                parse_acl_mutation(
                    resources::CODER_CHAT,
                    mutation("user", principal, Some(vec![action])),
                    true
                )
                .is_err(),
                "\"{action}\" must never be grantable"
            );
        }
        // Attachments have no independent ACL.
        assert!(
            parse_acl_mutation(
                resources::CODER_ATTACHMENT,
                mutation("user", principal, Some(vec!["read"])),
                true
            )
            .is_err()
        );
        // Whole-principal removals may omit the list; grants may not.
        assert!(
            parse_acl_mutation(
                resources::CODER_CHAT,
                mutation("user", principal, None),
                false
            )
            .is_ok()
        );
        assert!(
            parse_acl_mutation(
                resources::CODER_CHAT,
                mutation("user", principal, None),
                true
            )
            .is_err()
        );
    }

    #[test]
    fn credential_ceiling_blocks_sharing_through_the_floor() {
        // The owner holds the floor but presents a run-only credential:
        // the engine's floor still allows `run`, yet the scope ceiling
        // denies `share`, so an ACL mutation never proceeds.
        let owner = Uuid::new_v4();
        let org = Uuid::new_v4();
        let mut actor = Actor::user(owner);
        actor.memberships.push(org);
        actor.scope = Some(Scope {
            name: "coder_agents:run".to_owned(),
            allow: vec![(
                resources::CODER_CHAT.to_owned(),
                Action::Run.as_str().to_owned(),
            )],
            resources: Vec::new(),
            any_resource: true,
        });
        let resolved = ResolvedActor {
            actor,
            grants: coder_agents_owner_floor(),
        };
        let row = chat(owner, org, json!({}));
        let grant = parse_acl_mutation(
            resources::CODER_CHAT,
            mutation("user", Uuid::now_v7(), Some(vec!["run"])),
            true,
        )
        .expect("valid");
        assert!(
            require_acl_mutation(
                &resolved,
                &row.resource(resources::CODER_CHAT),
                &grant,
                true
            )
            .is_err()
        );
    }

    fn chat(owner: Uuid, org: Uuid, acl: serde_json::Value) -> CoderRowFacts {
        CoderRowFacts {
            id: Uuid::now_v7(),
            owner: Some(owner),
            organization: Some(org),
            user_acl: acl,
            group_acl: json!({}),
        }
    }

    #[test]
    fn mutation_gates_share_then_escalation() {
        let org = Uuid::new_v4();
        let owner = Uuid::new_v4();
        let row = chat(owner, org, json!({}));
        let principal = Uuid::now_v7();

        // The owner (floor only) may share everything they hold.
        let mut owner_actor = Actor::user(owner);
        owner_actor.memberships.push(org);
        let owner_resolved = ResolvedActor {
            actor: owner_actor,
            grants: coder_agents_owner_floor(),
        };
        let grant = parse_acl_mutation(
            resources::CODER_CHAT,
            mutation("user", principal, Some(vec!["read", "run", "delete"])),
            true,
        )
        .expect("valid grant");
        assert!(
            require_acl_mutation(
                &owner_resolved,
                &row.resource(resources::CODER_CHAT),
                &grant,
                true
            )
            .is_ok()
        );

        // A peer with role-granted `share` but only an ACL `read` cannot
        // hand out `update` (escalation) — nor `run`, which they never had.
        let peer = Uuid::new_v4();
        let mut peer_actor = Actor::user(peer);
        peer_actor.memberships.push(org);
        let peer_resolved = ResolvedActor {
            actor: peer_actor,
            grants: vec![Grant::allow(
                Level::Org,
                resources::CODER_CHAT,
                Action::Share.as_str(),
                Some(org),
            )],
        };
        let row = chat(owner, org, json!({ peer.to_string(): ["read"] }));
        let resource = row.resource(resources::CODER_CHAT);
        let read_grant = parse_acl_mutation(
            resources::CODER_CHAT,
            mutation("user", principal, Some(vec!["read"])),
            true,
        )
        .expect("valid");
        assert!(require_acl_mutation(&peer_resolved, &resource, &read_grant, true).is_ok());
        let wide_grant = parse_acl_mutation(
            resources::CODER_CHAT,
            mutation("user", principal, Some(vec!["update"])),
            true,
        )
        .expect("valid");
        assert!(require_acl_mutation(&peer_resolved, &resource, &wide_grant, true).is_err());
        // No share authority at all: even a held action cannot be handed out.
        let mut plain_actor = Actor::user(Uuid::new_v4());
        plain_actor.memberships.push(org);
        let plain = ResolvedActor {
            actor: plain_actor,
            grants: vec![],
        };
        assert!(require_acl_mutation(&plain, &resource, &read_grant, true).is_err());
        // Removals require share but not per-action holding.
        let removal = parse_acl_mutation(
            resources::CODER_CHAT,
            mutation("user", principal, None),
            false,
        )
        .expect("whole delete");
        assert!(require_acl_mutation(&peer_resolved, &resource, &removal, false).is_ok());
        assert!(require_acl_mutation(&plain, &resource, &removal, false).is_err());
    }

    #[test]
    fn acl_columns_write_through_the_shared_jsonb_semantics() {
        let principal = Uuid::now_v7();
        let other = Uuid::now_v7();
        let user_column = json!({ other.to_string(): ["read"] });
        let parsed = ParsedMutation {
            kind: PrincipalKind::User,
            principal,
            actions: Some(vec!["read".to_owned(), "run".to_owned()]),
        };
        let (users, groups) = acl_columns(
            PrincipalKind::User,
            true,
            &user_column,
            &json!({}),
            &parsed,
            CHAT_SHARE_ACTIONS,
        );
        assert_eq!(users[principal.to_string()], json!(["read", "run"]));
        assert_eq!(users[other.to_string()], json!(["read"]));
        assert_eq!(groups, json!({}));

        let narrowed = ParsedMutation {
            kind: PrincipalKind::User,
            principal,
            actions: Some(vec!["run".to_owned()]),
        };
        let (users, _) = acl_columns(
            PrincipalKind::User,
            false,
            &users,
            &json!({}),
            &narrowed,
            CHAT_SHARE_ACTIONS,
        );
        assert_eq!(users[principal.to_string()], json!(["read"]));
    }

    #[test]
    fn resources_bind_facts_and_attachment_uses_the_parent_chat() {
        let org = Uuid::new_v4();
        let owner = Uuid::new_v4();
        let row = chat(owner, org, json!({}));
        let resource = row.resource(resources::CODER_CHAT);
        assert_eq!(resource.id, Some(row.id));
        assert_eq!(resource.owner, Some(owner));
        assert_eq!(resource.organization, Some(org));

        // A personal skill (no org, no ACL) keeps the facts absent rather
        // than inventing them.
        let skill = CoderRowFacts {
            id: Uuid::now_v7(),
            owner: Some(owner),
            organization: None,
            user_acl: json!({}),
            group_acl: json!({}),
        };
        let skill = skill.resource(resources::CODER_SKILL);
        assert_eq!(skill.organization, None);
        assert!(skill.acl.is_empty());

        // The attachment check answers at the attachment's id against the
        // parent chat's facts.
        let attachment = Uuid::now_v7();
        let derived = attachment_resource(
            attachment,
            &chat(
                owner,
                org,
                json!({
                    Uuid::new_v4().to_string(): ["read"]
                }),
            ),
        );
        assert_eq!(derived.resource_type, resources::CODER_ATTACHMENT);
        assert_eq!(derived.id, Some(attachment));
        assert_eq!(derived.owner, Some(owner));
        assert_eq!(derived.organization, Some(org));
    }
}
