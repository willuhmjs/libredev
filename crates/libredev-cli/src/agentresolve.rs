//! Shared workspace-agent resolution for SSH, TCP port forwarding, listening
//! ports, diagnostics, and support bundles.
//!
//! The server has never restricted these surfaces to root agents: the SSH
//! WebSocket authorizes whatever agent id it is given
//! (`crates/libredev-server/src/ssh.rs`) and port-share validation accepts any
//! live latest-build agent (`apps/store::agent_in_workspace`). The CLI used to
//! drop every agent with a non-empty `parent_id` before selection, so dev
//! container children could not be reached by name or id at all. This module
//! RETAINS all latest-build agents and uses `parent_id` for two things only:
//!
//! * the root-only default — with no explicit request `select_agent` chooses a
//!   single root exactly as before, children never hijack the default, and
//!   multiple roots stay an ambiguity error; support bundles deliberately use
//!   `first_root_agent` instead to preserve their historical first-root default;
//! * honest explanations — agent lists in every error annotate children with
//!   their parent so callers learn that children are selectable explicitly.
//!
//! The resolver never bypasses the server: it only picks which id to hand to
//! the authorized tunnel/share routes. Connect authorization, token scopes,
//! and template caps are enforced by the server on the request the selection
//! later makes, and a denial there surfaces verbatim to the caller.
//!
//! Joint contract for gate 70 (`configssh.rs`) and gates 71/72 CLI consumers:
//! `AgentCandidate` is the payload-agnostic agent shape — `{ id, name,
//! parent_id }`, `parent_id` `None` for roots (empty strings normalize to
//! `None`). `collect_agents` consumes build-resource rows
//! (`resources[].agents[]`, the same JSON the commands read); configssh may
//! reuse `collect_agents`/`select_agent` (or just `AgentCandidate`) once it
//! parses its payload, with no re-filtering. Diagnostics uses `select_agent`;
//! support bundles use it for explicit requests and `first_root_agent` only
//! for their legacy no-request default. The candidate shape is unchanged, so
//! gate-70 emission remains source-compatible.

use anyhow::{Result, anyhow, bail};
use serde_json::Value;

use crate::client::{ControlPlane, remote};
use crate::{Context, resolve_workspace_id};

/// One selectable agent from a workspace's latest build. Children (dev
/// container agents, `parent_id` set) are ordinary connect targets — the
/// CLI's job is to make them nameable, not to hide them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgentCandidate {
    /// Agent id as dialed (the WebSocket path segment).
    pub(crate) id: String,
    /// Agent name; falls back to the id when the projection carries none.
    pub(crate) name: String,
    /// Parent agent id; `None` for a root agent. An empty-string parent
    /// (older projections) normalizes to `None` exactly like the old filter.
    pub(crate) parent_id: Option<String>,
}

impl AgentCandidate {
    /// True when the agent has no parent (a top-level build agent).
    #[must_use]
    pub(crate) fn is_root(&self) -> bool {
        self.parent_id.is_none()
    }

    /// True for a dev container child (`parent_id` set).
    #[must_use]
    pub(crate) fn is_child(&self) -> bool {
        !self.is_root()
    }
}

/// Flatten `resources[].agents[]` into selectable candidates, RETAINING
/// children. Rows without a non-blank id are skipped — without an id nothing
/// can be dialed, and the previous callers could not select them either.
/// A malformed non-string/non-null `parent_id` is skipped too: guessing that
/// it is a root could incorrectly make a child hijack a root-only default.
/// A missing or malformed name falls back to the usable id.
pub(crate) fn collect_agents(rows: &[Value]) -> Vec<AgentCandidate> {
    rows.iter()
        .flat_map(|resource| {
            resource
                .get("agents")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .filter_map(|agent| {
            let id = agent
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| !id.trim().is_empty())?;
            let parent_id = match agent.get("parent_id") {
                None | Some(Value::Null) => None,
                Some(Value::String(parent)) if parent.is_empty() => None,
                Some(Value::String(parent)) => Some(parent.as_str().to_owned()),
                Some(_) => return None,
            };
            let name = agent
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())
                .unwrap_or(id);
            Some(AgentCandidate {
                id: id.to_owned(),
                name: name.to_owned(),
                parent_id,
            })
        })
        .collect()
}

/// Render one candidate as `name` or `name (under parent)`. The parent name
/// is looked up in the full latest-build set `agents`, falling back to the
/// raw parent id when the parent is gone (a pruned build, an orphan row).
fn describe_agent(agents: &[AgentCandidate], agent: &AgentCandidate) -> String {
    match &agent.parent_id {
        None => agent.name.clone(),
        Some(parent) => {
            let parent = agents
                .iter()
                .find(|candidate| candidate.id == *parent)
                .map_or(parent.as_str(), |candidate| candidate.name.as_str());
            format!("{} (under {parent})", agent.name)
        }
    }
}

/// Render candidates for error messages, annotating each child with its
/// parent (`child (under main)`) so the list doubles as the explanation of
/// why children need to be named explicitly.
pub(crate) fn describe_agents(agents: &[AgentCandidate]) -> String {
    if agents.is_empty() {
        return "none".to_owned();
    }
    agents
        .iter()
        .map(|agent| describe_agent(agents, agent))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Pick one agent out of the retained latest-build list.
///
/// * `requested` — an explicit name or id. An id match wins outright;
///   otherwise exactly one name match is required. Unknown references and
///   duplicate names are honest not-found / ambiguous errors that list every
///   agent (children annotated, ids quoted for the ambiguous ones).
/// * No request — the root-only default is preserved: one root wins (even
///   when children exist), multiple roots stay the ambiguity error, and a
///   child is never picked implicitly.
///
/// `specify_hint` names the caller's disambiguation syntax so each command
/// keeps its own help text ("pass --agent", "owner/workspace.agent", …).
pub(crate) fn select_agent<'a>(
    agents: &'a [AgentCandidate],
    requested: Option<&str>,
    workspace: &str,
    specify_hint: &str,
) -> Result<&'a AgentCandidate> {
    if agents.is_empty() {
        bail!("workspace {workspace} has no agents in its latest build");
    }
    if let Some(requested) = requested {
        let by_id: Vec<&AgentCandidate> =
            agents.iter().filter(|agent| agent.id == requested).collect();
        let matches: Vec<&AgentCandidate> = if by_id.is_empty() {
            agents
                .iter()
                .filter(|agent| agent.name == requested)
                .collect()
        } else {
            by_id
        };
        return match matches.as_slice() {
            [] => Err(anyhow!(
                "unknown agent {requested:?} for workspace {workspace}; available agents: {}",
                describe_agents(agents)
            )),
            [agent] => Ok(*agent),
            duplicates => Err(anyhow!(
                "agent {requested:?} is ambiguous for workspace {workspace}; select it by id ({})",
                duplicates
                    .iter()
                    .map(|agent| agent.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        };
    }
    let roots: Vec<&AgentCandidate> = agents.iter().filter(|agent| agent.is_root()).collect();
    let children: Vec<&AgentCandidate> = agents.iter().filter(|agent| agent.is_child()).collect();
    let children_hint = if children.is_empty() {
        String::new()
    } else {
        format!(
            " (child agents {} are selectable explicitly)",
            children
                .iter()
                .map(|child| describe_agent(agents, child))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    match roots.as_slice() {
        [root] => Ok(*root),
        [] => Err(anyhow!(
            "workspace {workspace} has no root agents in its latest build; child agents ({}) \
             need an explicit selection ({specify_hint})",
            describe_agents(agents)
        )),
        roots => Err(anyhow!(
            "workspace {workspace} has multiple root agents ({}); {specify_hint}{}",
            roots
                .iter()
                .map(|root| describe_agent(agents, root))
                .collect::<Vec<_>>()
                .join(", "),
            children_hint
        )),
    }
}

/// Deliberate root-only default for surfaces whose legacy behavior is
/// "choose the first root" rather than "require one unambiguous root".
/// Support bundles use this so adding children — or another root — never
/// changes the no-request selection and never introduces a new ambiguity
/// error. Explicit requests must still use [`select_agent`].
pub(crate) fn first_root_agent<'a>(agents: &'a [AgentCandidate]) -> Option<&'a AgentCandidate> {
    agents.iter().find(|agent| agent.is_root())
}

/// Fan out workspace → latest build → resources and RETAIN every agent of
/// that build (dev container children included). A workspace without a
/// latest build (stopped before its first start, deleted, or never built)
/// errors honestly instead of falling back to an older build, matching the
/// per-command fan-out this replaced.
pub(crate) async fn latest_build_agents(
    cp: &dyn ControlPlane,
    ctx: &Context,
    workspace: &str,
) -> Result<Vec<AgentCandidate>> {
    let workspace_id = resolve_workspace_id(cp, ctx, workspace).await?;
    let workspace_body = remote(
        cp,
        ctx,
        "GET",
        &format!("/api/v1/workspaces/{workspace_id}"),
        None,
    )
    .await?;
    let build_id = workspace_body
        .get("latest_build")
        .and_then(|build| build.get("id"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("workspace {workspace} has no latest build"))?;
    let resources = remote(
        cp,
        ctx,
        "GET",
        &format!("/api/v1/builds/{build_id}/resources"),
        None,
    )
    .await?;
    let rows = resources
        .as_array()
        .or_else(|| resources.get("resources").and_then(Value::as_array))
        .or_else(|| resources.get("items").and_then(Value::as_array))
        .ok_or_else(|| anyhow!("malformed build resources response: expected an array"))?;
    Ok(collect_agents(rows))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn rows() -> Vec<Value> {
        vec![json!({
            "agents": [
                {"id": "agent-main", "name": "main", "parent_id": null},
                {"id": "agent-worker", "name": "worker", "parent_id": ""},
                {"id": "agent-child", "name": "db", "parent_id": "agent-main"},
            ]
        })]
    }

    #[test]
    fn collects_all_agents_and_normalizes_root_parent_ids() {
        let agents = collect_agents(&rows());
        assert_eq!(agents.len(), 3, "children must be retained");
        assert!(agents[0].is_root(), "null parent is a root");
        assert!(agents[1].is_root(), "empty-string parent is a root");
        assert!(agents[2].is_child());
        assert_eq!(agents[2].parent_id.as_deref(), Some("agent-main"));
    }

    #[test]
    fn collect_skips_idless_rows_and_falls_back_to_the_id_name() {
        let rows = vec![json!({"agents": [
            {"name": "nameless"},
            {"id": "", "name": "empty-id"},
            {"id": "   ", "name": "blank-id"},
            {"id": 42, "name": "numeric-id"},
            {"id": "bad-parent", "name": "bad-parent", "parent_id": 42},
            {"id": "agent-x", "parent_id": null},
        ]})];
        let agents = collect_agents(&rows);
        assert_eq!(agents, vec![AgentCandidate {
            id: "agent-x".to_owned(),
            name: "agent-x".to_owned(),
            parent_id: None,
        }]);
    }

    #[test]
    fn describe_annotates_children_with_their_parent() {
        let agents = collect_agents(&rows());
        assert_eq!(
            describe_agents(&agents),
            "main, worker, db (under main)",
            "children must read as selectable, with their parent named"
        );
        // An orphan child (parent outside the list) still shows its parent id.
        let orphans = vec![AgentCandidate {
            id: "c".to_owned(),
            name: "orphan".to_owned(),
            parent_id: Some("gone".to_owned()),
        }];
        assert_eq!(describe_agents(&orphans), "orphan (under gone)");
        assert_eq!(describe_agents(&[]), "none");
    }

    #[test]
    fn explicit_child_selection_works_by_name_and_by_id() {
        let agents = collect_agents(&rows());
        let by_name = select_agent(&agents, Some("db"), "alice/dev", "pass --agent").unwrap();
        assert_eq!(by_name.id, "agent-child");
        let by_id =
            select_agent(&agents, Some("agent-child"), "alice/dev", "pass --agent").unwrap();
        assert_eq!(by_id.name.as_str(), "db");
        assert!(by_id.is_child());
    }

    #[test]
    fn explicit_id_beats_a_name_collision() {
        let agents = vec![
            AgentCandidate {
                id: "first".to_owned(),
                name: "weird".to_owned(),
                parent_id: None,
            },
            AgentCandidate {
                id: "weird".to_owned(),
                name: "second".to_owned(),
                parent_id: None,
            },
        ];
        let selected = select_agent(&agents, Some("weird"), "alice/dev", "pass --agent").unwrap();
        assert_eq!(selected.id, "weird", "ids are exact and win");
    }

    #[test]
    fn missing_agent_errors_honestly_with_parent_annotated_options() {
        let agents = collect_agents(&rows());
        let error = select_agent(&agents, Some("nope"), "alice/dev", "pass --agent")
            .expect_err("unknown agents must not fall back to a default");
        assert!(error.to_string().contains("unknown agent"), "{error}");
        assert!(
            error.to_string().contains("db (under main)"),
            "the suggestion list must show children as selectable: {error}"
        );
    }

    #[test]
    fn duplicate_names_stay_ambiguous_and_quote_the_ids() {
        let agents = vec![
            AgentCandidate {
                id: "one".to_owned(),
                name: "db".to_owned(),
                parent_id: None,
            },
            AgentCandidate {
                id: "two".to_owned(),
                name: "db".to_owned(),
                parent_id: Some("one".to_owned()),
            },
        ];
        let error = select_agent(&agents, Some("db"), "alice/dev", "pass --agent")
            .expect_err("duplicate names must not resolve silently");
        assert!(error.to_string().contains("ambiguous"), "{error}");
        assert!(error.to_string().contains("one, two"), "{error}");
    }

    #[test]
    fn root_only_default_is_preserved_when_children_exist() {
        let agents = vec![
            AgentCandidate {
                id: "agent-main".to_owned(),
                name: "main".to_owned(),
                parent_id: None,
            },
            AgentCandidate {
                id: "agent-child".to_owned(),
                name: "db".to_owned(),
                parent_id: Some("agent-main".to_owned()),
            },
        ];
        let selected = select_agent(&agents, None, "alice/dev", "pass --agent").unwrap();
        assert_eq!(selected.id, "agent-main", "the single root keeps the default");
    }

    #[test]
    fn first_root_helper_preserves_the_support_bundle_default() {
        let agents = vec![
            AgentCandidate {
                id: "root-one".to_owned(),
                name: "one".to_owned(),
                parent_id: None,
            },
            AgentCandidate {
                id: "root-two".to_owned(),
                name: "two".to_owned(),
                parent_id: None,
            },
            AgentCandidate {
                id: "child".to_owned(),
                name: "child".to_owned(),
                parent_id: Some("root-one".to_owned()),
            },
        ];
        assert_eq!(
            first_root_agent(&agents).map(|agent| agent.id.as_str()),
            Some("root-one"),
            "children and additional roots must not change the first-root default"
        );
        assert_eq!(first_root_agent(&agents[2..]), None);
    }

    #[test]
    fn multiple_roots_stay_ambiguous_and_mention_children() {
        let agents = collect_agents(&rows());
        let error = select_agent(&agents, None, "alice/dev", "pass --agent")
            .expect_err("multiple roots must never guess");
        let message = error.to_string();
        assert!(message.contains("multiple root agents"), "{message}");
        assert!(
            message.contains("db (under main) are selectable explicitly"),
            "the ambiguity must teach that children are also nameable: {message}"
        );
        assert!(message.contains("pass --agent"), "the caller's hint is kept: {message}");
    }

    #[test]
    fn children_are_never_picked_without_an_explicit_request() {
        let agents = vec![AgentCandidate {
            id: "agent-child".to_owned(),
            name: "db".to_owned(),
            parent_id: Some("gone".to_owned()),
        }];
        let error = select_agent(&agents, None, "alice/dev", "pass --agent")
            .expect_err("an only-child must not hijack the default");
        let message = error.to_string();
        assert!(message.contains("no root agents"), "{message}");
        assert!(message.contains("db (under gone)"), "{message}");
    }

    #[test]
    fn latest_build_without_agents_is_honest() {
        let error =
            select_agent(&[], None, "alice/dev", "pass --agent").expect_err("empty is an error");
        assert!(
            error
                .to_string()
                .contains("has no agents in its latest build"),
            "{error}"
        );
    }
}
