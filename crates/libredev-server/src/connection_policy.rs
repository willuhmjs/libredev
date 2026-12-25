//! Browser-only workspace-connection policy.
//!
//! Two stacked settings refuse NON-BROWSER connections to workspaces:
//!
//! - the deployment-wide `browser_only` configuration
//!   (`libredev-config`, flag `--browser-only` / env `LIBREDEV_BROWSER_ONLY`);
//! - the per-template `templates.browser_only` column (migration 0061), read
//!   live from the agent-to-template join so a saved change applies to
//!   EXISTING workspaces at their next connection attempt.
//!
//! Either one refusing is enough (`deployment || template`). A request is
//! BROWSER when it authenticated with the dashboard session cookie
//! ([`crate::authn::AuthContext::is_browser_session`]): browsers attach the
//! cookie automatically to same-origin HTTP and WebSocket traffic, while
//! CLIs, IDE integrations, and scripts present bearer tokens, the token echo
//! header, or a query token. Cookie-session app dials, the dashboard
//! terminal, and every other browser dashboard surface therefore keep
//! working untouched — that is why this policy is enforced at the
//! connection-boundary routes (SSH tunnel, TCP port forward, terminal
//! ticket issuance) instead of blanket-gating the shared `connection:use`
//! scope.
//!
//! Refusals are `403` with the reference wording
//! ("Non-browser connections are disabled for this template."). The setting
//! is deployment policy, not user-visible data: the template lookup runs
//! with the pool directly, independent of the caller's template read
//! permissions. Unknown/unloaded agents never produce a policy refusal here
//! — the calling route's own authorization keeps its existing
//! existence-hiding posture.

use uuid::Uuid;

use crate::{
    ApiError, AppState,
    agents::load_agent_context,
    authn::AuthContext,
};

/// Refusal detail for a template-scoped browser-only policy.
pub(crate) const TEMPLATE_BROWSER_ONLY_DETAIL: &str =
    "Non-browser connections are disabled for this template.";

/// Refusal detail for the deployment-wide browser-only policy.
pub(crate) const DEPLOYMENT_BROWSER_ONLY_DETAIL: &str =
    "Non-browser connections are disabled for this deployment.";

/// Whether the deployment-wide setting refuses non-browser connections.
/// Browser dashboard traffic is unaffected either way.
#[must_use]
pub(crate) fn deployment_refuses_non_browser(state: &AppState) -> bool {
    state.config.browser_only
}

/// The combined connection posture for one agent: the deployment-wide flag
/// OR the agent's template `browser_only` column (the template flag applies
/// to workspaces built from that template on top of the deployment flag).
/// Without a database only the deployment flag can be set; an agent row
/// that does not resolve reports its template as unrestricted so the
/// caller's own authorization surfaces answer with their normal posture.
pub(crate) async fn agent_connections_are_browser_only(
    state: &AppState,
    agent_id: Uuid,
) -> Result<bool, ApiError> {
    if deployment_refuses_non_browser(state) {
        return Ok(true);
    }
    let Some(pool) = state.db.as_ref() else {
        return Ok(false);
    };
    Ok(load_agent_context(pool, agent_id)
        .await?
        .is_some_and(|context| context.template_browser_only))
}

/// Refuse a NON-BROWSER connection to `agent_id` when either browser-only
/// setting applies. Browser cookie sessions always pass. Callers place this
/// after the route's own authorization (so unauthorized/unknown agents keep
/// their existing 403/404 answers) and before any upgrade, permit, or dial.
pub(crate) async fn refuse_non_browser(
    state: &AppState,
    auth: &AuthContext,
    agent_id: Uuid,
) -> Result<(), ApiError> {
    if auth.is_browser_session() {
        return Ok(());
    }
    if deployment_refuses_non_browser(state) {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "Workspace connection refused.",
        )
        .with_detail(DEPLOYMENT_BROWSER_ONLY_DETAIL)
        .with_validation("browser_only", "deployment setting")));
    }
    if agent_connections_are_browser_only(state, agent_id).await? {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "Workspace connection refused.",
        )
        .with_detail(TEMPLATE_BROWSER_ONLY_DETAIL)
        .with_validation("browser_only", "template setting")));
    }
    Ok(())
}
