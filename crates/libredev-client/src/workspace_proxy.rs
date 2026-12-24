//! Typed workspace-proxy administration endpoints.
//!
//! One lane-owned module for the `/workspaceproxies` management surface so
//! the endpoint file (`endpoints.rs`) stays free of proxy churn. The
//! `/workspaceproxies/me/*` registration plane is deliberately NOT here: it
//! authenticates with the proxy's own `ldv_px_` credential (the `edge run`
//! daemon's transport), never with a user token, and a user-token client
//! must not be able to reach it even by accident.
//!
//! The plaintext credential appears in exactly two responses: the create
//! response and a PATCH that requested `rotate_token`. Both carry it once;
//! rotation replaces the old credential in the same server-side transaction,
//! so after a successful rotate the old token fails immediately.

use crate::types::workspace_proxies::{
    CreateWorkspaceProxy, CreatedWorkspaceProxy, UpdateWorkspaceProxy, UpdatedWorkspaceProxy,
    WorkspaceProxiesResponse, WorkspaceProxy,
};
use crate::{Client, Result};

impl Client {
    /// The deployment inventory (`GET /workspaceproxies`).
    pub async fn workspace_proxies(&self) -> Result<Vec<WorkspaceProxy>> {
        Ok(self
            .get::<WorkspaceProxiesResponse>("/workspaceproxies", None::<()>)
            .await?
            .proxies)
    }

    /// One proxy addressed by UUID or case-insensitive name
    /// (`GET /workspaceproxies/{selector}`); unknown or ungranted is 404.
    pub async fn workspace_proxy(&self, selector: &str) -> Result<WorkspaceProxy> {
        self.get(
            &format!("/workspaceproxies/{}", encode(selector)),
            None::<()>,
        )
        .await
    }

    /// Mint a proxy and its one-time `ldv_px_` credential
    /// (`POST /workspaceproxies`). Keep `token` out of logs: it is never
    /// re-displayed and unrecoverable after this response.
    pub async fn create_workspace_proxy(
        &self,
        body: &CreateWorkspaceProxy,
    ) -> Result<CreatedWorkspaceProxy> {
        self.post("/workspaceproxies", body).await
    }

    /// Reviewed metadata update (`PATCH /workspaceproxies/{selector}`):
    /// absent fields keep their stored values and an empty body is a 400.
    /// Without `rotate_token` the decoded `token` is `None`.
    pub async fn update_workspace_proxy(
        &self,
        selector: &str,
        body: &UpdateWorkspaceProxy,
    ) -> Result<UpdatedWorkspaceProxy> {
        self.patch(&format!("/workspaceproxies/{}", encode(selector)), body)
            .await
    }

    /// Rotate the proxy's `ldv_px_` credential
    /// (`PATCH /workspaceproxies/{selector}` with `rotate_token: true`).
    /// On success the old token is dead and the returned `token` is the new
    /// one-time plaintext; it is present in no other response shape.
    pub async fn rotate_workspace_proxy_token(
        &self,
        selector: &str,
    ) -> Result<UpdatedWorkspaceProxy> {
        self.update_workspace_proxy(
            selector,
            &UpdateWorkspaceProxy {
                display_name: None,
                icon: None,
                wildcard_hostname: None,
                heartbeat_ttl_seconds: None,
                region_id: None,
                rotate_token: true,
            },
        )
        .await
    }

    /// Revoke a proxy: the row and its credential die together
    /// (`DELETE /workspaceproxies/{selector}`), returning the dead row.
    pub async fn delete_workspace_proxy(&self, selector: &str) -> Result<WorkspaceProxy> {
        self.json(
            reqwest::Method::DELETE,
            format!("/workspaceproxies/{}", encode(selector)),
            None::<()>,
            None,
        )
        .await
    }
}

/// Selectors are UUIDs or `[A-Za-z0-9._-]` names, but a caller passing a
/// crafted selector must never break out of the path segment.
fn encode(selector: &str) -> String {
    let mut out = String::with_capacity(selector.len());
    for byte in selector.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(char::from(byte));
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}
