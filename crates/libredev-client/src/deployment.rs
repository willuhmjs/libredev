//! Deployment statistics and SSH discovery endpoints.

use crate::endpoints::ListQuery;
use crate::types::deployment::{DeploymentStats, SshConfigResponse};
use crate::{Client, Result};

impl Client {
    /// Authorization-scoped deployment statistics (`GET /deployment/stats`).
    /// Missing telemetry is represented by null fields and degradation
    /// metadata rather than synthetic zeroes.
    pub async fn deployment_stats(&self) -> Result<DeploymentStats> {
        self.get("/deployment/stats", None::<ListQuery>).await
    }

    /// Server-driven SSH hostname and option settings
    /// (`GET /deployment/ssh`). Clients must validate and filter the returned
    /// options before writing a local SSH configuration.
    pub async fn deployment_ssh_config(&self) -> Result<SshConfigResponse> {
        self.get("/deployment/ssh", None::<ListQuery>).await
    }

    /// Alias using the reference SDK's operation name.
    pub async fn ssh_configuration(&self) -> Result<SshConfigResponse> {
        self.deployment_ssh_config().await
    }
}
