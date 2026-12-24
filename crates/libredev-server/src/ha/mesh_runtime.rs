//! Leader-swappable mesh dial transport (HA lane).
//!
//! The terminal (`PtyDial`) and app (`AppDialBackend`) transports are
//! installed into `AppState` once at boot, but the mesh dial node that backs
//! them is leader-only: all replicas share the same deployment mesh identity
//! (`mesh_server_node_id(root)` is deterministic), so a dial node joining on
//! every replica would collide with the leader's on the mesh. These slots
//! let boot wire the honest *unavailable* transports immediately and let the
//! HA leader task hot-swap the real ones in on election win (and back out on
//! loss), without other lanes' call sites knowing anything changed.
//!
//! While a follower holds no slot, its routes keep the same honest refusal
//! as a mesh-disabled deployment (`UnavailablePtyDial` /
//! `UnavailableAppDialBackend`): terminal/app requests served by a follower
//! fail closed rather than dialing with a colliding identity. Deployments
//! fronted by a load balancer reach the leader for mesh dials the same way
//! they reach it for any leader-only work; this is documented in the HA lane
//! report as the lift path for follower-served dials (per-replica dial
//! identity).

use std::sync::Arc;
use std::sync::RwLock;

use async_trait::async_trait;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::agents::debug_proxy::{AgentLocalApiDial, DuplexStream, UnwiredAgentLocalApiDial};
use crate::apps::{AppDialBackend, UnavailableAppDialBackend};
use crate::authn::store::UserRecord;
use crate::terminal::{PtyConnection, PtyDial, PtyDialError, UnavailablePtyDial};
use libredev_mesh::dial::{DialError, MeshStream};

/// The leader-only dial transport slots, shared between the HA leader task
/// (writer) and the router state (readers).
#[derive(Default)]
pub struct MeshRuntime {
    pty: RwLock<Option<Arc<dyn PtyDial>>>,
    app: RwLock<Option<Arc<dyn AppDialBackend>>>,
    agent_local: RwLock<Option<Arc<dyn AgentLocalApiDial>>>,
    dial_node_task: RwLock<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for MeshRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MeshRuntime")
            .field("serving", &self.is_serving())
            .finish_non_exhaustive()
    }
}

impl MeshRuntime {
    /// Empty runtime: every dial answers the honest unavailable refusal.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Install the leader transport: the terminal/app dial backends built
    /// from the joined dial node, plus the node's driver task (aborted on
    /// [`Self::clear`]).
    pub fn install(
        &self,
        pty: Arc<dyn PtyDial>,
        app: Arc<dyn AppDialBackend>,
        agent_local: Arc<dyn AgentLocalApiDial>,
        dial_node_task: JoinHandle<()>,
    ) {
        if let Ok(mut slot) = self.pty.write() {
            *slot = Some(pty);
        }
        if let Ok(mut slot) = self.app.write() {
            *slot = Some(app);
        }
        if let Ok(mut slot) = self.agent_local.write() {
            *slot = Some(agent_local);
        }
        if let Ok(mut task) = self.dial_node_task.write() {
            *task = Some(dial_node_task);
        }
    }

    /// Drop the leader transport (election loss / shutdown): aborts the dial
    /// node task so a former leader stops participating on the mesh.
    pub async fn clear(&self) {
        if let Ok(mut slot) = self.pty.write() {
            *slot = None;
        }
        if let Ok(mut slot) = self.app.write() {
            *slot = None;
        }
        if let Ok(mut slot) = self.agent_local.write() {
            *slot = None;
        }
        let task = self
            .dial_node_task
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
    }

    /// Whether this replica is currently serving mesh dials (leader with a
    /// joined node).
    #[must_use]
    pub fn is_serving(&self) -> bool {
        self.pty.read().is_ok_and(|slot| slot.is_some())
    }
}

/// `AppState` terminal transport that follows [`MeshRuntime`]: delegates to
/// the installed [`crate::terminal_mesh::MeshPtyDial`] while this replica
/// leads, refuses honestly otherwise.
#[derive(Debug, Clone)]
pub struct RuntimePtyDial(Arc<MeshRuntime>);

impl RuntimePtyDial {
    /// Wrap the deployment runtime.
    #[must_use]
    pub const fn new(runtime: Arc<MeshRuntime>) -> Self {
        Self(runtime)
    }
}

#[async_trait]
impl PtyDial for RuntimePtyDial {
    async fn dial(&self, agent_id: Uuid) -> Result<PtyConnection, PtyDialError> {
        match self.0.pty.read().map(|slot| slot.clone()).ok().flatten() {
            Some(dial) => dial.dial(agent_id).await,
            None => UnavailablePtyDial.dial(agent_id).await,
        }
    }
}

/// `AppState` app transport that follows [`MeshRuntime`].
#[derive(Debug, Clone)]
pub struct RuntimeAppDial(Arc<MeshRuntime>);

impl RuntimeAppDial {
    /// Wrap the deployment runtime.
    #[must_use]
    pub const fn new(runtime: Arc<MeshRuntime>) -> Self {
        Self(runtime)
    }
}

#[async_trait]
impl AppDialBackend for RuntimeAppDial {
    async fn dial_upstream(&self, agent_id: Uuid, service: &str) -> Result<MeshStream, DialError> {
        match self.0.app.read().map(|slot| slot.clone()).ok().flatten() {
            Some(backend) => backend.dial_upstream(agent_id, service).await,
            None => {
                UnavailableAppDialBackend
                    .dial_upstream(agent_id, service)
                    .await
            }
        }
    }

    async fn dial_upstream_for_user(
        &self,
        user: &UserRecord,
        token_scope: Option<crate::authorization::model::Scope>,
        workspace_id: Uuid,
        agent_id: Uuid,
        service: &str,
    ) -> Result<MeshStream, DialError> {
        match self.0.app.read().map(|slot| slot.clone()).ok().flatten() {
            Some(backend) => {
                backend
                    .dial_upstream_for_user(user, token_scope, workspace_id, agent_id, service)
                    .await
            }
            None => {
                UnavailableAppDialBackend
                    .dial_upstream_for_user(user, token_scope, workspace_id, agent_id, service)
                    .await
            }
        }
    }
}

/// Agent-local API transport that follows the same leader-only mesh runtime.
/// Followers and leader-loss windows retain the honest unwired `503` behavior.
#[derive(Debug, Clone)]
pub struct RuntimeAgentLocalApiDial(Arc<MeshRuntime>);

impl RuntimeAgentLocalApiDial {
    #[must_use]
    pub const fn new(runtime: Arc<MeshRuntime>) -> Self {
        Self(runtime)
    }
}

#[async_trait]
impl AgentLocalApiDial for RuntimeAgentLocalApiDial {
    async fn dial_local_api(
        &self,
        user: &UserRecord,
        token_scope: Option<crate::authorization::model::Scope>,
        workspace_id: Uuid,
        agent_id: Uuid,
    ) -> Result<Box<dyn DuplexStream>, DialError> {
        let backend = self
            .0
            .agent_local
            .read()
            .map(|slot| slot.clone())
            .ok()
            .flatten();
        match backend {
            Some(backend) => backend
                .dial_local_api(user, token_scope, workspace_id, agent_id)
                .await,
            None => {
                UnwiredAgentLocalApiDial
                    .dial_local_api(user, token_scope, workspace_id, agent_id)
                    .await
            }
        }
    }
}
