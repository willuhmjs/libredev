//! Resource fact resolution for the `authorization/check` endpoint.
//!
//! Checking an action against a specific resource id needs the resource's
//! owner and organization. This module defines the lookup seam; the handler
//! lane that owns each domain table wires a probe for its type. Until then
//! id-bearing checks fail closed: no facts, no allow.

use async_trait::async_trait;
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use crate::authorization::model::Acl;

/// Owner/org/ACL facts for one resource row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceFacts {
    pub owner: Option<Uuid>,
    pub organization: Option<Uuid>,
    pub acl: Acl,
}

/// Minimal probe failure surface (database availability).
#[derive(Debug, thiserror::Error)]
#[error("resource probe failed: {0}")]
pub struct ProbeError(String);

/// Resolves `(resource_type, id)` to facts. Implementations must return
/// `Ok(None)` for unknown rows or unsupported types; the caller then denies.
#[async_trait]
pub trait ResourceProbe: Send + Sync + 'static {
    async fn probe(
        &self,
        resource_type: &str,
        id: Uuid,
    ) -> Result<Option<ResourceFacts>, ProbeError>;
}

/// Fail-closed default: knows no resources.
#[derive(Debug, Default)]
pub struct NoResourceProbe;

#[async_trait]
impl ResourceProbe for NoResourceProbe {
    async fn probe(
        &self,
        _resource_type: &str,
        _id: Uuid,
    ) -> Result<Option<ResourceFacts>, ProbeError> {
        Ok(None)
    }
}

/// Reads facts from the baseline tables whose columns already exist
/// (`workspaces`, `templates`) and the coder-agents vertical tables
/// (`coder_chats`, `coder_attachments`, `ai_providers`, `mcp_servers`,
/// `organization_skills` / `user_skills`). Deleted rows are invisible;
/// every other resource type returns `Ok(None)` until its owning lane
/// extends this probe or registers its own implementation.
#[derive(Debug, Clone)]
pub struct SqlResourceProbe {
    db: PgPool,
}

impl SqlResourceProbe {
    #[must_use]
    pub fn new(db: PgPool) -> Self {
        Self { db }
    }
}

#[async_trait]
impl ResourceProbe for SqlResourceProbe {
    async fn probe(
        &self,
        resource_type: &str,
        id: Uuid,
    ) -> Result<Option<ResourceFacts>, ProbeError> {
        let sql = match resource_type {
            crate::authorization::model::resources::WORKSPACE => {
                "SELECT owner_id AS owner, organization_id AS organization,
                        user_acl, group_acl
                 FROM workspaces WHERE id = $1 AND deleted_at IS NULL"
            }
            crate::authorization::model::resources::TEMPLATE => {
                "SELECT created_by AS owner, organization_id AS organization,
                        user_acl, group_acl
                 FROM templates WHERE id = $1 AND deleted_at IS NULL"
            }
            crate::authorization::model::resources::CODER_CHAT => {
                "SELECT owner_id AS owner, organization_id AS organization,
                        user_acl, group_acl
                 FROM coder_chats WHERE id = $1 AND deleted_at IS NULL"
            }
            // Attachments carry no independent ACL: the parent chat's
            // owner/org/ACL rows are the authoritative facts, and a
            // missing or soft-deleted parent yields no row (deny).
            crate::authorization::model::resources::CODER_ATTACHMENT => {
                "SELECT c.owner_id AS owner, c.organization_id AS organization,
                        c.user_acl, c.group_acl
                 FROM coder_attachments a
                 JOIN coder_chats c ON c.id = a.chat_id AND c.deleted_at IS NULL
                 WHERE a.id = $1 AND a.deleted_at IS NULL"
            }
            crate::authorization::model::resources::AI_PROVIDER => {
                "SELECT owner_id AS owner, organization_id AS organization,
                        user_acl, group_acl
                 FROM ai_providers WHERE id = $1 AND deleted_at IS NULL"
            }
            crate::authorization::model::resources::MCP_SERVER => {
                "SELECT owner_id AS owner, organization_id AS organization,
                        user_acl, group_acl
                 FROM mcp_servers WHERE id = $1 AND deleted_at IS NULL"
            }
            // A skill id may name a personal row (owner is the user, no
            // organization, no ACL — sharing is by content copy, not ACL)
            // or an organization row (full owner/org/ACL facts).
            crate::authorization::model::resources::CODER_SKILL => {
                "SELECT owner_id AS owner, organization_id AS organization,
                        user_acl, group_acl
                 FROM organization_skills WHERE id = $1 AND deleted_at IS NULL
                 UNION ALL
                 SELECT user_id AS owner, NULL AS organization,
                        '{}'::jsonb AS user_acl, '{}'::jsonb AS group_acl
                 FROM user_skills WHERE id = $1 AND deleted_at IS NULL"
            }
            _ => return Ok(None),
        };
        let row = sqlx::query(sql)
            .bind(id)
            .fetch_optional(&self.db)
            .await
            .map_err(|error| ProbeError(error.to_string()))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let owner = row
            .try_get::<Option<Uuid>, _>("owner")
            .map_err(|error| ProbeError(error.to_string()))?;
        let organization = row
            .try_get::<Option<Uuid>, _>("organization")
            .map_err(|error| ProbeError(error.to_string()))?;
        let user_acl = row
            .try_get::<serde_json::Value, _>("user_acl")
            .map_err(|error| ProbeError(error.to_string()))?;
        let group_acl = row
            .try_get::<serde_json::Value, _>("group_acl")
            .map_err(|error| ProbeError(error.to_string()))?;
        Ok(Some(ResourceFacts {
            owner,
            organization,
            acl: Acl::from_columns(&user_acl, &group_acl),
        }))
    }
}
