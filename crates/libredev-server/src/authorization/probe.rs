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
/// (`workspaces`, `templates`). Deleted rows are invisible; every other
/// resource type returns `Ok(None)` until its owning lane extends this
/// probe or registers its own implementation.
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
            .try_get::<Uuid, _>("owner")
            .map_err(|error| ProbeError(error.to_string()))?;
        let organization = row
            .try_get::<Uuid, _>("organization")
            .map_err(|error| ProbeError(error.to_string()))?;
        let user_acl = row
            .try_get::<serde_json::Value, _>("user_acl")
            .map_err(|error| ProbeError(error.to_string()))?;
        let group_acl = row
            .try_get::<serde_json::Value, _>("group_acl")
            .map_err(|error| ProbeError(error.to_string()))?;
        Ok(Some(ResourceFacts {
            owner: Some(owner),
            organization: Some(organization),
            acl: Acl::from_columns(&user_acl, &group_acl),
        }))
    }
}
