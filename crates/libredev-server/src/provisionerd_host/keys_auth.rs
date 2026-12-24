//! Database-backed [`AuthProvider`] for scoped provisioner keys.
//!
//! This is the seam [`PskHostAuth::with_fallback`] documented as pending:
//! an `ldv_pr_<id12>_<secret43>` token whose id12 part matches a
//! `provisioner_keys.token_id` row resolves to [`TokenFlavor::Scoped`] when
//! the secret verifies against the row's `hashed_secret` bytes (the same
//! seq-prefixed HMAC keyring form `api_keys.hashed_secret` uses, spec 35
//! section 3.1). Everything about the identity comes from the row, never
//! from the daemon's declaration: organization, the fixed tag restrictions,
//! and the key id that `provisioners.key_id` records.
//!
//! Revocation is row deletion. [`crate::provisionerd_host`] re-resolves the
//! token on every RPC, and the store re-checks the row's existence at claim
//! time (`PgStore::key_is_live`, `FOR KEY SHARE`), so a deleted key stops
//! new handshakes immediately and in-flight daemons at their next RPC or
//! claim inside the 60s heartbeat budget (0001 decision F2).
//!
//! Keys whose rows predate `token_id` (NULL) cannot authenticate — there is
//! no verifiable pairing — and fail closed like any unknown token.

use std::sync::Arc;

use async_trait::async_trait;
use libredev_provisionerd::auth::{AuthProvider, RawToken, TokenFlavor};
use libredev_provisionerd::tags::{OWNER_TAG, SCOPE_TAG, Tags};
use sqlx::Row as _;
use tracing::warn;

use crate::authn::tokens::TokenHasher;

/// Resolves `ldv_pr_` tokens against the `provisioner_keys` table.
pub struct ScopedKeyAuth {
    pool: sqlx::PgPool,
    tokens: Arc<TokenHasher>,
}

impl ScopedKeyAuth {
    #[must_use]
    pub fn new(pool: sqlx::PgPool, tokens: Arc<TokenHasher>) -> Self {
        Self { pool, tokens }
    }
}

#[async_trait]
impl AuthProvider for ScopedKeyAuth {
    async fn resolve(&self, token: &RawToken) -> Option<TokenFlavor> {
        let row = match sqlx::query(
            "SELECT id, organization_id, hashed_secret, tags \
             FROM provisioner_keys WHERE token_id = $1",
        )
        .bind(&token.id)
        .fetch_optional(&self.pool)
        .await
        {
            Ok(row) => row,
            Err(error) => {
                // Fail closed: a database that cannot answer is not proof
                // of anything, and the daemon will retry on its own clock.
                warn!(%error, token = %token.redacted(), "provisioner key lookup failed");
                return None;
            }
        };
        let row = row?;
        let hashed_secret: &[u8] = row.get("hashed_secret");
        if !self.tokens.verify_bytes(&token.secret, hashed_secret) {
            warn!(token = %token.redacted(), "provisioner key secret did not verify");
            return None;
        }
        let id: uuid::Uuid = row.get("id");
        let organization_id: uuid::Uuid = row.get("organization_id");
        let stored: serde_json::Value = row.get("tags");
        Some(TokenFlavor::Scoped {
            organization_id: organization_id.to_string(),
            key_id: id.to_string(),
            // The key row names the credential, not the daemon: daemons
            // keep declaring their own name unless a future binding column
            // says otherwise.
            name: None,
            fixed_tags: key_tags(stored),
        })
    }
}

/// Decode the row's tag document into the fixed restriction set. Reserved
/// `scope`/`owner` entries are operator typos at best and spoofing attempts
/// at worst: the handshake layer re-normalizes them from the token flavor
/// itself, so they are stripped here rather than trusted.
fn key_tags(value: serde_json::Value) -> Tags {
    let mut tags: Tags = match serde_json::from_value(value) {
        Ok(tags) => tags,
        Err(error) => {
            warn!(%error, "provisioner key tags are not a string map; enforcing no tag restrictions is not safe, failing closed");
            // Returning {} here would *widen* the key's reach on a corrupt
            // row, so signal the failure by keeping the restrictions of an
            // unparseable document impossible to satisfy instead: a
            // dedicated reserved marker the handshake normalize rejects.
            let mut poisoned = Tags::new();
            poisoned.insert(SCOPE_TAG.to_string(), "invalid".to_string());
            return poisoned;
        }
    };
    tags.remove(SCOPE_TAG);
    tags.remove(OWNER_TAG);
    tags
}
