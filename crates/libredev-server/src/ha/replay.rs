//! Shared one-time-use token ledger (`token_replay_state`, migration 0039).
//!
//! Dial grants, relay tokens, and app sign-in exchanges each carry a
//! single-use `jti`. Per-process replay sets cannot see other replicas: the
//! same token replayed against replica B after replica A consumed it would be
//! accepted. The ledger fixes exactly that - a claim is
//! `INSERT ... ON CONFLICT DO NOTHING` on the `(namespace, jti)` primary key,
//! and exactly one replica wins globally. App sign-in uses the separate
//! `app-signin` namespace so it can never be confused with dial or relay use.
//!
//! Callers keep their local sets as the fast path (no round-trip on the hot
//! verify path's first sight); the ledger is the cross-replica authority the
//! responder consults alongside it. Rows live until `expires_at`: after a
//! token's own expiry (+ verifier skew) a replay is already refused on
//! time, so the row is garbage and the prune sweep drops it.

use sqlx::PgPool;
use uuid::Uuid;

use crate::terminal_auth::MintRecorder;

/// Durable mirror of the dial minter's in-process `jti` record: every minted
/// grant is claimed into `token_replay_state` under [`NAMESPACE_DIAL`], so
/// the whole deployment (and the prune sweep, and the audit reader) sees the
/// same one-time-use ids this replica minted. Recording failures are logged
/// only - minting must not depend on the mirror.
#[derive(Debug, Clone)]
pub struct DialMintLedger {
    pool: PgPool,
}

impl DialMintLedger {
    /// Mirror into the shared ledger on `pool`.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait::async_trait]
impl MintRecorder for DialMintLedger {
    async fn record(&self, jti: Uuid, expires_at_unix: i64) {
        match claim(
            &self.pool,
            NAMESPACE_DIAL,
            &jti.to_string(),
            None,
            expires_at_unix,
        )
        .await
        {
            // A collision on a fresh mint means a UUID collision (or this
            // exact grant minted twice) - worth a warning, never a failure.
            Ok(false) => tracing::warn!(%jti, "dial mint recorded an already-consumed jti"),
            Err(error) => {
                tracing::debug!(%error, "dial mint ledger write failed (in-process jti set still enforces replay here)");
            }
            Ok(true) => {}
        }
    }
}

/// The dial-grant namespace (`terminal_auth` grants; mesh HELLO and dial
/// acceptance consume from it).
pub const NAMESPACE_DIAL: &str = "dial";

/// The relay-admission token namespace.
pub const NAMESPACE_RELAY_TOKEN: &str = "relay-token";

/// The dashboard-to-app-host single-use sign-in namespace. This is separate
/// from dial grants and relay tokens; app grant cookies are reusable and do
/// not consume ledger rows.
pub const NAMESPACE_APP_SIGNIN: &str = "app-signin";

/// Clock skew allowance mirroring `libredev_mesh_proto::dial::CLOCK_SKEW`
/// and `libredev_mesh::token::CLOCK_SKEW`: a token may still verify up to
/// this long past `exp`, so keep the ledger row that much longer.
pub const REPLAY_GRACE_SECONDS: i64 = 5;

/// Claim a `jti` for `namespace` on behalf of a token expiring at
/// `expires_at_unix` (seconds). Returns whether THIS claim won the jti -
/// `false` means some replica (or this one) already consumed it, i.e.
/// replay, and the caller must refuse the token.
///
/// The claim is one statement with no transaction: the primary key is the
/// arbiter, so no isolation questions arise.
pub async fn claim(
    pool: &PgPool,
    namespace: &str,
    jti: &str,
    subject: Option<Uuid>,
    expires_at_unix: i64,
) -> Result<bool, sqlx::Error> {
    let inserted: Option<String> = sqlx::query_scalar(
        "INSERT INTO token_replay_state (namespace, jti, subject, expires_at)
         VALUES ($1, $2, $3, to_timestamp($4))
         ON CONFLICT (namespace, jti) DO NOTHING
         RETURNING jti",
    )
    .bind(namespace)
    .bind(jti)
    .bind(subject)
    .bind(expires_at_unix)
    .fetch_optional(pool)
    .await?;
    Ok(inserted.is_some())
}

/// Whether `jti` is already consumed in `namespace` (read-only probe; the
/// consume path must still use [`claim`] - a probe-then-act pair races).
pub async fn is_claimed(pool: &PgPool, namespace: &str, jti: &str) -> Result<bool, sqlx::Error> {
    let found: Option<String> =
        sqlx::query_scalar("SELECT jti FROM token_replay_state WHERE namespace = $1 AND jti = $2")
            .bind(namespace)
            .bind(jti)
            .fetch_optional(pool)
            .await?;
    Ok(found.is_some())
}

/// Delete ledger rows whose token expired before `now_unix - grace`.
/// Returns the number of rows removed. Bounded by design: called from the
/// leader's maintenance loop, one statement, no lock held between count
/// and delete (rows can only get more expired, never less).
pub async fn prune(pool: &PgPool, now_unix: i64) -> Result<u64, sqlx::Error> {
    let result = sqlx::query("DELETE FROM token_replay_state WHERE expires_at < to_timestamp($1)")
        .bind(now_unix - REPLAY_GRACE_SECONDS)
        .execute(pool)
        .await?;
    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespaces_are_stable() {
        // Ledger rows are durable; a renamed namespace would silently
        // un-protect the old rows' tokens after restart.
        assert_eq!(NAMESPACE_DIAL, "dial");
        assert_eq!(NAMESPACE_RELAY_TOKEN, "relay-token");
        assert_eq!(NAMESPACE_APP_SIGNIN, "app-signin");
        assert_eq!(REPLAY_GRACE_SECONDS, 5);
    }
}
