//! Deployment-shared app-token signing keys.
//!
//! App grants and sign-in handoffs use a purpose-separated derivation from
//! the deployment root and `coordination_state('app_keys')`. Replicas derive
//! the same current key and publish the previous epoch during grace. The
//! listener also refreshes from the durable epoch periodically, so a replica
//! that missed notifications cannot remain pinned to an old ring indefinitely.

use std::time::Duration;

use sqlx::PgPool;

use crate::apps::AppTokenRing;

/// `coordination_state` key pinning the app-token key epoch.
pub const APP_KEYS_KEY: &str = "app_keys";

/// NOTIFY channel an app-key rotation bump emits.
pub const APP_KEYS_CHANNEL: &str = "libredev_app_keys";

/// How often a replica re-reads the durable epoch while its listener is up.
/// Notifications are the fast path; this closes missed-notify/stale-replica
/// windows without making request handlers perform database I/O.
pub const APP_KEYS_REFRESH_INTERVAL: Duration = Duration::from_secs(1);

/// Read the durable app-key epoch, initializing the row on first use when a
/// pre-0048 or externally migrated database lacks it. Migration 0048 seeds the
/// row for normal deployments; this idempotent fallback also makes first-use
/// initialization safe when startup migrations were deliberately skipped.
///
/// # Errors
///
/// Propagates database read/write failures; boot can fall back to epoch 1.
pub async fn current_epoch(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let existing: Option<i64> =
        sqlx::query_scalar("SELECT epoch FROM coordination_state WHERE key = $1")
            .bind(APP_KEYS_KEY)
            .fetch_optional(pool)
            .await?;
    if let Some(epoch) = existing {
        return Ok(u64::try_from(epoch).unwrap_or(1).max(1));
    }
    sqlx::query("INSERT INTO coordination_state (key) VALUES ($1) ON CONFLICT (key) DO NOTHING")
        .bind(APP_KEYS_KEY)
        .execute(pool)
        .await?;
    let epoch: Option<i64> =
        sqlx::query_scalar("SELECT epoch FROM coordination_state WHERE key = $1")
            .bind(APP_KEYS_KEY)
            .fetch_optional(pool)
            .await?;
    Ok(epoch.map_or(1, |epoch| u64::try_from(epoch).unwrap_or(1).max(1)))
}

/// Adopt an epoch on a ring. Stale epochs are ignored by the ring itself.
pub fn adopt_epoch(ring: &AppTokenRing, root: &[u8; 32], epoch: u64) {
    ring.adopt_root(root, epoch);
}

/// Start the rotation listener. The initial durable read is synchronous so
/// boot can fall back to a root-derived epoch 1 ring if the coordination table
/// is unavailable. Subsequent listener failures retry with backoff.
///
/// # Errors
///
/// Propagates the initial epoch read or listener setup failure.
pub async fn spawn_rotation_listener(
    pool: PgPool,
    root: [u8; 32],
    ring: AppTokenRing,
) -> Result<(), sqlx::Error> {
    adopt_epoch(&ring, &root, current_epoch(&pool).await?);
    tokio::spawn(async move {
        let mut backoff = Duration::from_millis(200);
        loop {
            match listen_once(&pool, &root, &ring).await {
                Ok(()) => backoff = Duration::from_millis(200),
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "app-key rotation listener failed; retrying (the last adopted ring remains active)"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        }
    });
    Ok(())
}

async fn listen_once(
    pool: &PgPool,
    root: &[u8; 32],
    ring: &AppTokenRing,
) -> Result<(), sqlx::Error> {
    let mut listener = sqlx::postgres::PgListener::connect_with(pool).await?;
    listener.listen(APP_KEYS_CHANNEL).await?;
    adopt_epoch(ring, root, current_epoch(pool).await?);
    let mut refresh = tokio::time::interval(APP_KEYS_REFRESH_INTERVAL);
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            notification = listener.recv() => {
                let notification = notification?;
                let payload_epoch = notification.payload().parse::<u64>().unwrap_or(0);
                let durable = current_epoch(pool).await?;
                let epoch = payload_epoch.max(durable);
                adopt_epoch(ring, root, epoch);
                tracing::info!(epoch, "app signing keys rotated from shared epoch");
            }
            _ = refresh.tick() => {
                let epoch = current_epoch(pool).await?;
                adopt_epoch(ring, root, epoch);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apps::{APP_TOKEN_TTL, verify_app_grant};
    use chrono::Utc;
    use uuid::Uuid;

    #[test]
    fn app_keys_are_deterministic_rotating_and_domain_separated() {
        let root = [17_u8; 32];
        let left = AppTokenRing::from_root(&root, 1);
        let right = AppTokenRing::from_root(&root, 1);
        assert_eq!(left.current_kid(), right.current_kid());
        assert_ne!(
            left.current_kid(),
            AppTokenRing::from_root(&[18_u8; 32], 1).current_kid()
        );
        assert_ne!(
            left.current_kid(),
            AppTokenRing::from_root(&root, 2).current_kid()
        );
        assert_ne!(
            left.current_kid(),
            crate::ha::dial_keys::derive_dial_key(&root, 1).kid(),
            "app keys must not reuse the dial key ring"
        );

        let user = Uuid::new_v4();
        let now = Utc::now();
        let old = left
            .mint_grant("issuer", user, "app.example.com", now, APP_TOKEN_TTL)
            .expect("mint old grant");
        let old_kid = left.current_kid();
        assert!(left.adopt_root(&root, 2));
        assert_eq!(left.jwks().keys.len(), 2, "current + grace");
        assert!(
            verify_app_grant(
                &old,
                &left.jwks(),
                Some("issuer"),
                Some(user),
                Some("app.example.com"),
                now,
            )
            .is_ok()
        );
        let rotated_kid = left.current_kid();
        assert!(!left.adopt_root(&root, 1), "stale epoch cannot roll back");
        assert_eq!(left.current_kid(), rotated_kid);
        assert_ne!(rotated_kid, old_kid);
    }
}
