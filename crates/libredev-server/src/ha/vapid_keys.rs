//! VAPID identity rotation invalidation across replicas.
//!
//! The Web Push service caches its process-local VAPID keypair (see
//! [`crate::webpush::service`]). A rotation performed on one replica must not
//! let sibling replicas keep signing pushes with the cached old identity, so
//! rotation rides the same shared-epoch machinery the role cache and the
//! app/dial key rings already use (spec 21 §2.6, migration
//! `0039_ha_control_plane.sql`):
//!
//! - Every durable VAPID identity change (explicit operator rotation or the
//!   first stored generation) runs `bump_coordination_state('vapid_keys',
//!   'libredev_vapid_keys')` inside its own transaction, so the epoch advance
//!   and the `pg_notify` commit atomically with the new identity — Postgres
//!   delivers the notify at COMMIT and a rolled-back rotation notifies
//!   nothing.
//! - This module's supervisor LISTENs on that channel and adopts each
//!   announced epoch into a process-global monotonic slot
//!   ([`adopt_shared_epoch`]). [`crate::webpush::service::WebpushService`]
//!   tags its cached keypair with the durable epoch it loaded, and re-checks
//!   [`shared_epoch`] on every use: cached material older than the shared
//!   epoch is dropped and reloaded from the database, so an old replica can
//!   never keep signing with a key that a committed rotation invalidated.
//! - A config-supplied VAPID identity (`webpush.vapid_*`) is never subject
//!   to rotation invalidation: rotation refuses while configuration supplies
//!   keys (the operator must remove them and restart), and the service tags
//!   config material so no epoch bump can silently replace it.
//!
//! Safety properties mirror [`super::app_keys`]: notifies arrive at commit,
//! adoption is monotonic (a stale notify resets nothing), the supervisor
//! re-reads the durable epoch after every (re)connect, and a slow interval
//! refresh bounds staleness even if a notify is missed while the listener
//! connection stays up.

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use sqlx::PgPool;

/// `coordination_state` key pinning the durable VAPID identity epoch.
pub const VAPID_KEYS_KEY: &str = "vapid_keys";

/// NOTIFY channel a VAPID identity replacement emits at commit.
pub const VAPID_KEYS_CHANNEL: &str = "libredev_vapid_keys";

/// How often a replica re-reads the durable epoch while its listener is up.
/// Notifications are the fast path; this only bounds the exotic
/// missed-notify-on-a-healthy-connection window. One indexed single-row
/// read per interval is negligible.
pub const VAPID_KEYS_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

/// Process-global monotonic VAPID epoch adopted from the database. Cached
/// key material carries the epoch it was loaded at; anything older than
/// this slot is stale by definition.
static SHARED_VAPID_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Adopt `epoch` monotonically. Stale (lower) epochs are ignored, so notify
/// redelivery and reconnect re-reads are idempotent.
pub fn adopt_shared_epoch(epoch: u64) {
    SHARED_VAPID_EPOCH.fetch_max(epoch, Ordering::Relaxed);
}

/// The epoch every cached VAPID identity in this process must keep up with.
#[must_use]
pub fn shared_epoch() -> u64 {
    SHARED_VAPID_EPOCH.load(Ordering::Relaxed)
}

/// Read the durable VAPID rotation epoch. A missing row means "no VAPID
/// identity change has ever been announced through this table" and reads as
/// `0`, which keeps servers on partially-migrated state working: the first
/// `bump_coordination_state` call seeds the row at 1.
///
/// # Errors
///
/// Propagates read failures; callers decide how to degrade.
pub async fn current_epoch(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let epoch: Option<i64> =
        sqlx::query_scalar("SELECT epoch FROM coordination_state WHERE key = $1")
            .bind(VAPID_KEYS_KEY)
            .fetch_optional(pool)
            .await?;
    Ok(epoch.unwrap_or(0).try_into().unwrap_or(u64::MAX))
}

/// Start the rotation listener: adopt the durable epoch synchronously, then
/// keep the process-global slot current from `libredev_vapid_keys` notifies,
/// post-reconnect re-reads, and the slow refresh. Returns the epoch observed
/// at startup. Errors only if the very first read or LISTEN setup fails;
/// after that the supervisor is long-lived and retries with backoff,
/// because a dead listener must degrade to refresh-bounded staleness, not
/// take the server down.
///
/// Boot wiring for this function is an integration handoff (see
/// `reports/explicit-vapid-key-rotation.md`); until it is installed, the
/// rotating replica still tags its own cache correctly and every replica
/// still re-adopts on its next read path.
pub async fn spawn_vapid_key_sync(pool: PgPool) -> Result<u64, sqlx::Error> {
    let epoch = current_epoch(&pool).await?;
    adopt_shared_epoch(epoch);
    tokio::spawn(async move {
        let mut backoff = Duration::from_millis(200);
        loop {
            match listen_once(&pool).await {
                Ok(()) => backoff = Duration::from_millis(200),
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "VAPID rotation listener failed; retrying (cached Web Push \
                         identities stay valid until the refresh path re-adopts)"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        }
    });
    Ok(epoch)
}

async fn listen_once(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut listener = sqlx::postgres::PgListener::connect_with(pool).await?;
    listener.listen(VAPID_KEYS_CHANNEL).await?;
    // Re-adopt the durable epoch after (re)connecting: bumps that happened
    // while this connection was down produced no delivery we can rely on.
    adopt_shared_epoch(current_epoch(pool).await?);
    let mut refresh = tokio::time::interval(VAPID_KEYS_REFRESH_INTERVAL);
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            notification = listener.recv() => {
                let notification = notification?;
                // The payload is the epoch text; parse failures fall back to
                // the durable read. Only the epoch number is ever logged.
                let payload_epoch = notification.payload().parse::<u64>().unwrap_or(0);
                let durable = current_epoch(pool).await?;
                let epoch = payload_epoch.max(durable);
                adopt_shared_epoch(epoch);
                tracing::info!(epoch, "VAPID identity rotation adopted from shared epoch");
            }
            _ = refresh.tick() => {
                adopt_shared_epoch(current_epoch(pool).await?);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The slot is process-global, so assertions only check the properties
    /// that hold under parallel test interleaving: adoption is monotonic and
    /// stale epochs never lower it.
    #[test]
    fn shared_epoch_adoption_is_monotonic() {
        let start = shared_epoch();
        adopt_shared_epoch(start + 9);
        assert!(shared_epoch() >= start + 9);
        adopt_shared_epoch(start);
        assert!(
            shared_epoch() >= start + 9,
            "a stale epoch must never lower the shared epoch"
        );
        adopt_shared_epoch(start + 1);
        assert!(shared_epoch() >= start + 9);
    }

    #[test]
    fn rotation_channel_and_key_do_not_collide_with_other_coordination_state() {
        assert_eq!(VAPID_KEYS_KEY, "vapid_keys");
        assert_eq!(VAPID_KEYS_CHANNEL, "libredev_vapid_keys");
        assert_ne!(VAPID_KEYS_KEY, super::super::app_keys::APP_KEYS_KEY);
        assert_ne!(VAPID_KEYS_KEY, super::super::dial_keys::DIAL_KEYS_KEY);
        assert_ne!(VAPID_KEYS_KEY, super::super::cache_sync::ROLE_CACHE_KEY);
        assert_ne!(VAPID_KEYS_CHANNEL, super::super::app_keys::APP_KEYS_CHANNEL);
        assert_ne!(VAPID_KEYS_CHANNEL, super::super::dial_keys::DIAL_KEYS_CHANNEL);
        assert_ne!(
            VAPID_KEYS_CHANNEL,
            super::super::cache_sync::ROLE_CACHE_CHANNEL
        );
    }
}
