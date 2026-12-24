//! Role-cache invalidation across replicas (spec 03 "Expansion" + spec 21
//! §2.6, migration `0039_ha_control_plane.sql`).
//!
//! The single-replica design (spec 03) invalidates the process-local role
//! cache at every mutation call site via
//! [`crate::authorization::invalidate_role_cache`]. With several replicas, a
//! writer on replica A cannot call that function on replica B - so the
//! database does it: statement triggers on the five grant-affecting tables
//! bump `coordination_state('role_cache')` and `pg_notify`
//! `libredev_role_cache` at commit. This module's supervisor LISTENs on that
//! channel and adopts each announced epoch through
//! [`crate::authorization::adopt_shared_role_epoch`], which drops every
//! cached principal at an older epoch.
//!
//! Safety properties:
//!
//! - Postgres delivers notifies at the *commit* of the mutating
//!   transaction, so an epoch is never adopted before its write is visible.
//! - Adoption is monotonic (max): a notify that raced a reconnect and was
//!   missed costs a TTL backstop, and the supervisor re-reads the durable
//!   epoch after (re)connecting, closing the missed-notify gap without
//!   polling.
//! - A stale notify (lower epoch) never resets anything.

use std::time::Duration;

use sqlx::PgPool;

/// The channel the 0039 triggers notify on every grant-affecting write.
pub const ROLE_CACHE_CHANNEL: &str = "libredev_role_cache";

/// The `coordination_state` key this listener adopts.
pub const ROLE_CACHE_KEY: &str = "role_cache";

/// Backstop gap: the supervisor re-reads the durable epoch when a notify
/// payload fails to parse, and after each reconnect.
const READ_EPOCH_ON_NOISE: bool = true;

/// Supervise the role-cache epoch listener: dedicated LISTEN connection
/// (spec 21 §2.1's single-listener-connection rule, mirroring the realtime
/// pubsub supervisor), adopt-on-notify, adopt-on-reconnect.
///
/// Returns the epoch observed at startup (also already adopted). Errors
/// only if the very first read fails - after that the supervisor is
/// long-lived, retrying with backoff, because a dead listener must degrade to
/// TTL-bounded staleness, not take the server down.
pub async fn spawn_role_cache_sync(pool: PgPool) -> Result<u64, sqlx::Error> {
    let epoch = read_epoch(&pool).await?;
    adopt(epoch);
    tokio::spawn(async move {
        let mut backoff = Duration::from_millis(200);
        loop {
            match listen_once(&pool).await {
                Ok(()) => backoff = Duration::from_millis(200),
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "role-cache epoch listener failed; retrying with backoff \
                         (role caches fall back to the 60s TTL until it returns)"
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
    listener.listen(ROLE_CACHE_CHANNEL).await?;
    // Re-adopt the durable epoch after (re)connecting: bumps that happened
    // while this connection was down produced no delivery we can rely on.
    let durable = read_epoch(pool).await?;
    adopt(durable);
    loop {
        let notification = listener.recv().await?;
        match notification.payload().parse::<u64>() {
            Ok(epoch) => adopt(epoch),
            Err(_) if READ_EPOCH_ON_NOISE => {
                if let Ok(epoch) = read_epoch(pool).await {
                    adopt(epoch);
                }
            }
            Err(_) => {}
        }
    }
}

/// The durable role-cache epoch. Falls back to `0` (local-only behavior)
/// when the row is absent, so a server booting against an un-migrated
/// database still comes up - the migration runner normally lands 0039
/// before serve.
pub async fn read_epoch(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let epoch: Option<i64> =
        sqlx::query_scalar("SELECT epoch FROM coordination_state WHERE key = $1")
            .bind(ROLE_CACHE_KEY)
            .fetch_optional(pool)
            .await?;
    Ok(epoch.unwrap_or(0).try_into().unwrap_or(u64::MAX))
}

/// Local adoption entry point: forwards to the authorization cache's shared
/// epoch slot (monotonic there; a stale epoch never resets anything).
fn adopt(epoch: u64) {
    crate::authorization::adopt_shared_role_epoch(epoch);
}
