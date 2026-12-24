//! Live-ring propagation for the `token_hash` keyring (spec 35 sections
//! 3.2/3.3/6 P5).
//!
//! The problem this module closes: every credential consumer holds a
//! [`TokenHasher`], and a hasher built from a plain `KeyRing` snapshot keeps
//! minting and verifying against its boot-time view forever — rotation and
//! retirement would only "land" on the next restart. The fix has three
//! parts, all owned here:
//!
//! 1. **One mutable view.** Assemblies build a [`SharedTokenRing`] at boot
//!    from the FULL durable ring ([`load_into_shared`]) and construct every
//!    [`TokenHasher`] through [`TokenHasher::with_shared_ring`]. Clones of
//!    the hasher share the view, so AuthService, the durable auth store,
//!    the OAuth2 provider, and the provisioner-key verifiers all adopt one
//!    swap (the boot-lane handoff covers the assembly lines themselves).
//! 2. **Apply after commit.** [`RotationService`] swaps its own live ring
//!    only after the key-mutation transaction commits (see
//!    [`super::service`]); a rolled-back rotation never reaches any
//!    consumer's view.
//! 3. **Cross-replica propagation.** The rotation transaction emits
//!    `pg_notify` on [`TOKEN_RING_CHANNEL`] (delivery is commit-bound), and
//!    [`spawn_ring_listener`] supervises a dedicated LISTEN connection:
//!    every notification triggers a full durable reload
//!    ([`refresh_shared`]), every (re)connect resyncs to close missed
//!    notifies, and a periodic backstop refresh bounds staleness even if a
//!    notification is lost between reconnects. The payload is the durable
//!    ring epoch from `store::publish_epoch`; listeners reload on any
//!    change and the reload itself validates rows through the rotation
//!    lane's fail-closed loader, so a replica can never adopt a ring the
//!    database does not have.

use std::{sync::Arc, time::Duration};

use libredev_crypto::{envelope::Keyring, ring::FEATURE_TOKEN_HASH};
use sqlx::PgPool;

use super::store;
use crate::authn::{store::StoreError, tokens::SharedTokenRing};

/// NOTIFY channel carrying the durable `token_hash` ring epoch. Emitted
/// inside the rotation/retirement transaction (commit-bound delivery).
pub const TOKEN_RING_CHANNEL: &str = "libredev_token_hash_keyring";

/// Backstop interval for the ring listener: how long a replica may lag the
/// durable ring when it missed a notification and its LISTEN connection
/// stayed up. Notifications remain the fast path; this only bounds the tail
/// (the app-key epoch listener uses the same belt-and-braces shape).
pub const DEFAULT_RING_BACKSTOP: Duration = Duration::from_secs(30);

/// Boot load: read the FULL durable ring (every sequence, both at-rest
/// formats, unknown formats refused) into a fresh [`SharedTokenRing`].
///
/// # Errors
///
/// Database failures, unknown row formats, and envelope rows when
/// `keyring` is `None` — fail closed, never a partial ring.
pub async fn load_into_shared(
    pool: &PgPool,
    keyring: Option<&Keyring>,
) -> Result<Arc<SharedTokenRing>, StoreError> {
    let snapshot = store::load_ring(pool, FEATURE_TOKEN_HASH, keyring).await?;
    Ok(SharedTokenRing::new(snapshot.ring))
}

/// Reload the durable ring and swap it into `shared`. Returns whether the
/// live view changed (compared through [`libredev_crypto::ring::KeyRing::list_with_state`],
/// which covers sequences, lifecycle, and schedules — the `KeyRing` `Debug`
/// projection hides schedule moves), which keeps periodic refreshes from
/// logging no-ops.
///
/// # Errors
///
/// As [`load_into_shared`]. On error the previous live view stays active:
/// a reader always sees a complete, loadable ring, never a half state.
pub async fn refresh_shared(
    pool: &PgPool,
    keyring: Option<&Keyring>,
    shared: &SharedTokenRing,
) -> Result<bool, StoreError> {
    let snapshot = store::load_ring(pool, FEATURE_TOKEN_HASH, keyring).await?;
    let now = std::time::SystemTime::now();
    let before = shared.snapshot().list_with_state(FEATURE_TOKEN_HASH, now);
    let after = snapshot.ring.list_with_state(FEATURE_TOKEN_HASH, now);
    if before == after {
        return Ok(false);
    }
    shared.swap(snapshot.ring);
    tracing::info!(
        before = ?before,
        after = ?after,
        "token-hash keyring adopted from the durable ring"
    );
    Ok(true)
}

/// Supervised LISTEN loop for one replica. The returned task runs until
/// aborted (own it in the server's sweeper/shutdown set).
///
/// Behavior contract (mirrors the mesh-peer and app-key listeners):
///
/// - initial full load before returning control to the caller's loop;
/// - on every notification, reload the durable ring (payload is advisory:
///   the database is the single source of truth);
/// - on every (re)connect, resync — closes notifications missed while the
///   connection was down;
/// - every `backstop` interval, re-read the durable epoch and reload when
///   it moved, bounding missed-notify staleness;
/// - listener failures retry with exponential backoff; the last adopted
///   ring stays active throughout, and a FAILED reload also backs off
///   rather than thrashing (the old ring keeps verifying).
///
/// # Errors
///
/// Only if the very first load fails: boot decides whether to proceed on a
/// degraded ring (it currently must not — the seed/load pair is a
/// precondition of durable auth, spec 35 section 4.5). After a successful
/// start the supervisor never gives up.
pub async fn spawn_ring_listener(
    pool: PgPool,
    keyring: Option<Arc<Keyring>>,
    shared: Arc<SharedTokenRing>,
    backstop: Duration,
) -> Result<tokio::task::JoinHandle<()>, StoreError> {
    refresh_shared(&pool, keyring.as_deref(), &shared).await?;
    Ok(tokio::spawn(async move {
        let mut backoff = Duration::from_millis(200);
        loop {
            match listen_once(&pool, keyring.as_deref(), &shared, backstop).await {
                Ok(()) => backoff = Duration::from_millis(200),
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "token-hash keyring listener failed; the last adopted ring remains active (retrying with backoff)"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        }
    }))
}

async fn listen_once(
    pool: &PgPool,
    keyring: Option<&Keyring>,
    shared: &SharedTokenRing,
    backstop: Duration,
) -> Result<(), sqlx::Error> {
    let mut listener = sqlx::postgres::PgListener::connect_with(pool).await?;
    listener.listen(TOKEN_RING_CHANNEL).await?;
    // Resync on every (re)connect: closes the missed-notify window.
    if let Err(error) = refresh_shared(pool, keyring, shared).await {
        tracing::warn!(%error, "token-hash keyring resync on listener connect failed");
    }
    let mut known_epoch = store::ring_epoch(pool, FEATURE_TOKEN_HASH)
        .await
        .map_err(|error| sqlx::Error::Protocol(error.to_string().into()))?;
    let mut tick = tokio::time::interval(backstop.max(Duration::from_millis(1)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            notification = listener.recv() => {
                let notification = notification?;
                tracing::debug!(
                    epoch = %notification.payload(),
                    "token-hash keyring epoch notification received"
                );
                if let Err(error) = refresh_shared(pool, keyring, shared).await {
                    // A failed reload must not kill the listener: keep the
                    // current ring and let the backstop retry the adoption.
                    tracing::warn!(%error, "token-hash keyring reload failed after notify");
                } else {
                    known_epoch = notification.payload().to_owned();
                }
            }
            _ = tick.tick() => {
                let epoch = store::ring_epoch(pool, FEATURE_TOKEN_HASH)
                    .await
                    .map_err(|error| sqlx::Error::Protocol(error.to_string().into()))?;
                if epoch != known_epoch {
                    refresh_shared(pool, keyring, shared).await.map_err(|error| {
                        sqlx::Error::Protocol(error.to_string().into())
                    })?;
                    known_epoch = epoch;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_and_backstop_are_stable_names() {
        // The channel is a cross-module protocol constant: renaming it
        // without the boot wiring handoff would silently split producers
        // and listeners, so it is pinned here as well as documented.
        assert_eq!(TOKEN_RING_CHANNEL, "libredev_token_hash_keyring");
        assert_eq!(DEFAULT_RING_BACKSTOP, Duration::from_secs(30));
    }
}
