//! Deployment-shared dial signing keys and mesh admission tokens.
//!
//! The dial grant key was originally per-process ephemeral, which pins every
//! grant (and every verify) to the replica that minted it - the last thing a
//! multi-replica control plane can share. The fix follows the existing
//! precedent in [`crate::mesh`] (`derive_mesh_material`): derive the signing
//! material deterministically from the deployment root key plus a shared
//! epoch, so every replica independently holds the SAME key and publishes
//! the SAME JWKS, and the epoch in `coordination_state('dial_keys')`
//! becomes the one rotation lever.
//!
//! Rotation: an operator (or migration) runs
//! `SELECT bump_coordination_state('dial_keys', 'libredev_dial_keys')`.
//! Every replica's listener here re-derives at the new epoch and rotates the
//! deployment minter; the outgoing key stays in the published JWKS as the
//! grace slot, so grants minted before the bump verify until their (short,
//! spec 37: ~10s) expiry has passed with margin.
//!
//! The same derivation gives the mesh coordinator its resume/relay signing
//! seed ([`ResumeTokens::from_deployment_seed`]): tokens minted by a
//! coordinator on the old leader still verify after failover, and the
//! relay-token route can mint real tokens on every replica.

use std::sync::Arc;

use sha2::{Digest as _, Sha256};
use sqlx::PgPool;

use libredev_mesh::resume::ResumeTokens;
use libredev_mesh_proto::dial::DialSigningKey;

use crate::terminal_auth::{DIAL_TTL_MAX, DialMinter, MintRecorder};

/// `coordination_state` key pinning the dial key epoch.
pub const DIAL_KEYS_KEY: &str = "dial_keys";

/// NOTIFY channel a dial-key rotation bump emits.
pub const DIAL_KEYS_CHANNEL: &str = "libredev_dial_keys";

/// Deterministic seed expansion for one dial key epoch. The retry counter
/// makes an invalid-curve-scalar seed impossible to get stuck on: p256
/// rejects a 256-bit scalar >= the group order, a ~2^-128 event per
/// expansion; each retry stays a pure function of (root, epoch, counter),
/// so every replica still agrees byte for byte.
fn derive_dial_seed(root: &[u8; 32], epoch: u64, counter: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"libredev:dial-key/v1");
    hasher.update(root);
    hasher.update(epoch.to_le_bytes());
    hasher.update(counter.to_le_bytes());
    hasher.finalize().into()
}

/// The deployment's dial signing key for `(root, epoch)`. The document
/// travels through PKCS#8 into the pinned ring keypair
/// ([`DialSigningKey::from_pkcs8`]), so a derived key signs and publishes
/// exactly like a generated one.
#[must_use]
pub fn derive_dial_key(root: &[u8; 32], epoch: u64) -> Arc<DialSigningKey> {
    use p256::pkcs8::EncodePrivateKey as _;
    for counter in 0..64_u32 {
        let seed = derive_dial_seed(root, epoch, counter);
        let Ok(secret) = p256::SecretKey::from_bytes(&seed.into()) else {
            continue;
        };
        let Ok(der) = secret.to_pkcs8_der() else {
            continue;
        };
        if let Ok(key) = DialSigningKey::from_pkcs8(der.as_bytes()) {
            return Arc::new(key);
        }
    }
    unreachable!("a 64-fold SHA-256 expansion cannot reject every scalar")
}

/// The durable dial-key epoch, defaulting to 1 when the key row is missing
/// (pre-0039 database): epoch 1 is the seed's canonical starting point.
///
/// # Errors
///
/// Propagates read failures; callers decide how to degrade.
pub async fn current_epoch(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let epoch: Option<i64> =
        sqlx::query_scalar("SELECT epoch FROM coordination_state WHERE key = $1")
            .bind(DIAL_KEYS_KEY)
            .fetch_optional(pool)
            .await?;
    Ok(epoch.map_or(1, |epoch| u64::try_from(epoch).unwrap_or(1).max(1)))
}

/// Build the deployment minter pinned to the shared key ring for `epoch`,
/// keeping `epoch - 1` as the grace key.
#[must_use]
pub fn build_minter(
    issuer: impl Into<String>,
    root: &[u8; 32],
    epoch: u64,
    recorder: Option<Arc<dyn MintRecorder>>,
) -> Arc<DialMinter> {
    let current = derive_dial_key(root, epoch);
    let previous = if epoch > 1 {
        Some(derive_dial_key(root, epoch - 1))
    } else {
        None
    };
    let minter = DialMinter::with_keys(issuer, DIAL_TTL_MAX, current, previous);
    match recorder {
        Some(recorder) => Arc::new(minter.with_recorder(recorder)),
        None => Arc::new(minter),
    }
}

/// Adopt `epoch` on a running minter. Re-adopting the epoch already in use
/// is a no-op. After a reconnect a replica may have missed several bumps;
/// intermediate epochs are irrelevant (their ~10s grants expired long ago),
/// so the immediately previous epoch is the only useful grace key.
pub fn adopt_epoch(minter: &DialMinter, root: &[u8; 32], epoch: u64) {
    let current = derive_dial_key(root, epoch);
    if minter.current_key().kid() == current.kid() {
        return;
    }
    let grace = derive_dial_key(root, epoch.saturating_sub(1).max(1));
    minter.rotate_with_grace(current, grace);
}

/// LISTEN supervisor: re-derive and rotate the deployment minter whenever a
/// bump arrives, re-reading the durable epoch after every (re)connect so a
/// missed notify cannot strand a replica on an old epoch.
///
/// # Errors
///
/// Propagates the initial epoch read / listener setup failure so boot can
/// fall back to the minter's existing key.
pub async fn spawn_rotation_listener(
    pool: PgPool,
    root: [u8; 32],
    minter: Arc<DialMinter>,
) -> Result<(), sqlx::Error> {
    adopt_epoch(&minter, &root, current_epoch(&pool).await?);
    tokio::spawn(async move {
        let mut backoff = std::time::Duration::from_millis(200);
        loop {
            match listen_once(&pool, &root, &minter).await {
                Ok(()) => backoff = std::time::Duration::from_millis(200),
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "dial-key rotation listener failed; retrying (grants keep minting \
                         on the last adopted epoch until it returns)"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(std::time::Duration::from_secs(30));
                }
            }
        }
    });
    Ok(())
}

async fn listen_once(
    pool: &PgPool,
    root: &[u8; 32],
    minter: &Arc<DialMinter>,
) -> Result<(), sqlx::Error> {
    let mut listener = sqlx::postgres::PgListener::connect_with(pool).await?;
    listener.listen(DIAL_KEYS_CHANNEL).await?;
    adopt_epoch(minter, root, current_epoch(pool).await?);
    loop {
        let notification = listener.recv().await?;
        let payload_epoch = notification.payload().parse::<u64>().unwrap_or(0);
        let durable = current_epoch(pool).await?;
        let epoch = payload_epoch.max(durable);
        adopt_epoch(minter, root, epoch);
        tracing::info!(epoch, "dial signing keys rotated from shared epoch");
    }
}

/// Seed for the deployment's mesh resume/relay signing material. Deriving it
/// from the root key (not per-process randomness) is what makes resume
/// tokens and relay admission tokens verify on every replica and survive a
/// coordinator failover.
#[must_use]
pub fn mesh_token_seed(root: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"libredev:mesh:admission-tokens/v1");
    hasher.update(root);
    hasher.finalize().into()
}

/// Resume/relay token signer for the deployment (shared across replicas).
#[must_use]
pub fn mesh_tokens(root: &[u8; 32]) -> ResumeTokens {
    ResumeTokens::from_deployment_seed(&mesh_token_seed(root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_keys_are_deterministic_per_epoch() {
        let root = [3u8; 32];
        let a = derive_dial_key(&root, 1);
        let b = derive_dial_key(&root, 1);
        assert_eq!(a.kid(), b.kid(), "same (root, epoch) => same key");
        assert_eq!(a.jwk(), b.jwk());
        let other_epoch = derive_dial_key(&root, 2);
        assert_ne!(a.kid(), other_epoch.kid(), "epochs rotate the key");
        let other_root = [4u8; 32];
        assert_ne!(
            a.kid(),
            derive_dial_key(&other_root, 1).kid(),
            "root pins the key"
        );
    }

    #[test]
    fn grants_cross_the_derivation_boundary() {
        // Two "replicas" derive independently; a grant from one verifies
        // against the other's published document (the shared-JWKS property).
        use chrono::Utc;
        use libredev_mesh_proto::dial::{DialExpectations, DialScope, verify_dial_jwt};
        let root = [9u8; 32];
        let left = derive_dial_key(&root, 1);
        let right = derive_dial_key(&root, 1);
        let subject = uuid::Uuid::new_v4();
        let scope = DialScope::terminal(uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let now = Utc::now();
        let token = left
            .sign_dial(
                "https://x.example",
                subject,
                scope.clone(),
                "n",
                uuid::Uuid::new_v4(),
                now,
                DIAL_TTL_MAX,
            )
            .expect("sign");
        let mut doc = right.jwks();
        doc.issuer = Some("https://x.example".to_owned());
        verify_dial_jwt(&token, &doc, &DialExpectations::new(subject, scope), now)
            .expect("cross-replica verify");
    }

    #[test]
    fn minter_rotation_keeps_grace_verification() {
        let root = [5u8; 32];
        let minter = DialMinter::with_keys(
            "https://m.example",
            DIAL_TTL_MAX,
            derive_dial_key(&root, 1),
            None,
        );
        assert_eq!(minter.jwks().keys.len(), 1);
        adopt_epoch(&minter, &root, 2);
        assert_eq!(minter.jwks().keys.len(), 2, "current + grace");
        // Re-adopting the same epoch is an idempotent no-op.
        adopt_epoch(&minter, &root, 2);
        assert_eq!(minter.jwks().keys.len(), 2);
    }

    #[test]
    fn mesh_token_seed_is_stable_and_domain_separated() {
        let root = [1u8; 32];
        assert_eq!(mesh_token_seed(&root), mesh_token_seed(&root));
        assert_ne!(mesh_token_seed(&root), mesh_token_seed(&[2u8; 32]));
        // Same seed => same signer on every replica.
        assert_eq!(
            mesh_tokens(&root).kid(),
            mesh_tokens(&root).kid(),
            "seeded kid is process-independent"
        );
        assert_ne!(mesh_tokens(&root).kid(), mesh_tokens(&[2u8; 32]).kid());
    }
}
