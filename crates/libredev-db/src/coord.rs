//! Transaction-scoped advisory locks for singleton work (spec 21 section 2.6).
//!
//! Every exactly-one-per-interval job (rollup, membership reap, shard
//! reconciliation) follows the Coder `dbrollup`/`dbpurge` pattern: each
//! replica ticks on its own, wraps the work in
//! `BEGIN; SELECT pg_try_advisory_xact_lock($key); -- skip if false; work; COMMIT`,
//! and losers no-op. Because the lock is transaction-scoped there is no
//! session leakage, no leader election, and no fencing token: a crashed
//! holder's lock is gone with its transaction.
//!
//! Lock keys come from this registry, never from ad-hoc literals. The key of
//! a [`LockSection`] is the FNV-1a 64-bit hash of its namespaced registry
//! name (`libredev:advisory:<name>`), masked to non-negative. The scheme is
//! independent of the migration runner's session lock
//! ([`crate::migrate::ADVISORY_LOCK_KEY`], which hashes through
//! `sqlx::postgres::PgAdvisoryLock`); a live test in `tests/coord_pg.rs`
//! pins the two key spaces as non-colliding.
//!
//! The entry points are [`acquire`] (the clean-skip election) and
//! [`try_lock`] (the raw probe inside a transaction the caller already
//! opened).

use sqlx::{PgPool, Postgres, Transaction};

/// Namespace prefix for every registry-derived key; part of the hashed
/// material, so renaming a section renames its key.
const KEY_PREFIX: &str = "libredev:advisory:";
const FNV_OFFSET_BASIS: i64 = 0xcbf2_9ce4_8422_2325u64.cast_signed();
const FNV_PRIME: i64 = 0x0000_0100_0000_01b3u64.cast_signed();

/// The registry of transaction-scoped advisory-lock sections. One variant
/// per singleton-work loop; add a variant (and a docs line in the lane
/// report) when a new deployment-wide sweep lands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LockSection {
    /// Usage rollup sweep (spec 21 section 1.9 `dbrollup` analog; written by
    /// `libredev_server::scheduler::rollup`).
    Rollup,
    /// Stale-node membership reap plus ghost-connection cleanup (spec 21
    /// section 2.6; `libredev_server::scheduler::membership`).
    MembershipReap,
    /// One mesh shard's reconciliation loop guard (spec 21 section 2.6
    /// "advisory-lock fallback": split-brain replicas cannot double-drive a
    /// shard). Shard numbers are deployment-wide and small (the live
    /// replica count), never user input.
    MeshShard(u32),
    /// Secret re-encryption (rewrap) sweep over rows sealed under retired
    /// key versions (`libredev_server::secrets::rewrap`).
    SecretRewrap,
}

impl LockSection {
    /// The registry name; stable text, embedded in the hashed key.
    #[must_use]
    pub fn name(self) -> String {
        match self {
            Self::Rollup => "rollup".to_owned(),
            Self::MembershipReap => "membership-reap".to_owned(),
            Self::SecretRewrap => "secret-rewrap".to_owned(),
            Self::MeshShard(shard) => format!("mesh-shard-{shard}"),
        }
    }

    /// The `int8` advisory-lock key derived from the registry name.
    /// Deterministic across builds and replicas.
    #[must_use]
    pub fn key(self) -> i64 {
        let material = format!("{KEY_PREFIX}{}", self.name());
        // Drop the sign bit: any int8 is a legal key, and non-negative keys
        // stay visually distinct from sqlx's string-derived (signed) ones.
        fnv1a64(material.as_bytes()) & i64::MAX
    }
}

/// FNV-1a 64-bit, compile-time capable so future registries can hold const
/// keys. Distribution over the registry-name lengths here is ample for a
/// few dozen distinct sections; the pg test asserts pairwise distinctness.
const fn fnv1a64(input: &[u8]) -> i64 {
    let mut hash = FNV_OFFSET_BASIS;
    let mut i = 0;
    while i < input.len() {
        hash ^= input[i] as i64;
        hash = hash.wrapping_mul(FNV_PRIME);
        i += 1;
    }
    hash
}

/// Probes `pg_try_advisory_xact_lock(section.key())` inside `tx`.
///
/// Returns `false` when a peer replica's transaction already holds the
/// section; the caller must then skip the tick. The lock releases when `tx`
/// commits or rolls back, so a crashed holder cannot strand the section.
pub async fn try_lock(
    tx: &mut Transaction<'_, Postgres>,
    section: LockSection,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_xact_lock($1)")
        .bind(section.key())
        .fetch_one(&mut **tx)
        .await
}

/// Election ticket: an open transaction that holds one [`LockSection`].
///
/// The guarded work runs on [`Guard::tx`]; exactly one commit point exists,
/// so the lock's lifetime and the work's durability are the same transaction
/// (no session-scoped leakage path exists by construction). Dropping the
/// guard without committing rolls the work back through sqlx's connection
/// cleanup.
pub struct Guard<'p> {
    tx: Transaction<'p, Postgres>,
    section: LockSection,
}

impl<'p> Guard<'p> {
    /// The section this guard won.
    #[must_use]
    pub fn section(&self) -> LockSection {
        self.section
    }

    /// The lock-holding transaction the guarded work must run on.
    pub fn tx(&mut self) -> &mut Transaction<'p, Postgres> {
        &mut self.tx
    }

    /// Commits the guarded work and releases the lock.
    pub async fn commit(self) -> Result<(), sqlx::Error> {
        self.tx.commit().await
    }

    /// Rolls the guarded work back and releases the lock.
    pub async fn rollback(self) -> Result<(), sqlx::Error> {
        self.tx.rollback().await
    }
}

/// Wins `section` for one guarded run, or returns `None` when a peer holds
/// it. `None` is the *clean skip*: no work ran, nothing changed, and the
/// next interval retries. This is the shape the spec-21 "every replica
/// ticks, exactly one works" contract hands to the scheduler.
pub async fn acquire(
    pool: &PgPool,
    section: LockSection,
) -> Result<Option<Guard<'_>>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if try_lock(&mut tx, section).await? {
        Ok(Some(Guard { tx, section }))
    } else {
        tx.rollback().await?;
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_stable() {
        // Registry keys are durable coordination material: they must not
        // change between builds or replicas silently stop excluding each
        // other. These literals pin the derivation.
        assert_eq!(LockSection::Rollup.key(), 6_387_384_008_134_228_995);
        assert_eq!(LockSection::MembershipReap.key(), 9_069_921_420_884_570_236);
        assert_eq!(LockSection::MeshShard(0).key(), 2_898_709_231_570_209_248);
    }

    #[test]
    fn registry_keys_are_pairwise_distinct_and_non_negative() {
        let sections: Vec<LockSection> = vec![
            LockSection::Rollup,
            LockSection::MembershipReap,
            LockSection::MeshShard(0),
            LockSection::MeshShard(1),
            LockSection::MeshShard(2),
            LockSection::MeshShard(3),
        ];
        let mut keys: Vec<i64> = sections.iter().copied().map(LockSection::key).collect();
        assert!(keys.iter().all(|key| *key >= 0));
        keys.sort_unstable();
        let unique = keys.len();
        keys.dedup();
        assert_eq!(keys.len(), unique, "registry keys must not collide");
    }

    #[test]
    fn section_names_are_unique_text() {
        assert_eq!(LockSection::Rollup.name(), "rollup");
        assert_eq!(LockSection::MembershipReap.name(), "membership-reap");
        assert_eq!(LockSection::MeshShard(7).name(), "mesh-shard-7");
    }
}
