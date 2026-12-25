# Ring verification-cache and epoch coherence (gate 173: D1/D4)

## Scope and authoring status

This lane addresses only the independent shared-ring defects:

- **D1:** a successful secret verification could be reused for 60 seconds after the associated keyring sequence had been swapped, retired, cleared, or had reached its real `deletes_at` deadline.
- **D4:** the durable epoch used aggregate max/count values, so `secret -> NULL` and a non-maximum `deletes_at` pull-forward could leave the epoch unchanged and prevent the missed-notify backstop from reloading.

Population-union/reference-predicate expansion is intentionally not part of this lane. No migrations, generated files, Cargo files, `authn/pg_store.rs`, `boot.rs`, OAuth files, devcontainers, ledger files, `FEATURES_IMPLEMENTED.md`, or `continue.md` were edited. Existing unrelated worktree changes were preserved.

**All tests listed below were written but not run.** No build, compiler, test, formatter, generator, migration, network, or live-system command was run.

## D1: exact verification-generation and cache contract

### Shared-ring generation

`authn/tokens.rs` now stores `(Arc<KeyRing>, generation)` under one `RwLock` in `SharedTokenRing`.

- A new handle starts at generation **0**.
- Every `swap` and every `adopt` increments the generation with `checked_add(1)`, including adoption of an equivalent or identical `Arc<KeyRing>`.
- The snapshot and its generation are read under the same lock, so `verify_for_cache` verifies against one atomic view and returns that view's generation.
- Generation exhaustion panics rather than wrapping and potentially reusing an old cache generation.
- The generation is process-local. It is not a database epoch and is not shared between deployments.

### Cache identity and lifetime

For non-durable stores, `authn/service.rs` cache entries now require all of the following:

1. the SHA-256 raw-token cache key;
2. the exact token ID;
3. a SHA-256 fingerprint of the exact stored credential hash (so a deleted/recreated or rewritten credential row cannot inherit an earlier entry);
4. the exact shared-ring generation;
5. `SystemTime::now() < not_after` when the verified sequence has a `deletes_at` bound;
6. the original 60-second `verified_at` TTL.

The existing 128-entry LRU behavior remains. The cache remains a field of one `AuthService::Inner`: clones of that service share it, but independently assembled services/deployments do not.

`not_after` comes from the stored hash's sequence in the same ring snapshot that successfully verified the secret. Consequently, natural sequence expiry is a hard cache bound even if no listener swap occurs at that instant. Record lookup, kind, revocation, pending-MFA, relative expiry, absolute expiry, user status, and transport checks still run before every cache lookup.

A lookup samples the generation before reading the cache and rechecks it afterward. Verification returns a generation/deadline context from one atomic snapshot; a racing swap cannot cause an old verification to be relabelled with the new generation. A request already in flight when a swap occurs may finish against its prior linearization point, but the next request samples the new generation and cannot hit the old entry.

### Durable-store exception

The `PgAuthStore` branch in `authn/middleware.rs` **bypasses the secret-verification cache entirely**. This is the permitted small, safe durable-ring fix: the durable store owns its verification hasher and also performs sliding re-hash as part of `verify_token_secret`, so the service cache cannot safely represent that store's exact ring/credential transition. Every durable request therefore re-verifies through the store while retaining all record checks and re-hash behavior.

Non-durable credentials retain useful unchanged-ring cache hits, now with generation, exact-credential, sequence-deadline, and TTL protection.

## D4: exact durable epoch and backstop contract

### Comprehensive fixed-size fingerprint

`authn/rotation/store.rs` replaces the aggregate max/count epoch with an ordered, secret-free row projection containing, for every `encryption_keys` row of the feature:

- `sequence`;
- exact `starts_at`;
- exact nullable `deletes_at`;
- `secret IS NOT NULL` (material presence, not secret contents).

The projection is ordered by `sequence`. Rust hashes it with SHA-256 using:

- domain separator `libredev/authn/ring-epoch/v2\0`;
- feature length and bytes;
- row count;
- fixed-width big-endian sequence and timestamp-microsecond fields;
- explicit NULL and secret-presence flags.

PostgreSQL `timestamptz` microsecond precision is preserved, including subsecond pull-forward changes. The resulting epoch is 64 lowercase hexadecimal characters, so `pg_notify` payload size remains bounded regardless of ring row count. No dedicated epoch row or migration is needed.

Thus row insertion/removal, sequence identity, either lifecycle bound, and material-presence changes alter the fingerprint. In particular, clearing a secret and pulling a non-maximum schedule earlier can no longer hide behind unchanged max/count aggregates. Re-wrapping or replacing one non-NULL secret representation with another without changing its presence is deliberately outside this presence-based epoch contract; the rotation protocol's envelope re-wrap preserves key identity and does not require a runtime ring swap. Arbitrary in-place non-NULL key replacement would require a separate durable monotonic/content-version mechanism and validation lane.

`publish_epoch` reads this fingerprint on the mutation transaction, so the notification remains commit-bound and cannot publish an epoch for rolled-back state.

### Listener comparison and race behavior

`authn/rotation/ring_sync.rs` now treats notification payloads as advisory hints only.

- Notify and connect/resync paths read the **local durable epoch before** reloading, then record that pre-reload observation after success.
- The periodic path already read its epoch before reloading; it retains that ordering.
- If a mutation races a reload, the recorded old epoch either causes one conservative extra reload or differs at the next backstop. It cannot mark a newly observed epoch as known without giving the reload a chance to see it.
- A failed connect/resync records `known_epoch = None`, forcing a backstop retry instead of treating the current durable epoch as successfully adopted.
- A failed notify reload leaves the prior comparison state unchanged so the backstop retries.
- Mixed-version notification payloads cannot poison a new listener's comparison state because the payload is never installed as `known_epoch`.

With a healthy database/listener, the existing `DEFAULT_RING_BACKSTOP` remains 30 seconds. Database/listener failures and exponential backoff can extend staleness, as before; the last complete ring remains active on reload failure.

## Files edited

- `crates/libredev-server/src/authn/tokens.rs`
  - atomic versioned shared-ring snapshots;
  - generation advancement on every swap/adopt;
  - successful-verification generation and sequence-deadline context;
  - focused generation/schedule/material/retirement tests.
- `crates/libredev-server/src/authn/service.rs`
  - exact credential and generation cache identity;
  - sequence `not_after` and original TTL enforcement;
  - generation recheck on lookup;
  - service-local deployment isolation documentation;
  - unchanged-hit, credential-isolation, deadline, and TTL tests.
- `crates/libredev-server/src/authn/middleware.rs`
  - durable-store cache bypass;
  - atomic generation-aware verification for other stores;
  - swap/adopt/pull-forward and revoked/expired record regressions.
- `crates/libredev-server/src/authn/rotation/store.rs`
  - comprehensive row projection and fixed-size SHA-256 epoch;
  - transaction/backstop readers using the same fingerprint;
  - fingerprint coverage tests. Existing reference-aware SQL work in this file was left intact.
- `crates/libredev-server/src/authn/rotation/ring_sync.rs`
  - advisory payload handling;
  - local pre-reload epoch comparison;
  - failed-resync retry state and racing-mutation documentation.
- `crates/libredev-server/tests/ring_cache_epoch_coherence.rs`
  - new focused real-PostgreSQL regressions (written, not run).
- `reports/ring-cache-epoch-coherence.md`
  - this contract and handoff report.

## Tests written but NOT run

### Source-unit regressions

- `authn::service::tests::unchanged_ring_cache_hit_is_scoped_to_the_exact_credential`
  - proves an unchanged generation hits, while raw token, token ID, stored credential, or generation changes miss.
- `authn::service::tests::cache_entry_never_outlives_its_sequence_deadline_or_verified_ttl`
  - proves the sequence deadline and original 60-second TTL remain hard bounds.
- `authn::tokens::tests::cache_generation_tracks_schedule_material_and_retirement_mutations`
  - covers non-maximum schedule pull-forward, material-clearing adopt, retirement swap, and repeated identical adopt.
- `authn::middleware::tests::cached_secret_is_rechecked_after_swap_adopt_and_schedule_pull_forward`
  - proves immediate 401 after swap, material-clearing adopt, and schedule pull-forward rather than reuse of a cached secret.
- `authn::middleware::tests::cached_secret_never_bypasses_revoked_or_expired_records`
  - primes the cache, then proves revoked and expired records still return 401.
- `authn::rotation::store::tests::epoch_fingerprint_covers_every_row_bound_and_material_presence`
  - proves stable unchanged epochs and changed epochs for subsecond non-maximum pull-forward, secret clearing, `starts_at` changes, and retirement.

### Real-PostgreSQL integration regressions

File: `crates/libredev-server/tests/ring_cache_epoch_coherence.rs`.

- `cached_token_crossing_real_sequence_deadline_gets_401_after_refresh`
  - caches a real durable-ring credential before a real five-second sequence deadline, crosses that deadline, refreshes the durable ring, and requires immediate 401. The refresh is expected not to swap merely because time passed, isolating the cache's `not_after` behavior.
- `missed_notify_backstop_reloads_nonmaximum_pull_forward_and_secret_clear`
  - uses direct UPDATEs with no NOTIFY; proves the backstop adopts a non-maximum pull-forward while the maximum schedule remains unchanged, then adopts `secret = NULL` with unchanged aggregates.
- `durable_retirement_cannot_reuse_a_pre_retirement_cached_verification`
  - primes the durable middleware path, injects a cleared/retired row, refreshes the shared ring, and requires immediate 401. The direct fault injection isolates cache coherence from the separately owned reference-aware admin retirement guards.

## Validation and mixed-version handoffs

1. **Compile and execute the new tests in the validation lane.** In particular, run `cargo test -p libredev-server --test ring_cache_epoch_coherence` with real PostgreSQL, plus the source-unit tests and the existing `token_rotation` / `token_rotation_boot_pg` suites. None was run here.
2. **Drain old replicas before relying on the new bound.** Old binaries still have the old verification cache and aggregate epoch. Old listeners can miss secret-only/non-maximum changes and can perform extra backstop reloads after mixed-version notifications because their old locally computed epoch differs from a new 64-character payload. New listeners avoid payload poisoning, but a mixed fleet still requires coordinated rotation/listener upgrade or draining.
3. **Generation is not a cross-process protocol.** Each process starts its own local generation at zero; coherence comes from each process's durable reload, not from comparing generations between replicas.
4. **Presence-based material contract needs no migration for the reviewed rotation paths.** If arbitrary non-NULL in-place key replacement must be detected, hand that requirement to a durable monotonic/content-version design; do not silently treat the current presence fingerprint as hashing key bytes.
5. **Fault injection is not admin authorization coverage.** The direct retirement/material-clear statements in the new tests deliberately model durable states seen by a reader. Reference-population predicates and admin retirement behavior remain with their owning gate and were not changed here.
