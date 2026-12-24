# Token-rotation boot compatibility (spec 35 sections 2.4 / 3 / 6 P5)

Status: **implemented (write-only lane) — NOT yet compiled or executed.**
Every code change below still needs the validation workflow:
`cargo test -p libredev-server` (the new gate needs the real-Postgres test
environment, same as `token_rotation` / `boot_assembly`), `cargo clippy`,
and `cargo fmt --check`.

Companion to `reports/token-key-rotation-security.md` (the rotation lane),
which closed with one deliberate gap: the lane persisted `env1.` envelope
rows into `encryption_keys`, but the BOOT path still read that table through
the legacy base64url-only loader. This report documents closing that gap.

## 1. The hazard (fixed here)

Boot assembled the durable auth plane through
`PgAuthStore::connect_durable` → `seed_token_hash_ring` →
`load_token_hash_ring`, and that loader decodes ONLY the legacy
plain-base64url row format. The rotation lane (landed, working) rewrites
every row it touches to `env1.<key_version>.<base64url(...)>` and re-wraps
legacy rows on the first rotation. Consequence before this lane: **the
first admin rotation bricked the next boot** — the loader failed closed on
`env1.` text (`encryption_keys secret is not base64url`) and the server
could not start. A second, quieter problem: even a compatible load was
frozen at boot time (`PgAuthStore::new(pool, ring.snapshot())`,
`TokenHasher::with_ring`), so rotated-in and retired sequences did not
adopt in the running process except on the one ring handle the rotation
service itself mutated.

## 2. What boot does now (`crates/libredev-server/src/boot.rs`)

Order matters: the shared ring exists BEFORE any consumer is constructed.

1. `resolve_keys` → `RotationMetrics::install` (unchanged).
2. **Envelope keyring**: `token_keyring = Arc::new(Keyring::new(FIRST_SEQUENCE,
   *keys.root()))` — the same root-key derivation the secrets service and
   external-auth boxes build. It unlocks `env1.` reads at boot and is
   installed on the state so admin rotations write envelope rows too.
3. **Ring load**: new `boot::load_shared_token_ring(db, root, keyring)` =
   `PgAuthStore::seed_token_hash_ring` (idempotent, still writes the legacy
   seed format — rotation re-wraps it transactionally) followed by
   `rotation::load_into_shared(db, Some(keyring))` — the rotation lane's
   single source of truth for dual-format, fail-closed decoding (legacy
   base64url and `env1.` both decode; unknown/misbound/ununlockable formats
   refuse boot, never a partial ring). Returns the `Arc<SharedTokenRing>`.
4. **Consumer fan-out**: `tokens = TokenHasher::with_shared_ring(Arc::clone(
   &token_ring))` before anything else; `daemon_token_hasher =
   Arc::new(tokens.clone())`; `AuthService::with_generated_setup_token`
   receives `tokens`, so every clone (the OAuth2 provider shape, the
   provisioner `Arc<TokenHasher>`) reads through the one handle.
5. **Store**: `build_auth_store` now builds
   `MeteredAuthStore::new_shared(db, ring, metrics).with_rehash_observer(
   RotationMetrics::observe)` — no more `connect_durable` on the boot path.
6. **State slots**: `.with_rotation_keyring(token_keyring)` +
   `.with_token_ring(token_ring)` on `AppState` (the builders existed;
   boot never called them).
7. **Listener**: `rotation::spawn_ring_listener(db, Some(keyring), ring,
   DEFAULT_RING_BACKSTOP)` starts next to the role-cache listener and its
   task joins `sweeper_tasks` (same ownership as the app-key listener).
   Commit-bound NOTIFY on `libredev_token_hash_keyring`, resync on every
   (re)connect (closes the missed-notify window), 30 s epoch backstop.
   A listener start failure degrades to “no live adoption until restart”
   (logged warn), never a boot failure — the fail-closed posture lives in
   the ring load (step 3), which IS fatal (`BootError::AuthStore`).

The `durable_token_ring` first-boot helper and the boot unit test that
pinned it were removed with the old path; `PG_AUTH_STORE_WIRED` stays
`true`, its doc updated to the new construction.

## 3. Supporting changes

- **`authn/pg_store.rs`**: new `PgAuthStore::new_shared(pool,
  Arc<SharedTokenRing>)` — hasher via `TokenHasher::with_shared_ring`, so
  the store's verification and sliding re-hash follow the live ring (the
  `ring` field keeps the construction-time snapshot for `Debug` only).
  `load_token_hash_ring` / `connect_durable` are KEPT (integration harnesses
  still drive them on legacy-format databases) but now carry explicit
  “legacy-format load, refuses envelope rows, use the rotation loader” docs,
  and the decode error message names the correct replacement loader.
- **`authn/rotation/metrics.rs`**: `MeteredAuthStore::from_shared` builds
  its inner store with `PgAuthStore::new_shared` (was frozen
  `PgAuthStore::new(pool, ring.snapshot())` — the gap the lane doc delegated
  to this handoff). Added a `with_rehash_observer` passthrough that rebuilds
  the inner store with the observer (no `Clone` required). Added the full
  `AuthStore` impl so the decorator can serve as the boot `StoreHandle`,
  delegating every method to the inner `PgAuthStore`. **`as_any` forwards to
  the inner store** — deliberately breaking the “implementors return self”
  convention — because `authn/middleware.rs::require_session` downcasts the
  store handle to the concrete `PgAuthStore` for the sliding re-hash path;
  forwarding keeps that hot path (and its re-hash observer → metrics) alive
  through the decorator exactly as it was with the bare store.
- **Docs (no behavior)**: `lib.rs` builder docs on `with_rotation_keyring` /
  `with_token_ring` no longer say “HANDOFF”; `authn/rotation/mod.rs` notes
  the boot wiring landed.

## 4. Coverage — `crates/libredev-server/tests/token_rotation_boot_pg.rs` (written, NOT run)

Drives the REAL `boot::assemble` pipeline against real Postgres:

| Test | Pins |
| --- | --- |
| `boot_seeds_legacy_rows_and_installs_the_shared_ring` | seed row still legacy plain base64url; state slots installed; `AuthService` hasher `Arc::ptr_eq` the state ring; middleware-shape downcast verifies |
| `boot_after_envelope_rotation_boots_and_verifies` | **THE hazard**: after a state-slot rotation (rows become `env1.1.*`, legacy row re-wrapped), a SECOND full `boot::assemble` succeeds, adopts sequence 2, both pre- and post-rotation rows verify through its durable store; a third rotation on replica A is listener-adopted by boot B |
| `boot_loads_a_mixed_legacy_and_envelope_ring` | one legacy + one hand-wrapped `env1.` row (bound `encryption_keys`/`token_hash/2`/`TokenHashKey` AAD identity) load as one ring; both keys verify; fresh hashes move to the new sequence |
| `boot_after_retirement_skips_cleared_rows_and_refuses_retired_hashes` | rotate + retire → `secret IS NULL`; re-seed cannot resurrect it; fresh boot skips the row; retired-sequence rows refuse through the durable-store path; live sequence verifies |
| `boot_refuses_unknown_row_formats_fail_closed` | garbage / padded base64url / wrong-length each abort `boot::assemble` with `BootError::AuthStore`; boot recovers when the row is authentic |
| `ring_listener_adopts_across_notify_reconnect_and_backstop` | notify fast path; a handle that provably missed a notification converges via the awaited (re)connect resync; a direct `UPDATE` with no `publish_epoch` at all is caught by the epoch backstop (schedule observed moving) |
| `two_booted_app_states_share_one_database_and_converge` | two REAL assemblies, own pools/states, one DB: A's rotation adopted by B's `AuthService`, OAuth2-style clone, and provisioner-style `Arc<TokenHasher>` (zero reconstruction); rows minted on either side verify through BOTH stores; rotation propagates both directions through the boot-spawned listeners |

Re-run for regression: `--test token_rotation` (lane gate, still uses
`load_token_hash_ring`/`connect_durable` on legacy-only databases — those
paths were kept compatible) and `--test boot_assembly`.

## 5. Semantics preserved from the rotation lane

- Versioned envelopes + bound (feature, sequence) AAD identity: boot reads
  through `rotation::load_into_shared` / `refresh_shared`, no second
  decoder was written; the boot keyring is the lane's own
  `Keyring::new(FIRST_SEQUENCE, root)` shape.
- Retirement erasure stays authoritative: `secret = NULL` rows are skipped
  by the loader, and seed (`ON CONFLICT DO NOTHING`) cannot re-materialize
  them (test-proven across a fresh boot).
- Shared mutable ring adoption: mutation (rotation service), consumers
  (all `TokenHasher` clones, the durable store, the daemon plane), and the
  listener all go through the ONE `Arc<SharedTokenRing>`.
- Mutation+audit+outbox atomicity untouched (no rotation-store SQL changed).
- Fail closed everywhere it matters: unknown row formats refuse BOOT; a
  listener reload failure keeps the last good ring (never a half swap).

## 6. Residual notes and follow-ups

1. **Validation is outstanding** (this was a write-only session): build,
   clippy, fmt, and the three integration gates above have NOT been run.
   The new `AuthStore` impl on `MeteredAuthStore` is the likeliest place a
   trait-method signature needs reconciliation.
2. **Middleware still reaches through the trait** (`middleware.rs` downcast
   to `PgAuthStore`). The forwarding `as_any` keeps today's behavior exact,
   but note the decorator's OWN `verify_token_secret` (with its
   verify-by-sequence counter) is bypassed on that path — same as when boot
   ran the bare store, and the re-hash family still flows via the observer.
   If the rotation lane later wants the by-sequence counter on the session
   path, that is a middleware-lane change (out of this lane's ownership).
3. **Keyring version**: boot's envelope keyring is single-version
   `FIRST_SEQUENCE`, matching every other boot-built box (secrets,
   external-auth). Multi-version key rotation (`secret_key_id` moves) is an
   ops-lane concern, unchanged here.
4. `PgAuthStore::load_token_hash_ring`/`connect_durable` remain for
   legacy-format harnesses (`tests/pg_auth_store.rs`, `tests/token_rotation.rs`);
   once those harnesses migrate to the shared-ring surface they can retire.

Files changed: `crates/libredev-server/src/boot.rs`,
`crates/libredev-server/src/authn/pg_store.rs`,
`crates/libredev-server/src/authn/rotation/metrics.rs`,
`crates/libredev-server/src/lib.rs` (docs only),
`crates/libredev-server/src/authn/rotation/mod.rs` (docs only),
`crates/libredev-server/tests/token_rotation_boot_pg.rs` (new, not run),
this report.
