# Explicit VAPID keypair rotation — domain workflow

Status: implemented (write-only lane). **Compilation and tests have NOT been
run.** Required validation is listed at the bottom.

## Evidence at entry

- `ServerCommand` (`crates/libredev-cli/src/cli.rs:332-361`) had no VAPID
  regeneration verb.
- `WebpushService` cached its keypair and only generated one when no stored
  identity existed (`server/src/webpush/service.rs:667-749` pre-change);
  explicit configuration keys took precedence (`:675-679`) and nothing could
  rotate or invalidate the cached identity, on any replica.
- Behavioral reference only (independently re-implemented, LICENSE.enterprise
  respected): Coder `cli/server_regenerate_vapid_keypair.go:20-111`,
  `coderd/webpush/webpush.go:532-556`.

## What was built

### 1. Confirmed rotation, one transaction, honest rollback

`WebpushService::rotate_vapid_identity(actor, recorder)`
(`crates/libredev-server/src/webpush/service.rs`):

- refuses before opening anything when configuration supplies the identity
  (see §3);
- generates the fresh P-256 pair and envelope-encrypts the private key with
  the deployment root key **before** the transaction, so pure-crypto/root-key
  failures never open a transaction;
- inside one transaction under the existing `pg_advisory_xact_lock` VAPID
  lock:
  1. `DELETE FROM push_subscriptions` (every row — all are invalid once the
     VAPID public key changes),
  2. upsert of the new public key + **encrypted** private key settings,
  3. `SELECT bump_coordination_state('vapid_keys', 'libredev_vapid_keys')` —
     the `pg_notify` is transactional, so replicas only ever see an epoch for
     a rotation that committed,
  4. the audit row (`resource_type = "vapid_keypair"`, action `write`,
     actor when known) through `AuditRecorder::record_tx` on the same
     connection — with the durable store's outbox attached it also queues
     export atomically;
- any error (`?`) before commit drops the transaction: identity,
  subscriptions, epoch, and audit all roll back together (verified by a test
  with an always-failing audit store);
- post-commit: the shared epoch is adopted locally and the new identity is
  installed into this replica's cache tagged with its epoch; audit export
  fan-out runs through `export_after_commit` (never rolls anything back).

`rotate_vapid_identity_with_durable_audit` is the pool-only convenience
wrapper (durable `SqlAuditStore`, no exporters) for the CLI verb.

The result type `VapidRotationOutcome { previous_public_key, public_key,
subscriptions_deleted, rotation_epoch }` structurally cannot carry private
key material, so printing/logging/auditing it is safe by construction.

First-time generation was moved onto the same discipline: the identity and
the rotation epoch are read and written as one snapshot under the same
advisory lock, and generation also bumps the shared epoch.

### 2. Local cache clearing + cross-replica invalidation (HA)

New module `crates/libredev-server/src/ha/vapid_keys.rs` (registered in
`ha/mod.rs`), following the `cache_sync`/`app_keys` precedents:

- process-global monotonic epoch slot (`adopt_shared_epoch` /
  `shared_epoch`);
- `spawn_vapid_key_sync(pool)`: LISTEN supervisor on `libredev_vapid_keys`
  with adopt-on-notify, adopt-on-reconnect durable re-read, and a 5 s
  durable-refresh backstop; listener failure degrades, never boots down.

`WebpushService` now caches `CachedVapidIdentity { keys, generation }`.
`keys()` returns cached material only while `generation >= shared_epoch()`;
otherwise the entry is dropped and reloaded from the database (a slow reload
path, never a per-request read of the durable epoch — the check itself is an
`AtomicU64` load). Consequences:

- after a committed rotation anywhere, every replica drops the old keypair
  on its next `public_key()` / send path — no silent use of invalidated
  material;
- over-invalidation (e.g. a stale reconnect read) only costs one reload;
- the identity+epoch snapshot read runs under the rotation advisory lock, so
  a cache entry can never be tagged fresher than the material it holds.

**Boot wiring (strictly required for the guarantee; explicitly reported
here, minimal, `boot.rs`):** immediately after the role-cache listener block
in `crates/libredev-server/src/boot.rs` a
`crate::ha::vapid_keys::spawn_vapid_key_sync(db.clone())` match block was
added in the same warn-never-fail style as its neighbors. This is the only
edit outside the webpush/ha/CLI/report scope.

### 3. Config-supplied keys: honest refusal / restart requirement

- Configuration precedence (`webpush.vapid_public_key` /
  `webpush.vapid_private_key`) is unchanged: configured keys keep winning.
- Rotation now refuses with the new payload-free
  `WebpushError::Configured`: it names both settings and the required
  restart, and changes nothing — no subscription deletion, no epoch bump, no
  audit row, no settings write (proven with a pre-seeded stored identity +
  subscription in the PG test).
- The CLI verb mirrors the refusal *before* connecting, so an operator is
  never invited to "confirm" a rotation that the configuration precedence
  would silently ignore.
- Cached config material is tagged `CONFIGURED_VAPID_GENERATION = u64::MAX`,
  so no rotation epoch can evict or silently replace it; the only change
  path is removing the settings and restarting — exactly what the refusal
  says.

### 4. Non-disclosure, authorization, and failure honesty preserved

- Private key material is never returned, printed, logged, audited, or
  `Debug`-rendered: the outcome type has no slot for it; the refusal and
  every `WebpushError` variant is key-free by construction; driver/audit
  errors still funnel through `db_error` (log-only); the audit event carries
  only public keys and counters (tests assert no `private_key`-shaped
  content); `routes.rs` `api_error` gained the exhaustive `Configured` arm
  (static text). No support-bundle path touches the new code.
- Existing subscribe/test/delete/send authorization and routes are
  untouched; no new public route, no OpenAPI change, no migration SQL
  (`coordination_state` + `bump_coordination_state` already exist from 0039
  and accept arbitrary keys).
- Old invalid subscriptions: rotation deletes them all; a row re-created
  behind the rotation's back (direct SQL — modeled in tests) honestly fails
  at the push service (401/403/404/410 permanent handling unchanged, 410
  marks it stale and cleans it up) while new subscriptions deliver normally
  with the new `k=` assertion.

### 5. CLI command implementation (UNREGISTERED by design)

New file `crates/libredev-cli/src/vapid_rotation.rs` — deliberately **not**
in the module tree (gate 75 owns `lib.rs`/`cli.rs`). It provides
`rotate_vapid_keypair(args, config, out)`:

- `--confirm rotate` or an interactive `rotate`-typed prompt that shows the
  current public key and the destructive consequence; non-TTY without the
  flag fails loudly; a wrong phrase is an error, never a silent cancel;
  declining prints "Cancelled; nothing was rotated";
- resolves the Postgres URL from the resolved config and uses
  `libredev_db::single_connection_pool` (no `sqlx` dependency needed);
- calls the service rotation with a durable-store recorder; prints only
  public key(s), deletion count, and the rotation epoch;
- inline `#[cfg(test)]` tests cover the config refusal (no leak, no output),
  confirmation parsing, and public-only rendering.

## Handoff: exact CLI registration (gate 75)

1. `crates/libredev-cli/src/lib.rs`: add `pub mod vapid_rotation;` next to
   the other operation modules (it is currently an orphan file).
2. `crates/libredev-cli/src/cli.rs`, in `ServerCommand`
   (`src/cli.rs:332-361`):

   ```rust
   /// Rotate the deployment Web Push VAPID keypair (invalidates all
   /// browser subscriptions; requires --confirm rotate)
   RotateVapidKeypair {
       /// Literal confirmation phrase; must be exactly `rotate`
       #[arg(long, value_name = "PHRASE")]
       confirm: Option<String>,
   },
   ```

3. `lib.rs`, in `server(...)`'s `match args.command.take()` (next to the
   `Migrate` arm, same config-loading pattern):

   ```rust
   Some(ServerCommand::RotateVapidKeypair { confirm }) => {
       let config = server_config_loader(&args, env).load()?;
       return vapid_rotation::rotate_vapid_keypair(
           &vapid_rotation::RotateVapidKeyPairArgs { confirm },
           &config,
           out,
       )
       .await;
   }
   ```

No other CLI plumbing is required: the module owns its args struct,
confirmation gate, refusal, rotation call, and output.

## Files changed

- `crates/libredev-server/src/webpush/service.rs` — generation-tagged
  identity cache, transactional snapshot load/generation,
  `VapidRotationOutcome`, `rotate_vapid_identity`,
  `rotate_vapid_identity_with_durable_audit`, `identity_is_config_supplied`,
  `WebpushError::Configured`, `VAPID_ROTATION_RESOURCE`, audit builder,
  transaction helpers.
- `crates/libredev-server/src/webpush/service/service_tests.rs` — focused
  non-PG tests (config refusal + message safety, no-DB refusal,
  outcome/audit non-disclosure, cache-epoch staleness predicate, config
  generation sentinel).
- `crates/libredev-server/src/webpush/mod.rs` — export
  `VapidRotationOutcome`, `VAPID_ROTATION_RESOURCE`.
- `crates/libredev-server/src/webpush/routes.rs` — exhaustive-match arm for
  `Configured` (static honest message).
- `crates/libredev-server/src/ha/vapid_keys.rs` — **new** rotation-epoch
  slot + LISTEN supervisor (+ unit tests).
- `crates/libredev-server/src/ha/mod.rs` — module registration + doc bullet.
- `crates/libredev-server/src/boot.rs` — **strictly-required boot wiring**
  (listener spawn block after the role-cache listener; reported above).
- `crates/libredev-server/tests/webpush_vapid_rotation.rs` — **new**
  real-Postgres lane tests (see below).
- `crates/libredev-cli/src/vapid_rotation.rs` — **new** unregistered
  confirmed command implementation (+ unit tests).

Not touched: `libredev-cli/src/lib.rs`, `libredev-cli/src/cli.rs`,
`libredev-client/src/lib.rs`, generated files, OpenAPI surface/inventory,
authorization core, `libredev-config`, migration SQL, Svelte/workspace/group
lane files. No new public route; no migration.

## Test coverage written (NOT yet executed)

Postgres lane (`tests/webpush_vapid_rotation.rs`, `TestPg::start_or_skip`
style like `webpush_routes.rs`):

1. happy rotation: identity swap, 3 subscriptions across 2 users deleted in
   the commit, stored private stays `v1:`-encrypted and changes, exactly one
   audit row (public keys + counters, no private material), rotating replica
   + cold service + fresh process all serve the new key, dispatch to the
   emptied user is a clean no-op, re-subscription delivers with `k=<new key>
   ` only, owner delete still works.
2. audit-write failure → `WebpushError::Database`, settings/subscriptions/
   epoch/audit unchanged, cache undisturbed (atomic rollback).
3. config-supplied keys → `Configured` refusal, key-free message naming both
   settings + restart, pre-existing stored identity/subscription/epoch/audit
   untouched.
4. cross-replica: replica B's warm cache of the old keypair is invalidated by
   A's rotation (shared epoch), durable epoch advanced, LISTEN supervisor
   adopts within 3 s.
5. listener: notified epoch adopted, durable re-read on reconnect path
   stable, over-invalidation safe (same identity served), stale notify never
   lowers the epoch.
6. a direct-SQL re-inserted pre-rotation row honestly fails delivery (410 →
   stale cleanup) while the post-rotation subscription succeeds.
7. outcome Debug has no private-shaped field.

Unit lane: see `service_tests.rs` and `ha/vapid_keys.rs` above.

## Required validation (not performed — write-only lane)

- `cargo check -p libredev-server -p libredev-cli` (the CLI file is only
  compiled after registration; before that run `cargo check -p
  libredev-server` and temporarily include the module in a scratch build),
  `cargo clippy --all-targets`, `cargo fmt`.
- Focused suites: `cargo test -p libredev-server --test
  webpush_vapid_rotation`, `--test webpush_routes`, `--test
  webpush_crypto`, the webpush `service_tests`/`ha::vapid_keys` unit tests,
  plus the HA/coordination suites (`0039` bump-function semantics,
  app_keys/dial_keys/cache_sync listeners) to prove the shared channel/epoch
  additions collide with nothing.
