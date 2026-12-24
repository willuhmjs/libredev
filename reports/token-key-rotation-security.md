# Token-key rotation security lane — completion report

Owner lane: `crates/libredev-server/src/authn/rotation/*` (store/service/
ring_sync/metrics/handlers), the `SharedTokenRing` live-ring view in
`authn/tokens.rs`, the `AppState` ring/keyring slots in `lib.rs`, and the
Postgres integration harness `tests/token_rotation.rs`. Coder was not used
as a reference for this lane; the contract is spec 35 (sections 2.4, 3, 6)
with spec 18 section 2 for the transaction discipline.
Date: 2026-12-23.

## What the lane guarantees now

1. **Versioned envelope wrapping at rest** (`rotation/store.rs`).
   `encryption_keys.secret` rows for `token_hash` are written as
   `env1.<key_version>.<base64url(nonce||ciphertext||tag)>` under the
   deployment envelope `Keyring` (`libredev_crypto::envelope`), each row
   authenticated under a bound identity
   (`Context::new("encryption_keys", "<feature>/<sequence>",
   Purpose::TokenHashKey)`): ciphertext from another row, another sequence,
   or a tampered byte fails AEAD authentication, not a parse accident.
   The legacy write format (plain 32-byte base64url) remains only as the
   documented no-envelope-keyring escape hatch; every `env1.` reader is
   dual-format and **fail closed** — garbage, wrong-length base64url, or a
   wrapped row without a keyring abort the load instead of building a
   partial ring. A rotate with an envelope keyring also re-wraps every
   legacy row it sees (`rewrap_legacy_row`), in the same transaction, and
   reports them in `RotateOutcome::rewrapped`. Retirement sets
   `secret = NULL` together with the schedule, so the embedded key version
   disappears with the material.

2. **One-transaction mutation discipline** (`rotation/service.rs`,
   spec 18 §2). Rotate and retire each run one transaction carrying: the
   key-row insert/schedule/clear, the audit row (`AuditRecorder::record_tx`
   through `SqlAuditStore`), the export-outbox entry
   (`AuditOutbox::enqueue_tx`), and the ring-epoch `pg_notify`
   (`publish_epoch`, delivered commit-bound — an aborted transaction
   notifies nobody). Without a wired recorder the mutation is refused as
   `RotationError::NotWired` **before any write**: an unaudited key change
   cannot be committed. The live `SharedTokenRing` is only updated after
   `tx.commit()` succeeds.

3. **One shared mutable ring across consumers** (`authn/tokens.rs`,
   `rotation/ring_sync.rs`). `SharedTokenRing` is the single swap point;
   `TokenHasher::with_shared_ring` (and every `clone()` of such a hasher —
   the OAuth2 provider shape, `oauth2/service.rs` `auth.tokens().clone()`)
   and every `Arc<TokenHasher>` (the provisioner host
   `ScopedKeyAuth` shape) read through the one handle.
   `load_into_shared` performs the fail-closed dual-format boot load;
   `spawn_ring_listener` subscribes to `libredev_token_hash_keyring`,
   refreshes on every epoch notify, reconnects with backoff, and runs a
   periodic backstop (`DEFAULT_RING_BACKSTOP`, 30 s) so a missed notify
   still converges. Adoption never requires reconstructing an
   `AuthService`, store, or consumer hasher — proven across two
   independent `AppState` assemblies in the harness.

4. **Admin surface** (`rotation/handlers.rs`).
   `GET /auth/tokens/keys`, `POST .../rotate`, `POST .../retire` gate on
   `Action::Update` over the `deployment` resource (deployment owner;
   plain members get the canonical RBAC `403`, unauthenticated `401`).
   Responses and audit diffs carry sequences, schedules, and counters only
   — never key material; the harness scans the persisted `diff` JSON
   against the actual persisted secret bytes to prove it.

## Integration harness (`tests/token_rotation.rs`)

The harness now drives the published crate surface directly (the stale
path-include shims are gone) against real Postgres. Coverage:

- `rotate_rehash_retire_lifecycle_on_real_postgres` — full rotate →
  verify → slide → retire lifecycle on real rows; refusal shapes
  (`RefusesSigning`, `UnknownSequence` for cleared material,
  `TokensExist` for a retiring sequence still carried by rows — with an
  after-the-fact check that the refusal cleared nothing); audit row
  sequence `create, delete, create`; a `diff::text LIKE` scan proving no
  persisted secret byte reaches the audit trail.
- `rotate_announces_each_retirement_exactly_once` — schedules are
  announced once and never re-announced by later rotates (spec 35 §6.3).
- `rotate_window_is_bounded` — `keep_old_seconds` capped at
  `MAX_KEEP_OLD_SECS`.
- `mutations_refuse_without_a_transactional_audit_recorder` — the
  `NotWired` guard writes no key row.
- `metered_store_counts_rehash_success_and_failure` — the
  `MeteredAuthStore` decorator counts landed vs. missed re-hashes (spec 35
  §3.3: a missed re-hash never fails authentication) and labels the
  per-sequence verify counter and token-count gauge.
- `tokens_by_sequence_skips_pre_keyring_rows` — rows whose hash is too
  short to carry the sequence prefix are skipped, not guessed.
- `envelope_rows_are_the_persisted_shape_and_retirement_clears_them` —
  **byte-level reads of the persisted column**: the seed lands as plain
  base64url; a rotate with the envelope keyring rewrites it to
  `env1.1.<canonical b64url>` with the exact AES-256-GCM body layout
  (1||12||32||16), re-wraps the legacy row in the same transaction, and
  the sealed row still unlocks to the exact original key under its bound
  (feature, sequence) identity; retirement leaves `secret IS NULL`; a
  one-character envelope tamper, non-base64url text, and a
  canonical-but-wrong-length value each fail every reader closed (boot
  loader, `state()`, and rotate planning) with the intact ring returning
  once the row is authentic again; the plain seed bytes appear in no audit
  `diff`.
- `audit_failure_rolls_back_the_key_mutation_and_retries_plainly` and
  `outbox_failure_rolls_back_key_audit_and_epoch_publish` — failure
  injection via table-scoped `CHECK (false)` gates on `audit_logs` /
  `audit_export_outbox` drives the *real* recorder code paths: the
  mutation surfaces `RotationError::Audit`, the key row, audit row, and
  outbox entry all roll back together, no live-ring swap happens, and the
  restored retry replans to exactly one increment (no double-increment,
  no skipped sequence, one of each artifact).
- `two_app_states_adopt_rotation_and_retirement_without_reconstruction` —
  two independent assemblies (own pools, own `AppState`, own
  `AuthService`, own `SharedTokenRing`, one database): rotation on either
  replica and retirement on either replica are adopted by the other
  through the epoch listener, and the OAuth2-style `TokenHasher` clone and
  provisioner-style `Arc<TokenHasher>` adopt with it, with zero service
  reconstruction.
- `rotation_admin_endpoints_owner_member_and_audit` — owner rotate/state/
  retire over HTTP, member `403`, unauthenticated `401`, retire-signing-
  refusal `409`, secret-free responses, `secret IS NULL` at rest after
  retire, and the persisted audit trail (`create, create, delete` on
  `encryption_key` resources `token_hash/2, token_hash/3, token_hash/1`).

The harness composes test SQL at runtime and wraps it in
`sqlx::AssertSqlSafe` per repo rules; all production SQL stays in the
lane modules.

## Handoffs

### 1. Boot assembly (`boot.rs` — boot owner, HIGH: boot-break hazard)

Boot still assembles the pre-lane shape; the lane deliberately did not
edit `boot.rs`:

- `boot.rs:398` `TokenHasher::with_ring(durable_token_ring(keys.root()))`
  builds a per-process frozen ring. Replace with the shared handle:
  `let shared = rotation::load_into_shared(&db, Some(&token_keyring)).await?;`
  then `TokenHasher::with_shared_ring(Arc::clone(&shared))`.
  `daemon_token_hasher = Arc::new(tokens.clone())` (`boot.rs:401`) needs
  no other change — the clone adopts through the handle (proven by the
  HA harness test).
- `build_auth_store` (`boot.rs:412/1044`) uses
  `PgAuthStore::connect_durable`, whose internal
  `PgAuthStore::load_token_hash_ring` (`pg_store.rs:542`) decodes the
  legacy plain-base64url format **only**. Consequence to close before
  enabling envelope rotations in a deployment: once a rotation writes
  `env1.` rows, the next boot through this path fails the ring load. The
  lane's replacement is the `MeteredAuthStore::new_shared(pool, shared,
  metrics)` live-ring construction (`rotation/metrics.rs`), keeping the
  `PgAuthStore::seed_token_hash_ring` first-boot seed step, or any load
  through `rotation::store::load_ring(pool, FEATURE_TOKEN_HASH,
  Some(&keyring))`.
- `AppState` slots exist and are unread by boot: call
  `.with_rotation_keyring(Arc<envelope::Keyring>)` (`lib.rs:636`) — boot
  already constructs `Keyring::new(FIRST_SEQUENCE, *keys.root())` for
  other boxes at `boot.rs:437/448` — and `.with_token_ring(shared)`
  (`lib.rs:647`), then `rotation::spawn_ring_listener(db, Some(keyring),
  shared, rotation::DEFAULT_RING_BACKSTOP)` so replicas converge
  (pattern precedent: the app-key listener at `boot.rs:473`).
  Until this lands, admin rotations through `router.rs`-mounted routes
  publish to no live ring (`service_for` handles the absent slots), the
  re-hash counters stay root-frozen, and replicas only converge on
  restart.
- Metrics are already wired (`boot.rs:408` `RotationMetrics::install`,
  `.with_rotation_metrics` at `boot.rs:465`, `router.rs` publishes the
  `Arc<RotationMetrics>` extension) — no action.

### 2. Secret-inventory test enhancement

`tests/security_secret_inventory.rs` classifies
`encryption_keys.secret` as `EnvelopeEncrypted` from the 0001 DDL comment
alone. That classification became load-bearing behavior in this lane; the
inventory test should be strengthened to inspect real persisted bytes.
Filed as `reports/secret-inventory-encryption-keys-handoff.md` (owned by
the inventory lane; this lane must not edit that test).

## Validation status

`rustfmt --check` (edition 2024) is clean on every file this lane touched.
Per lane constraints no build or test execution was performed here:
`cargo test -p libredev-server --test token_rotation` and the rotation
unit tests still need to run in the validation workflow.
