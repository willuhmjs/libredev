# Gate 157: shared versioned OIDC envelope-key assembly

## Status

Code and focused tests are written. **No cargo/rustc/pnpm command, test, build,
compilation, generator, formatter, migration, network operation, or live-system
operation was run.** This gate supersedes the old report's “gate 151
configuration” wording; gate 151's completed metrics lane was not edited.
Final read-only checks were limited to `git diff --check` on tracked edits and
trailing-whitespace scans on new files; both reported no errors.

## Exact configuration surface and compatibility

`libredev_config::ServerConfig` / `Deployment` now carries:

```rust
#[serde(skip)]
pub envelope_keyring: EnvelopeKeyringConfig
```

with these public types in `libredev_config`:

```rust
pub struct VersionedSecretKey {
    pub version: u32,
    pub key: SecretKey,
}

pub struct EnvelopeKeyringConfig {
    pub active: Option<VersionedSecretKey>,
    pub retained: Vec<VersionedSecretKey>,
}
```

Constructors/helpers are `VersionedSecretKey::new(version, key)`,
`EnvelopeKeyringConfig::new(active, retained)`, `parse(json)`, `validate()`,
and `is_configured()`.

The secret JSON shape is closed to unknown fields:

```json
{
  "active": { "version": 2, "key": "<64 hex digits or 43 base64url characters>" },
  "retained": [
    { "version": 1, "key": "<the old 32-byte root, in the same encoding>" }
  ]
}
```

`retained` may be omitted when empty. It can be supplied through:

- `--envelope-keyring` / `LIBREDEV_ENVELOPE_KEYRING`
- `--envelope-keyring-file` / `LIBREDEV_ENVELOPE_KEYRING_FILE`

The file forms use the existing restricted-secret-file permission check. The
new flags are automatically present in the existing dynamic server flag
inventory; no CLI or generated file was edited.

Validation is fail-closed and credential-free:

- an explicit ring requires `active`;
- active and retained versions must be unique across the complete ring;
- versions must be in `1..=2147483647`, matching the existing secrets mirror
  columns' nonzero `i32` storage range;
- explicit envelope configuration still requires the legacy `secret_key`,
  because authn/agent and other unchanged credential surfaces still use it;
- malformed JSON, missing versions/keys, unknown fields, and malformed 32-byte
  keys are errors, not defaults.

Numeric ordering is not otherwise restricted. In particular, a preparation
ring may retain a higher future version while leaving a lower version active.
The existing rewrap candidate rule remains strictly below-active
(`stored_version < active_version`); this gate did not alter it.

### Legacy and ephemeral behavior

- **Legacy root only:** empty `envelope_keyring` constructs exactly
  `Keyring::new(FIRST_SEQUENCE, root)`, currently v1. It does not infer a v2 key
  or active-version rotation.
- **Explicit ring:** the active entry and retained array are authoritative. The
  legacy root is **not** silently inserted as a decryption key; operators must
  list every retained key they still need.
- **No root and empty explicit ring:** assembly returns `Ok(None)`. Ephemeral
  OIDC/rewrap keeps its no-keyring skip. The pre-existing process-random local
  `SecretsService` fallback is not leaked into OIDC or rewrap.
- **Invalid explicit ring:** boot validation/assembly fails. A PostgreSQL-backed
  direct invalid `AppState` fixture produces a fail-closed OIDC store rather
  than silently selecting plaintext ephemeral behavior.

`SecretKey` remains the key-material holder, so its existing zeroization on
drop and `Debug` redaction apply to every active/retained entry. The whole
`envelope_keyring` field is absent from the TOML schema and rendered output
(supplying it is rejected), as is the legacy root. Direct secret parse failures
are masked, parser errors do not echo key material, and provenance contains
origins rather than values.

## Exact keyring API and boot wiring

New shared assembly API:

```rust
pub fn deployment_envelope_keyring(
    deployment: &libredev_config::Deployment,
) -> Result<
    Option<Arc<libredev_crypto::envelope::Keyring>>,
    EnvelopeKeyringError,
>
```

It is also available at `secrets::keyring::deployment_envelope_keyring`.
`oidc::store::envelope_keyring` now delegates to it and therefore returns
`Result<Option<Arc<Keyring>>, EnvelopeKeyringError>` instead of the old bare
`Option<Arc<Keyring>>`; this makes configuration failure explicit to callers.

`SecretsService` retains its existing `new(pool, Keyring, ...)` constructor and
adds:

```rust
pub fn new_shared(
    pool: PgPool,
    keyring: Arc<Keyring>,
    budgets: SecretsBudgets,
    policy: DeliveryPolicy,
) -> Self
```

The old constructor delegates to `new_shared` with a new `Arc`.
`PgOidcStore::with_keyring(pool, Arc<Keyring>)` and keyringless `new(pool)`
remain unchanged.

Boot now assembles `shared_envelope_keyring` once and uses that exact `Arc` for:

1. `SecretsService::new_shared` (and therefore its vault/workspace/read/write
   and service-keyring consumers);
2. the existing `SecretRewrapper`, including its OIDC drain; and
3. `PgOidcStore` through `oidc::handlers::identity_keyring`, which validates
   the config and reuses `state.secrets.keyring()` on durable boot.

State-only fixtures without a secrets service can still assemble directly from
`Deployment`. The existing single `SecretRewrapper` election and
`secrets::rewrap::DEFAULT_TICK` cadence are unchanged; no second worker was
added. Original-version open, row/purpose AAD, active-version seal, and
unknown-version decryption failures remain in the existing crypto/store paths.

No authn/rotation token-hash service/store file, agent credential file,
workspace file, build/realtime file, migration, generated file, Cargo file, or
xtask file was edited.

## Operator documentation / config-surface handoff

A real rotation should be rolled out in two phases so no replica is asked to
read a version it does not retain:

1. **Prepare:** keep the old root active at v1 and explicitly retain the new v2
   key (for example, active v1 = old root, retained v2 = new key). Every
   replica can then decrypt future v2 rows while new writes remain v1.
2. **Activate:** after all replicas have the preparation ring, configure active
   v2 = new key and retained v1 = old root, plus every other still-needed
   decryption key. Restart/roll all replicas with that same complete ring.

Do not activate v2 while any root-only replica remains: that replica cannot
read v2 rows. Keep this process-static configuration consistent across
replicas. The existing background worker rewraps retired rows on its current
cadence; no schema migration or manual ciphertext rewrite is introduced.
Removing a retained key before all rows that need it have been rewrapped will
make those rows honestly unreadable.

This assignment intentionally changes only the shared secrets/OIDC assembly.
Authn token-hash rotation, MFA's existing root ring, external-auth construction,
and other explicitly out-of-scope credential surfaces were not converted to the
new active version.

## Focused tests written but not run

### `crates/libredev-config/tests/envelope_keyring.rs`

- `legacy_root_is_unchanged_and_explicit_v2_v1_loads_with_redaction`
- `missing_zero_duplicate_and_unrepresentable_versions_fail_honestly`
  (including missing active/version/key, zero, duplicates, and storage-range
  overflow)
- `direct_secret_parse_errors_are_redacted`
- `envelope_keyring_file_loads_only_with_restricted_permissions` (Unix)
- `explicit_ring_validation_still_requires_the_legacy_root`

### `crates/libredev-server/src/secrets/keyring.rs`

- `legacy_root_remains_an_honest_single_version_v1_ring`
- `active_v2_and_retained_v1_preserve_old_open_aad_and_active_seal`
- `higher_retained_version_supports_prepare_then_activate`
- `missing_zero_duplicate_and_unrepresentable_versions_fail_before_assembly`
- `explicit_ring_requires_root_and_default_ephemeral_has_no_ring`

### `crates/libredev-server/src/oidc/store.rs`

- `oidc_seal_open_uses_active_version_and_retains_original_version_aad`
- `ephemeral_no_keyring_passthrough_and_sealed_read_refusal_are_unchanged`
- `invalid_explicit_ring_fails_closed_instead_of_becoming_ephemeral`

### `crates/libredev-server/src/oidc/handlers.rs`

- `oidc_selects_the_exact_boot_secrets_ring` (`Arc::ptr_eq`)
- `ephemeral_service_ring_is_not_leaked_into_oidc`
- `invalid_explicit_versions_cannot_bypass_validation_via_service_state`

### `crates/libredev-server/tests/oidc_rewrap_pg.rs`

- `configured_new_writes_and_rewrap_share_the_active_version` renames and
  expands gate 149's `new_token_writes_use_the_active_version`: it assembles
  v2-active/v1-retained through the real config API, reads retained v1, checks
  ordinary OIDC v2 writes, and runs background rewrap with the same `Arc`.
- `boot_wires_oidc_into_the_existing_rewrap_cadence_and_keyring` now pins the
  single shared assembly, `new_shared`, handler reuse, one rewrap worker, and
  the unchanged cadence.

The pre-existing gate-149 Postgres cases for wrong-row AAD, unknown retired
versions, dry-run/CAS behavior, retained reads, and bounded convergence remain
in that suite.

## Remaining validation for an approved lane

Run at least:

```text
cargo test -p libredev-config --test envelope_keyring
cargo test -p libredev-config
cargo test -p libredev-server versioned_keyring_tests
cargo test -p libredev-server --test oidc_rewrap_pg
cargo test -p libredev-server --test rewrap_pg
cargo test -p libredev-server --test oidc_tokens_pg
cargo test -p libredev-server --test boot_assembly
cargo test -p libredev-server --test security_secret_inventory
```

Postgres suites require the repository's explicitly approved test-Postgres
policy. Also run the repository's normal compile, lint, and format checks after
integration. None of those commands was run for gate 157.
