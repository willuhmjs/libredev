# Gate 149: OIDC retired-envelope rewrap and inventory runtime bytes

Date: 2026-12-25

Status: **code and tests written; no compilation, tests, database, formatter, generator, or live-system validation run**

## Implemented contract

### OIDC crypto and candidate selection

- `crates/libredev-server/src/oidc/store.rs` now exposes crate-private token crypto seams beside the existing `ldv1.<version>.<base64>` codec. The normal `PgOidcStore` write/read methods delegate to these same seams, so background rewrap cannot drift to a second purpose, AAD construction, or wire format.
- A rewrap candidate is a valid OIDC envelope whose embedded `u32` key version is below the supplied keyring's active version. Empty sentinels, legacy plaintext, active envelopes, and newer envelopes are not candidates. Malformed `ldv1.` text keeps the existing read-path classification and is not silently rewritten by the background worker.
- Opening uses the **original** envelope version and the existing `user_identities` + identity-row UUID + `Purpose::OauthToken` AAD. Sealing uses the supplied keyring's active version with that identical row binding. Unknown versions, wrong-row AAD, authentication failures, and invalid UTF-8 remain fail-closed and byte-preserving.
- The worker never removes or replaces keyring entries. A rotated keyring must retain every old version needed to open its backlog; the tests exercise v2-active/v1-retained and a v3-active ring with an unknown v2 gap.

### Transaction, CAS, and bounds

- `crates/libredev-server/src/secrets/rewrap.rs` now drains `user_identities.oauth_access_token` and `oauth_refresh_token` in the **same** `LockSection::SecretRewrap` guarded transaction as the existing vault/workspace drains. There is no second election or worker.
- Discovery uses the self-describing numeric version because `user_identities` has no key-version mirror. It is keyset-paginated by identity UUID and limited by the existing `RewrapLimits` (`200` rows/batch and `8` batches/source by default). An OIDC identity can contribute two independent token-value operations.
- Each column is updated with a static SQL CAS against the exact old stored text (`WHERE id = $1 AND <token-column> = $3`). A concurrent login/refresh that installs new access or refresh material therefore wins; the stale rewrap counts `concurrent_skips` and is never written over the winner. Both columns share the surrounding transaction, so their successful rewraps commit or roll back together.
- There is no inner CAS retry loop. The keyset cursor advances after successes, unreadable rows, and CAS skips; another pass is bounded by the same limits. Dry runs perform the same open/seal work but roll back without writes.
- Existing vault/workspace CAS behavior and legacy OIDC plaintext upgrade-on-read were left intact. Legacy plaintext is deliberately not a background-rewrap candidate.

### Boot wiring

- `crates/libredev-server/src/boot.rs` keeps the existing `SecretRewrapper::spawn_sweeper(secrets::rewrap::DEFAULT_TICK)` registration (300 seconds), which now includes OIDC in each elected pass.
- In durable mode the worker now receives `state.secrets`’ existing `Arc<Keyring>` instead of reconstructing a new single-version ring from configuration. This preserves any retained decryption versions carried by that service keyring and keeps vault/workspace/OIDC rewrap on one crypto assembly. Ephemeral mode explicitly retains the established `None` / `NoKeyring` skip rather than substituting the process-random development key.

### Distinct inventory runtime-byte assertion

- `crates/libredev-server/tests/security_secret_inventory.rs` gained `encryption_key_inventory_matches_rotation_runtime_bytes`, separate from the name/rationale allowlist gate and separate from `tests/token_rotation.rs`.
- The test seeds the real token-hash ring, drives the published `RotationService` with an envelope keyring and transactional audit recorder, and reads the actual `encryption_keys.secret` column. It proves:
  - rotation reports the legacy sequence as rewrapped and changes its persisted bytes to `env1.1.<base64url>`;
  - the new signing row has envelope bytes too;
  - `load_into_shared` authenticates/decrypts the persisted rows, including exact recovery of sequence 1’s boot-seed key;
  - forced retirement changes sequence 1’s persisted value to `NULL`, while sequence 2 remains present and decryptable.
- The `encryption_keys.secret` rationale now cites this runtime contract rather than relying only on the old DDL comment. OIDC inventory rationales also mention the retired-envelope CAS path and the distinct legacy read-upgrade path.

## Exact edits

- `crates/libredev-server/src/oidc/store.rs`
  - Added crate-private `retired_token_parts`, `seal_token_with_keyring`, and `open_token_with_keyring` seams.
  - Refactored existing seal/open methods to reuse them; legacy upgrade-on-read was not reimplemented.
- `crates/libredev-server/src/secrets/rewrap.rs`
  - Added OIDC candidate SQL, static access/refresh CAS SQL, bounded keyset drain, per-column open/seal/CAS handling, dry-run/count support, and fail-closed reporting.
  - Updated safety/batching documentation, including the no-mirror discovery limitation.
- `crates/libredev-server/src/boot.rs`
  - Reused the secrets service keyring for the existing rewrap worker and documented that the same cadence covers OIDC.
- `crates/libredev-server/tests/oidc_rewrap_pg.rs` **new, hand-written**
  - Added focused Postgres contract tests and the boot-wiring contract check.
- `crates/libredev-server/tests/security_secret_inventory.rs`
  - Added the distinct `RotationService` persisted-byte/decryption/retirement assertion and updated the affected rationales.
- `reports/oidc-envelope-rewrap-inventory.md` **new**
  - This contract and validation handoff.

## Tests written but NOT run

`crates/libredev-server/tests/oidc_rewrap_pg.rs`:

1. `retired_access_and_refresh_rewrap_with_retained_decryption_keys` — old-envelope access+refresh rewrap, exact persisted-byte changes, decrypt-after-rewrap, old-version read retention, wrong-row AAD, dry-run rollback, and idempotency.
2. `legacy_plaintext_coexists_without_becoming_a_sweep_candidate` — retired envelope beside legacy plaintext; only the envelope moves in the sweep, then the existing read-upgrade seals the plaintext.
3. `wrong_aad_and_unknown_retired_version_fail_closed` — wrong-row AAD and an unknown below-active version remain byte-identical and count unreadable.
4. `new_token_writes_use_the_active_version` — ordinary refresh writes seal new access+refresh material at v2.
5. `concurrent_refresh_wins_cas_and_retry_is_bounded` — a row-lock rendezvous forces a concurrent two-column refresh to win both CAS comparisons; the next pass is quiet.
6. `oidc_backlog_converges_under_batch_and_retry_bounds` — one-row/one-batch passes converge without an unbounded retry loop.
7. `boot_wires_oidc_into_the_existing_rewrap_cadence_and_keyring` — pins the single existing boot worker, cadence, durable shared service keyring, ephemeral no-keyring guard, and OIDC drain.

`crates/libredev-server/tests/security_secret_inventory.rs`:

8. `encryption_key_inventory_matches_rotation_runtime_bytes` — the distinct inventory runtime-byte evidence described above.

No test or database was executed. The only local check performed was `git diff --check` on the edited files; it reported no whitespace errors.

## Required handoffs / remaining validation

### Gate 151: versioned envelope-key assembly is still required for a real active-version rotation

The rewrap algorithm accepts and preserves a multi-version keyring, and boot now reuses the secrets service’s ring. However, the existing configuration exposed to this lane still constructs a single-version v1 ring from one root key, and `oidc::store::envelope_keyring` / the OIDC handler write path still uses that single-version construction. Thus the production boot cadence is wired, but an actual deployment cannot currently rotate the envelope active version to v2 solely through the existing configuration.

Gate 151 (configuration) and the OIDC handler/keyring owner must supply one shared versioned envelope keyring—new active key plus every retained decryption key—to **both** `SecretsService`/the rewrap worker and `PgOidcStore` new-write/read paths. Otherwise new OIDC writes and background rewrap could select different active versions. This lane did not edit forbidden `config/lib.rs`, `oidc/handlers.rs`, rotation service/store files, or any agent credential files. Until that assembly lands, unknown old versions fail closed and are reported unreadable rather than guessed.

### Discovery-cost handoff (no migration in this lane)

Because `user_identities` has no version mirror, OIDC candidate discovery evaluates the self-describing text predicate. `LIMIT`/keyset bounds fetched rows, AEAD operations, CAS writes, and transaction duration from those operations, but PostgreSQL may internally examine more rows while discovering candidates. A future schema lane can consider a mirror or suitable expression index; no migration or generated file was added here.

### Validation to run in an approved lane

With Postgres test infrastructure explicitly available (`LIBREDEV_TEST_PG` or the repository’s Docker policy), run:

```text
cargo test -p libredev-server --test oidc_rewrap_pg
cargo test -p libredev-server --test rewrap_pg
cargo test -p libredev-server --test oidc_tokens_pg
cargo test -p libredev-server --test security_secret_inventory
cargo test -p libredev-server --test token_rotation
cargo test -p libredev-server --test boot_assembly
```

Also run the repository’s normal compile/lint/format checks after the gate-151 keyring assembly is integrated. None of those commands was run for this gate.
