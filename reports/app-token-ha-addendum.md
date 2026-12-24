# App-token HA hardening addendum

## Verdict

The previous process-local app-token signer and clear-on-pressure JTI set were a real multi-replica security gap. The implementation now uses deployment-shared, purpose-separated app signing keys and a durable atomic ledger for single-use sign-in exchanges. The earlier path-segment case-sensitive identity binding, DNS-host case folding, PAT mint ceilings, expiry, revocation, and valid cookie/path flows are preserved.

## Design

- `AppTokenRing` is a cloneable `Arc<RwLock<...>>` handle installed on `AppState`. API minting, proxy verification, grant re-minting, and `/apps/jwks.json` all use the same ring in a replica.
- Durable boot derives app keys from `(deployment root, coordination_state('app_keys'))` with the domain `libredev:app-token/v1`, separate from dial and mesh key derivation. Independent replicas derive identical current keys and publish current plus previous-epoch grace keys.
- `ha::app_keys` listens on `libredev_app_keys`, re-reads the durable epoch on notification and every second, and ignores stale epoch rollback. Rotation is performed with `bump_coordination_state('app_keys', 'libredev_app_keys')`.
- Migration `0048_app_token_ha.sql` seeds the `app_keys` row. This is the next sequential prefix after `0047`; it makes the first rotation advance from epoch 1 to 2 even with concurrent first use. The existing `token_replay_state` ledger needs no new table. `current_epoch` also has an idempotent fallback for pre-0048 or migration-skipped databases.
- `verify_app_signin_shared` validates audience, issuer, subject, exact request identity, and time window before atomically claiming the JTI with `INSERT ... ON CONFLICT DO NOTHING` in the new `app-signin` namespace. Ledger rows are retained through `exp + 60s` verifier skew. Database errors fail closed with 503; a lost race returns `Replayed`.
- The pure local `AppJtiSet` no longer clears at capacity. It refuses new ids when full and has an explicit usable default; production redemption uses the durable ledger rather than this local set.
- Reusable grant cookies remain bearer tokens until expiry. `serve::authorize_open` still rechecks route resolution, sharing, workspace connect, and the direct-bearer PAT ceiling on every request.

## Files

- `crates/libredev-server/src/apps/tokens.rs`
- `crates/libredev-server/src/apps/handlers.rs`
- `crates/libredev-server/src/apps/serve.rs`
- `crates/libredev-server/src/apps/mod.rs`
- `crates/libredev-server/src/ha/app_keys.rs` (new)
- `crates/libredev-server/src/ha/replay.rs`
- `crates/libredev-server/src/ha/mod.rs`
- `crates/libredev-server/src/lib.rs`
- `crates/libredev-server/src/boot.rs`
- `crates/libredev-db/migrations/0048_app_token_ha.sql` (new)
- `crates/libredev-server/tests/apps_tokens.rs`
- `crates/libredev-server/tests/apps_proxy.rs`
- `crates/libredev-server/tests/app_ha_pg.rs` (new)

No terminal/coordination/dial-nonce implementation files, authn catalog, template/scheduling files, generated files, OpenAPI surface, or existing migration files were edited. `ha/mod.rs` only gained the new module declaration and documentation.

## Verification

All focused tests passed against local Postgres:

- `app_ha_pg`: 6 passed — concurrent global winner, restart/failover replay, rotation/grace and stale convergence, JTI pressure, ledger-outage fail-closed behavior, cross-identity/tenant refusal and valid flows.
- `apps_proxy`: 17 passed, including an HTTP two-replica concurrent redemption with exactly one 307 and one 403 and cross-replica grant verification.
- `apps_tokens`: 16 passed; `apps_crud_pg`: 8 passed; `connection_scope_pat_pg`: 4 passed; `security_properties`: 27 passed.
- `boot_assembly`: 2 passed.
- `ha_shared_state_pg`: 3 passed; `ha_failover_pg`: 7 passed.
- `libredev-db --test migrations`: 19 passed.

Formatting checks for the new HA files/app token module and `git diff --check` passed. A broad `cargo check --tests` is not clean in the current shared worktree because of unrelated pre-existing terminal/`apps_dial` errors; those files were not changed.

## Remaining limitations

- Cross-restart and cross-replica verification requires a durable deployment root key. The explicitly documented `--dangerous-ephemeral-auth` mode still generates a process-random root and therefore cannot provide HA continuity.
- If the replay ledger is unavailable, sign-in redemption fails closed rather than degrading to process-local acceptance. Grant verification uses the last adopted ring while the rotation listener retries.
- Normal migrated deployments are covered by `0048`. If that migration is deliberately skipped on an older database, apply it before relying on deterministic first rotation; the runtime fallback initializes a missing row but cannot serialize against an independent direct bump.
- Grace follows the existing dial convention of current plus one previous epoch. Very rapid successive rotations can age out older, still-unexpired tokens; operators should keep rotation intervals longer than the app-token lifetime when uninterrupted grace is required.
