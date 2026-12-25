# Agent credential retirement coordination (gate 126)

## Status and semantics decision

WRITE ONLY implementation for the gate-64/73 retirement races is present for
the requested `api_keys` and live `workspace_agents` populations, plus the
direct devcontainer bootstrap writer. **No compiler, formatter, build, generator,
migration, network operation, or test was run.** The only validation command
run was `git diff --check` on this lane's existing-file diffs; it passed.

The semantics decision is explicit: the reference-blind automatic sweep is a
**bug**, not intended product behavior. `reports/agent-credential-lifecycle.md`
states that reaching `deletes_at` ends verification but material remains until
live references drain, and that a stranded row continues to produce
`TokensExist`, not `UnknownSequence`. The implementation restores that
conservative no-clear-before-drain rule for both requested populations. There
is no B2 semantics blocker for those two populations.

A separate scope decision is required before making any stronger, global claim
about every table that uses the shared hasher; see **Main-agent scope decision**
below.

## B1 — atomic mint/retire coordination

### Durable protocol primitives

`authn/rotation/store.rs` now exposes crate-internal primitives through
`authn/rotation/mod.rs`:

- `lock_credential_writer` takes the existing transaction-scoped
  `lock token-hash-keyring-rotate` PostgreSQL advisory lock.
- `token_hash_is_signing` compares a canonical 36-byte stored hash prefix with
  the highest durable live `token_hash` sequence. The SQL requires material to
  exist and enforces `starts_at <= now()` and
  `deletes_at IS NULL OR deletes_at > now()`, ordered by descending sequence.
  It reads durable state, not a process-local or HA-lagging ring.
- `api_token_hash_is_signing` preserves the intentional wholly-uninitialized
  pre-keyring API-store exclusion. Only when the feature has **no lifecycle rows
  at all** does it retain legacy write behavior. Once any row exists, including
  a cleared retirement marker, validation is strict and fails closed.

Hashing remains outside the lock. The final insert/update must hold the lock
and validate the already-computed hash. A stale hash is rejected or re-hashed;
plaintext is never returned before the guarded write commits.

### Retirement is now decided under the lock

`RotationService::retire` no longer reads the ring or references from the pool
before taking the lock. After acquiring it, one transaction now:

1. reads the clock and durable ring;
2. refuses the signing sequence;
3. counts exact API-key plus live-agent references;
4. returns `TokensExist` before the loader's cleared-row omission can turn a
   legacy-affected row into `UnknownSequence`;
5. returns `UnknownSequence` only when there are no references and no readable
   entry;
6. sweeps only expired, unreferenced rows;
7. applies the reference-aware target retire statement;
8. writes audit/outbox and publishes the ring epoch, then commits and reloads
   the local shared view as before.

`RETIRE_SQL` also has `NOT EXISTS` predicates for both populations. If its final
reference predicate refuses the update, `RetireRowOutcome::Referenced` maps back
to `TokensExist`; it is not misreported as success. Errors roll back the whole
transaction, including any sweep.

`RotationService::rotate` now reads its clock after the lock wait as well, so
its lifecycle bounds describe the serialized apply rather than request arrival.

## B2 — reference-aware expired sweep

`CLEAR_EXPIRED_SQL` now clears an expired row only when both are true:

- no `api_keys.hashed_secret` has the row's four-byte sequence prefix; and
- no live, non-NULL `workspace_agents.auth_token_hash` has that prefix.

The prefix comparison uses `int4send(encryption_keys.sequence)`, matching the
existing big-endian stored-hash representation. `TOKEN_REFERENCES_SQL` uses the
same populations for the under-lock target count.

Existing exclusions are unchanged:

- retained API-key rows, including soft-revoked rows, continue to count exactly
  as they did in `TOKENS_BY_SEQUENCE_SQL`;
- soft-deleted agents and token-less agent rows do not count;
- short pre-keyring API hashes that cannot carry a four-byte prefix remain
  skipped;
- expiry still ends verification at `deletes_at`; retaining material does not
  make an expired sequence verify again.

Consequently an unrelated rotation can no longer clear a stranded live row's
material, and a later forced retire continues to answer `TokensExist` until the
row drains.

## Credential-writer audit and changes

| Writer | Final-write coordination now present |
|---|---|
| `agents/instance_identity/handlers.rs` exchange | Agent row lock → rotation lock → signing validation → update → commit. The same plaintext token is re-hashed up to three times; only then is it returned. |
| `agents/handlers.rs` devcontainer permanent upgrade | Existing consume-first behavior is preserved. The permanent agent write uses the same guarded retry loop and still stamps `agent.token_ttl`. |
| `devcontainers/executor.rs` + `devcontainers/store.rs` initial bootstrap injection | Devcontainer row lock → rotation lock for durable rings → strict signing validation → update. A stale/missing write returns `false`; no plaintext is injected and supervision can retry with fresh material. |
| `agents/auth.rs` + `agents/store.rs` sliding re-hash | Agent row lock → rotation lock → signing validation → compare-and-swap on the exact authenticated old hash. Best-effort authentication behavior is unchanged, and `auth_token_expires_at` is not touched. |
| `builds/project.rs` regular and external-agent projection | Existing job/workspace locks → rotation lock before hashing → per-insert durable validation → commit. A stale HA view rolls back the projection for sweeper retry. Token-less devcontainer-child insertion remains unchanged. |
| `authn/pg_store.rs` API-key issuance | Rotation lock → API signing validation (with the explicit empty-ring legacy exclusion) → insert → commit. Stale mints return `StoreError::Conflict` and roll back, so callers can retry with a fresh hash. |
| `authn/pg_store.rs` API-key sliding re-hash | API-key row lock → rotation lock → signing validation → compare-and-swap on the old hash. Failure remains best-effort and is reported through the existing re-hash outcome/metrics path. |
| `oauth2/store.rs` access-key insertion | Existing authorization/grant row lock → rotation lock → API signing validation → `api_keys` insert. A private stale-sequence result maps to the existing `InvalidCode`/`InvalidRefresh` errors and rolls back code consumption or refresh rotation, so issuance can be retried without burning the predecessor or changing the public error enum. |

No other production `INSERT INTO api_keys`, `UPDATE api_keys SET hashed_secret`,
`INSERT INTO workspace_agents` credential mint, or
`UPDATE workspace_agents SET auth_token_hash` writer was found in the audited
server source. Other `workspace_agents` updates are liveness/deletion changes,
not credential-hash writers. Test-only direct SQL fixtures are not production
writers.

`agents/keyring.rs` and `builds/project.rs` carry an explicit
`coordinates_with_durable_rotation` capability. `DurableAgentKeyRing` returns
`true`; `EphemeralKeyRing` and fake hashers retain the default `false` dev/test
exclusion. Durable agent/bootstrap/projector validation is strict; the separate
API empty-ring compatibility rule is only for legacy API stores.

## Lock ordering, deadlocks, and HA

### Lock order

Updating credential writers use:

```text
job/workspace row or OAuth grant/code row or agent/devcontainer/API-key row
  -> token-hash rotation advisory lock
  -> durable signing/reference validation
  -> final credential write
  -> commit
```

Rotation and retirement use:

```text
token-hash rotation advisory lock
  -> encryption_keys and reference reads/writes
  -> audit/outbox and commit-bound epoch notification
  -> commit
  -> local shared-ring reload
```

Rotation/retirement do not take agent, devcontainer, API-key, OAuth grant/code,
job, or workspace row locks. Reference checks are MVCC reads, not `FOR UPDATE`.
Therefore the writer order is acyclic with the rotation order. Projector deletes
and OAuth predecessor updates occur before their rotation lock and cannot form a
cycle with retirement's reference reads. Bootstrap consume remains an
autocommit statement before the permanent agent write; it does not nest a
devcontainer row lock inside the agent/rotation transaction. First-boot seeding
keeps its pre-existing distinct lock and `ON CONFLICT` behavior.

### HA behavior

- The advisory lock and signing-row check are PostgreSQL-durable, so they
  coordinate processes and replicas sharing the database, not just one
  `RotationService` instance.
- A replica with a lagging shared ring can compute a stale hash, but cannot
  commit it after durable rotation. Agent mints exhaust three attempts and
  answer conflict; API mints return a retryable conflict; OAuth issuance rolls
  back; projection rolls back for its sweeper; bootstrap injection is withheld.
  Sliding re-hash remains best-effort and never turns a valid authentication
  into a failure merely because its migration write lost a race.
- Successful audit/outbox/epoch publication and post-commit shared-ring reload
  are unchanged. Refused stale writes and `TokensExist` retirements publish no
  successful mutation event.
- **Mixed-version rolling upgrades remain an operational constraint.** An old
  replica that does not contain this protocol can still perform an unguarded
  write after retirement. The lock-wait regression covers a legacy reference
  committing while retirement waits, but no application-only protocol can stop a
  legacy writer that writes later. Drain old replicas before forced retirement;
  do not claim mixed-version safety until every writer is upgraded or a
  database-enforced guard is separately designed.

## Preserved credential semantics

- Sequence versus secret behavior is unchanged: sliding re-hash migrates the
  same secret's stored HMAC to the signing sequence; retiring the old sequence
  does not revoke that migrated secret. An unmigrated row stops verifying at
  its old sequence's `deletes_at` even though referenced material is retained.
- Sliding re-hash never extends `auth_token_expires_at`. Mint/exchange/bootstrap
  upgrade paths retain their existing TTL stamps, and devcontainer bootstrap's
  absolute expiry is unchanged.
- Expiry enforcement, constant-time verification, redaction, RBAC, audit/outbox,
  epoch notification, and intentional soft-delete/token-less/pre-keyring
  exclusions are unchanged.
- Rows already damaged by the old sweep cannot have their cleared secret
  reconstructed. The reference-first retirement check now avoids misreporting
  them as `UnknownSequence` when references remain; operators must audit and
  re-mint/drain those rows rather than expecting automatic key recovery.

## Regression coverage written (NOT executed)

### New focused cases

- `token_rotation.rs::expired_sweep_and_forced_retire_preserve_api_key_references`
  — mints before rotation, reaches the deadline, runs an unrelated rotation,
  verifies retained API-key material through soft revocation, and clears only
  after hard-delete drain.
- `token_rotation.rs::forced_retire_rechecks_reference_committed_while_waiting_for_lock`
  — holds the rotation lock in a lock-owning legacy-writer transaction, starts
  retirement, commits a reference while retirement waits, and requires the
  under-lock recheck to return `TokensExist` and preserve material. The fixture
  explicitly models a reachable mixed-version legacy writer; new-writer stale
  rejection is tested separately.
- `agent_instance_identity_pg.rs::exchange_rehashes_after_rotation_before_returning_plaintext`
  — uses the real exchange route and a database row lock, not a server test
  hook. A normal sequence-1 agent hashes and blocks before write; rotation
  commits; forced retire refuses the existing reference; the delayed exchange
  must re-hash to sequence 2; only then can retire drain/clear and the returned
  token authenticate. It does not fabricate a token-less `instance_id` row or a
  cleared-material/live-row state.

### Extended existing cases

- `token_rotation.rs::rotate_rehash_retire_lifecycle_on_real_postgres` now
  computes a delayed API hash before rotation, attempts the insert only after
  retirement, requires rejection and rollback, then retries successfully with a
  fresh sequence-2 hash. Its busy-row fixture is minted before rotation rather
  than fabricating a post-retirement reference.
- `token_rotation.rs::metered_store_counts_rehash_success_and_failure` now uses
  a real durable rotation and a pre-rotation row for the successful sliding
  re-hash leg.
- `agent_credentials_pg.rs::unmigrated_old_sequence_credential_dies_at_deletes_at`
  now runs an unrelated sequence-3 rotation after the deadline and requires
  sequence-1 material to remain and forced retire to keep answering
  `TokensExist` while the stranded agent is live.
- `agent_credentials_pg.rs::projected_agent_credentials_carry_the_deployment_token_ttl`
  now exercises the production durable projector writer rather than only the
  ephemeral exclusion.
- `token_rotation_boot_pg.rs::boot_after_retirement_skips_cleared_rows_and_refuses_retired_hashes`
  now requires rejection of a delayed retired-sequence mint instead of inserting
  the exact unreachable row the old test fabricated.
- `authn/rotation/store.rs::statements_keep_the_rotation_guards` now pins both
  reference predicates, exact-count populations, durable signing bounds, and the
  initialized-ring check.
- `agents/keyring.rs::only_durable_rings_join_the_database_rotation_protocol`
  pins the durable-versus-ephemeral capability distinction.
- `pg_auth_store.rs` now drives the published `authn::pg_store` module instead
  of path-including a second source copy, so coordination changes cannot drift
  between test and production. Devcontainer store tests only gained the explicit
  ephemeral-keyring argument required by the guarded bootstrap writer.

The PostgreSQL lock-wait tests contain bounded `pg_stat_activity` polling, but
those real-time waits were **not executed** in this lane.

## Exact ownership and pre-existing/concurrent changes

Files changed by this lane:

- `crates/libredev-server/src/agents/{auth.rs,handlers.rs,keyring.rs,store.rs}`
- `crates/libredev-server/src/agents/instance_identity/handlers.rs`
- `crates/libredev-server/src/authn/pg_store.rs`
- `crates/libredev-server/src/authn/rotation/{mod.rs,service.rs,store.rs}`
- `crates/libredev-server/src/builds/project.rs`
- `crates/libredev-server/src/oauth2/store.rs`
- `crates/libredev-server/src/devcontainers/{executor.rs,store.rs}`
- `crates/libredev-server/tests/{agent_credentials_pg.rs,agent_instance_identity_pg.rs,pg_auth_store.rs,token_rotation.rs,token_rotation_boot_pg.rs,devcontainers_exec.rs,devcontainers_pg.rs}`
- NEW `reports/agent-credential-retirement-coordination.md`

The devcontainer files are included because the brief explicitly required the
bootstrap writer audit and the initial bootstrap mint was a direct bypass of the
same protocol. `mint_bootstrap` now takes an explicit `&dyn KeyRing` so durable
and ephemeral callers cannot be confused; every in-repo call site was updated,
and downstream users of that public helper need the same argument. No migration,
schema, Cargo, lockfile, generated, OpenAPI, or SDK file was edited by this lane.

At lane start, the only pre-existing modifications were:

- `crates/libredev-db/src/pool.rs`
- `crates/libredev-loadtest/src/driver.rs`
- `reports/openapi-surface-integration.md`

Many unrelated concurrent modifications appeared in the shared tree during the
lane. They were not touched or reverted and are not claimed as this lane's work.

## Main-agent scope decision

**Decision required before a global shared-ring safety claim:** the audit found
additional credential tables outside the brief's two required reference
populations. In particular, `provisioners/keys.rs` writes
`provisioner_keys.hashed_secret`, `workspace_proxy/mod.rs` and its store write
`workspace_proxies.hashed_secret`, and OAuth2 also has client-secret, code, and
refresh-token artifacts. Boot evidence shows shared `TokenHasher` use for the
provisioner/daemon plane. These populations were not silently added to
`TOKENS_BY_SEQUENCE_SQL`, `CLEAR_EXPIRED_SQL`, or this lane's writer protocol.
The devcontainer bootstrap writer was guarded because bootstrap was explicitly
named in the brief; its separate reference-population semantics were not changed.

The main agent must decide whether those additional populations intentionally
follow expiry-only retirement or require the same no-clear-before-drain guard and
writer coordination in a separately owned gate. Until then, this report claims
the restored invariant **only for `api_keys` and live `workspace_agents`**, not
for every credential table that can use the shared ring.

## Remaining validation (later authorized; NOT run here)

- Formatting/lint/compile: `cargo fmt --check`,
  `cargo clippy -p libredev-server --all-targets`, and
  `cargo check -p libredev-server --all-targets`.
- Focused tests: `cargo test -p libredev-server --lib`,
  `cargo test -p libredev-server --test token_rotation`,
  `cargo test -p libredev-server --test token_rotation_boot_pg`,
  `cargo test -p libredev-server --test agent_credentials_pg`,
  `cargo test -p libredev-server --test agent_instance_identity_pg`,
  `cargo test -p libredev-server --test pg_auth_store`,
  `cargo test -p libredev-server --test devcontainers_pg`, and
  `cargo test -p libredev-server --test devcontainers_exec`.
- OAuth2 regression suites because `oauth2/store.rs` gained coordination while
  retaining its existing public error enum: `oauth2_provider` and
  `oauth2_provider_settings_pg`, plus the broader server suite for fixture and
  error-mapping compatibility.
- Existing HA/rotation suites, real post-deadline re-mint through live exchange
  and plan re-projection, path-level PostgreSQL suites, harness real-time waits,
  and the 0060 Down execution remain later authorized validation. In particular,
  verify lock-wait tests cannot hang, advisory-lock ordering under concurrent
  projector/OAuth/retire load, and epoch-listener convergence after stale-write
  rejection.
- Audit any rows affected by the old reference-blind sweep before relying on
  retirement error semantics or re-minting production credentials.
