# Runtime IdP-sync durable-store lane (slice 2)

Date: 2026-12-23

## Scope and landed files

This lane implements only the durable-store substrate for the runtime IdP-sync
plan. It does **not** mount routes, add `idpsync_settings` resource constants,
add PAT scopes, change authorization models, or edit reconciliation/handlers,
client/site code, generated files, or the OpenAPI surface.

- `crates/libredev-db/migrations/0053_idpsync_settings.sql` — forward-only
  `idpsync_settings` table.
- `crates/libredev-db/tests/idpsync_settings_migration.rs` — schema contract,
  idempotence/concurrent startup, and manual Down/reapply coverage.
- `crates/libredev-server/src/oidc/idpsync_settings.rs` — typed v1 documents,
  pure validation/canonicalization, mapping diffs, revision CAS, Postgres and
  in-memory stores, and focused tests.
- `crates/libredev-server/src/oidc/mod.rs` — only the new module registration
  in this lane (the file also contains concurrent work from other lanes).

## Exact migration-prefix handoff

The directory was re-inspected before claiming a prefix. `0051` is
`0051_lifecycle_notification_kinds.sql`; `0052` is now occupied by
`0052_prebuild_agent_reinit.sql`, so the plan's paper claim of `0052` could not
be used. `0053` was free and is claimed by this lane as
**`0053_idpsync_settings.sql`**. Later API slices must not reuse or renumber
it. The next prefix to re-audit and claim at handoff is **`0054`** (unless a
later concurrent migration has already claimed it); the migration coordinator
should perform the final directory audit before assigning that prefix.

The table uses `(organization_id, kind)` as its sole primary key, a nil UUID
for deployment/site scope, a closed kind CHECK, positive revision CHECK, and
JSON-object CHECK. It has no foreign keys, triggers, functions, secondary
indexes, or backfill. Absence of rows preserves static-config fallback. The
bundled runner is forward-only; the test's Down mirror manually drops the
table, removes the `0053_idpsync_settings` migration record, and reapplies the
unchanged forward file.

## Store contract and scope matrix

- `organization_sync`: deployment/nil UUID only.
- `group_sync`: deployment/nil UUID defaults and organization overrides.
- `role_sync`: organization UUID only; the nil site sentinel is not writable,
  matching the plan's site-role-sync prohibition.
- Documents are plain JSON objects with explicit `"v": 1`; unknown versions,
  unknown fields, malformed claim paths/mappings, and invalid regex filters
  fail validation. Writes canonicalize mapping arrays by sorting and
  deduplicating entries and values.
- Mapping diffs apply adds before removes. An exact value in both lists is
  removed, and removing the final value retains the key with `gets: []`.
- `expected_revision = 0` is insert-only; positive revisions are update-only
  CAS. Conflicts return the current revision (zero if no row exists). The
  Postgres mapping-diff operation holds `FOR UPDATE` through its transaction;
  the in-memory backend serializes writes with a mutex and the shared CAS
  contract prevents concurrent double commits.

## Slice-1 RBAC dependency for later API slices

Slice 1 is a **dependency, not something landed by this store lane**. Later
API slices must first land/coordinate:

1. `authorization::resources::IDPSYNC_SETTINGS` and the corresponding
   custom-role permission catalog entry.
2. PAT scopes `idpsync_settings:read` and `idpsync_settings:update`, including
   `MINTABLE_SCOPES`, aliases as applicable, and `scope_pair` mappings.
3. The organization-admin bootstrap grant and the documented existing-role
   backfill/re-seed decision.
4. Handler gates and the role-mapping delegation check requiring
   `assign_org_role.update` for every changed role-mapping row.

The public scope-discovery owner actively owns the shared `authn` files. This
lane deliberately did not edit `authn/store.rs`, `authorization/model.rs`, or
any shared RBAC file. Later API work must coordinate with that owner rather
than adding a competing scope/resource implementation.

## Verification

Passed:

- `cargo test -p libredev-db` — all unit, integration, migration, and doc tests
  passed, including the new 3-test `idpsync_settings_migration` target.
- `cargo check -p libredev-db` — passed.
- An isolated temporary harness containing only the final
  `oidc/idpsync_settings.rs` module — **6 passed** (pure validation, mapping
  diffs, memory CAS/isolation, and transactional Postgres CAS/isolation). The
  harness was removed after the run.
- Targeted Rustfmt checks, migration structural validation, whitespace checks,
  and the 0001–0053 contiguous-prefix audit — passed.

The official server commands also passed before the final Postgres transaction
hardening: the focused module tests were 6/6 and `cargo check -p libredev-server`
passed. After that hardening and the additional same-kind site/organization
assertions, the official server test rebuild and library check were blocked by
unrelated concurrent edits, not by a reported error in `idpsync_settings.rs`:

- `authn/pg_store.rs`: `AuthStore for PgAuthStore` missing `mark_user_seen`.
- `audit/pg_tests.rs`: three `RetentionConfig` initializers missing
  `expired_api_keys_grace`.
- `prebuilds/metrics.rs`: `Metric::has_gauge` and `Metric::has_counter` are
  unavailable; compiler suggests `get_gauge`/`get_counter`.
- `authn/service.rs`: `Utc` is not in scope at the new `mark_user_seen` call.
- `firewall/retention.rs`: `sqlx::Error` cannot be converted to `ApiError` at
  two `?` sites.
- The latest library-check attempt also found `mfa/handlers.rs:873`, `:904`,
  and `:910` returning `ApiError` where the surrounding function expects
  `RouteError` (three `E0308` mismatches).

These files were not edited by this lane. The exact unrelated blocker set
changed while other lanes were editing; the official server verification
commands must be rerun after those owners settle their changes.

## Deferred surfaces

Routes, effective static/runtime resolution, audit event emission, RBAC/PAT
gates, claim discovery, HA invalidation, typed clients, Svelte pages, and
OpenAPI promotion remain with their respective later slices/owners.
