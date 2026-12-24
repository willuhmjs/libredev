# OIDC reconciliation lane (returning-user group sync)

## Owned surface

- `crates/libredev-db/migrations/0043_oidc_group_sync.sql`: adds `source`
  text columns (default `'user'`) to `group_members`,
  `organization_members`, and `role_assignments`. Plain text, no CHECK, so a
  SCIM lane can tag `'scim'` rows without a schema change. Group-row
  provenance stays on the pre-existing `groups.source` enum.
- `crates/libredev-server/src/oidc/reconcile.rs`: the whole sync surface —
  mapping parsing (`GroupSyncSettings::from_config`, fail-closed), the pure
  diff (`plan`, `desired_from_claims`, unit-tested), and `sync_user`, which
  carries its OWN SQL against the shared tables (see integration notes
  below).
- `crates/libredev-config/src/lib.rs`: `OidcGroupSyncConfig` section, eight
  new CLI/env bindings (`oidc-group-sync*`, `oidc-organization-*`,
  `oidc-default-organization`), and the config test.
- `crates/libredev-server/src/oidc/mod.rs`: `OidcSettings.group_sync` +
  boot warning; `handlers.rs`: the callback's Step 8.5 (after identity
  resolution/refresh, before MFA/session issuance).
- `crates/libredev-server/tests/oidc_reconcile_pg.rs` and the unit tests in
  `reconcile.rs`: first-login, returning-login, add/revoke, org transfer,
  manual preservation, cross-org, custom-role, suspension, audit.

## Behavior contract (for the users/SCIM lanes)

- Login reconciliation only ever inserts rows tagged `source = 'oidc'` and
  only ever deletes rows tagged `source = 'oidc'`. Anything tagged otherwise
  (`'user'`, future `'scim'`) is invisible to revocation.
- `users::store::assign_role` / `add_organization_member` /
  `replace_group_members` still write rows with the default `'user'` tag.
  Consequences: (a) an admin rewrite of a member's org roles via
  `PUT .../members/{user}/roles` re-materializes rows as manual and thereby
  shields them from sync churn — this is intentional (manual-override wins);
  (b) when SCIM lands it should insert with its own tag and diff only its own
  rows, mirroring this module.
- Provisioning default-organization membership is tagged `'user'` on purpose
  so a later claim move never strips a newcomer's last organization. The
  first-user-owner path (`bootstrap::seed_first_owner_tx`) is untouched and
  outranks all mappings.
- Suspension (`oidc.group_sync.suspend_unassigned`, default off) goes through
  the same three writes the users lane's status pipeline uses: `users.status`,
  `user_status_changes`, `api_keys.revoked_at`, plus
  `auth_store.revoke_all_for_user` + `authorization::invalidate_role_cache()`
  post-commit. It never touches site-`owner` accounts (site scope = the
  `SITE_ROLE_SENTINEL` nil uuid in `role_assignments.organization_id`).
- Sync failures roll back and are logged; the login continues on existing
  grants (decision, not accident). Only a committed suspension refuses the
  sign-in.

## Asks / notes for other lane owners

- **users lane**: no changes requested to `users/store.rs`; this lane avoids
  it deliberately. If you add a bulk "delete all synced rows" admin action,
  the `source` column is your filter. Also note `role_assignments` rows for
  site scope use the nil sentinel — reconciliation never writes or deletes
  site-scope rows.
- **SCIM lane**: migration 0043 intentionally uses text, not an enum, for the
  row tags. Reuse `group_matches` semantics (exact or final `/` segment) if
  you map group paths.
- **authn lane**: `PgAuthStore::revoke_all_for_user` semantics are relied on
  for suspension; no interface change needed.

## Status / verification (2026-12-23, final)

- `cargo test -p libredev-config`: green (54 unit + all integration suites),
  including `oidc_group_sync_defaults_off_and_flags_wire_through`.
- `cargo test -p libredev-server --lib oidc::reconcile`: **8 passed, 0 failed**.
- `cargo test -p libredev-server --test oidc_reconcile_pg`: **9 passed, 0
  failed** against real Postgres (provisioning default, first-sync tagging +
  auto-created `oidc` groups, add/revoke with manual preservation, org
  transfer, cross-org + org-claim mapping, custom-role grant/revoke,
  unknown-target skips, suspension + owner exemption, audit payload).
  Three suites initially failed on TEST-HARNESS bugs (row-count helpers
  missing `WHERE ... = $1`; seeded `api_keys.kind` `'at'` is the wire
  prefix, the enum value is `'session'`) — engine behavior was correct
  throughout; both fixed in the test file.
- `cargo test -p libredev-server --test oidc`: **27 passed, 0 failed** —
  the full callback flow (group gate, MFA pending handoff, session
  issuance, rate limiting) is unchanged with sync disabled / no DB
  attached. Also added the missing `IdpTokens` import the service-account
  test needed in this harness.
- Migration renumbered `0039` → `0043`: three other lanes claimed `0039`
  concurrently (`0039_ha_control_plane`, `0039_scim_provisioning`,
  `0039_workspace_proxies`). The runner keys versions on the filename stem
  so there was no hard ledger conflict, but one number per lane is the
  convention; 0040–0042 were verified not to touch
  `group_members`/`organization_members`/`role_assignments`, so running
  this migration after them is safe.
- `cargo check --workspace --all-targets` (as of this pass): no errors in
  this lane's files. All other lanes' earlier failures have since been
  fixed by their owners (`connectionlog/api.rs`, `scim/*`,
  `tests/ha_failover_pg.rs` now compile). One stale pin remains outside
  this lane: `tests/security_properties.rs` asserts `TOKEN_TYPES` has 6
  entries; the workspace-proxy lane grew it to 7 (`"px"`) in
  `authn/tokens.rs`.
- The `0039_ha_control_plane.sql` global PG blocker (re-created
  `mesh_peers`, which 0004 already builds) has been resolved by the HA
  lane; all `*_pg` suites migrate and run again. The workspace-proxy lane
  likewise renumbered its duplicate `0039` to `0044`. `0039_ha_control_
  plane` and `0039_scim_provisioning` still share the `0039` prefix — the
  runner keys on the filename stem so both apply fine, but the owners may
  want distinct numbers for clarity.

## Historical compile fixes (this lane, all now resolved)

- `ReconcilePlan` vs `SyncOutcome` (E0609/E0308/E0277): `sync_user` applied
  the plan through the wrong type; now constructs
  `SyncOutcome { plan: plan(...), .. }` and iterates a snapshot
  (`let plan = outcome.plan.clone();`) while growing `outcome.skipped`/
  `created_groups`.
- Borrowed-SQL/column-name lifetime (E0521): dynamic `row.get(second)`
  replaced by fixed-column helpers (`group_pairs`/`role_pairs`) over
  `&'static str` const SQL.
- Moved value (E0382) in `desired_from_claims`: per-branch ownership of the
  claim value instead of share-then-log.
- `ProviderError` equality (E0369): now derives
  `Debug, Clone, PartialEq, Eq, thiserror::Error` (string-only payloads).
