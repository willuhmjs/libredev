# Coder migration settings preservation

Date: 2026-12-23

## Scope

This lane updates the Coder bundle planner/executor and the existing user
quiet-hours route. It does not edit `notify/handlers.rs`, other notification
implementation files, CLI `lib.rs`/`cli.rs`, generated files, or the OpenAPI
surface.

Owned implementation and regression coverage:

- `crates/libredev-cli/src/migrate.rs`
- `crates/libredev-cli/tests/migrate.rs`
- the basic migration fixtures for a preservable quiet-hours cron and a real
  target notification-template name
- the narrow quiet-hours delegation portion of
  `crates/libredev-server/src/workspaces/scheduling.rs`
- `crates/libredev-server/tests/workspace_authz_pg.rs`
- this report

## Exact migration semantics

### Quiet hours

- Every non-empty `users[].quiet_hours_schedule` remains in the user action's
  `body.quiet_hours_schedule`, including values the target cannot represent.
- A supported value is normalized to the target's daily-cron form
  `CRON_TZ=<zone> <minute> <hour> * * *` and captured in a separate
  `quiet-hours` action. Settings actions follow all user create/reconcile
  actions.
- Named schedules such as `weeknights`, weekday-specific cron expressions, and
  invalid minute/hour fields are **not** approximated. The raw value remains in
  the plan, a `quiet-hours` refusal explains the target constraint, and no
  quiet-hours write is planned. This is an explicit unmigrated setting, not a
  drop note.
- Apply reads `GET /api/v1/users/{user}/quiet-hours`. A false `user_can_set`
  produces a `policy-skipped` action status and a top-level
  `policy_skipped` report counter; it is not an RBAC failure and sends no PUT.
  If policy changes before a denied write, the CLI requires the specific
  deployment-policy error and rechecks `user_can_set` before classifying the
  skip; an RBAC 403 is not relabeled. Entity selections that exclude `users`
  produce an explicit plan note when settings were captured.
- With custom schedules allowed, the CLI compares both `user_set` and the
  normalized `raw_schedule`. It writes only on drift through the existing PUT
  route and verifies that the response preserved the requested value. A
  matching replay sends no write.

### Notification preferences

- The planner accepts the existing row-array capture and both supported map
  bodies: `disabled` and `template_disabled_map`. If both maps occur in one
  capture object, `template_disabled_map` wins, matching the existing route.
  Each non-empty per-user set becomes a separate
  `notification-preferences` action after user reconciliation.
- Only captured sparse preferences are reconciled. Unrelated explicit target
  preferences are not cleared or rewritten.
- Apply reads `GET /api/v1/notifications/templates`. Every supplied
  `template_name`, `notification_template_id`, or `template_id` must match
  exactly one catalog row by exact name or exact target UUID. All identifiers
  on a row must agree on one target UUID. Zero matches, multiple matches,
  conflicting identifiers, or conflicting states after resolution refuse the
  whole preference action **before any preference PUT**. No underscore/hyphen
  or other name guessing is performed.
- The resolved UUID map is compared with
  `GET /api/v1/users/{user}/notifications/preferences`. A matching replay sends
  no write. Drift is written through the existing foreign-user preference PUT
  route using the capture's supported map shape, and the response is checked
  for preservation.
- Settings actions do not create synthetic entity-mapping rows. The existing
  user/template mapping file remains the source of user and template identity.
- A user-create HTTP 409 is reconciled by rereading the unique username before
  settings run. Zero or ambiguous user reconciliation is an error.

## Quiet-hours delegated administration

The original self-service write check is unchanged: a user acting on their own
quiet hours still requires `workspace:update`.

For a different target user, PUT now requires both:

1. the narrow `user:manage` credential scope; and
2. `Action::Update` on the concrete `user` principal through the existing
   principal-administration RBAC path, including PAT resource allow-list
   intersection and service-account tenant checks.

Cross-user GET retains the existing self/deployment-owner `read` path. A
non-owner delegated reader instead needs `user:manage` plus concrete-user
`Action::Read`; update-only delegation does not widen reads.

The write locks the target user row, honors deployment `user_can_set`, and
avoids both the database update and audit event when the normalized value is
unchanged. A real delegated change records a `delegated_quiet_hours_update`
audit event in the same transaction (and outbox when configured). The audit
actor is the migration operator; the resource and target identify the user
whose settings changed. Additional fields retain the previous and new
schedules.

## Existing notification route and remaining server handoff

`notify/handlers.rs` was not changed. Its existing foreign-user preference
route continues to require the generic `update` scope plus ordinary
notification-preference RBAC, and continues to accept both `disabled` and
`template_disabled_map`. Migration operators therefore need the permissions
required by these existing routes in addition to the quiet-hours permissions
described above.

The notification preference route itself does not currently write an audit
event. Any preference-audit change remains an explicit server handoff to the
active notification lane; this migration does not claim or implement that
behavior. The quiet-hours delegated write does have the transactional audit
behavior described above.

## Verification

Successful focused runs:

- `cargo test -p libredev-server --test workspace_authz_pg user_quiet_hours_delegation_requires_rbac_and_audits_only_changes -- --exact --nocapture` — **1 passed**.
- `cargo test -p libredev-server --test workspace_authz_pg -- --nocapture` — **14 passed, 0 failed**.
- `cargo test -p libredev-server --test workspaces_pg scheduling -- --nocapture` — **2 passed, 0 failed**.
- `cargo test -p libredev-server --test workspaces_pg user_schedule_routes_persist_defaults_and_quiet_hours -- --exact --nocapture` — **1 passed**.
- `cargo test -p libredev-cli --test migrate importer_ -- --nocapture` — **16 passed, 0 failed** on the importer round-trip/replay/mapping/policy/conflict suite before the final policy-race and multi-identifier hardening described above.
- `cargo test -p libredev-cli --lib migrate::tests -- --nocapture` — **4 passed, 0 failed** before the final multi-identifier unit case was added.
- Rustfmt checks on all edited Rust files, `git diff --check` on tracked edits, and trailing-whitespace checks on every owned file — **passed**.

External/shared-tree blockers observed on final rerun attempts:

- `cargo test -p libredev-cli --test migrate -- --nocapture` could not reach the tests because unrelated active `coder_agents` memory/store code currently has compile errors (missing sealed types, trait mismatches, and missing fields). No file in that lane was edited here.
- `cargo test -p libredev-server --test notify_pg preferences_enforce_defaults_opt_out_opt_in_and_direct_writes -- --exact --nocapture` could not compile `notify_pg.rs`: `.execute(pool)` at lines 1872/1884/1885 needs a borrowed pool under the current SQLx API. The active notification test file was not edited here.
- A full `cargo check -p libredev-server --tests` additionally found an unrelated external-auth unit-test `KeyRing` import error.
- `cargo clippy -p libredev-server --test workspace_authz_pg -- -D warnings` was blocked by pre-existing dependency lints in `libredev-mesh-proto`, `libredev-notify`, `libredev-agent-api`, and `libredev-types`; it did not produce a clean lint result for this lane.

The notification-route source was inspected without modification: its existing tests cover both map shapes and foreign-user administration, but the focused test target could not execute because of the compile blocker above.
