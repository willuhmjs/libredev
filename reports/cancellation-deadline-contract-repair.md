# Cancellation/deadline contract repair — gate 143

Date: 2026-12-25

## Scope and preserved enforcement

This was a coordinated WRITE ONLY repair of the support-debug findings. It did
not change `builds/cancel_policy.rs`, `scheduler/rules.rs`, generated files,
OpenAPI/SDK output, migrations, Cargo files, or any live system.

The cancellation rule is now stated unambiguously in the owned management and
UI surfaces:

- With `allow_user_cancel_jobs=false`, ONLY a caller who passes the normal
  authorization ceiling AND has the **deployment owner role** may override the
  restriction on a running job.
- Workspace ownership alone does **not** override the restriction.
- Pending-job cancellation remains exempt from this flag.
- The generic route's dual ceilings, existing RBAC checks, fail-closed missing
  policy behavior, and owner-role-only enforcement are unchanged. No server
  cancellation test count was altered or reconciled in this lane; the Svelte
  additions below pin documentation only and are not a cancellation-count fix.

## Exact deadline semantics

### Live autostart eligibility

`workspaces/deadline.rs` now loads the live template
`allow_user_autostart`, workspace `lock_autostart`, and owner `users.status`
facts in the same transaction as the other deadline policy inputs. The shared
next-autostart refinement returns no autostart candidate unless all of these
are true:

1. the template allows user autostart;
2. the workspace is not `lock_autostart`;
3. the owner is active; and
4. the existing future-cursor/zoned-cron/block-day rules produce an allowed
   future start.

Thus `lock_autostart` and owner eligibility do belong in “allowed,” matching
the scheduler's autostart gates. When any of the three live facts disallows
autostart, initial enqueue keeps `now + effective TTL` and activity keeps
`now + activity_bump_ms`; only the refinement is omitted. The ordinary activity
bump is not disabled.

`lock_autostop` is intentionally not an autostart-eligibility input. The
suspended-owner immediate-autostop security rule, ordinary lock-autostop
behavior, prebuild exclusion, dormant activity exclusion, and scheduler rules
are unchanged.

### Ordinary windows, crossing, and guards

The documentation now describes the complete existing calculation rather than
only `now + bump`:

- Initial start's ordinary target is `now + effective TTL`; activity's ordinary
  target is `now + activity_bump_ms`.
- Only a **strict** crossing (`ordinary > future allowed autostart`) changes
  the target to `autostart + effective TTL`. Touching the boundary is not a
  crossing.
- Initial targets retain the `max_deadline_at` cap.
- Activity retains the locked-row `max_deadline_at` re-clamp and forward-only
  `target > existing deadline` guard. It never creates an absent deadline or
  moves one backward.
- Zero TTL/activity values retain their intentional disabled behavior.

## Overflow protocol (checked-maximum alternative)

This lane uses the brief's checked-maximum alternative rather than changing the
shared calculation signatures to `Result<Option<_>, _>`.

The exact ceiling is **3,153,600,000,000 ms** (100 365-day years), exported in
Rust as `MAX_DEADLINE_DURATION_MS` and in the settings UI as `MAX_POLICY_MS`.

1. **Every template management write** accepts only durations in
   `0..=3_153_600_000_000` for `default_ttl_ms`, `autostop_warn_ms`,
   `failure_ttl_ms`, `dormant_after_ms`, `auto_delete_when_dormant_ms`, and
   `activity_bump_ms` where that field is exposed. Negative and larger values
   answer `400 VALIDATION_FAILED` naming the field. Zero remains explicit
   disable; an absent merge key remains unchanged.
2. Create validates in `templates/handlers.rs` and again at the store boundary.
   SQL and in-memory create/PATCH stores both enforce the same rule, so the
   transaction-joined lifecycle PATCH is covered without editing its unowned
   handler. Schedule PUT validates its four exposed lifecycle durations before
   opening its update transaction. Workspace scheduling updates and user
   default schedules retain their existing one-minute/30-day limits.
3. **Legacy/out-of-band rows fail closed.** For non-prebuild workspaces,
   `load_policy_tx` validates the effective TTL and activity bump against the
   same range before constructing a `DeadlinePolicy`. An invalid stored value
   returns an internal error instead of reaching `checked_add_signed` and
   collapsing into `None`. Prebuilds keep their existing reconciler-owned
   exclusion even when inspecting a legacy invalid row.
4. Enqueue propagates that error and rolls back the build/job/cursor transaction;
   it never inserts a start with an overflow-induced NULL deadline. Activity
   propagates the error and rolls back its ping, last-used move, and deadline
   update together. `None` remains reserved for intentional disabled/prebuild/
   no-target outcomes under a valid loaded policy.

## Comments and UI corrected

- `site/src/routes/(app)/templates/[name]/settings/+page.svelte` and
  `site/src/lib/template-policies.ts`: owner-role-only cancellation, no
  workspace-owner override, pending exception, full activity-crossing semantics,
  and the 100-year input ceiling.
- `crates/libredev-types/src/templates.rs` and `template_extra.rs` (comments
  only): the same cancellation and activity contracts plus management maxima.
- `crates/libredev-client/src/template_policies.rs` (comments only): the same
  wire semantics.
- `crates/libredev-server/src/templates/store.rs`, `templates/handlers.rs`, and
  `workspaces/scheduling.rs`: matching internal/API comments.
- `reports/template-lifecycle-policy-management.md`: old gate-61 text preserved;
  a dated addendum supersedes its ambiguous cancellation shorthand.

## Tests written (NOT run)

### Rust unit tests

- `workspaces/deadline.rs`
  - `autostart_refinement_requires_live_scheduler_eligibility`
  - `stored_duration_overflow_is_an_error_not_a_disabled_deadline`
- `workspaces/scheduling.rs`
  - `template_schedule_rejects_duration_overflow_without_changing_zero_semantics`
- `templates/store.rs`
  - `management_duration_validation_rejects_i64_max_at_the_store_boundary`

### Real-PostgreSQL integration tests

Added to `crates/libredev-server/tests/templates_lifecycle_pg.rs`:

- `deadline_duration_i64_max_is_refused_by_create_patch_and_schedule_put` —
  every exposed duration on create/PATCH and all four schedule-PUT durations;
  field-specific 400s, zero orphan creates, unchanged rows, and unchanged audit.
- `schedule_put_autostart_flag_live_updates_activity_on_existing_workspace` —
  real management PUT flips true/false/true on an existing workspace; activity
  alternates between autostart+8h and the ordinary one-hour window.
- `schedule_put_autostart_flag_live_updates_enqueue_on_existing_workspace` —
  real management PUT and manual-start route prove initial enqueue uses
  autostart+8h when allowed and the ordinary eight-hour TTL when false. Manual
  start is used deliberately because the scheduler correctly refuses automatic
  start when the flag is false.
- `legacy_i64_max_deadlines_fail_enqueue_and_activity_without_writes` — direct
  legacy SQL seeds `i64::MAX`; enqueue errors with no new build/deadline/cursor
  move, and activity errors with no ping, last-used move, or deadline change.

### Svelte/TypeScript tests

- `site/src/lib/template-policies.test.ts`: exact maximum and `i64::MAX`-shaped
  input refusal, owner-role/workspace-ownership/pending cancellation wording,
  and ordinary-plus-strict-crossing/max/forward-only activity help.
- `site/src/routes/(app)/templates/[name]/settings/route.test.ts`: source-level
  assertion for the corrected cancellation contract and removal of the old
  ambiguous sentence.

## Surface handoffs

- **OpenAPI/docs owner:** the Rust doc comments for `Template`,
  `CreateTemplateRequest`, `UpdateTemplateRequest`, `TemplateScheduleView`, and
  `UpdateTemplateScheduleRequest` changed. Perform the normal content-only
  regeneration of `openapi.json`, `site/src/lib/api/types.gen.ts`, and any
  generated API documentation/inventory snapshots. No route or field shape was
  added or removed. The new validation ceiling is a behavioral contract;
  generated numeric schema metadata does not yet express it, so the surface
  owner should decide separately whether to add an explicit schema maximum.
- **SDK/client owner:** no OpenAPI-SDK generation was performed. Typed clients
  must honor the 100-year validation ceiling and the clarified cancellation and
  activity semantics. The handwritten client comments and Svelte validator are
  already aligned.
- **Workspace-create validation owner:** `workspaces/mod.rs` was outside this
  gate's ownership and was not edited. Its `validate_create_request` currently
  checks the TTL sign but does not apply the scheduling update's 30-day ceiling
  to a direct create `ttl_ms`. The new shared policy load makes an excessive
  value fail the initial enqueue and roll back the create rather than silently
  disabling autostop, but that path does not yet give the same early
  field-specific 400 as scheduling update. The owner should align direct and
  delegated create validation with the chosen workspace TTL ceiling and add the
  corresponding create boundary test. User default schedules already call the
  existing scheduling TTL validator.
- **Data/operations owner:** no migration was made or permitted. Existing rows
  are not rewritten; an out-of-range effective TTL or activity bump now fails
  closed when that non-prebuild deadline policy is loaded. Any cleanup of such
  legacy rows must be a separately reviewed operations change.

## Validation handoffs (not executed here)

No cargo, rustc, pnpm, test, build, compilation, generator, formatter, migration,
network, commit, push, or deploy command was run. Run at least the following in
a writable validation lane with real PostgreSQL available:

```sh
cargo test -p libredev-server --lib workspaces::deadline::tests
cargo test -p libredev-server --lib workspaces::scheduling::tests
cargo test -p libredev-server --lib templates::store::tests
cargo test -p libredev-server --test templates_lifecycle_pg
cargo test -p libredev-server --test scheduler_pg
cargo test -p libredev-server --test workspace_usage_pg
cargo check -p libredev-server --tests
cargo check -p libredev-types -p libredev-client
pnpm -C site test -- template-policies settings/route
cargo fmt --all -- --check
```

The PostgreSQL tests are written but unvalidated and must not be treated as
passing until run against the repository's real test-Postgres harness.
