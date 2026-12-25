# App-status → workspace activity pipeline

Date: 2026-12-25

## Owned changes

- `crates/libredev-server/src/apps/handlers.rs`
- `crates/libredev-server/src/apps/store.rs`
- `crates/libredev-server/tests/app_status_activity_pg.rs` (new)
- `reports/app-status-activity-pipeline.md` (new)

`workspaces/usage.rs` did not need an edit: the producer reuses `ActivitySource::AppSession`, whose existing stable persisted label is `workspace_app`. No realtime/topic/projector, deadline/scheduling, external-auth/agent, generated, Cargo, migration, ledger, frontend, or feature-continuation files were changed. No public usage-ping route was added.

## Exact transition and attribution contract

`POST /api/v1/agent/app-status` retains its existing state/UUID validation, message/URI sanitization, authenticated-agent extraction, agent-facts lookup, app ownership check, status insertion, and `204 No Content` success response. After ownership and sanitization, but before insertion, `previous_app_status_state` reads the newest row for the same `(agent_id, app_id)`, ordered like `latest_statuses`. A previous-state read error or status-insert error is returned and does not call activity.

After a successful insert, the handler calls the existing `workspaces::usage::bump_best_effort` exactly when this boolean is true:

```text
new_state == "working" OR previous_state == "working"
```

| Previous state | New state | Activity call |
| --- | --- | --- |
| none / any state | `working` | yes, including initial and repeated `working` |
| `working` | `idle`, `complete`, or `failure` | yes |
| none / `idle` / `complete` / `failure` | `idle`, `complete`, or `failure` | no |

Thus `idle → complete`, `complete → failure`, repeated non-working states, and an initial non-working report still insert and project status but do not create usage activity. Every `working → working`, non-working → `working`, and `working → non-working` report does.

The activity facts are server-resolved, not body-supplied:

- `workspace_id` and `user_id` come from the authenticated agent's verified `agent_facts` join (`user_id` is the workspace owner);
- `agent_id` is the authenticated agent's own id;
- attribution is the existing `ActivitySource::AppSession`, persisted as `meta.source = "workspace_app"`.

The status write and activity write remain separate transactions. `bump_best_effort` logs any activity error at warning level with the error, workspace id, and source. An unexpected ping/deadline/wake storage error therefore remains visible in logs, but does not change the already-valid status response to an error and never rolls back the status row. The activity transaction has no compensating write to the status table. A failed status insert, by contrast, returns its error before any activity call.

Legitimate activity no-ops retain the existing primitive's semantics: evidence can be appended while `last_used_at` and `deadline_at` stay unchanged for prebuilds, dormant/deleted workspaces, manual-shutdown `NULL` deadlines, or targets that are not ahead. Existing forward-only deadline/dormancy updates, max-deadline clamping, latest-succeeded-start predicate, and owner wake behavior are unchanged; wakes still occur only through `record_activity` when its lifecycle outcome moves.

## PostgreSQL tests written but not run

New integration coverage: `crates/libredev-server/tests/app_status_activity_pg.rs`. It drives the real authenticated route through the production API router and uses fresh migrated PostgreSQL databases.

1. `initial_and_repeated_working_record_verified_activity` — initial and repeated `working` each append attributed activity and move the old dormancy/deadline clocks forward without regression.
2. `every_transition_away_from_working_records_activity` — covers `working → idle`, `working → complete`, and `working → failure`, plus re-entry into `working`.
3. `unrelated_transitions_insert_status_without_activity` — initial/repeated `idle`, `idle → complete`, `complete → failure`, and `failure → idle` preserve `204` insertion/projection while creating no ping or lifecycle move.
4. `activity_never_regresses_dormancy_or_deadline_and_never_creates_one` — future `last_used_at`/deadline values remain fixed, and both entering and leaving `working` preserve a manual-shutdown `NULL` deadline.
5. `prebuild_and_dormant_exclusions_survive_the_producer` — entry and departure reports retain keyless evidence but do not move prebuild/dormant lifecycle clocks or resurrect a dormant workspace.
6. `authentication_validation_and_ownership_bind_every_bump` — pins exact workspace/agent/owner/source attribution, cross-agent foreign-app `404`, rejection of client-supplied identity fields, invalid state/UUID behavior, and absence of writes/activity on rejected reports.
7. `activity_failure_preserves_status_and_rolls_back_only_activity` — a test trigger forces the usage-ping insert to fail; the status and `204` survive with no partial activity/lifecycle write, then a later `working → idle` succeeds after the trigger is removed.
8. `failed_status_insert_never_reaches_activity` — a status-table trigger forces insertion failure and proves that neither activity nor lifecycle writes occur.

**None of these tests was executed.** Per the write-only restriction, no cargo/rustc/pnpm command, test, build, compilation, generator, formatter, migration, network operation, or live-system operation was run.

## Validation handoff

When execution is allowed:

- run `cargo test -p libredev-server --test app_status_activity_pg` (the tests skip cleanly if test PostgreSQL is unavailable);
- run the existing `workspace_usage_pg` and app-status ingestion-safety suites to check the shared primitive and prior validation/sanitization contracts;
- run formatting, compilation, and clippy checks for `libredev-server`;
- in the forced-bump-failure case, confirm the warning log contains `workspace activity bump failed`, the forced database error, the workspace id, and `source=workspace_app` (the test pins the HTTP/database boundary, not log capture);
- verify the final diff remains limited to the owned files above and that route inventory is unchanged.
