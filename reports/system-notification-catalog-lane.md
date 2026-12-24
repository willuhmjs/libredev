# System notification catalog lane

Date: 2026-12-23

## Implementation and mounted-route proof

- `crates/libredev-server/src/notify/handlers.rs:193-206` is the final implementation. `system_templates` loads the same live template metadata as the general catalog and retains templates with `group_name == "Workspace Events"`; it no longer has a stale four-name allowlist.
- `crates/libredev-server/src/notify/mod.rs:63-66` mounts `GET /notifications/templates/system` to `handlers::system_templates`.
- `crates/libredev-server/src/router.rs:231` merges `crate::notify::routes()` into the API router. The route is therefore available as `/api/v1/notifications/templates/system` when the API router is nested under `/api/v1` (as in the route fixture).

The exact system catalog returned by that group classification is:

1. `autostop-reminder`
2. `template-deprecated`
3. `workspace-auto-upgraded`
4. `workspace-build-failed`
5. `workspace-created`
6. `workspace-deleted`
7. `workspace-dormant`
8. `workspace-dormant-automatic`

`test-notification` and `custom-notification` remain in the general catalog under `Notifications`, but are excluded from the system catalog. No migration, generated file, OpenAPI surface, Svelte file, or unrelated notification delivery logic was changed for this fix.

## Tests and checks

- Added `system_template_catalog_uses_workspace_events_group_and_preserves_gates` in `crates/libredev-server/tests/notify_pg.rs:1360-1524`. It asserts the complete eight-kind route catalog, test/custom exclusions, equality with the general and store catalogs, and the existing disabled/paused/allowed delivery-state behavior for every returned kind.
- Latest focused route/store test attempt:
  `cargo test -p libredev-server --test notify_pg system_template_catalog_uses_workspace_events_group_and_preserves_gates -- --nocapture`
  did not execute any tests because the `libredev-server` library failed to compile in unrelated `crates/libredev-server/src/mfa/handlers.rs` lines 873, 904, and 910 (E0308: `ApiError` supplied where `RouteError` is expected). The new catalog test is therefore written but unrun; no pass is claimed.
- Independent existing store preference/pause regression check:
  `cargo test -p libredev-notify --test notify preferences_and_pause_gate_direct_and_dispatched_inbox -- --nocapture`
  passed: **1 passed, 0 failed, 13 filtered out**. It executed against real Postgres with 53 migrations.
- `rustfmt --edition 2024 --check crates/libredev-server/src/notify/handlers.rs crates/libredev-server/tests/notify_pg.rs` — passed.
- `git diff --check -- crates/libredev-server/src/notify/handlers.rs crates/libredev-server/tests/notify_pg.rs` — passed.
