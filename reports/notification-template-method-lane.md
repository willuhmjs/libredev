# Notification template method lane — shared-file touches

## Scope and behavior

- Added `PUT /notifications/templates/{notification_template}/method` with deployment-update RBAC, request/method validation, transactional template updates, audit rows, and empty-body `304 Not Modified` for an already-selected singleton method.
- The store locks the template row during read/update. The handler records the audit event on the same transaction; rejected and no-change requests do not write audit rows.
- Lifecycle delivery now honors template routes. Inbox-only templates retain the immediate deduplicated inbox path. External-only routes use the durable dispatcher; multi-method templates retain immediate inbox delivery and queue external routes. Dispatcher pause and per-user preference gates remain in force.
- Added the Svelte `NotificationEvents` administration component to the existing notification settings page, with grouped selectors, deployment-permission disabling, configuration warnings, query invalidation, and explicit updated/already-selected status messages.
- Implemented independently from the Coder behavioral reference; no Coder source was copied and no generated OpenAPI or notification transport files were edited.

## Files owned or directly changed by this lane

- `crates/libredev-notify/src/store.rs`
- `crates/libredev-notify/src/lib.rs` (export of `TemplateMethodUpdate`)
- `crates/libredev-notify/tests/notify.rs`
- `crates/libredev-server/src/notify/handlers.rs`
- `crates/libredev-server/src/notify/mod.rs`
- `crates/libredev-server/src/notify/store.rs`
- `crates/libredev-server/tests/notify_pg.rs`
- `crates/libredev-server/tests/openapi_inventory.rs` (separate router classification for the intentionally ungenerated snapshot)
- `site/src/lib/api/notifications.ts` and `.test.ts`
- `site/src/lib/api/queries/notifications.ts`
- `site/src/lib/notification-settings.ts` and `.test.ts`
- `site/src/lib/components/notification-events.svelte`
- `site/src/routes/(app)/@me/settings/notifications/+page.svelte`
- `site/src/routes/(app)/@me/settings/notifications/route.test.ts`

## Concurrent-work coordination

Other lanes had already modified shared notify files, including `crates/libredev-server/src/notify/service.rs` (workspace-dormant support), preference/global-pause code, web push UI, and SMTP/webhook transports. Those changes were preserved; this lane did not edit `transports.rs`, generated files, or unrelated transport code. `openapi.json` and `site/src/lib/api/types.gen.ts` were already modified in the shared worktree and were not changed by this lane. The settings page retains the existing preference, browser-push, troubleshooting, and global-pause sections.

The new route is mounted through a separate `template_method_routes()` router. Its inventory entry is explicitly excluded because the generated OpenAPI snapshot was intentionally not regenerated in this lane.

## Verification

- `cargo test -p libredev-notify` — 14 tests passed, including the real-Postgres singleton-route/no-change test and existing SMTP/webhook, preference, and pause tests.
- `cargo clippy -p libredev-notify --all-targets` — completed; only the pre-existing `large_enum_variant` warning in `transports.rs` remains.
- `rustfmt --edition 2024 --check` on all owned Rust files — passed.
- `pnpm vitest run` in `site` — 78 files / 962 tests passed.
- `pnpm check` in `site` — 0 errors (existing warnings only).
- Targeted ESLint on owned UI files — passed.
- `git diff --check` — passed.

The full `libredev-server` check/test could not complete because of unrelated concurrent errors in other modules (most recently `templates/handlers.rs`; earlier runs also hit firewall and instance-identity errors). No server test result is claimed for this lane.
