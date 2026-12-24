# Workspace favorites authorization lane

## Scope and shared-file coordination

- `crates/libredev-server/src/workspaces/mod.rs`: owner-only star/unstar authorization, owner-scoped favorite projection, and transactional write audit/outbox recording. This file is shared with concurrent workspace-sharing work; changes were made as targeted edits and whole-file formatting was avoided.
- `crates/libredev-server/src/workspaces/store.rs`: the `favorites=true` candidate query now binds the viewer and restricts candidates to `w.owner_id = viewer_id AND w.favorite`.
- `crates/libredev-server/src/workspaces/dormant.rs`, `crates/libredev-server/src/workspaces/scheduling.rs`, and `crates/libredev-server/src/prebuilds/handlers.rs`: only the existing `WorkspaceService::view` call sites now pass the authenticated requester ID so those responses use the same non-disclosing projection. No lifecycle, scheduling, automatic-update, or prebuild behavior was changed.
- `crates/libredev-server/tests/workspace_favorites_pg.rs`: new isolated real-Postgres router tests.
- `crates/libredev-server/tests/workspace_policies_pg.rs` and `crates/libredev-cli/tests/workspace_favorites_pg.rs`: only stale favorite authorization comments were updated.
- This report is the coordination record for the shared workspace call sites.

## Behavior

- The existing Update authorization check remains, with owner equality as an additional gate. A caller who passes Update authorization but does not own the row gets 403 for both PUT and DELETE, including delegated peers, organization administrators, and site owners. Read-only shared readers also get 403; invisible rows retain the existing 404 behavior when neither Read nor Update is allowed.
- `WorkspaceView.favorite` is computed as `row.owner_id == requester_id && row.favorite`; the stored global flag is never returned directly to another viewer.
- The favorites list filter is owner-scoped in SQL, so another viewer cannot use it to discover the owner's favorite rows.
- Each authorized favorite mutation records a workspace `write` audit event with a `favorite` old/new diff. `AuditRecorder::record_tx_or_record` joins the mutation transaction and queues the export outbox entry on the same connection; the post-commit export hook is skipped for an already queued event.

## Tests

The new suite covers the mounted PUT/DELETE routes, administrator and site-owner rejection, delegated Update peer rejection, shared-reader rejection, owner success, detail/list/filter projection, audit old/new values, matching outbox rows, and rollback when the outbox insert is forced to fail.

`cargo check -p libredev-server` and `cargo test -p libredev-server --test workspace_favorites_pg --no-run` passed before subsequent concurrent edits. Later runtime attempts were blocked by unrelated in-flight manifest/type/health/GitHub-auth edits; the latest compiler output included errors in `github_auth/*` and the `health.rs` `ApiError` display path. Those files were left untouched for their owners.
