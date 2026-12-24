# Build timings lane — shared-file touches

Scope: persist successful and failed workspace-build `result.timings`, aggregate provisioner/script/agent-connection timings, expose authorized build and latest-workspace timing reads, and render a Svelte build timeline. No generated OpenAPI/SDK files and no app-launch health-header follow-up are in scope.

## Files owned by this lane

- `crates/libredev-proto/proto/libredev/provisioner/v1/provisioner_daemon.proto` — additive timing timestamp/source/resource fields; existing fields retained for wire compatibility.
- `crates/libredev-provisioner-terraform/src/bridge.rs` — populate absolute timing ranges while retaining duration fields.
- `crates/libredev-provisionerd/src/serve.rs` — retain failed-build timings even when partial state is empty.
- `crates/libredev-db/migrations/0038_build_timings.sql` — allow the provisioner's additional stage vocabulary (notably `show`) without changing existing rows.
- `crates/libredev-db/tests/build_timings_migration.rs` — isolated baseline + timing migration coverage (new).
- `crates/libredev-server/src/builds/project.rs` — transactional, replay-safe timing projection for success and failure.
- `crates/libredev-server/src/builds/timings.rs` — timing DTOs and build-scoped aggregation queries (new).
- `crates/libredev-server/src/builds/mod.rs` — authorized build/latest-workspace handlers and route mounting.
- `crates/libredev-server/tests/build_timings_pg.rs` — success/failure/replay/idempotency, aggregation, route and RBAC integration coverage (new).
- `crates/libredev-server/tests/openapi_inventory.rs` — classifies the new timing route module as intentionally excluded because the generated snapshot is not regenerated in this lane.
- `crates/libredev-server/Cargo.toml` and `crates/libredev-provisioner-terraform/Cargo.toml` — direct `prost-types` dependency for timestamp conversion.
- `site/src/lib/api/build-timings.ts` and tests — handwritten timing client (new; no `types.gen.ts` edits).
- `site/src/lib/build-timings.ts` and tests — pure timeline range/duration model (new).
- `site/src/lib/components/build-timeline.svelte` and `build-timeline-view.svelte` — query container and presentational timeline UI (new), with `build-timeline-view.test.ts` server-rendered UI coverage.
- `site/vitest.config.ts` — load the existing SvelteKit plugin so `.svelte` view tests run under Vitest.
- `site/src/routes/(app)/@[owner]/[workspace]/builds/[num]/+page.svelte` — mount the timeline only.

## Shared files touched / coordination

- The proto, Terraform bridge, provisionerd serve, build projector, build router, and build page already contain concurrent lane work. Edits here are additive/targeted; do not revert or rewrite those lanes.
- `crates/libredev-server/src/agents/reports.rs` — retains the existing `(script_id, started_at)` replay guard and narrows the check with an owned-script row lock so concurrent reconnects cannot both insert. Unrelated stats/usage work is untouched.
- No changes to `crates/libredev-types/src/openapi.rs`, `openapi.json`, `site/src/lib/api/types.gen.ts`, generated protobuf Rust sources, or unrelated features.

## Verification (2026-12-23)

- `cargo test -p libredev-server --test build_timings_pg` — 3/3 pass (success/failure/replay/idempotency, aggregation, routes, latest-build selection, RBAC).
- `cargo test -p libredev-server --test agents_api script_timings_are_idempotent_and_agent_scoped` — pass.
- `cargo test -p libredev-db --test build_timings_migration` — pass.
- `cargo test -p libredev-provisionerd` — full suite passes (including failed-payload timing retention).
- `cargo test -p libredev-provisioner-terraform --lib` — pass.
- `cargo test -p libredev-proto` and `cargo check -p libredev-provisioner-terraform -p libredev-provisionerd` — pass.
- Site: `pnpm test` — 80 files / 979 tests pass (including server-rendered Svelte timeline views); `pnpm check` — 0 errors; targeted Prettier check and `pnpm build` pass.
- `cargo test -p libredev-server --test openapi_inventory` — 3/4 pass; remaining failure is an unrelated unclassified `templates/parameters.rs` route. Full build unit tests remain blocked by unrelated concurrent identity/realtime test errors. No generated OpenAPI/SDK files were edited.

## Migration prefix finalization (2026-12-23)

- The steward-finalized migration is `crates/libredev-db/migrations/0038_build_timings.sql`; its SQL header is `0038`.
- `crates/libredev-db/tests/build_timings_migration.rs` selects `0038_build_timings` alongside `0001_baseline_core`.
- Updated this report's migration path to `0038_build_timings.sql`; no stale prefix references remain.
- No timing persistence, aggregation, endpoint, or timeline code was changed for the prefix finalization.

### Prefix-finalization verification

- `cargo test -p libredev-db --test build_timings_migration` — **1/1 passed**.
- `cargo test -p libredev-server --test build_timings_pg` — **3/3 passed**.
- `cargo check -p libredev-db` — **passed**.
- `cargo check -p libredev-server` — **passed**.
- `cargo check --workspace` — **blocked by an unrelated existing error** at `crates/xtask/src/surface.rs:1885`: `Res::Arr` expects `&Res`, but `Res` was supplied.
