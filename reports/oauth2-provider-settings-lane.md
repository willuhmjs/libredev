# OAuth2 provider settings lane (enable + dynamic registration)

## Owned surface

- `crates/libredev-server/src/oauth2/settings.rs` (new): the two
  default-off deployment switches (`enable`, `allow_dynamic_registration`)
  persisted as one JSON document under `settings.oauth2_provider_settings`,
  read fresh per request (no cache), fail-closed on storage/parse errors;
  the `require_provider_enabled` router gate (protocol + discovery trees,
  `from_fn_with_state`), the handler-level `require_provider_enabled_api`
  gate (management tree), and the admin API
  `GET/PUT /api/v1/oauth2/settings` (`oauth2_settings_router`, GET = any
  authenticated caller, PUT = `Authorizer::require(Update, deployment)` +
  audit with a diff under resource type `oauth2_settings`).
- `crates/libredev-server/src/oauth2/handlers.rs`: gated routers/handlers.
  Provider and wellknown routers now take `&AppState` (needed for
  `from_fn_with_state`) and hide behind the same envelope `404` the
  unmatched-route fallback answers when the provider is disabled; the six
  management CRUD handlers gate through `provider()` (handler-level on
  purpose — a router layer would break the inventory `TRACE` probe);
  `POST /oauth2/register` answers RFC-shaped `403 invalid_request` while
  registration is off; discovery reads the registration switch per request.
- `crates/libredev-server/src/oauth2/service.rs`: `discovery(issuer,
  registration_enabled)` omits `registration_endpoint` only; all
  existing-client keys (token endpoint, grant types, auth methods,
  revocation) are advertised unconditionally.
- `crates/libredev-server/src/oauth2/mod.rs`, `src/router.rs`: module docs,
  `oauth2_settings_router` merged into the API tree (deliberately NOT gated
  on `enable` — a switch that only worked while already on is a lockout).
- Tests: `tests/oauth2_provider_settings_pg.rs` (new, 8 PG tests: default
  off, absent-row default, enable/disable flips, DCR gate + discovery
  advertising, existing-client token/revocation promise with DCR off, RBAC,
  route/method contract, malformed-document fail-closed);
  `tests/oauth2_provider.rs` seeds both switches on for its pre-gate
  coverage; `tests/openapi_inventory.rs` gains an `Excluded` manifest row
  for `oauth2_settings_router` (snapshot intentionally not regenerated).
- Frontend: `site/src/lib/api/oauth2.ts` (+`queries/oauth2.ts`, co-located
  tests), admin page `(app)/system/oauth2/+page.svelte` with two `role
  ="switch"` toggles gated on `{ action: 'update', resource: 'deployment' }`
  (registration switch is unreachable while the provider is off), nav item
  + crumb in `app-shell.svelte`, `route.test.ts` contract, and
  `e2e/tests/oauth2-provider-settings.spec.ts` (3 Playwright tests).

## Coordination notes

- Two pre-existing suites in `tests/oauth2_provider.rs`
  (`plural_token_path_keeps_only_the_scheduled_removal_delete`,
  `user_token_purge_revokes_provider_grants`) fail because the grants lane
  made `client_id` REQUIRED on the `DELETE /oauth2/token(s)` purge but the
  old call sites were not updated yet. Their failures are `400` from the
  handler, not `404` from this lane's gate — owned by the grants lane
  (`oauth2-grants-lane.md`), untouched here.
- `openapi_inventory::every_mounted_route_is_in_snapshot` currently fails
  on drift from other lanes (appearance, tokens/config, insights,
  quiet-hours, member-roles mounts missing from the snapshot). This lane's
  `GET/PUT /api/v1/oauth2/settings` is NOT in the drift list (its manifest
  row parses and excludes correctly).
- Shared-file discipline: no edits to `oauth2/store.rs` revoke logic
  contents, generated files (`openapi.json`, `types.gen.ts`), or
  `xtask/src/surface.rs`. `cargo fmt` was applied only to this lane's own
  new files; shared files' unrelated fmt drift belongs to their owners.

## Verification

- `cargo test -p libredev-server --test oauth2_provider_settings_pg`: 8/8.
- `cargo test -p libredev-server --test oauth2_provider`: 18/20 (2 failures
  owned by the grants lane, above).
- `cargo clippy -p libredev-server --lib --test oauth2_provider_settings_pg`:
  no warnings in this lane's files.
- `site`: `vitest run` 1089/1089; `svelte-check` 0 errors; prettier clean.
- `e2e`: `playwright test oauth2-provider-settings.spec.ts` 3/3.
