# OAuth2 grants lane — shared-file touches

Per-user authorized-application listing and per-app grant revocation for the
OAuth2 provider (spec 10), plus the grant admin/user Svelte surfaces. The
user token purge (`DELETE /oauth2/token`, `DELETE /oauth2/tokens`) previously
revoked **every** grant for the caller with no way to scope it; it now
requires `client_id` and removes only that application's outstanding codes,
grant rows, and backing `api_keys` rows. All-apps revocation moves to the
explicit management route `DELETE /api/v1/oauth2/grants`.

## Files owned by this lane

- `crates/libredev-server/src/oauth2/store.rs` — added `GrantView` /
  `RevokedSummary`, `list_grants_for_user` (per-client projection of live
  grants + pending codes + `api_keys.last_used_at`),
  `revoke_user_grants_for_client(user, client_public_id)` (one tx: consume
  that app/user's codes → revoke that app/user's grant rows → revoke the
  backing api keys), `user_id_by_principal` (id-or-username subject
  resolution). `revoke_user_tokens` (all-apps purge) now also consumes the
  subject's outstanding codes and answers a `RevokedSummary`.
- `crates/libredev-server/src/oauth2/service.rs` — `list_user_apps`,
  `revoke_user_app` pass-throughs; `revoke_user_tokens` surfaces the
  summary's grant count.
- `crates/libredev-server/src/oauth2/handlers.rs` —
  - provider tree `DELETE /oauth2/token` + scheduled-removal plural alias:
    `client_id` is now **required** (RFC `invalid_request` without it); the
    response carries `{revoked, codes}`.
  - new `oauth2_grants_router()` (management tree):
    `GET /oauth2/grants` (per-user authorized-app listing; `user_id` absent/
    `me` = caller; another subject must exist in `users` and requires the
    site-owner bit (`role_assignments` × `roles.name = 'owner'`), else 403;
    unknown subject 404), `DELETE /oauth2/grants/{client_id}` (per-app
    revoke for the caller), `DELETE /oauth2/grants` (all-apps revoke for
    the caller). Gated by the provider-enable settings lane through the
    shared `provider()` helper (hidden 404 while disabled). Audited with
    `AuditResourceType::Oauth2App`.
- Rotation-state semantics: refresh rotation marks predecessor rows
  `rotated_at` (never `revoked_at`). Revocation sweeps rotated predecessors
  with the live rows (the `revoke_family` posture) and revokes their backing
  keys, but the user-facing `revoked` count and the `GET /oauth2/grants`
  projection report live (non-rotated) rows only.
- `crates/libredev-server/tests/oauth2_provider.rs` — per-app vs all-apps
  revocation, cross-user isolation, outstanding-code consumption, backing-
  key cleanup, grant listing RBAC (`bearer_for`/`second_user`/
  `seed_site_owner`/`authorize_and_exchange_as` helpers added; the plural
  purge alias test updated for the required `client_id`).
- `crates/libredev-server/tests/authn_regression.rs` —
  `token_listing_includes_oauth_app_credentials_by_default` (this lane's
  authn token-listing fix).
- `site/src/lib/api/oauth2-apps.ts` (+ `oauth2-apps.test.ts`) — client CRUD
  + grants listing/revocation wrappers, built on an exported `withQuery`
  helper that owns first-parameter (`?`) versus subsequent-parameter (`&`)
  joining, including extending paths that already carry a query. The
  original inline builder emitted `&organization_id=` with no preceding `?`
  on suffixed client routes; the fix plus regression pins (single-`?`
  shape per endpoint, query-free revocation routes) live in the test file.
  Named `oauth2-apps*` because the concurrent provider-settings lane
  already owns `oauth2.ts` (`GET/PUT /oauth2/settings`); this lane does not
  touch that module or the `(app)/system/oauth2` settings page.
- `site/src/lib/api/queries/oauth2-apps.ts` — query/mutation options under
  the separate `['oauth2-apps']` root so settings invalidation stays
  independent.
- `site/src/routes/(app)/organizations/oauth2/+page.svelte` (+
  `route.test.ts`) — org client CRUD (loading/error/empty, create/edit/
  rotate/delete confirmations, secret-shown-once, redirect-URI pre-
  validation). The list query itself is the permission gate (non-members
  get the server's 404; `oauth2_app` is not an authorization resource, so
  there is no client-side probe).
- `site/src/routes/(app)/@me/settings/applications/+page.svelte` (+
  `route.test.ts`) — user authorized-applications page (per-app revoke with
  confirmation, revoke-all confirmation, invalidates the `['tokens']`
  listing too since grant revocation kills its backing credentials).

## Shared files touched (coordinate before editing)

- `crates/libredev-server/src/oauth2/mod.rs` — exports
  `oauth2_grants_router` alongside the existing routers; documents the
  client_id-required revocation change.
- `crates/libredev-server/src/router.rs` — one added
  `.merge(crate::oauth2::oauth2_grants_router())` line inside
  `api_router_with_auth`, next to the existing oauth2 merge.
- `crates/libredev-server/src/authn/handlers.rs` — `token_page` default
  listing: `oauth_app` tokens join `pat` as user-facing credentials (they
  back OAuth grants the Applications page manages); `session` and
  `provisioner` kinds stay opt-in via `?kind=`. The fleet lane's
  `FleetTokensQuery` shape is unchanged.
- `crates/libredev-server/tests/openapi_inventory.rs` — MANIFEST entry
  classifying `oauth2_grants_router` `Mount::Excluded` ("mounted and live,
  reclassify as Api once `xtask openapi --write` regenerates the
  snapshot"). This lane is forbidden from touching generated files, and
  `oauth2_api_router`/`auth_router` stay `Mount::Api`, so no route was
  added inside them.
- `site/src/routes/(app)/@me/settings/+layout.svelte` — one added
  `Applications` entry in the settings SECTIONS list.
- `site/src/routes/(app)/organizations/+layout.svelte` — one added
  `OAuth apps` tab.

## Status

- `cargo test -p libredev-server --test oauth2_provider` — 24/24 pass
  (Docker/TestPg). `--test authn_regression` — 14/14.
  `--test oauth2_provider_settings_pg` (settings lane, re-run after this
  lane's merges) — 8/8.
- `--test openapi_inventory`: `every_mounted_route_is_in_snapshot` fails on
  PRE-EXISTING drift from other lanes' uncommitted route trees (insights,
  appearance, quiet-hours, fleet `/users/{user}/tokens*`, org custom roles,
  …). None of the flagged paths are `/oauth2/*`; this lane's grants router
  is classified `Excluded` so it adds no snapshot requirement. The surface
  owner must run `xtask openapi --write` (generated files are off-limits
  here).
- Site: `npm test` — 1114/1114 pass; `svelte-check` — 0 errors; eslint and
  prettier clean on all new/owned files.

## Deliberate non-touches

- `oauth2/handlers.rs::register_client` — the provider-enable owner's
  registration gate stays theirs; this lane leaves the function alone.
- `site/src/lib/api/tokens.ts`, `tokens.test.ts`, the tokens pages, and
  `tokens.css` — owned by the concurrent PAT-allow-list lane; the
  `oauth_app` listing fix is server-side only and those pages already
  render whatever the listing returns.
- `openapi.json` / `site/src/lib/api/types.gen.ts` / `schema.d.ts` —
  generated; regeneration is the surface owner's call (`xtask openapi
  --write`).
- Fleet token routes (`/users/{user}/tokens*`) keep their PAT-centric audit
  snapshot semantics; admin cross-user cleanup of oauth-app credentials is
  already possible through `DELETE /users/{user}/tokens/{token}` (kind
  agnostic) and through client deletion (which cascades every grant).
- Grant revocation over both surfaces stays subject-scoped: the caller can
  only revoke **their own** grants. Cross-user grant management goes through
  the fleet token API or client deletion, matching Coder's
  `DELETE /oauth2/tokens?client_id=` posture (which acts on `apiKey.UserID`).
