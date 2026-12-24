# OAuth2 provider security lane — completion report

Owner lane: `crates/libredev-server/src/oauth2/*` (store/service/handlers),
the OAuth2 routes and their Postgres acceptance tests, a minimal
authn scope-catalog addition, and one authorization-model resource
constant. Coder (`coderd/rbac`, `coderd/oauth2provider`,
`codersdk/oauth2_validation.go`) was used as behavioral reference only —
everything below is an independent implementation.
Date: 2026-12-23.

## Audit findings closed

1. **P1 — management RBAC.** Client mutations (create/update/delete/secret
   rotate) previously passed on the explicit scope PLUS bare organization
   membership: any member could rewrite the org's client registry.
   Handlers now split the gates (`oauth2/handlers.rs`):
   - `authorize_org_write` (all four mutations):
     `auth.require_scope("oauth2_app:manage")` **plus**
     `Authorizer::require(Action::{Create,Update,Delete}, oauth2_app
     resource .in_org(org))` — the platform RBAC engine. Secret rotation
     votes `Action::Update` on the owning client's resource. Organization
     administrative grants (org-level `oauth2_app:*`) fire for members of
     that org; the deployment owner votes through the site wildcard. A
     plain same-org member gets the canonical engine `403`.
   - `authorize_org_read` (list/get): store-based site-owner-or-member
     posture, unchanged, non-members still answer the hidden `404` so
     cross-org existence never leaks.
   - Support pieces: `resources::OAUTH2_APP = "oauth2_app"`
     (`authorization/model.rs`); `oauth2_app:manage` added to the mintable
     token-scope catalog (`authn/handlers.rs` `SCOPES`, now
     `pub(crate)`), mapped to `(oauth2_app, *)` by `scope_pair`
     (`authn/store.rs`), re-exported as `crate::authn::MINTABLE_SCOPES`.
2. **P2 — per-flow grant enforcement.** `grant_types` was stored but never
   honored. New `service::validate_grant_metadata` (applied at
   management create, DCR register — errors remapped to RFC 7591
   `invalid_client_metadata` — and full-replacement update) rejects
   unknown/duplicate grant types, refresh-only registration (the code flow
   is the only refresh source this provider has), and the code flow with
   empty redirect URIs; empty input defaults to `[authorization_code]` for
   DCR (`default_grant_types()` = both grants on the management plane,
   matching the pre-existing request default). Independently,
   `service::require_grant` checks the **exact** flow grant at authorize,
   code exchange, and refresh — before any credential is consulted —
   answering `unauthorized_client`. A refresh token is now only issued
   when the client registered for `refresh_token`; drift rows (e.g.
   `authorization_code` missing) are refused on that flow even if the
   metadata validator could not have produced them.
3. **P2 — atomic consume-then-issue.** The old flow consumed the code (or
   refresh token) first and issued tokens in later, separate statements: a
   wrong redirect, bad verifier, or storage failure after consumption
   burned the credential (single-use failure = user-visible DoS, and the
   race window let two redemptions both pass the used-check). The store
   now does the whole redemption in ONE transaction
   (`oauth2/store.rs::exchange_code` / `rotate_refresh`, taking
   `CodeExchangeParams` / `RefreshRotationParams`): `SELECT ... FOR UPDATE`
   by credential prefix, hash verify, client/redirect/PKCE/lifecycle
   binding checks, and only THEN the guarded consume (reuse answers
   `InvalidCode`/`InvalidRefresh`), followed by the successor
   `api_keys` + `oauth2_tokens` inserts (`insert_access_key` shared
   helper). Any failed check or storage fault rolls everything back — the
   credential stays redeemable. Reuse detection still revokes the whole
   token family, but only in a separate step after the rollback so the
   burn evidence survives. New `StoreError` variants
   (`RedirectMismatch`, `PkceRequired`, `PkceFailed`, `PkceNotRequested`,
   `GrantClientMismatch`) let the service pick honest RFC codes, and
   storage failures now surface `server_error` instead of being masked as
   `invalid_grant`. The old split APIs (`redeem_code`, `redeem_refresh`,
   `issue_grant`, `RedeemedCode`, `StoredGrant`) are deleted; grep shows
   no stale callers.
4. **P2 — RFC 9728 protected-resource metadata.**
   `GET /.well-known/oauth-protected-resource` and the path form
   `/.well-known/oauth-protected-resource/{*suffix}` serve
   `service::protected_resource_metadata` (pure): `resource` (the derived
   absolute URI), `authorization_servers: [issuer]`,
   `scopes_supported` = `crate::authn::MINTABLE_SCOPES` (so the catalog
   advertises `oauth2_app:manage`), `bearer_methods_supported: ["header"]`,
   `resource_name`. Routes ride the existing `oauth2_wellknown_router`, so
   they inherit the provider-disabled hidden `404`, the `no-store`
   posture, and the public-GET shape — no `router.rs` change. The suffix
   is validated strictly (unreserved-style segments only, no empty/`.`/
   `..` segments); anything malformed answers the hidden `404` envelope
   and never reflects suffix bytes. Issuer derivation matches the RFC 8414
   route (`access_url` or `Origin`).

## Files touched

- `crates/libredev-server/src/oauth2/store.rs` — atomic
  `exchange_code`/`rotate_refresh` + param structs + `RotationOutcome` +
  `insert_access_key`; new `StoreError` variants; removed the split
  redeem/issue APIs; `verify_pkce_s256` now `pub(crate)` (called inside
  the tx).
- `crates/libredev-server/src/oauth2/service.rs` —
  `validate_grant_metadata`, `require_grant`, rewritten
  `exchange`/`refresh` flows, `exchange_error`/`refresh_error` mapping,
  `protected_resource_metadata`.
- `crates/libredev-server/src/oauth2/handlers.rs` —
  `authorize_org_read`/`authorize_org_write`, RFC 9728 routes +
  `protected_resource_uri` strict suffix validation, wellknown router.
- `crates/libredev-server/src/authorization/model.rs` —
  `resources::OAUTH2_APP`.
- `crates/libredev-server/src/authn/handlers.rs`, `authn/store.rs`,
  `authn/mod.rs` — scope catalog entry + `scope_pair` mapping +
  `MINTABLE_SCOPES` re-export (minimal; no other authn behavior touched).
- `crates/libredev-server/tests/oauth2_provider.rs` — harness
  (`seed_org_oauth2_admin`, `bearer_with_scopes`, `raw_exchange`,
  `patch_client`) + eleven new tests (below).
- `crates/libredev-server/tests/oauth2_provider_settings_pg.rs` — member
  persona seeded with the org `oauth2_app` admin grant (its CRUD lane
  asserts gate behavior, not RBAC); RFC 9728 assertions added to the
  disabled / enabled / flip-off gate tests.

## Deliberate behavior drift (API contract)

- Management create/update with a grant set the provider cannot honor is
  now `400` (previously stored verbatim and silently half-honored);
  management create with empty `redirect_uris` now `400` (default flow is
  redirect-based).
- Mutations by a plain same-org member: `2xx` → `403 FORBIDDEN`
  (canonical engine denial, not the hidden 404 — the org is visible to
  the member, the authority is missing).
- Tokens minted before this change behave identically (`libredev:all`
  passes the scope gate; the RBAC vote is the new requirement).
- Storage failures mid-exchange/refresh: previously masked as
  `invalid_grant` (400), now `server_error` (500) — honest signaling per
  RFC 6749 section 5.2.
- `/.well-known/oauth-protected-resource*`: new; hidden 404 while the
  provider is disabled.

## Tests (real Postgres)

New in `tests/oauth2_provider.rs`:

- RBAC: `plain_org_member_is_denied_every_client_mutation` (create/patch/
  delete/rotate all `403` with `FORBIDDEN`, reads stay `200`),
  `management_requires_the_explicit_manage_scope` (`read`-scoped admin
  refused; `oauth2_app:manage` mints and authorizes),
  `site_owner_writes_any_organization` (owner: create/patch/rotate/delete
  all succeed without any org grant).
- Grants: `registration_and_update_reject_unfulfillable_grant_sets`
  (refresh-only/unknown/duplicate/no-redirect rejections leave stored
  metadata untouched; DCR answers `invalid_client_metadata`),
  `client_without_a_flow_grant_is_refused_flow_by_flow` (authorize and
  exchange `unauthorized_client` on drifted rows; the refresh gate passes
  when registered, proven by the uniform `invalid_grant` unknown-token
  posture), `authorization_only_client_gets_no_refresh_token`.
- Atomicity: `binding_failures_leave_the_code_redeemable` (wrong client,
  bad verifier, redirect mismatch → `invalid_grant`, code survives, the
  legitimate exchange then succeeds and single-use still bites),
  `wrong_client_refresh_rotation_leaves_token_live`,
  `mid_issuance_storage_failure_rolls_the_exchange_back` (injected
  `CHECK (false)` on `oauth2_tokens` → `server_error`; code unconsumed,
  zero orphan `api_keys`, retry after the fault clears succeeds),
  `concurrent_code_redemption_issues_exactly_one_pair` (`tokio::join!`
  double redemption: exactly one token pair, one `api_keys` row, one
  grant row).
- RFC 9728: `protected_resource_metadata_documents_the_deployment`
  (bare + path form, `no-store`, scopes contain `oauth2_app:manage`;
  dot/empty/double-slash/encoded-separator suffixes all hidden `404`).

Harness note: `test_with` now seeds the primary actor with an org-scope
`oauth2_app:*` role — the suite's CRUD actor is the organization
administrator the P1 posture expects; denials are exercised by the
dedicated tests above. The DCR leg of the grant-metadata test follows the
file's established pattern of marking the harness org `is_default` before
registering.

Results: `oauth2_provider` 35/35, `oauth2_provider_settings_pg` 8/8;
adjacent suites re-run for the shared-file touches — `apps_tokens` 14/14,
`authn_regression` 14/14, `authorization` 7/7, `pg_auth_store` 19/19.
`cargo clippy -p libredev-server --lib` reports zero warnings in the
lane's files (the crate-wide pedantic noise is pre-existing other-lane
work), and the two test binaries lint clean.

## Open items / handoffs

- **Surface lane:** `/.well-known/oauth-protected-resource` (+ `{*suffix}`)
  is new public surface. `openapi_inventory.rs` and `xtask/src/surface.rs`
  are owned there and were not touched; the route needs classification
  (public well-known GET, provider-gated at runtime, same family as
  `/.well-known/oauth-authorization-server`). The handoff note lives in
  the `oauth2_wellknown_router` doc comment
  (`oauth2/handlers.rs:126`).
- **Site lane:** `site/src/lib/api/oauth2-apps.ts` header still says
  client CRUD is "scope `oauth2_app:manage` plus site-owner-or-member" —
  mutations are now scope plus an `oauth2_app` RBAC grant. Comment-level
  drift only (the TS client's call shapes are unchanged); left for the
  site lane to reword.
- `default_grant_types()` on the management update path intentionally
  stays "both grants" (PUT full-replacement ergonomics); DCR defaults to
  `authorization_code` only per RFC 7591.
