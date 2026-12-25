# Administrator target-user OIDC-claim inspection

## Status

Write-only implementation completed. No compilation, build, test, generator,
migration, commit, push, deploy, or live-system command was run. Compilation
and all tests remain required.

This lane implements target-user inspection only. It does not implement the
deferred aggregate IdP-sync claim-field/value discovery surface.

## Route and authorization contract

- **Route:** `GET /api/v1/debug/users/{user}/oidc-claims`.
- **Mount:** registered in `crates/libredev-server/src/users/mod.rs` under the
  existing always-mounted users router, at the debug URL. This keeps the route
  available when OIDC browser login is unconfigured, so anonymous and
  non-administrator requests reach the handler's 401/403 responses instead of
  a conditional-route 404.
- **RBAC:** the existing `Authorizer` extraction authenticates the caller and
  applies the credential's existing scope intersection. The handler then
  requires `Action::Read` on the site-scoped `deployment` resource, matching
  the existing debug health/profile boundary. No new scope or resource was
  introduced. Existing credentials such as `deployment:read`, generic `read`,
  and `libredev:all` can pass only when the corresponding RBAC grant also
  allows the request; `user:manage` alone does not pass this debug boundary.
- **Ordering and existence hiding:** authentication and deployment `Read`
  authorization run before target lookup. Anonymous callers receive 401,
  authenticated callers without deployment-read authority receive 403, and an
  authorized lookup of an unknown, deleted, or otherwise unavailable target
  receives the generic 404 envelope. A non-admin cannot probe target existence.
- **Target addressing:** `{user}` accepts a UUID or username through the
  existing authentication-store lookup. The browser uses the target's id.
- **Non-OIDC accounts:** the same validation 400 and message as self-service
  are returned when no linked OIDC identity exists:
  `OIDC claims are available only for accounts with a linked OIDC identity.`
- **Response:** the existing flattened `OidcClaimsResponse` top-level claims
  object is reused; there is no `{ claims }` envelope and no new response DTO.
- **Redaction:** both routes call the same `redacted_claims_response` helper,
  which applies `libredev_common::redact::redact_json` recursively to objects,
  arrays, nested credential fields, and free-form credential text. The store
  projection selects only `claims`; access/refresh token columns and equivalent
  secrets are not selected or written back. The route-specific middleware also
  applies the same `Cache-Control: no-store` header as self-service. Self-service
  handler behavior was not changed.

The API assembly creates one `Arc<dyn OidcStore>` and shares it between the
conditional owner routes and the always-mounted administrator route. This is
important for memory-only deployments, where separate store instances would
make the two views disagree.

## Client and UI

- Added `Client::user_oidc_claims(&str)` to the existing
  `crates/libredev-client/src/oidc_claims.rs` module. It calls the debug route,
  percent-encodes the target as one path segment, and decodes the existing
  `OidcClaimsResponse`. No `client/lib.rs` edit was needed.
- Added the browser API helper `getUserOidcClaims` and target-keyed query
  options in `site/src/lib/api/oidc-claims.ts` and
  `site/src/lib/api/queries/oidc-claims.ts`.
- Added the read-only `site/src/routes/(app)/users/oidc-claims-card.svelte`
  component to the existing administrator user-detail page. It provides
  announced loading, generic error, empty, non-OIDC, and forbidden states;
  accessible claim labeling/description; and no controls of any kind. The display
  formatter also removes sensitive keys recursively as a defense against an
  unexpected mocked or malformed response.

## Tests written (not executed)

- Server OIDC route tests cover administrator success by id and username,
  anonymous 401, non-admin 403, generic target 404, non-admin existence
  hiding, non-OIDC 400 parity with self-service, recursive credential
  redaction, unchanged self-service output and stored claims, existing
  `deployment:read` scope behavior, and mounting without an OIDC provider.
- Rust client wiremock tests cover the exact debug target path, top-level
  claims decoding, GET/no-body behavior, and the non-OIDC error envelope.
- Browser API/query tests cover target URL encoding, response/error contracts,
  target-specific cache keys, and query delegation.
- Svelte component tests cover loading, accessible read-only output,
  recursive display redaction, empty, non-OIDC, forbidden, and generic error
  states and the absence of mutation controls. The user-detail route test covers
  component integration.

## Surface handoff

Expected mounted surface delta: **+1 path / +1 operation**:

- `GET /api/v1/debug/users/{user}/oidc-claims`
- Response schema: reuse `OidcClaimsResponse`; no new schema is required.

Per this lane's restrictions, `openapi.json`, the OpenAPI surface/inventory,
`types.gen.ts`, and other generated files were not edited. The route is
registered in the already-classified `users::routes` inventory function, so
the expected result is snapshot/surface drift rather than an unclassified new
router function. The surface owner must add the route/operation and reused
response reference, run the final handler and drift probes, and regenerate the
owned artifacts during central integration.

## Files changed by this lane

- `crates/libredev-server/src/oidc/handlers.rs`
- `crates/libredev-server/src/router.rs`
- `crates/libredev-server/src/users/mod.rs`
- `crates/libredev-server/tests/oidc.rs`
- `crates/libredev-client/src/oidc_claims.rs`
- `site/src/lib/api/oidc-claims.ts`
- `site/src/lib/api/oidc-claims.test.ts`
- `site/src/lib/api/queries/oidc-claims.ts`
- `site/src/lib/api/queries/oidc-claims.test.ts`
- `site/src/routes/(app)/users/[user]/+page.svelte`
- `site/src/routes/(app)/users/route.test.ts`
- `site/src/routes/(app)/users/oidc-claims-card.svelte` (new)
- `site/src/routes/(app)/users/oidc-claims-card.test.ts` (new)
- `reports/administrator-oidc-claim-inspection.md` (this report)

This lane did not edit `client/lib.rs`, CLI files, gate-76 template pages,
gate-79 group pages, generated files/types, OpenAPI surface/inventory,
authorization core, `boot.rs`, `libredev-config`, or migrations. Other concurrent
workspace changes are outside this lane's ownership and were left intact.

## Required later validation

1. Focused server tests, especially `cargo test -p libredev-server --test oidc`
   and the existing OIDC claims/store tests.
2. Focused client tests, especially `cargo test -p libredev-client oidc_claims`.
3. `pnpm --dir site check`, `pnpm --dir site test`, `pnpm --dir site lint`, and
   `pnpm --dir site format` (or `format:check` in a non-writing validation pass).
4. Final handler mount probe and OpenAPI surface/drift review after the surface
   owner integrates the +1 path/+1 operation row and regenerates artifacts.
