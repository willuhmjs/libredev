# OIDC claims read lane

## Implemented

- `crates/libredev-server/src/oidc/store.rs` adds `OidcStore::identity_claims_by_user`.
  The Postgres projection selects only `claims` from `user_identities`, scoped by
  `method = 'oidc'` and the supplied owner user ID. It returns `None` when no
  linked OIDC identity exists and `{}` for an empty claims document. The
  in-memory store now persists claims on bind, provision, and refresh as well.
- `crates/libredev-server/src/oidc/handlers.rs` mounts
  `GET /api/v1/users/me/oidc-claims` with the existing OIDC router. It requires
  both the `read_personal` credential scope and `Action::ReadPersonal` on the
  authenticated user's own `user` resource through the completed personal-owner
  floor. Password-only/unlinked accounts receive 400; linked identities with no
  claims receive `{}`. Responses use the shared sensitive-field redaction on an
  owned value, never writing the redacted value back to reconciliation storage.
- `crates/libredev-types/src/oidc_claims.rs` defines
  `OidcClaimsResponse`, a flattened map whose wire body is the claims object
  itself (not `{"claims": ...}`). Minimal registrations were added to the types
  `lib.rs` and `openapi.rs`.
- `crates/libredev-client/src/oidc_claims.rs` adds
  `Client::oidc_claims() -> Result<OidcClaimsResponse>` with minimal `lib.rs`
  registration and exact wire-decoding tests.

## Surface-owner handoff

- Mounted route: `GET /api/v1/users/me/oidc-claims` (relative route
  `/users/me/oidc-claims` in the conditional OIDC router).
- Response DTO: `libredev_types::oidc_claims::OidcClaimsResponse`; empty claims
  are the top-level `{}` object.
- The surface owner should classify the route in the OpenAPI inventory and
  regenerate the OpenAPI snapshot/SDK when that lane is ready. Regeneration is
  held here; `openapi.json`, generated TypeScript, and the inventory were not
  edited.
- The Svelte troubleshooting view is explicitly deferred. The account-security
  page is actively owned by the GitHub-conversion lane, so no account-security
  Svelte files were edited.

## Verification

Passed:

- `cargo test -p libredev-server --test oidc` — 38 passed, 1 ignored.
- `cargo test -p libredev-server --test oidc_claims_read_pg` — 1 passed.
- `cargo test -p libredev-server --lib oidc::` — 13 passed.
- `cargo test -p libredev-server --lib authn::` — 75 passed.
- `cargo test -p libredev-server --test authn_regression` — 14 passed.
- `cargo test -p libredev-types` — all suites passed.
- `cargo test -p libredev-client` — all suites passed.
- `git diff --check` passed for the owned tracked files. Focused formatting
  checks passed for the new modules and the owned server/types files; a later
  concurrent client cookie-test formatting edit is outside this lane.

An additional `cargo test -p libredev-server --test oidc_tokens_pg` attempt was
blocked by unrelated concurrent `libredev-agent` compile errors in
`crates/libredev-agent/src/lib.rs` (the latest attempt lacked a `PathBuf`
import); that lane was not modified.

No authorization/model or authentication-scope core, administration CLI
`lib.rs`, `libredev-client/src/endpoints.rs`, account-security Svelte files,
generated files, or OpenAPI inventory/snapshot files were changed.

## Account-security Svelte follow-up

Implemented the deferred read-only troubleshooting surface without changing the
server, Rust client, generated SDK, OpenAPI surface, or other settings pages.

- `site/src/lib/api/oidc-claims.ts` reads only the fixed owner route
  `GET /users/me/oidc-claims`, preserves the top-level flattened claims object,
  and pretty-prints it while recursively omitting sensitive keys. The key rules
  follow the server's exact-name/suffix redaction contract (with conservative
  camel-case normalization), covering access/refresh tokens, client secrets,
  passwords, credentials, and identity credential columns.
- `site/src/lib/api/queries/oidc-claims.ts` adds the fixed `me` query key and
  enables the request only when the security page's auth-methods query reports
  OIDC support. No user identifier is accepted or sent.
- The account-security page adds an **OIDC claims troubleshooting** card after
  the existing conversion cards. The existing GitHub conversion form and its
  browser handoff remain in place. The card has an accessible label and help
  text explaining that the claims are read-only inputs for group, role, and
  organization mapping, not editable configuration.

Exact UI states:

- loading: `Loading OIDC claims…` with `role="status"`;
- non-empty response: a pretty-printed `<pre>` labelled `Merged OIDC claims`,
  with sensitive fields omitted recursively;
- empty top-level `{}`: `No OIDC claims stored` and an explicit empty-object
  message, rather than a loading or error state;
- non-OIDC 400: `No linked OIDC identity`, with guidance to use the existing
  single-sign-on linking action;
- 403: `Claims access is forbidden`, with permission/administrator guidance;
- other errors: `Could not load OIDC claims`, an HTTP status when available,
  and a `Try again` action. Raw error bodies are not echoed.

The SSR canary test mocks access tokens, refresh tokens, client secrets,
`oauth_*` credential columns, nested credentials, and array-nested secrets and
asserts that neither their keys nor canary values appear in rendered HTML. It
also checks the loading/empty/400/403/other states and retention of the GitHub
conversion action.

Verification:

- Focused Vitest: 4 files, 19 tests passed.
- Focused ESLint: passed.
- Focused Prettier check: passed after formatting the owned page and new SSR
  test.
- `git diff --check`: passed. New-file no-index whitespace checks emitted no
  diagnostics (their exit status 1 denotes the new-file diff).
- Full `svelte-check`: 0 errors and 42 warnings in 20 files; the warnings are
  existing deprecation/legacy-mode warnings in unrelated files. The scoped
  security-workspace run also passed with 0 errors and 42 warnings. An
  intermediate run encountered unrelated concurrent provisioner errors, which
  were gone on the final full rerun; no provisioner files were modified here.
