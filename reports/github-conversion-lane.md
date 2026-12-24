# GitHub account conversion lane

Implemented a GitHub-specific password-proved account conversion alongside the
existing GitHub relying-party sign-in lane. The OIDC conversion and
reconciliation implementations were used only as behavioral references; their
source and logic were not changed.

## Surface handoff (surface owner)

The following routes and DTOs are intentionally local to this lane. OpenAPI,
`openapi.json`, generated TypeScript types, route inventories, administration
CLI/client endpoint files, and migrations were not edited.

- `POST /api/v1/users/{user}/github/convert`
  - Request: `{ "password"?: string, "redirect"?: string }`; unknown fields are
    rejected. `me`, the caller's user id, or the caller's username selects the
    self-service path. Another id/username selects owner recovery.
  - Success: `201` with
    `{ state, expires_at, login_url, user_id, admin_initiated }`.
  - Self-service requires an active, non-pending session and the current
    password. Owner recovery requires both the durable site-owner assignment
    and the normal user-update RBAC decision (including credential-scope
    intersection). Owner recovery does not ask for the target's password.
- `GET /api/v1/auth/github/login?convert=<state>`
  - Requires the signed conversion cookie and returns the normal GitHub
    authorization redirect with state and S256 PKCE.
- `GET /api/v1/auth/github/callback`
  - Existing GitHub callback, extended to recognize conversion state. Both
    browser cookies are cleared on every outcome.
- Site API: `beginGithubConversion(password, redirect?, user = 'me')` returns
  the typed `GithubConversionResponse`. The security page uses it for the
  GitHub action beside OIDC conversion.
- Rust API: `Client::begin_github_conversion(password, redirect)` starts the
  self-service flow and returns `GithubConversionHandoff`. It retains the GitHub
  conversion/flow cookies in
  the existing cookie jar and returns the external authorization URL without
  following it. It is deliberately a handoff, not a claim that reqwest completed
  GitHub's browser flow. Bearer-only and cookieless clients receive
  `Error::Unsupported` before network I/O; the browser must complete GitHub and
  the callback.

Regeneration remains held for the surface owner.

## Router and inventory handoff

The current function and mount names are:

- `github_auth::handlers::github_routes` is the compatibility wrapper for
  hand-built/in-memory harnesses. It delegates to
  `github_routes_with_db(..., None)`; it is not the production mount.
- `github_auth::handlers::github_routes_with_db` is the production router
  constructor. `github_routes_for` calls it with the optional `PgPool`. It
  registers `GET /auth/github/login`, `GET /auth/github/callback`,
  `POST /users/{user}/github/convert`, and the optional
  `GET|POST /auth/github/device` pair.
- `router.rs::api_router_with_auth` merges
  `crate::github_auth::github_routes_for(state, &auth).unwrap_or_default()`
  under `/api/v1`.

The existing MANIFEST entry names `github_auth/handlers.rs::github_routes`, so
it does not classify the production `github_routes_with_db` function. The
inventory source scanner therefore panics on the first unclassified route,
`/auth/github/login`. This is the precise surface-integration blocker; no
inventory or generator file was changed here.

The agreed integration posture for the surface owner is:

- Keep the conditional browser-handoff trio — `GET /auth/github/login`,
  `GET /auth/github/callback`, and optional `GET|POST /auth/github/device` —
  `Mount::Excluded`.
- Give `POST /users/{user}/github/convert` its own `Mount::Api("/api/v1")`
  surface row and matching xtask surface-table entry.

**READY FOR SURFACE CLEARANCE** — the conversion implementation and focused
regressions are complete. Only the surface owner's integration classification
(and the unrelated shared-tree compile blockers noted below) remains.

## Security behavior

- `__Host-libredev_github_convert` is a five-minute, `Secure`, `HttpOnly`,
  `SameSite=Lax`, `Path=/` cookie. Its payload is HMAC-SHA256 authenticated with
  a domain-separated key derived from the GitHub flow key. It binds the target
  user, normalized expected email, GitHub issuer, registered callback/deployment,
  sanitized post-login redirect, initiator, admin/self marker, random OAuth
  state, nonce, and PKCE verifier. It contains no password or provider token.
- Login validates the conversion cookie before creating the ordinary sealed
  GitHub flow. Callback verifies returned state, sealed state, nonce, PKCE
  verifier, redirect, issuer, and deployment before exchanging the code. GitHub
  does not issue an OIDC nonce response; the sealed nonce is therefore a
  flow-binding/freshness value and is recorded in the identity claim snapshot,
  not misrepresented as a provider-issued nonce.
- Conversion state is burned before provider exchange in the serving process.
  A replayed callback is refused before another code exchange. Across replicas,
  the durable per-user transaction lock and `(method, issuer, external_id)`
  unique index make a successful link single-use and resolve concurrent links
  with one winner. No conversion-state table or migration was needed.
- Callback independently fetches the GitHub numeric identity and requires a
  verified primary email. It re-fetches the exact target by id, requires exact
  normalized target/email/issuer equality, rejects subject/email collisions,
  and never provisions or links by email alone.
- `GithubIdentityStore::bind_identity` rechecks account eligibility and email in
  the store transaction. Postgres takes a per-user advisory lock, locks the
  target row, checks the email owner and existing GitHub identity, and inserts
  through the existing unique index. The in-memory store applies the same
  conflict rules under its mutex. Other identity methods and GitHub Enterprise
  issuers remain namespaced.
- Successful conversion revokes only `TokenKind::Session` rows, preserves PATs
  and other non-interactive credentials, records initiation/completion audits
  without secrets, runs the existing reconciliation path when configured, and
  uses the normal GitHub `AuthMethod::Oidc` session or pending-MFA handoff.
- Ordinary GitHub sign-in and device flow retain their previous behavior. An
  email match without a conversion still refuses linking and now points users
  to account-security settings as well as administrator recovery.
- When OIDC group sync is enabled and valid, conversion requests `read:org`
  only for that conversion, maps verified active GitHub organizations into the
  existing reconciliation input, and calls `oidc::reconcile::sync_user` without
  modifying that logic. Ordinary sign-in does not request the extra scope or
  run conversion reconciliation. If no valid OIDC reconciliation policy is
  configured, conversion proceeds without group reconciliation rather than
  inventing GitHub group mappings.

## Files

- `crates/libredev-server/src/github_auth/conversion.rs` — signed state,
  initiation, password proof, and owner recovery.
- `crates/libredev-server/src/github_auth/handlers.rs` — login/callback
  integration, conversion identity branch, audits, session revocation,
  reconciliation, and MFA handoff.
- `crates/libredev-server/src/github_auth/store.rs` — GitHub-by-user lookup and
  atomic in-memory/Postgres bind.
- `crates/libredev-server/src/github_auth/mod.rs` — conversion replay cache and
  optional reconciliation wiring.
- `crates/libredev-server/tests/github_signin.rs` — HTTP conversion matrix.
- `crates/libredev-server/tests/github_signin_pg.rs` — durable bind and race
  coverage.
- `site/src/lib/api/authn.ts`, security Svelte page, and their tests.
- `crates/libredev-client/src/lib.rs` — browser-cookie handoff and refusal
  tests; no administration endpoint files changed.

## Verification

Confirmed in focused runs before the later unrelated shared-tree edits:

- `cargo check -p libredev-server --lib` — passed.
- `cargo test -p libredev-server --test github_signin` — 39 passed, including
  `conversion_login_and_callback_require_the_signed_cookie`,
  `conversion_rejects_expired_tampered_and_mismatched_state`,
  `conversion_callback_links_audits_revokes_only_sessions_and_rejects_replay`,
  and `concurrent_conversion_links_have_one_atomic_winner`.
- `cargo test -p libredev-server --test github_signin_pg` — 6 passed against
  Postgres, including method/issuer namespacing, email revalidation, duplicate
  subjects, and concurrent binds.
- `cargo test -p libredev-server --test oidc` — 38 passed, 1 ignored.
- `cargo test -p libredev-server --test authn_regression` — 14 passed.
- `cargo test -p libredev-client --lib` — 20 passed.
- Focused site Vitest files — 12 passed.
- `pnpm exec svelte-check --tsconfig ./tsconfig.json` — 0 errors (40
  pre-existing warnings in other files).
- Prettier check, `rustfmt --check` for owned Rust files, and `git diff --check`
  for owned tracked files.

A final rerun of the GitHub/OIDC/authn targets was attempted after those
passes, but the shared tree then stopped compiling before tests executed in
unrelated `coder_agents` code (including a malformed `Option<Arc<...>>` in
`coder_agents/postgres.rs` and multiple trait/impl mismatches), with additional
`external_auth` visibility errors. Those files belong to other lanes and were
not changed here. Thus the counts above are the confirmed focused results, not
a claim of a clean current full build.

The full `cargo test -p libredev-server --lib github` target also remains
blocked by unrelated shared test-module compile errors in `external_auth` and
`templates` (including `agent_credential_tests` imports/paths and template test
bindings). `cargo clippy -p libredev-server --lib` and
`cargo clippy -p libredev-client --lib --tests` completed with warnings from
other lanes; lane-local Clippy findings were addressed. No live systems were
accessed, and no commits, pushes, deploys, generated files, inventory files, or
migrations were made.
