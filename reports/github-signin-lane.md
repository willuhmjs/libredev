# GitHub relying-party sign-in lane

Distinct GitHub OAuth sign-in (spec: "GitHub RP flow"): `GET /auth/github/login`
→ GitHub authorize (state + PKCE S256) → `GET /auth/github/callback`
(identity resolve/provision → MFA policy → session), plus an optional
GitHub device-authorization pair (`GET|POST /auth/github/device`) for
headless clients. This is **sign-in**, not repository linking: the
external-auth lane (`src/external_auth/`, `/api/v1/external-auth/*`) stays
untouched; its `/external-auth/github` provider id is a different surface.

## Owned surface (new files)

- `crates/libredev-server/src/github_auth/` — `mod.rs` (settings +
  service + rate limit budget), `flow.rs` (sealed browser-flow cookie
  `__Host-libredev_github_flow` with state/nonce/PKCE verifier + the
  sealed device-poll state with digest binding and single-use nonces),
  `provider.rs` (`GithubProvider` trait + reqwest impl: authorize URL,
  code exchange w/ verifier, device authorize/poll, `/user`,
  `/user/emails`, org memberships, team membership), `policy.rs` (pure
  org/team allowlist, email selection, username normalization),
  `store.rs` (`user_identities` rows with `method = 'github'`:
  trait + in-memory + Postgres stores), `handlers.rs` (routes,
  provisioning, MFA handoff, audits, no-store).
- `crates/libredev-server/tests/github_signin.rs` — HTTP matrix against
  a scripted provider (callback/state/nonce/PKCE, replay, org/team
  allowlist, provisioning, cross-provider, device polling).
- `crates/libredev-server/tests/github_signin_pg.rs` — Postgres suite
  (skips without Docker): `method='github'` identity persistence,
  first-owner seed, email-refusal, issuer separation, unique index.
- `site/src/lib/github-signin.ts` (+ `.test.ts`) and the GitHub button on
  `site/src/routes/(auth)/login/+page.svelte`.
- Config section `github_signin` + bindings (edits are in the shared
  file list below).

## Behavior contract (for the authn / oidc / external-auth lanes)

- **`AuthMethod` reuse:** GitHub sessions mint `AuthMethod::Oidc` (the
  wire `login_type` "oidc" already means "federated OAuth sign-in"; the
  enum is DB-constrained and this lane adds no migration). Audit events
  and identity rows carry `"login_type": "github"` + issuer to
  distinguish. Deployment `require_mfa = oidc` therefore gates GitHub
  logins too — intended.
- **Identity rows:** `user_identities` with `method = 'github'`,
  `issuer = https://api.github.com` (or the GHES API base
  `https://<host>/api/v3`), `external_id = <numeric GitHub user id>` —
  the 0001 comment
  explicitly reserves `github` for `method`. Unique index
  `(method, issuer, external_id)` separates GitHub.com from GHES and
  from OIDC identities. **No email-based linking, ever** (same rule as
  the OIDC lane): an unlinked local account with the same email is
  refused with the admin-bind hint.
- **No IdP tokens at rest:** GitHub access tokens are short-lived and
  never reused after the callback, so `oauth_*` columns stay empty for
  `method='github'` rows; only the claims snapshot is refreshed per
  login. If a future lane needs refresh, seal like `PgOidcStore`.
- **Device flow is stateless:** begin returns GitHub's device code plus
  a server-sealed `state` (HMAC over the SHA-256 digest of the device
  code + single-use nonce + expiry). Polls must present both; a poll
  that mints a session burns its nonce in a bounded in-process spent
  set (denied/expired/rejected burn it too), so a replayed successful
  poll cannot mint a second session. No table, no migration. Refusals
  follow RFC 8628's 400 answer for bad grants and ride the envelope's
  `detail` token: `authorization_pending` / `slow_down` /
  `access_denied` / `expired_token` (GitHub's states) plus the
  server-side `device_mismatch` / `tampered` / `expired` / `replayed`.
  Under a `require_mfa` policy a redeemable poll is refused 403.
- **SSRF posture (spec 18 item 15):** `HttpGithubProvider` touches no
  socket at construction; every dial (token exchange, device
  authorize/poll, `/user`, `/user/emails`, org and team lookups) resolves
  through `crate::net::validated_dial` and pins its one-shot reqwest
  client to the validated addresses — the same posture as the OIDC lane
  (`allow_private_networks = true` because a self-hosted GHES base may be
  internal; metadata/link-local/unspecified/multicast are denied always;
  redirects disabled). Registered in
  `security_ssrf.rs::control_plane_dial_surface_census` and pinned by
  `github_signin_dials_refuse_blocked_endpoints`.
- **Allowlists mirror Coder's semantics:** `allow_everyone` (explicit),
  `allowed_organizations` (active memberships only), `allowed_teams`
  (`org/slug`); a config with none of the three is refused at mount
  (routes unmounted, `/auth/methods` reports `github: false`).
  A verified **primary** email from `/user/emails` is required.

## Shared files touched (all deliberate, minimal, coordinated here)

- `crates/libredev-config/src/lib.rs` — `ServerConfig.github_signin`
  section (+ `GithubSigninConfig`, `Default` entry), `github_signin_mut`
  helper, twelve bindings (`github-signin-*` / `LIBREDEV_GITHUB_SIGNIN_*`;
  client secret + flow key are `secret`/`secret_file` overrides, so the
  type-driven redaction gates cover them unchanged).
- `crates/libredev-config/src/tests.rs` — two new tests for the bindings
  (flag/default wiring; secret-file loading with masking).
- `crates/libredev-server/src/lib.rs` — `pub mod github_auth;`.
- `crates/libredev-server/src/router.rs` — merged
  `crate::github_auth::github_routes_for(state, &auth)` (conditional,
  like the OIDC merge line).
- `crates/libredev-server/src/authn/handlers.rs` — `AuthMethods` gains
  `github: bool`, served by `github_auth::sign_in_enabled(&state)`
  (config present AND settings valid → mirrors route mounting).
- `crates/libredev-server/tests/openapi_inventory.rs` — MANIFEST entry
  classifying `github_auth/handlers.rs::github_routes` `Mount::Excluded`
  (conditional browser handoff + device surface; same reason class as
  `oidc_routes`). This lane does not touch generated files; the
  surface steward regenerates `openapi.json` / `types.gen.ts` when
  reclassifying.
- `site/src/routes/(auth)/login/+page.svelte` — GitHub button block
  gated on `methods.data.github` (rendered optional field until the
  types regeneration lands; `$lib/github-signin.ts` owns the typed
  widening locally).
- `site/src/lib/api/queries/auth.ts` — NOT touched: the github field is
  read through `AuthMethodsWithGithub` in `$lib/github-signin.ts`
  (`AuthMethods & { github?: boolean }`), mirroring the
  `ResourceAuthorizationCheck` precedent, so generated types are not a
  blocker.

## Asks / notes

- **external-auth, webpush, agent-detail (gcp), and instance-identity
  lanes:** `security_ssrf.rs::control_plane_dial_surface_census` now
  lists `github_auth/provider.rs` (with its guard + regression test);
  your fetch helpers (`external_auth/device.rs`,
  `external_auth/oauth.rs`, `webpush/service.rs`,
  `agents/instance_identity/gcp.rs`) still need the same treatment — an
  `ip_allowed`-style screen and a census entry — before that suite can
  go green.
- **surface steward:** after regeneration, `GET /auth/methods` gains
  `github: boolean` in the snapshot; the four `/auth/github/*` routes
  stay `Excluded` while conditionally mounted.
- **authn lane:** `AuthMethods.github` is a plain always-serialized
  bool (no `skip_serializing_if`); pre-regeneration site code treats a
  missing field as false.
- **users lane:** GitHub-provisioned users land exactly like OIDC ones
  (`create_user` semantics, first user → `seed_first_owner_tx`); no new
  store methods needed. One shared rule: the first-owner emptiness check
  in `PgGithubStore` counts `NOT is_system` users, matching
  `PgAuthStore::count_users` — the seeded `prebuilds` machine actor must
  not veto the first human sign-in becoming owner.

## Final state (verified)

- `cargo test -p libredev-config --lib github_signin` — 2/2 pass.
- `cargo test -p libredev-server --lib github` — 20/20 pass (flow seal
  tamper/expiry/nonce, gate tables incl. the org∪teams union, username
  normalization, provider parsing, spent-set replay).
- `cargo test -p libredev-server --test github_signin` — 29/29 pass
  (login 302 + PKCE + sealed cookie + no-store, rate budget, state/
  tamper/expiry refusals, GitHub error param, sealed-verifier exchange
  proof, first-user Owner + audit provenance, verified-primary-email
  rule, email-match 403, username collision suffix, signup kill switch,
  per-issuer namespacing, org pending-vs-active, team allow/deny, MFA
  handoff with sanitized redirect, device begin/poll matrix incl.
  replay burn and MFA refusal, route-mounting/config matrix,
  `/auth/methods` advertisement, suspended-user refusal).
- `cargo test -p libredev-server --test github_signin_pg` — 4/4 pass
  against live Postgres (owner seed + token columns empty, issuer
  separation + unique-index duplicate refusal, username/email collision
  discrimination, claims snapshot refresh).
- `cargo clippy -p libredev-server --lib --tests`: zero warnings pointing
  at `github_auth/` or the new test files.
- `cargo test -p libredev-server --test security_ssrf` — 9/10 pass: the
  new `github_signin_dials_refuse_blocked_endpoints` pins the pinned-dial
  refusals; the only failure is the dial-surface census, red on four
  other lanes' unregistered fetch helpers
  (`agents/instance_identity/gcp.rs`, `external_auth/device.rs`,
  `external_auth/oauth.rs`, `webpush/service.rs`) — see Asks.
- Full `cargo test -p libredev-server --no-fail-fast` (tree shared with
  concurrent lanes): every auth suite (authn, mfa*, oidc*, pg_auth_store,
  security_headers/properties/rate_limit/redaction/trusted_proxy), the
  whole lib (750 tests) and this lane's suites pass. Remaining failures
  are owned elsewhere: the SSRF census above; `security_grep_gates`
  (scim/secrets/templates SQL fragment formatting + mesh/git_ssh/ha
  `from_seed` uses); `security_secret_inventory` (coordination,
  external-auth, mesh, workspace-proxy secret columns missing their
  ALLOWLIST rows); `openapi_inventory` (`agents/detail.rs` route
  unclassified); `apps_crud_pg` port-share test (passes in isolation —
  parallel-timing flake in the port-sharing lane).
- `cd site && npx vitest run` — 1222/1222 pass (7 new in
  `github-signin.test.ts`); `svelte-check` clean for this lane's files;
  prettier/eslint clean.
