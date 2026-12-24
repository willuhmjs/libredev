# OAuth2 consent subject-authorization + client-secret lifecycle — completion report

Owner lane: `crates/libredev-server/src/oauth2/*` (service/handlers, a
minimal store accessor), the Rust client's OAuth2 module
(`crates/libredev-client/src/oauth2.rs` + contract test), the site
OAuth2 management API layer and organization applications page, and the
provider acceptance suite. The authorization core, authn, generated
OpenAPI surface, and migrations were read-only dependencies.
Date: 2026-12-23.

## What this lane delivers

1. **ONE subject-authorization helper for every consent/grant operation**
   (`oauth2/service.rs::OAuth2Provider::authorize_subject`). Every route
   that reads or mutates a subject's authorization state runs it BEFORE
   performing the operation — most importantly before
   `ProviderStore::store_code` ever persists an approval:

   - `/oauth2/authorize` (approval) → `Action::Create` with the
     requested scopes, ahead of `approve`/`store_code`. Denials answer
     RFC JSON 403 and redirect nothing; no code is stored, so a denied
     approval leaves nothing to redeem.
   - `/oauth2/consent` (details) → `Action::Read` with the requested
     scopes (a credential refused at approval is refused at the prompt
     too — it can see nothing it could not sign for).
   - `DELETE /oauth2/token` (provider-tree purge) → `Action::Delete`.
   - `GET /api/v1/oauth2/grants` → `Action::Read` on the RESOLVED
     SUBJECT's resource (self via the owner floor; another subject only
     through an actual role grant, e.g. the seeded site wildcard).
   - `DELETE /api/v1/oauth2/grants/{client_id}` and the all-apps purge →
     `Action::Delete`.

   The helper is two fail-closed steps:

   1. **Engine vote.** `evaluate()` over a lane-resolved actor
      (`Authz::resolve_user`, exactly the guard's inputs: role grants +
      the store-side owner flag) extended with a lane-local
      **owner floor** — `Grant::allow(Level::User, "oauth2_app_code_token",
      "*", None)`, mirroring `coder_agents_owner_floor`: engine
      User-level grants fire only when the resource names the actor as
      OWNER, so the floor is subject-scoped by construction and never
      touches a peer's rows. The actor's scope is set to
      `auth.authorization_scope()`, so every check is roles ∩ credential,
      identical to `Authorizer`. The resource type string
      `oauth2_app_code_token` is declared lane-local (`OAUTH2_APP_CODE_TOKEN`):
      the authorization core is not this lane's file, and the engine
      accepts any type string; nothing else references it.
   2. **Requested-scope comparison** (`restricted_credential_carries_scopes`,
      pure and unit-tested): only runs for restricted credentials
      (`authorization_scope() != Some` covers browser sessions and
      full-scope owner PATs — nothing to prove). For the rest:
      a resource allow-list makes the credential **unprovable** (the
      consent mints brand-new rows the list cannot name → deny, the same
      creation safeguard as coder-agents/templates); an **empty** scope
      list carries nothing → deny (approving would escalate an inert
      credential into long-lived tokens); `libredev:all` proves
      everything (canonicalized through `canonical_scope`); otherwise
      EVERY requested OAuth scope must be one the credential itself
      holds — a narrowed subset is refused whole, never silently
      trimmed. Approving is delegation, not escalation.

   Consequences that fall out of the engine's pair mapping: no
   concrete-scope PAT (`read`, `update`, `oauth2_app:manage`, …) can
   pair `(oauth2_app_code_token, create|delete)`, so restricted PATs
   cannot approve or revoke consents at all — only unrestricted
   credentials (browser sessions, `libredev:all` PATs without an
   allow-list) drive those flows. `read`-scoped credentials may still
   READ their own consent details and grant list (`("*","read")` covers
   the floor's Read vote). Empty/narrowed/allow-listed combinations are
   each pinned in tests (matrix below).

   Denial shapes: provider tree answers the RFC envelope
   (`access_denied` for the engine vote, `insufficient_scope` for the
   comparison — both 403, no grant-internals on the wire, the detail
   stays in `tracing::debug!`); management routes map through the
   existing `api_from_rfc` to the platform envelope. Lookup failure is
   5xx `server_error` — an authorization lookup error never means allow.

2. **Additive client-secret lifecycle completed** (the store lane already
   carried the substrate: `oauth2_client_secrets.id`,
   `oauth2_tokens.app_secret_id`, additive `issue_client_secret`,
   metadata-only `list_client_secrets`, per-row `delete_client_secret`
   revoking the lineage in one transaction, `verify_client_secret`
   returning the winning row id and refreshing `last_used_at`):

   - `service.rs::authenticate_client` is fixed against the new store
     signature and split: `authenticate_client_with_secret` returns
     `(OAuth2Client, Option<Uuid>)` — the credential row that
     authenticated. ANY unexpired secret verifies (rotation without a
     cut-over outage). `tokens` threads the row id into
     `exchange_code`/`refresh` as `app_secret_id`, so every issued grant
     (and, via the store's inherit-on-rotation, every refresh successor)
     is stamped with the issuing credential; `revoke` keeps the
     identity-only variant.
   - `issue_secret` returns `IssuedClientSecret { secret, id }`;
     create/rotate/DCR responses now also carry `client_secret_id`
     (management JSON only — the RFC 7591 DCR wire body keeps its
     spec shape). Rotation (`POST .../secret`) MINTS only: nothing is
     retired automatically, so operators move integrators under a grace
     window. Audit records carry the row id, never plaintext.
   - New management routes (`oauth2_api_router`):
     `GET  /oauth2/clients/{client_id}/secrets` — metadata inventory
     (`id`, masked `display_secret`, `created_at`, `last_used_at`,
     `expires_at`; newest first; expired rows hidden; hashes and usable
     secrets never enter the shape). Read gate (`oauth2_app:manage` +
     membership/owner), like client reads.
     `DELETE /oauth2/clients/{client_id}/secrets/{secret_id}` — retire
     ONE credential: its live grants (and their backing api keys) are
     revoked with it in the same store transaction; grants minted under
     the client's other credentials survive. Write gate
     (`Action::Delete` on the org's `oauth2_app` resource). Unknown and
     cross-client row ids answer the same existence-neutral 404.
   - `retire_secret` service pass-through; plaintext never appears in
     listings, logs, or audit payloads (`masked_display` form only).

3. **Rust client** (`libredev-client/src/oauth2.rs`):
   `list_oauth2_client_secrets` and `retire_oauth2_client_secret` join
   the module, decoding against the `libredev-types` DTOs the types lane
   already shipped (`OAuth2ClientSecretMetadata` /
   `OAuth2ClientSecretsResponse` — reused, not duplicated). The typed
   rotation DTO stays secret-only (`client_secret_id` on the wire is
   serde-ignored; the id is discoverable through the inventory, newest
   row first). Module docs pin the additive rotation contract.

4. **Site** (`site/src/lib/api/oauth2-apps.ts`, `api/queries/oauth2-apps.ts`,
   `routes/(app)/organizations/oauth2/+page.svelte`):
   `OAuth2ClientSecretMetadata`, `listOAuth2ClientSecrets`,
   `retireOAuth2ClientSecret` (rotate now types the
   `client_secret_id`); a `secrets` query key + disabled-when-closed
   query options; a retire mutation option. The applications page gains
   a per-client Secrets panel (masked display, created/last-used/
   expiry, per-row Retire behind a confirm dialog), rotation copy now
   states the grace semantics ("replacement is issued while every
   existing unexpired secret keeps verifying … retire the old credential
   once it stops being used"), and the invalidation fan-out covers the
   inventory (`['oauth2-apps', 'secrets']`) because retirement changes
   the user-side grant surface too.

## Files changed

- `crates/libredev-server/src/oauth2/service.rs` — module docs; imports;
  `IssuedClientSecret.id`; additive `issue_secret`; `list_secrets`;
  `retire_secret`; `authenticate_client`(+`_with_secret`); the
  `authorize_subject` funnel; `OAUTH2_APP_CODE_TOKEN`,
  `oauth2_grant_owner_floor`, `restricted_credential_carries_scopes`;
  `exchange_code`/`refresh` take `app_secret_id`; unit tests
  (`subject_authorization_tests`) pin the scope comparison (empty /
  narrowed / wildcard / canonical alias / allow-list) and the pure
  owner-floor engine semantics (owner-only, scope intersection, empty
  scope, unprovable allow-list).
- `crates/libredev-server/src/oauth2/handlers.rs` — inventory/retire
  routes + handlers; `client_secret_id` in create/rotate responses;
  lineage-aware `tokens`; helper calls in `consent_details`,
  `authorize` (pre-`store_code`), `delete_user_tokens`, `list_grants`
  (subject-scoped), `revoke_app_grants`, `revoke_all_grants`.
- `crates/libredev-server/src/oauth2/store.rs` — `ProviderStore::pool()`
  accessor only (shared grant tables for the resolver).
- `crates/libredev-server/tests/oauth2_provider.rs` — new acceptance
  section (see Tests); `seed_site_owner` now also seeds the
  `role_grants` wildcard the engine votes from and invalidates the role
  cache (previously the owner cross-list test passed on the store-side
  check alone; the new engine vote needs the grant rows to exist).
- `crates/libredev-client/src/oauth2.rs` — inventory/retire methods,
  additive-rotation docs, types-crate DTO reuse.
- `crates/libredev-client/tests/oauth2_contracts.rs` —
  `secret_inventory_lists_metadata_and_retires_one_row` (metadata
  envelope, null `last_used_at` decodes as never-used, no usable secret
  in the listing, 204 retire).
- `site/src/lib/api/oauth2-apps.ts` / `site/src/lib/api/oauth2-apps.test.ts`
  — new wrappers + envelope/URL-shape pins; rotate envelope gains
  `client_secret_id`.
- `site/src/lib/api/queries/oauth2-apps.ts` — secrets query key/options,
  retire mutation options, rotate typing.
- `site/src/routes/(app)/organizations/oauth2/+page.svelte` +
  `route.test.ts` — Secrets panel, retire dialog, grace-window copy,
  pinned contracts.

## Tests written (NOT executed — this lane was write-only)

Provider acceptance (`tests/oauth2_provider.rs`, real Postgres):

- `restricted_pat_cannot_approve_or_redeem_a_consent` — end-to-end:
  read-only PAT approving `read` → 403 `access_denied`, no redirect;
  read-only PAT approving a narrowed `read update` → 403; empty-scope
  PAT → 403; **zero rows in `oauth2_authorization_codes`** (nothing was
  stored to redeem); the same flow under the unrestricted PAT still
  completes (no collateral damage).
- `consent_details_gate_matrix` — full-scope 200; read-only requesting
  exactly `read` 200; read-only requesting `read update` → 403
  `insufficient_scope`; empty scopes → 403 `access_denied`.
- `restricted_pat_cannot_revoke_grants` — provider purge and management
  alias refuse restricted credentials (RFC body / `FORBIDDEN`
  envelope), the grant survives untouched, `read` may still list, the
  unrestricted owner revokes fine.
- `secret_inventory_is_metadata_only_and_tracks_last_use` — create names
  the row id; listing is metadata-only (no plaintext, no hash); client
  authentication stamps `last_used_at`; public clients list empty.
- `rotation_is_additive_and_retirement_follows_the_secret_lineage` —
  rotation returns new plaintext + id; BOTH secrets authenticate; grants
  carry `app_secret_id`; retiring the predecessor revokes exactly its
  lineage (refresh → `invalid_grant`) while the successor rotates; the
  retired secret stops authenticating (`invalid_client`); the inventory
  shows only the survivor.
- `secret_retirement_is_neutral_and_rbac_split` — unknown row and
  foreign client's row both 404 (existence-neutral); plain member reads
  the inventory but cannot retire.

Rust client contract: `secret_inventory_lists_metadata_and_retires_one_row`.
Client unit: `subject_authorization_tests` (6 tests). Site: API envelope +
URL-shape tests, route contract tests.

## Deliberate non-changes / behavior preserved

- Application allow-list, exact redirect binding, PKCE S256, per-flow
  `require_grant`, atomic consume-then-issue, `client_id`-required
  purge, provider-disabled hidden 404, no-store headers, `has_secret`
  on client reads, subject-scoped revocation (no `user_id` on revoke
  routes) — all untouched and re-confirmed by the existing suite's
  expectations.
- The `libredev-types` OAuth2 DTOs already shipped
  `OAuth2ClientSecretMetadata`/`OAuth2ClientSecretsResponse`; the typed
  rotation response was NOT extended (OpenAPI surface is not this
  lane's file). The extra `client_secret_id` wire field is serde-
  ignored by typed consumers and read by the site.
- DCR (RFC 7591) responses keep the spec field set exactly.
- The site consent UI is unchanged: browser sessions are unrestricted
  credentials, so the gate is invisible to the interactive flow.

## Handoffs

- **Migration steward (optional, not required for correctness):** no
  migration edits were made. `oauth2_client_secrets.id` and
  `oauth2_tokens.app_secret_id` already exist (0004). Two candidates
  worth considering under real load: a partial index
  `ON oauth2_tokens (app_secret_id) WHERE revoked_at IS NULL` (the
  per-secret revocation scan) and — if historical rows matter — a
  one-time backfill stamping pre-lifecycle grants with their client's
  oldest secret (semantics are conservative either way: NULL lineage
  simply never matches a per-secret revocation, so such grants die with
  the client, not with a credential).
- **OpenAPI surface steward:** `GET/DELETE /oauth2/clients/{id}/secrets*`
  are new routes on the management tree built with raw JSON responses
  (consistent with the sibling client handlers, which are likewise
  schema-less on the surface). If the surface inventory requires declared
  schemas, the types-crate DTOs above are ready to attach.
- **Role-cache discipline:** any lane seeding `roles`/`role_grants`/
  `role_assignments` mid-test after the engine has resolved that user
  must call `authorization::invalidate_role_cache()` (this report's
  test-suite fix demonstrates the failure mode: an owner assignment
  without `role_grants` rows, or seeded after resolution, silently
  denies the new engine vote).

## Validation still required

This lane was write-only: **nothing was compiled, linted, or run.**
Before merge: `cargo test -p libredev-server --test oauth2_provider`
(real Postgres), `cargo test -p libredev-client`, the service unit
tests, `pnpm --filter site check` + `vitest run` for the site files,
and `cargo clippy` on both crates.
