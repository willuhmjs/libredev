# Public scope discovery lane — FINAL completion report

# ✅ READY FOR SURFACE CLEARANCE (2026-12-23, post-12:40)

Implementation, tests, and formatting are complete in this lane. The
surface owner has confirmed `GET /api/v1/auth/scopes` is mounted and
row-owed. This report is the final handoff: integrating this lane's row
now cannot pick up a mid-edit selector or catalog — every section below
reflects code as it stands in the tree at report time, and the owned-file
verification matrix in **Verification** was re-run against the final
(post-rustfmt, post-prettier) state. This lane did **not** regenerate
`openapi.json` / `types.gen.ts` and did **not** edit
`crates/libredev-server/tests/openapi_inventory.rs` or
`crates/xtask/src/surface.rs`; the row is the surface owner's to add.

## Delivered contract — server

- Public, read-only `GET /api/v1/auth/scopes` (mounted as
  `.route("/auth/scopes", get(list_scopes))` in `authn/handlers.rs`
  `auth_router`, line 58). The handler takes no `AuthContext` and consults
  no credential: discovery answers identically signed-in or anonymous.
  It inherits the auth router's `no_store` layer (`Cache-Control:
  no-store`) and is CSRF-safe by verb. A state-changing verb on the route
  never succeeds (pinned test).
- Response DTO (shared, `crates/libredev-types/src/auth.rs`):

  ```json
  { "scopes": [ { "name": "read", "description": "Read-side verb: passes every read gate; RBAC still decides per resource." }, … ] }
  ```

  `ScopeCatalogEntry { name, description }`, `ScopeCatalog { scopes }`,
  both with `#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]`
  but intentionally **not** registered in `libredev-types/src/openapi.rs`
  (the `SetupStatus` precedent — registration is part of the surface
  handoff below).
- Catalog source of truth is `authn/store.rs::scope_catalog()`: exactly
  `MINTABLE_SCOPES` (23 entries) in catalog order, each paired with an
  honest `scope_description()` (docs-derived; total coverage proven by a
  unit test; descriptions are distinct and never a bare restatement of
  the name).
- **Alias exclusion rule:** `SCOPE_ALIASES` (sole entry today:
  `audit:read` → `audit_log:read`) never appear. The mint still *accepts*
  aliases as input and stores canonically (migration-on-write, unchanged),
  but discovery advertises only names the resource server honors verbatim.
- **Resource-entry exclusion rule:** `resource:<uuid>` allow-list entries
  are mint input material, not vocabulary; neither the prefix nor any id
  appears in the catalog (pinned: every projected name is
  `!starts_with("resource:")` and parses to no `resource_scope_id`).
- Server-side mint validation is untouched and remains the authority:
  unknown scope → 400 `Unknown token scope.` naming the offender. Pinned
  both directions: every discovered name mints verbatim through
  `POST /users/me/tokens`, and a battery of near-miss names (wrong case,
  trailing space, invented wildcard, the non-alias `audit:readx`, a
  well-formed `resource:<uuid>`) is refused.
- Context: RFC 9728 metadata already advertised
  `crate::authn::MINTABLE_SCOPES` (`oauth2/service.rs`); this endpoint is
  the API-scope discovery that audit found missing. Nothing in
  authorization/model/core RBAC changed.

## Rust client

`libredev_client::Client::scope_catalog()` →
`Result<types::ScopeCatalog>` in `endpoints.rs`: `GET /auth/scopes` with
no query and no auth material (verified by wiremock: zero
`Authorization` headers on the anonymous client's request), stable JSON
round-trip pinned.

## CLI — `tokens scopes`

New `TokensCommand::Scopes` (`cli.rs`), dispatched in `lib.rs` through
`get_json_columns` against `/api/v1/auth/scopes`:

- Default table: stable `NAME` / `DESCRIPTION` columns in server catalog
  order (no client-side sorting or filtering).
- `--json` (and `--output json`): the server projection byte-for-byte
  (pretty), pinned against the mock's exact body.
- Failure path: a deployment without the route exits 1 with the HTTP
  error on stderr and prints no fake empty catalog (pinned).
- Parse goldens extended: `tokens scopes`, `tokens scopes --json`.

## Site consumption

- `site/src/lib/api/tokens.ts`: `ScopeCatalogEntry`, `listScopeCatalog()`
  (unwraps `{ scopes: [...] }`), and `groupScopeCatalog()` — grouping is
  presentation-only: **Full access** (`libredev:all`) first, then
  **General verbs** (colon-free names), then one group per `name:`-prefix
  family sorted by prefix; server order retained inside each group; empty
  groups omitted.
- `site/src/lib/api/queries/auth.ts`: `authKeys.scopes()` =
  `['auth', 'scopes']`; `scopeCatalogQueryOptions()` with `staleTime:
  300_000`, `retry: 0` — one shared cached read for every picker, failures
  surfaced instead of retried into a busy form.
- New `site/src/lib/components/scope-picker.svelte`: accessible grouped
  checkbox multi-select (nested `fieldset`/`legend`, one `label` per
  option, each option's server description linked via
  `aria-describedby`).
- PAT creation (`@me/settings/tokens/new/+page.svelte`): the
  `'read' | 'libredev:all'` dropdown is replaced by the picker fed from
  the catalog read; default selection stays `['read']`; submitting sends
  `scopes: [...selectedScopes]` (array of checked names, selection order).
  The `role="alert"` full-access warning and the resource-allow-list
  "restrict ids, do not narrow actions" help are retained verbatim.
  Catalog pending/error states are honest (the error state says the
  server validates every name at creation and offers retry).
- OAuth2 apps (`organizations/oauth2/+page.svelte`): the free-text
  "Scopes (space-separated)" inputs in both create and edit dialogs are
  replaced by the same picker; form state is now `scopes: string[]` and
  the submitted bodies send `scopes: [...form.scopes]` — for create and
  update respectively (previously `words(form.scopes)`). Edit keeps
  legacy scopes the current catalog no longer lists by appending them as
  extra entries ("Stored on this application; not in the current
  mintable catalog."), so an edit can never silently drop a stored grant.
  Provider-side registration validation stays authoritative and
  untouched (oauth2 lane).

## Verification (final state, post-format)

Owned-file suites, re-run after the last `rustfmt`/`prettier` pass:

- `cargo test -p libredev-server --lib authn::` — **75 passed**, incl.
  `store::tests::scope_catalog_projection_is_the_exact_canonical_vocabulary`,
  `handlers::tests::scope_catalog_is_public_read_only_and_exact` (public
  access, exactness, alias/resource exclusion, distinct descriptions,
  POST-not-allowed), and
  `handlers::tests::discovered_scope_names_mint_and_unknown_names_are_refused`.
- `cargo test -p libredev-types` — all passed (8 targets, 0 failures),
  default and `--all-features`.
- `cargo test -p libredev-client --test client` — **30 passed**, incl.
  `scope_catalog_is_a_public_get_decoded_into_typed_entries` (anonymous,
  zero auth headers, exact wire round-trip).
- `cargo test -p libredev-cli --test cli` — **79 passed**, incl.
  `tokens_scopes_lists_the_public_catalog_with_stable_output` (stable
  table, byte-for-byte `--json`, loud 404) and the extended parse goldens.
- `cargo test -p libredev-cli --test honesty` — **15 passed**.
- Site `vitest run` — full suite **135 files / 1353 tests passed**, incl.
  `src/lib/api/tokens.test.ts` (catalog read + grouping),
  `src/lib/api/queries/auth.test.ts` (`scopeCatalogQueryOptions` wire,
  shared key, staleTime/retry), `tokens/route.test.ts` (request bodies:
  default `['read']`, full-access-only `['libredev:all']`, lifetime +
  allow-list passthrough; picker accessibility), and the OAuth2 route
  suite.
- Gates: `svelte-check` — 0 errors (40 pre-existing warnings, none in
  owned files); `eslint` owned files clean; `prettier --check` owned
  files clean; owned Rust files `rustfmt --check` clean; scoped
  `git diff --check` clean.

## Surface handoff — exact row + expected regeneration delta

The surface owner adds (this lane deliberately did not):

1. `crates/xtask/src/surface.rs` row for
   `("authn/handlers.rs", "auth_router", Mount::Api("/api/v1"))` route
   `GET /auth/scopes` — operationId `listScopes` (or owner's convention),
   public read, response `{ scopes: [{ name, description }] }`.
2. Optional-but-recommended: register `ScopeCatalog` +
   `ScopeCatalogEntry` in `libredev-types/src/openapi.rs`. The
   `SetupStatus` precedent shows the alternative — derive-without-register
   leaves both out of the snapshot entirely (`grep SetupStatus
   openapi.json` = 0), and `/auth/setup-status` likewise has no row yet.

Delta measured against the held baseline **246 paths / 330 operations /
169 schemas**:

- Minimum (row only, DTOs unregistered): **+1 path `/auth/scopes`, +1
  GET operation, +0 schemas**.
- With DTO registration: additionally **+2 schemas**
  (`ScopeCatalog`, `ScopeCatalogEntry`).
- Site SDK regeneration (`types.gen.ts`) follows the same choice; this
  lane's site code uses hand-written types with lane comments
  (`SetupStatus`/`TokenRow` precedents) and stays correct under either.

## Blockers & adjacent-lane facts (precise, none owned by this lane)

- `openapi_inventory::every_mounted_route_is_in_snapshot` currently
  **panics before the drift comparison** on an *unclassified* mount from
  the github-signin lane: `github_auth/handlers.rs::github_routes_with_db`
  registers `/auth/github/login` and lacks a MANIFEST classification
  (reproduced 12:39; the MANIFEST classifies only `github_routes`).
  Consequence: my route's stale-only drift row (+1 mounted path vs the
  246-path snapshot — expected exactly this, no unclassified panic for
  `auth_router` itself) cannot be *observed* until the github lane
  classifies its router. This is the integration owner's gate; the other
  three inventory tests pass.
- `cargo test -p libredev-cli --test api_contract` fails in
  `organization_and_group_resolution_accept_domain_envelopes` (HTTP 404 vs
  the lane's new domain-envelope group resolution). Concurrent uncommitted
  lane work in `crates/libredev-cli/src/lib.rs`/resolution helpers; my
  total diff there is the `TokensCommand::Scopes` dispatch arm. `--test
  cli` and `--test honesty` pass alongside it.
- The shared tree was transiently uncompilable (~101 → 9 → 5 errors,
  confined to `coder_agents/*` and adjacent files, actively re-written
  between 12:29–12:37) by the coder-agents vertical mid-edit while this
  report was assembled; the verification matrix above was recorded after
  the tree compiled cleanly again. No error ever touched a file owned by
  this lane.

## Out-of-lane discipline

No commits, pushes, or deploys. No edits to: `openapi.json`,
`site/src/lib/api/types.gen.ts`, `crates/libredev-server/tests/openapi_inventory.rs`,
`crates/xtask/src/surface.rs`, `libredev-types/src/openapi.rs`,
authorization/model/core RBAC, oauth2 provider validation, or any
unrelated admin lane's files. Owned files: `authn/handlers.rs`,
`authn/store.rs` (projection + docs only), `libredev-types/src/auth.rs`,
`libredev-client/src/endpoints.rs` + `tests/client.rs`,
`crates/libredev-cli/src/{cli.rs,lib.rs}` + `tests/cli.rs` (Scopes arm /
command / tests only), `site/src/lib/api/tokens.ts`,
`site/src/lib/api/queries/auth.ts`, `site/src/lib/components/scope-picker.svelte`
(new), `site/src/routes/(app)/@me/settings/tokens/{new/+page.svelte,route.test.ts}`,
`site/src/routes/(app)/organizations/oauth2/+page.svelte`,
`site/src/lib/api/tokens.test.ts`, `site/src/lib/api/queries/auth.test.ts`,
and this report.
